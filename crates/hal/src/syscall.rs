//! x86_64 `syscall`/`sysretq` fast path and Ring 3 execution trampoline.

// The serialized BSP execution path reserves a separate downward-growing stack
// region at each entry depth. Refuse another exec before allocating its image.
// Six covers cargo -> build script -> gcc driver -> collect2 -> ld (and
// clang -> cc1 -> as) with one spare; each slice costs 100 KiB of BSS.
const MAX_ENTRY_DEPTH: usize = 6;
#[cfg(any(test, target_os = "uefi", target_os = "none"))]
/// One depth slice: an unmapped 4 KiB guard page plus 96 KiB of usable stack.
/// Dev builds of the std-musl nested execve path (handle_syscall_inner ~26 KiB +
/// reentrant execve ~12 KiB + fork/switch_out frames) exceeded 64 KiB.
const ENTRY_STACK_BYTES: usize = 100 * 1024;
/// Ring 3 entry nesting depth, per CPU (indexed by `percpu::cpu_id`).
static ENTRY_DEPTH: [core::sync::atomic::AtomicUsize; crate::tlb::MAX_CPUS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; crate::tlb::MAX_CPUS];

/// The calling CPU's entry-depth counter.
fn entry_depth() -> &'static core::sync::atomic::AtomicUsize {
    &ENTRY_DEPTH[crate::percpu::cpu_id().min(crate::tlb::MAX_CPUS - 1)]
}

pub fn has_user_entry_capacity() -> bool {
    entry_depth().load(core::sync::atomic::Ordering::Acquire) < MAX_ENTRY_DEPTH
}

/// Raw Linux x86_64 syscall register arguments.
#[derive(Debug, Clone, Copy)]
pub struct SyscallArgs {
    pub nr: u64,
    pub a1: u64,
    pub a2: u64,
    pub a3: u64,
    pub a4: u64,
    pub a5: u64,
    pub a6: u64,
}

/// Per-CPU Ring 3 entry slot, read by the entry/exit assembly via `gs:`.
#[repr(C, align(64))]
pub(crate) struct EntryCpu {
    /// Top of this CPU's current syscall stack slice (`gs:[0]`).
    pub(crate) kernel_rsp: u64,
    /// User RSP saved by `syscall_entry` / loaded before `sysretq` (`gs:[8]`).
    pub(crate) user_rsp: u64,
    /// Kernel RSP `exit_to_kernel` unwinds to (`gs:[16]`).
    pub(crate) return_rsp: u64,
    /// Exit status `exit_to_kernel` returns (`gs:[24]`).
    pub(crate) exit_code: i32,
    _pad: u32,
    /// Address of this slot (`gs:[32]`), so Rust can find it without RDMSR.
    pub(crate) self_ptr: u64,
    /// Base of this CPU's `MAX_ENTRY_DEPTH` guarded syscall-stack slices
    /// (lowest page of each is the unmapped guard); 0 = no stack, entry refused.
    pub(crate) stack_base: u64,
    /// KPTI: CR3 the entry stubs load on Ring 3 -> Ring 0 (`gs:[48]`), or 0
    /// when the running root has no user shadow (no switch).
    pub(crate) kcr3: u64,
    /// KPTI: CR3 the exit stubs load before returning to Ring 3 (`gs:[56]`):
    /// the shadow root with the user PCID, or 0 (no switch).
    pub(crate) ucr3: u64,
    /// KPTI exit frame (`gs:[64]`): the trampolines copy the Ring 3 image
    /// (a `PreemptFrame`) here, in `.kdata`, so it stays mapped after the
    /// switch to the user CR3 for the final pops and `iretq`.
    pub(crate) exit: [u64; 20],
    _pad2: [u64; 4],
}

impl EntryCpu {
    #[allow(dead_code)]
    pub(crate) const fn new() -> Self {
        Self {
            kernel_rsp: 0,
            user_rsp: 0,
            return_rsp: 0,
            exit_code: 0,
            _pad: 0,
            self_ptr: 0,
            stack_base: 0,
            kcr3: 0,
            ucr3: 0,
            exit: [0; 20],
            _pad2: [0; 4],
        }
    }
}

#[allow(dead_code)]
pub(crate) const ENTRY_CPU_SELF: usize = 32;
/// Offset of `EntryCpu::exit`.
#[allow(dead_code)]
pub(crate) const ENTRY_CPU_EXIT: usize = 64;
const _: () = {
    assert!(core::mem::offset_of!(EntryCpu, kernel_rsp) == 0);
    assert!(core::mem::offset_of!(EntryCpu, user_rsp) == 8);
    assert!(core::mem::offset_of!(EntryCpu, return_rsp) == 16);
    assert!(core::mem::offset_of!(EntryCpu, exit_code) == 24);
    assert!(core::mem::offset_of!(EntryCpu, self_ptr) == ENTRY_CPU_SELF);
    assert!(core::mem::offset_of!(EntryCpu, stack_base) == 40);
    assert!(core::mem::offset_of!(EntryCpu, kcr3) == 48);
    assert!(core::mem::offset_of!(EntryCpu, ucr3) == 56);
    assert!(core::mem::offset_of!(EntryCpu, exit) == ENTRY_CPU_EXIT);
    assert!(core::mem::size_of::<EntryCpu>() == 256);
};
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
const _: () = assert!(core::mem::size_of::<PreemptFrame>() == 160);

/// User x87/SSE/AVX context in the standard (non-compacted) XSAVE format.
///
/// The first 512 bytes are the FXSAVE64 legacy region, so CPUs without AVX use
/// FXSAVE/FXRSTOR on the same image. With `xstate::enabled()`, the syscall path
/// uses XSAVE/XRSTOR for XCR0 = x87|SSE|AVX (832 bytes, sized from CPUID 0xD at
/// boot). AVX-512 is never enabled. The kernel must use baseline x86_64 codegen
/// without VEX. Bytes are private so safe callers cannot inject reserved MXCSR
/// or XSAVE header bits that would fault FXRSTOR64/XRSTOR64.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct FxState {
    bytes: [u8; 1024],
}

impl FxState {
    pub const fn new() -> Self {
        let mut bytes = [0; 1024];
        // Reset x87 control word (all exceptions masked), empty abridged tag
        // word, and reset MXCSR. All x87 and XMM payloads start zeroed.
        bytes[0] = 0x7f;
        bytes[1] = 0x03;
        bytes[24] = 0x80;
        bytes[25] = 0x1f;
        // XSAVE header: XSTATE_BV = x87|SSE from this image, AVX bit clear so
        // XRSTOR loads zero upper YMM halves. XCOMP_BV and reserved bytes are 0.
        bytes[crate::xstate::XSAVE_HEADER_OFFSET] = 0b011;
        Self { bytes }
    }
}

impl Default for FxState {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux `_fpx_sw_bytes.magic1` ("FPXS"), at offset 464 of a signal `_fpstate`.
pub const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
/// Linux `FP_XSTATE_MAGIC2` ("FPXE"), stored right after the XSAVE image.
pub const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;
/// Offset of `struct _fpx_sw_bytes` in the FXSAVE software-available bytes.
const FPX_SW_OFFSET: usize = 464;
/// Largest signal-frame `_fpstate` image (XSAVE x87|SSE|AVX + MAGIC2).
pub const SIGFRAME_FP_MAX: usize = crate::xstate::XSAVE_AVX_BYTES + 4;

fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn rd64(b: &[u8], o: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(w)
}

impl FxState {
    /// Bytes of the signal-frame `_fpstate` on this CPU (Linux
    /// `fpu_user_cfg.max_size + FP_XSTATE_MAGIC2_SIZE`, or 512 for FXSR).
    pub fn sigframe_size() -> usize {
        Self::sigframe_size_for(crate::xstate::enabled())
    }

    const fn sigframe_size_for(xsave: bool) -> usize {
        if xsave { SIGFRAME_FP_MAX } else { 512 }
    }

    /// Linux user `_fpstate` image: standard (non-compacted) XSAVE format with
    /// `_fpx_sw_bytes` and MAGIC2, or the FXSAVE region alone without XSAVE.
    /// Components whose XSTATE_BV bit is clear (XSAVE/XSAVEC skipped them) are
    /// materialized to their init values so no stale save-area bytes leak.
    pub fn to_sigframe(&self) -> ([u8; SIGFRAME_FP_MAX], usize) {
        self.to_sigframe_for(crate::xstate::enabled())
    }

    fn to_sigframe_for(&self, xsave: bool) -> ([u8; SIGFRAME_FP_MAX], usize) {
        use crate::xstate::{XCR0_MANAGED, XSAVE_AVX_BYTES, XSAVE_AVX_OFFSET, XSAVE_HEADER_OFFSET};
        let mut out = [0u8; SIGFRAME_FP_MAX];
        out[..512].copy_from_slice(&self.bytes[..512]);
        out[FPX_SW_OFFSET..512].fill(0);
        if !xsave {
            return (out, 512);
        }
        let h = XSAVE_HEADER_OFFSET;
        let bv = rd64(&self.bytes, h) & XCR0_MANAGED;
        let avx = XSAVE_AVX_OFFSET as usize;
        out[avx..XSAVE_AVX_BYTES].copy_from_slice(&self.bytes[avx..XSAVE_AVX_BYTES]);
        if bv & 1 == 0 {
            // x87 init: FCW 0x37F, FSW/FTW/FOP/FIP/FDP and ST0-7 zero.
            out[0..24].fill(0);
            out[0] = 0x7f;
            out[1] = 0x03;
            out[32..160].fill(0);
        }
        if bv & 2 == 0 {
            // SSE init: XMM0-15 zero, MXCSR 0x1F80.
            out[160..416].fill(0);
            out[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        }
        if bv & 4 == 0 {
            out[avx..XSAVE_AVX_BYTES].fill(0);
        }
        out[h..h + 8].copy_from_slice(&bv.to_le_bytes());
        // XCOMP_BV = 0 (standard format) and reserved header bytes zero.
        out[h + 8..avx].fill(0);
        let n = XSAVE_AVX_BYTES as u32;
        let sw = FPX_SW_OFFSET;
        out[sw..sw + 4].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
        out[sw + 4..sw + 8].copy_from_slice(&(n + 4).to_le_bytes());
        out[sw + 8..sw + 16].copy_from_slice(&XCR0_MANAGED.to_le_bytes());
        out[sw + 16..sw + 20].copy_from_slice(&n.to_le_bytes());
        out[XSAVE_AVX_BYTES..SIGFRAME_FP_MAX].copy_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
        (out, SIGFRAME_FP_MAX)
    }

    /// Validate a user `_fpstate` from `rt_sigreturn` (Linux
    /// `restore_fpregs_from_user`). `img` holds [`Self::sigframe_size`] bytes.
    /// Without valid `_fpx_sw_bytes` only the FXSAVE region is restored and AVX
    /// returns to init. `None` (caller raises SIGSEGV) where XRSTOR/FXRSTOR
    /// would #GP: MXCSR reserved bits, XSTATE_BV outside XCR0, nonzero
    /// XCOMP_BV or reserved header bytes. Every accepted image is safe to load.
    pub fn from_sigframe(img: &[u8]) -> Option<Self> {
        Self::from_sigframe_for(img, crate::xstate::enabled(), crate::xstate::mxcsr_mask())
    }

    fn from_sigframe_for(img: &[u8], xsave: bool, mxcsr_mask: u32) -> Option<Self> {
        use crate::xstate::{XCR0_MANAGED, XSAVE_AVX_BYTES, XSAVE_AVX_OFFSET, XSAVE_HEADER_OFFSET};
        if img.len() < 512 || rd32(img, 24) & !mxcsr_mask != 0 {
            return None;
        }
        let mut s = Self::new();
        s.bytes[..512].copy_from_slice(&img[..512]);
        s.bytes[FPX_SW_OFFSET..512].fill(0);
        if !xsave {
            return Some(s);
        }
        let n = XSAVE_AVX_BYTES;
        let sw = FPX_SW_OFFSET;
        let sw_ok = img.len() >= n + 4
            && rd32(img, sw) == FP_XSTATE_MAGIC1
            && rd32(img, sw + 4) as usize == n + 4
            && rd32(img, sw + 16) as usize == n
            && rd32(img, n) == FP_XSTATE_MAGIC2;
        let h = XSAVE_HEADER_OFFSET;
        let bv = if sw_ok {
            let bv = rd64(img, h);
            if bv & !XCR0_MANAGED != 0
                || img[h + 8..XSAVE_AVX_OFFSET as usize]
                    .iter()
                    .any(|&b| b != 0)
            {
                return None;
            }
            let avx = XSAVE_AVX_OFFSET as usize;
            s.bytes[avx..n].copy_from_slice(&img[avx..n]);
            bv & rd64(img, sw + 8)
        } else {
            // FXSAVE-only frame: x87|SSE from the legacy region, AVX at init.
            0b011
        };
        s.bytes[h..h + 8].copy_from_slice(&bv.to_le_bytes());
        s.bytes[h + 8..h + 64].fill(0);
        Some(s)
    }
}

/// Ring 3 GPR and legacy x87/SSE snapshot. See `FxState` for AVX limitations.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UserRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64, // RFLAGS
    pub rcx: u64, // RIP
    pub r9: u64,
    pub r8: u64,
    pub r10: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rax: u64,
    pub rsp: u64,
    pub fs_base: u64,
    /// User GS.base (`arch_prctl(ARCH_SET_GS)`). Restored on every switch;
    /// a value that is not a canonical user address loads as 0.
    pub gs_base: u64,
    /// Live RCX/R11 of an interrupted (preempted) task. `rcx`/`r11` above
    /// always mean RIP/RFLAGS; these are only used when `iret` is set.
    pub user_rcx: u64,
    pub user_r11: u64,
    /// Resume with `iretq`, restoring every GPR including `user_rcx`/`user_r11`
    /// (a timer-preempted image). Otherwise the `sysretq` convention applies.
    pub iret: bool,
    pub fx_state: FxState,
}

/// Action returned by the kernel syscall dispatcher.
#[derive(Debug, Clone, Copy)]
pub enum SyscallAction {
    /// Return `ret` in `RAX` to userspace via `sysretq`.
    Return(i64),
    /// Switch the active Ring 3 thread to `UserRegs` (including `RSP` and `FS.base`) before `sysretq`.
    SwitchThread(UserRegs),
    /// Switch to another task: load `pml4` into CR3 (a live user root that
    /// shares the kernel half), then resume `regs` exactly like `SwitchThread`
    /// (GPRs, RSP, FS.base and the full XSAVE image in `regs.fx_state`). The
    /// outgoing task's state is captured by `current_user_regs()` beforehand.
    SwitchTask { regs: UserRegs, pml4: u64 },
    /// Terminate the current user task and return `exit_code` to the kernel caller.
    Exit(i32),
}

pub type SyscallHandler = fn(SyscallArgs) -> SyscallAction;

/// Timer-preemption hook: gets the full interrupted Ring 3 image (`iret` set)
/// and returns the task to resume plus its PML4, or `None` to keep running.
/// A returned PML4 of [`PREEMPT_KILL_CURRENT`] instead kills the interrupted
/// task with SIGKILL through the fatal-trap path (the regs are ignored).
pub type PreemptHook = fn(&UserRegs) -> Option<(UserRegs, u64)>;

/// Sentinel PML4 for [`PreemptHook`]: SIGKILL the interrupted task (a kill
/// from another CPU of a task running here without syscalls).
pub const PREEMPT_KILL_CURRENT: u64 = u64::MAX;

/// Fatal Ring 3 trap (signal number): retire the current task and return the
/// next one to run, or `None` to end the whole user entry.
pub type UserFaultHook = fn(i32) -> Option<(UserRegs, u64)>;

/// A synchronous Ring 3 CPU fault, already mapped to its Linux signal
/// (`force_sig_fault` arguments plus the `sigcontext` trapno/err/cr2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserFault {
    pub sig: i32,
    pub code: i32,
    pub addr: u64,
    pub trapno: u64,
    pub err: u64,
    pub cr2: u64,
}

/// Synchronous-fault delivery hook: given the fault and the full faulting
/// image (`iret` set), return the registers to resume the same task in its
/// handler, or `None` for the default action (the `UserFaultHook` kill).
pub type UserSignalHook = fn(&UserFault, &UserRegs) -> Option<UserRegs>;

/// Register (or clear) the synchronous user-fault signal delivery hook.
pub fn set_user_signal_hook(hook: Option<UserSignalHook>) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::set_user_signal_hook(hook);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = hook;
}

/// Register (or clear) the fatal user-trap hook.
pub fn set_user_fault_hook(hook: Option<UserFaultHook>) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::set_user_fault_hook(hook);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = hook;
}

/// Register (or clear) the Ring 3 timer-preemption hook.
pub fn set_preempt_hook(hook: Option<PreemptHook>) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::set_preempt_hook(hook);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = hook;
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
/// Ring 3 interrupt image: GPRs in `SyscallFrame` push order, then the
/// hardware `iretq` frame.
#[repr(C)]
pub(crate) struct PreemptFrame {
    pub(crate) g: SyscallFrame,
    pub(crate) rip: u64,
    pub(crate) cs: u64,
    pub(crate) rflags: u64,
    pub(crate) rsp: u64,
    pub(crate) ss: u64,
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
/// Registers pushed by `syscall_entry` (layout fixed by the push order).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(kani, derive(kani::Arbitrary, PartialEq, Eq))]
pub(crate) struct SyscallFrame {
    pub(crate) r15: u64,
    pub(crate) r14: u64,
    pub(crate) r13: u64,
    pub(crate) r12: u64,
    pub(crate) rbp: u64,
    pub(crate) rbx: u64,
    pub(crate) r11: u64,
    pub(crate) rcx: u64,
    pub(crate) r9: u64,
    pub(crate) r8: u64,
    pub(crate) r10: u64,
    pub(crate) rdx: u64,
    pub(crate) rsi: u64,
    pub(crate) rdi: u64,
    pub(crate) rax: u64,
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
/// Exit code for a thread whose return image is rejected (128 + SIGSEGV).
pub(crate) const REJECTED_RETURN_EXIT: i32 = 128 + 11;

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
/// What the privileged tail of `dispatch_syscall` must do after the handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SysretPlan {
    /// `sysretq` with this RAX. `switch` carries the new user RSP and FS.base.
    Sysret {
        rax: i64,
        switch: Option<(u64, u64)>,
        /// New CR3 root for a `SwitchTask`, loaded before `sysretq`.
        cr3: Option<u64>,
        /// Live (RCX, R11) of a preempted image: resume with `iretq` instead.
        iret: Option<(u64, u64)>,
    },
    /// Unwind to `enter_user_mode` with this exit code; never execute `sysretq`.
    Exit(i32),
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
/// Pure register-image half of the Ring 3 return: rewrites `frame` (popped into
/// RCX/R11/GPRs before `sysretq`) and `fx`, and decides the privileged action.
/// Every `Sysret` plan leaves RCX < USER_MAX, a sanitized R11, and (for a switch)
/// RSP <= USER_MAX and FS.base < USER_MAX. Kani proves this for all inputs.
pub(crate) fn plan_sysret(
    frame: &mut SyscallFrame,
    fx: &mut FxState,
    action: SyscallAction,
) -> SysretPlan {
    match action {
        SyscallAction::Return(ret) => {
            // RCX is the hardware-saved address after `syscall`. Userspace cannot
            // map the guard page below 2^47, but never rely on that for SYSRET.
            if !crate::privilege::is_user_return_rip(frame.rcx) {
                return SysretPlan::Exit(REJECTED_RETURN_EXIT);
            }
            frame.r11 = crate::privilege::sanitize_user_rflags(frame.r11);
            SysretPlan::Sysret {
                rax: ret,
                switch: None,
                cr3: None,
                iret: None,
            }
        }
        SyscallAction::SwitchThread(next) => {
            // Never `sysretq` to a noncanonical RIP (Ring 0 #GP on a user RSP)
            // or WRMSR a noncanonical FS.base. A rejected image kills the task.
            let Some(ret) =
                crate::privilege::checked_return_state(next.rcx, next.r11, next.rsp, next.fs_base)
            else {
                return SysretPlan::Exit(REJECTED_RETURN_EXIT);
            };
            *fx = next.fx_state;
            *frame = SyscallFrame {
                r15: next.r15,
                r14: next.r14,
                r13: next.r13,
                r12: next.r12,
                rbp: next.rbp,
                rbx: next.rbx,
                r11: ret.rflags,
                rcx: ret.rip,
                r9: next.r9,
                r8: next.r8,
                r10: next.r10,
                rdx: next.rdx,
                rsi: next.rsi,
                rdi: next.rdi,
                rax: frame.rax,
            };
            SysretPlan::Sysret {
                rax: next.rax as i64,
                switch: Some((ret.rsp, ret.fs_base)),
                cr3: None,
                iret: next.iret.then_some((next.user_rcx, next.user_r11)),
            }
        }
        SyscallAction::SwitchTask { regs, pml4 } => {
            match plan_sysret(frame, fx, SyscallAction::SwitchThread(regs)) {
                SysretPlan::Sysret {
                    rax, switch, iret, ..
                } => SysretPlan::Sysret {
                    rax,
                    switch,
                    cr3: Some(pml4),
                    iret,
                },
                exit => exit,
            }
        }
        SyscallAction::Exit(code) => SysretPlan::Exit(code),
    }
}

/// Full Ring 3 image for `resume_user`: GPRs (with RCX/R11 already the
/// live values for an `iret` image), plus the `iretq` RIP/RFLAGS/RSP.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ResumeImage {
    pub(crate) g: SyscallFrame,
    pub(crate) rip: u64,
    pub(crate) rflags: u64,
    pub(crate) rsp: u64,
    pub(crate) fs_base: u64,
    pub(crate) pml4: u64,
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
/// `resume_user`'s validation: literally `plan_sysret` on a
/// `SwitchTask { regs, pml4 }` (same RIP/RSP/FS.base checks, RFLAGS
/// sanitization, XSAVE image and iret/sysret choice). `None` = rejected.
/// For a sysret-convention image RCX/R11 read back as RIP/RFLAGS, exactly
/// what `sysretq` would leave in them.
pub(crate) fn plan_resume(regs: &UserRegs, pml4: u64, fx: &mut FxState) -> Option<ResumeImage> {
    let mut g = SyscallFrame::default();
    match plan_sysret(&mut g, fx, SyscallAction::SwitchTask { regs: *regs, pml4 }) {
        SysretPlan::Sysret {
            rax,
            switch: Some((rsp, fs_base)),
            cr3: Some(pml4),
            iret,
        } => {
            g.rax = rax as u64;
            let (rip, rflags) = (g.rcx, g.r11);
            if let Some((rcx, r11)) = iret {
                g.rcx = rcx;
                g.r11 = r11;
            }
            Some(ResumeImage {
                g,
                rip,
                rflags,
                rsp,
                fs_base,
                pml4,
            })
        }
        _ => None,
    }
}

/// Test build only: overflow the depth-0 syscall stack into its guard page.
/// Passes (QEMU exit 0x10) only if the guard turns the overflow into #DF.
#[cfg(all(
    feature = "stack-guard-test",
    target_arch = "x86_64",
    any(target_os = "uefi", target_os = "none")
))]
pub fn overflow_syscall_stack_for_test() {
    x86_64::overflow_syscall_stack()
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) mod x86_64 {
    use core::arch::{asm, naked_asm};
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;

    const IA32_EFER: u32 = 0xC000_0080;
    const IA32_STAR: u32 = 0xC000_0081;
    const IA32_LSTAR: u32 = 0xC000_0082;
    const IA32_FMASK: u32 = 0xC000_0084;
    const IA32_FS_BASE: u32 = 0xC000_0100;
    const EFER_SCE: u64 = 1 << 0;

    /// GDT selectors matching `crates/hal/src/trap.rs`:
    /// - 0x08: kernel CS, 0x10: kernel DS
    /// - 0x18|3 = 0x1B: user DS, 0x20|3 = 0x23: user CS
    const USER_DS: u64 = crate::privilege::USER_DS as u64;
    const USER_CS: u64 = crate::privilege::USER_CS as u64;
    const USER_RFLAGS: u64 = crate::privilege::USER_ENTRY_RFLAGS; // IF=1, reserved bit 1=1

    /// One slice per entry depth. The lowest page of every slice is an unmapped
    /// guard page (installed by `paging::init`), so an overflow of depth `d`
    /// faults (#PF, then #DF on IST1) instead of corrupting depth `d + 1`.
    #[repr(align(4096))]
    struct KernelSyscallStack([u8; ENTRY_STACK_BYTES * MAX_ENTRY_DEPTH]);

    /// Guard page (lowest page) of every syscall-stack slice.
    pub(crate) fn guard_pages() -> [u64; MAX_ENTRY_DEPTH] {
        let base = &raw const SYSCALL_STACK as u64;
        core::array::from_fn(|d| base + (d * ENTRY_STACK_BYTES) as u64)
    }

    /// Test-build only: run on the depth-0 syscall slice and push until the
    /// guard page faults. The CPU cannot push the #PF frame onto the guard
    /// either, so this must end in the IST1 #DF handler.
    #[cfg(feature = "stack-guard-test")]
    pub(crate) fn overflow_syscall_stack() -> ! {
        let top = &raw const SYSCALL_STACK as u64 + (MAX_ENTRY_DEPTH * ENTRY_STACK_BYTES) as u64;
        // SAFETY: deliberately exhausts a stack that no live frame uses (no
        // user task is running); control never returns (the #DF handler exits).
        unsafe {
            asm!(
                "mov rsp, {top}",
                "2:",
                "push rax",
                "jmp 2b",
                top = in(reg) top,
                options(noreturn),
            )
        }
    }

    static mut SYSCALL_STACK: KernelSyscallStack =
        KernelSyscallStack([0; ENTRY_STACK_BYTES * MAX_ENTRY_DEPTH]);

    /// Per-CPU Ring 3 entry slots. `syscall_entry` reaches the calling
    /// CPU's slot as `gs:[offset]` after `swapgs`: while Ring 3 runs,
    /// IA32_KERNEL_GS_BASE holds the slot address and GS.base holds the user
    /// value (always 0: no ARCH_SET_GS, CR4.FSGSBASE off), so a user selector
    /// load into GS can never redirect the kernel's per-CPU accesses. Rust code
    /// finds the slot by `percpu::cpu_id()` and never trusts GS.base.
    ///
    /// Kernel GS invariant: outside the user-GS windows (`syscall_entry`
    /// before/after its `swapgs`, the trampoline before `iretq`), GS.base is
    /// this CPU's slot (`install_entry_cpu`). Paranoid IST entries (NMI, #DF)
    /// rely on it: `privilege::paranoid_needs_swapgs`.
    #[unsafe(link_section = ".kdata")]
    pub(crate) static mut ENTRY_CPU: [EntryCpu; crate::tlb::MAX_CPUS] =
        [const { EntryCpu::new() }; crate::tlb::MAX_CPUS];
    /// Byte size of the `ENTRY_CPU` slot range.
    pub(crate) const ENTRY_CPU_BYTES: usize =
        crate::tlb::MAX_CPUS * core::mem::size_of::<EntryCpu>();
    const IA32_GS_BASE: u32 = 0xC000_0101;
    const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

    /// The calling CPU's entry slot.
    #[inline(always)]
    fn ec() -> *mut EntryCpu {
        let i = crate::percpu::cpu_id().min(crate::tlb::MAX_CPUS - 1);
        // SAFETY: in-bounds address of a static; no reference is formed.
        unsafe { &raw mut ENTRY_CPU[i] }
    }

    /// Syscall path only (between `swapgs` pairs): the slot via GS.base.
    #[inline(always)]
    fn ec_gs() -> *mut EntryCpu {
        let p: u64;
        // SAFETY: on the syscall path `syscall_entry` executed `swapgs`, so
        // GS.base is this CPU's slot; this reads its self-pointer field.
        unsafe {
            asm!("mov {}, qword ptr gs:[{off}]", out(reg) p, off = const ENTRY_CPU_SELF,
                options(nostack, preserves_flags, readonly));
        }
        p as *mut EntryCpu
    }

    fn rd_gs_pair() -> (u64, u64) {
        // SAFETY: Ring 0 reads of architectural MSRs.
        unsafe { (rdmsr(IA32_GS_BASE), rdmsr(IA32_KERNEL_GS_BASE)) }
    }

    fn wr_gs_pair(gs: u64, kgs: u64) {
        // SAFETY: Ring 0; both values are canonical (0 or a kernel static
        // address, or a pair previously read from these MSRs), so WRMSR
        // cannot #GP. The kernel itself never addresses memory via GS outside
        // the syscall path, which restores this pair around nested entries.
        unsafe {
            wrmsr(IA32_GS_BASE, gs);
            wrmsr(IA32_KERNEL_GS_BASE, kgs);
        }
    }

    /// Initialise the calling CPU's entry slot self-pointer.
    /// Also establishes the kernel GS invariant: GS.base = slot,
    /// KERNEL_GS_BASE = 0. Only called from kernel context with the kernel
    /// GS live (never inside a user-GS window), so this cannot lose a user GS.
    pub(crate) fn install_entry_cpu() -> *mut EntryCpu {
        let e = ec();
        // SAFETY: plain store into this CPU's own slot.
        unsafe { (*e).self_ptr = e as u64 };
        if rd_gs_pair().0 != e as u64 {
            wr_gs_pair(e as u64, 0);
        }
        e
    }

    /// Address range of the entry slots (for paranoid entry and GS policy).
    pub fn entry_slots() -> (u64, u64) {
        (&raw const ENTRY_CPU as u64, ENTRY_CPU_BYTES as u64)
    }

    /// KPTI: publish this CPU's (kernel, user) CR3 pair for the entry/exit
    /// stubs (0, 0 = no switch). Called by `paging::switch_pml4` with IF
    /// clear or before any Ring 3 entry on this CPU.
    pub(crate) fn set_cr3_pair(kcr3: u64, ucr3: u64) {
        let e = ec();
        // SAFETY: plain stores into this CPU's own slot; the stubs read it
        // only on this CPU.
        unsafe {
            (*e).kcr3 = kcr3;
            (*e).ucr3 = ucr3;
        }
        crate::trap::x86_64::set_stack_cr3_pair(kcr3, ucr3);
    }

    /// Syscall stack handed from `smp::start_aps` to the next AP to check in.
    static PENDING_AP_STACK: AtomicU64 = AtomicU64::new(0);

    /// BSP, before an AP's SIPI: allocate that AP's private syscall stack
    /// (every depth slice keeps its lowest page as a guard, registered so
    /// `paging::init` unmaps it) and park it for `ap_claim_syscall_stack`.
    pub fn ap_prepare_syscall_stack() -> bool {
        let pages = (MAX_ENTRY_DEPTH * ENTRY_STACK_BYTES / 4096) as u64;
        let Some(stack) = crate::mm::alloc_contiguous(pages) else {
            PENDING_AP_STACK.store(0, Ordering::Release);
            return false;
        };
        for d in 0..MAX_ENTRY_DEPTH {
            crate::kstack::register_ap_guard(stack.addr() + (d * ENTRY_STACK_BYTES) as u64);
        }
        PENDING_AP_STACK.store(crate::phys::p2v(stack.addr()), Ordering::Release);
        core::mem::forget(stack);
        true
    }

    /// AP bring-up: take the stack the BSP parked and bind it to this CPU's
    /// entry slot (after `percpu::init_cpu` so `cpu_id` is this CPU).
    pub fn ap_claim_syscall_stack() {
        let base = PENDING_AP_STACK.swap(0, Ordering::AcqRel);
        let e = install_entry_cpu();
        // SAFETY: plain store into this CPU's own slot; `base` is either 0
        // (no stack: `enter_user_mode` refuses) or a stack nothing else owns.
        unsafe { (*e).stack_base = base };
    }

    /// Syscall-stack base of CPU `i` (0 = none), for tests and reporting.
    pub fn syscall_stack_base(i: usize) -> u64 {
        let i = i.min(crate::tlb::MAX_CPUS - 1);
        // SAFETY: read of a plain u64 field of a static slot.
        unsafe { (*(&raw const ENTRY_CPU[i])).stack_base }
    }

    static SYSCALL_INITIALIZED: AtomicU64 = AtomicU64::new(0);

    /// Per-CPU syscall-path state, indexed by `percpu::cpu_id` and touched
    /// only by that CPU (Ring 3 entry and its syscalls run with IF clear on
    /// the CPU that entered, so there is no concurrent access to a slot).
    struct CpuUser {
        /// Syscall handler of the innermost `enter_user_mode` on this CPU.
        handler: AtomicUsize,
        /// RIP of this CPU's current syscall.
        rip: AtomicU64,
        /// Ring 3 GPR snapshot of this CPU's current syscall.
        regs: UserRegs,
        /// Scratch image `plan_sysret` fills on a thread switch; loaded into
        /// the live FPU right before returning.
        switch_fx: FxState,
    }

    static mut CPU_USER: [CpuUser; crate::tlb::MAX_CPUS] = [const {
        CpuUser {
            handler: AtomicUsize::new(0),
            rip: AtomicU64::new(0),
            regs: UserRegs {
                r15: 0,
                r14: 0,
                r13: 0,
                r12: 0,
                rbp: 0,
                rbx: 0,
                r11: 0,
                rcx: 0,
                r9: 0,
                r8: 0,
                r10: 0,
                rdx: 0,
                rsi: 0,
                rdi: 0,
                rax: 0,
                rsp: 0,
                fs_base: 0,
                gs_base: 0,
                user_rcx: 0,
                user_r11: 0,
                iret: false,
                fx_state: FxState::new(),
            },
            switch_fx: FxState::new(),
        }
    }; crate::tlb::MAX_CPUS];

    /// The calling CPU's syscall-path state.
    #[inline(always)]
    fn cu() -> *mut CpuUser {
        let i = crate::percpu::cpu_id().min(crate::tlb::MAX_CPUS - 1);
        // SAFETY: in-bounds address of a static; no reference is formed.
        unsafe { &raw mut CPU_USER[i] }
    }

    unsafe fn wrmsr(msr: u32, val: u64) {
        // SAFETY: Caller guarantees `msr` and `val` are valid in ring 0.
        unsafe {
            asm!(
                "wrmsr",
                in("ecx") msr,
                in("eax") val as u32,
                in("edx") (val >> 32) as u32,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    unsafe fn rdmsr(msr: u32) -> u64 {
        let low: u32;
        let high: u32;
        // SAFETY: Caller guarantees `msr` is readable in ring 0.
        unsafe {
            asm!(
                "rdmsr",
                in("ecx") msr,
                out("eax") low,
                out("edx") high,
                options(nomem, nostack, preserves_flags),
            );
        }
        ((high as u64) << 32) | (low as u64)
    }

    pub fn init() {
        if SYSCALL_INITIALIZED.swap(1, Ordering::SeqCst) != 0 {
            return;
        }
        crate::xstate::init_cpu(true);
        crate::debugreg::init_cpu(true);
        crate::kprintln!(
            "[rust-kernel] P0.5 xstate scrub: initial image resets XMM/YMM/MXCSR ok={} control_detects_leak={} (xsave={})",
            xstate_scrub_selftest(),
            xstate_scrub_control_detects_leak(),
            crate::xstate::enabled()
        );
        crate::uaccess::init_access_protection(true);
        // SAFETY: Single-threaded early init in ring 0.
        unsafe {
            let stack_top = (&raw const SYSCALL_STACK.0 as u64)
                + (core::mem::size_of::<KernelSyscallStack>() as u64);
            let e = install_entry_cpu();
            (*e).kernel_rsp = stack_top;
            if (*e).stack_base == 0 {
                (*e).stack_base = &raw const SYSCALL_STACK.0 as u64;
            }

            let efer = rdmsr(IA32_EFER) | EFER_SCE;
            wrmsr(IA32_EFER, efer);

            // STAR[47:32] = 0x0008 (kernel CS=0x08, SS=0x10)
            // STAR[63:48] = 0x0013 (sysretq: user SS=0x1B, CS=0x23; RPL 3 in the base for AMD)
            wrmsr(IA32_STAR, crate::privilege::STAR);
            wrmsr(IA32_LSTAR, syscall_entry as *const () as u64);
            wrmsr(IA32_FMASK, crate::privilege::SYSCALL_FMASK); // IF/TF/DF/AC/NT
        }
        check_syscall_msrs();
        crate::kprintln!("[rust-kernel] syscall MSR spec (Verus syscall_msr::msrs_ok): BSP ok");
    }

    /// Read back this CPU's SYSCALL MSRs and halt unless they match the
    /// Verus-specified [`crate::syscall_msr::msrs_ok`] (EFER bits, exact STAR,
    /// FMASK clears IF/TF/DF/AC/NT, LSTAR inside `.kentry`). Kernel
    /// configuration only: no user input reaches these values.
    fn check_syscall_msrs() {
        let (lo, len) = crate::highhalf::section(b".kentry").unwrap_or((0, 0));
        // SAFETY: Ring 0 reads of architectural MSRs present on every x86_64 CPU.
        let (efer, star, lstar, fmask) = unsafe {
            (
                rdmsr(IA32_EFER),
                rdmsr(IA32_STAR),
                rdmsr(IA32_LSTAR),
                rdmsr(IA32_FMASK),
            )
        };
        assert!(
            crate::syscall_msr::msrs_ok(efer, star, lstar, fmask, lo, lo.saturating_add(len)),
            "SYSCALL MSRs violate spec: efer={efer:#x} star={star:#x} lstar={lstar:#x} fmask={fmask:#x} kentry={lo:#x}+{len:#x}"
        );
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    pub(crate) unsafe extern "sysv64" fn syscall_entry() {
        // On entry from Ring 3: RCX = user RIP, R11 = user RFLAGS, RSP = user RSP.
        naked_asm!(
            "swapgs",
            "mov qword ptr gs:[8], rsp",
            // KPTI: the user RSP is saved, so RSP is the scratch register.
            "mov rsp, qword ptr gs:[48]",
            "test rsp, rsp",
            "jz 91f",
            "mov cr3, rsp",
            "91:",
            "mov rsp, qword ptr gs:[0]",
            "push rax",
            "push rdi",
            "push rsi",
            "push rdx",
            "push r10",
            "push r8",
            "push r9",
            "push rcx",
            "push r11",
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            // Lazy FP: the kernel is soft-float (no x87/SSE/AVX codegen), so the
            // live FPU/SIMD registers keep the user state for the whole syscall.
            // They are only saved on demand (`current_user_regs`, nested entry)
            // and only loaded on a thread switch. RBP anchors the frame.
            "mov rbp, rsp",
            "and rsp, -16",
            "mov rdi, rbp",
            "cld",
            "call {dispatch}",
            "mov rsp, rbp",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop rcx",
            "pop r9",
            "pop r8",
            "pop r10",
            "pop rdx",
            "pop rsi",
            "pop rdi",
            "add rsp, 8", // skip saved rax (return value is in rax)
            // KPTI: every GPR holds its user value; RSP is the scratch.
            "mov rsp, qword ptr gs:[56]",
            "test rsp, rsp",
            "jz 92f",
            "mov cr3, rsp",
            "92:",
            "mov rsp, qword ptr gs:[8]",
            "swapgs",
            "sysretq",
            dispatch = sym dispatch_syscall,
        );
    }

    /// Save the live user FPU/SIMD registers into `fx` (XSAVE64 or FXSAVE64).
    #[inline(always)]
    fn save_live_fx(fx: &mut FxState) {
        if crate::xstate::compacted() {
            // SAFETY: as below; XSAVEC64 writes at most the standard-format
            // size (compacted is never larger) and the whole 64-byte header.
            unsafe {
                asm!("xsavec64 [{a}]", a = in(reg) fx.bytes.as_mut_ptr(),
                    in("eax") crate::xstate::XCR0_MANAGED as u32, in("edx") 0u32,
                    options(nostack, preserves_flags));
            }
        } else if crate::xstate::enabled() {
            // SAFETY: `fx` is a 64-byte aligned 1024-byte area, large enough for
            // XCR0 = x87|SSE|AVX (checked against CPUID 0xD at boot). XSAVE only
            // writes the area and reads XCR0-enabled register state.
            unsafe {
                asm!("xsave64 [{a}]", a = in(reg) fx.bytes.as_mut_ptr(),
                    in("eax") crate::xstate::XCR0_MANAGED as u32, in("edx") 0u32,
                    options(nostack, preserves_flags));
            }
        } else {
            // SAFETY: 16-byte aligned 512-byte legacy region of `fx`.
            unsafe {
                asm!("fxsave64 [{a}]", a = in(reg) fx.bytes.as_mut_ptr(),
                    options(nostack, preserves_flags));
            }
        }
    }

    /// Load `fx` into the live FPU/SIMD registers (XRSTOR64 or FXRSTOR64).
    #[inline(always)]
    fn load_live_fx(fx: &FxState) {
        if crate::xstate::enabled() {
            // SAFETY: `FxState` bytes are private and only produced by
            // `FxState::new` or XSAVE/FXSAVE of real state, so MXCSR reserved
            // bits and the XSAVE header are valid and XRSTOR cannot #GP. The
            // kernel is soft-float, so replacing FP state cannot disturb it.
            unsafe {
                asm!("xrstor64 [{a}]", a = in(reg) fx.bytes.as_ptr(),
                    in("eax") crate::xstate::XCR0_MANAGED as u32, in("edx") 0u32,
                    options(nostack, preserves_flags, readonly));
            }
        } else {
            // SAFETY: As above, legacy region with a valid MXCSR.
            unsafe {
                asm!("fxrstor64 [{a}]", a = in(reg) fx.bytes.as_ptr(),
                    options(nostack, preserves_flags, readonly));
            }
        }
    }

    /// P0.5 extended-state scrub selftest, using only XRSTOR/XSAVE (the
    /// kernel stays soft-float): load a dirty image standing in for a previous
    /// tenant (XMM0 and YMM0's upper half all-ones, nondefault MXCSR), load the
    /// initial image every fresh Ring 3 entry uses, save and inspect. Returns
    /// `true` iff XMM0 = 0, YMM0[255:128] is in init state (XSTATE_BV.AVX = 0)
    /// or zero, and MXCSR = 0x1F80. The caller's live state is preserved.
    pub fn xstate_scrub_selftest() -> bool {
        xstate_scrub_check(true)
    }

    /// Negative control: identical check with the scrub load skipped. It must
    /// report `false`, proving the selftest can observe leaked state.
    pub fn xstate_scrub_control_detects_leak() -> bool {
        !xstate_scrub_check(false)
    }

    fn xstate_scrub_check(scrub: bool) -> bool {
        use crate::xstate::{XSAVE_AVX_OFFSET, XSAVE_HEADER_OFFSET};
        let xsave = crate::xstate::enabled();
        let mut saved = FxState::new();
        save_live_fx(&mut saved);
        let mut dirty = FxState::new();
        dirty.bytes[24..28].copy_from_slice(&0x7f80u32.to_le_bytes());
        dirty.bytes[160..176].fill(0xff); // XMM0
        if xsave {
            let avx = XSAVE_AVX_OFFSET as usize;
            dirty.bytes[avx..avx + 16].fill(0xff); // YMM0[255:128]
            dirty.bytes[XSAVE_HEADER_OFFSET] = 0b111;
        }
        load_live_fx(&dirty);
        if scrub {
            load_live_fx(&FxState::new());
        }
        let mut out = FxState {
            bytes: [0xAA; 1024],
        };
        // Standard-format save (never compacted) so offsets are fixed; zero
        // the header first as XSAVE only updates XSTATE_BV.
        out.bytes[XSAVE_HEADER_OFFSET..XSAVE_HEADER_OFFSET + 64].fill(0);
        // SAFETY: `out` is a 64-byte aligned 1024-byte area; XSAVE64 (XCR0 =
        // x87|SSE|AVX, sized at boot) or FXSAVE64 (512 bytes) write only it.
        unsafe {
            if xsave {
                asm!("xsave64 [{a}]", a = in(reg) out.bytes.as_mut_ptr(),
                    in("eax") crate::xstate::XCR0_MANAGED as u32, in("edx") 0u32,
                    options(nostack, preserves_flags));
            } else {
                asm!("fxsave64 [{a}]", a = in(reg) out.bytes.as_mut_ptr(),
                    options(nostack, preserves_flags));
            }
        }
        load_live_fx(&saved);
        let mxcsr =
            u32::from_le_bytes([out.bytes[24], out.bytes[25], out.bytes[26], out.bytes[27]]);
        let xmm0_zero = out.bytes[160..176].iter().all(|&b| b == 0);
        let ymm_ok = !xsave || {
            let avx = XSAVE_AVX_OFFSET as usize;
            out.bytes[XSAVE_HEADER_OFFSET] & 0b100 == 0
                || out.bytes[avx..avx + 16].iter().all(|&b| b == 0)
        };
        xmm0_zero && ymm_ok && mxcsr == 0x1F80
    }

    extern "sysv64" fn dispatch_syscall(frame: &mut SyscallFrame) -> i64 {
        let u = cu();
        // SAFETY: atomics in this CPU's own slot.
        let ptr = unsafe { (*u).handler.load(Ordering::Acquire) };
        // SAFETY: atomic in this CPU's own slot.
        unsafe { (*u).rip.store(frame.rcx, Ordering::Release) };
        // SAFETY: Single-threaded syscall entry on this CPU; snapshot current
        // Ring 3 GPRs. The FP image is captured lazily by `current_user_regs`.
        unsafe {
            let r = &raw mut (*u).regs;
            (*r).r15 = frame.r15;
            (*r).r14 = frame.r14;
            (*r).r13 = frame.r13;
            (*r).r12 = frame.r12;
            (*r).rbp = frame.rbp;
            (*r).rbx = frame.rbx;
            (*r).r11 = frame.r11;
            (*r).rcx = frame.rcx;
            (*r).r9 = frame.r9;
            (*r).r8 = frame.r8;
            (*r).r10 = frame.r10;
            (*r).rdx = frame.rdx;
            (*r).rsi = frame.rsi;
            (*r).rdi = frame.rdi;
            (*r).rax = frame.rax;
            (*r).rsp = (*ec_gs()).user_rsp;
            (*r).fs_base = rdmsr(IA32_FS_BASE);
            // After syscall_entry's swapgs the user GS.base is parked here.
            (*r).gs_base = rdmsr(IA32_KERNEL_GS_BASE);
        }
        let args = SyscallArgs {
            nr: frame.rax,
            a1: frame.rdi,
            a2: frame.rsi,
            a3: frame.rdx,
            a4: frame.r10,
            a5: frame.r8,
            a6: frame.r9,
        };
        // SAFETY: switch_fx is only touched on this CPU's syscall path.
        let switch_fx = unsafe { &mut *(&raw mut (*u).switch_fx) };
        // No handler: -ENOSYS, still through plan_sysret so RCX/R11 are
        // admitted/sanitized on every path that reaches `sysretq`
        // (scripts/verify-entry-asm.py relies on this).
        let action = if ptr == 0 {
            SyscallAction::Return(-38)
        } else {
            // SAFETY: the handler slot was stored from a valid `SyscallHandler` function pointer.
            let handler: SyscallHandler = unsafe { core::mem::transmute(ptr) };
            handler(args)
        };
        let next_gs = match action {
            SyscallAction::SwitchThread(r) | SyscallAction::SwitchTask { regs: r, .. } => {
                user_gs(r.gs_base)
            }
            _ => 0,
        };
        match plan_sysret(frame, switch_fx, action) {
            SysretPlan::Sysret {
                rax,
                switch,
                cr3,
                iret,
            } => {
                let gated = cr3.map(|root| {
                    let g = crate::percpu::ring3_gate();
                    g.switch_pml4(root);
                    g
                });
                if let Some((rsp, fs_base)) = switch {
                    load_live_fx(switch_fx);
                    // SAFETY: plan_sysret admitted RSP <= USER_MAX and a canonical
                    // user FS.base, so this WRMSR cannot #GP and sysretq is safe.
                    unsafe {
                        (*ec_gs()).user_rsp = rsp;
                        wrmsr(IA32_FS_BASE, fs_base);
                        // user_gs: a canonical user address or 0; the
                        // exit swapgs moves it into GS.base.
                        wrmsr(IA32_KERNEL_GS_BASE, next_gs);
                    }
                    if let Some((rcx, r11)) = iret {
                        let g = gated.unwrap_or_else(crate::percpu::ring3_resume);
                        resume_via_iret(frame, rax, rsp, rcx, r11, g);
                    }
                }
                rax
            }
            SysretPlan::Exit(code) => {
                // SAFETY: Unwind directly back to `enter_user_mode` via saved kernel RSP.
                unsafe {
                    let e = ec_gs();
                    (*e).exit_code = code;
                    exit_to_kernel(e);
                }
            }
        }
    }

    /// Out of line: keeps the image off the hot `dispatch_syscall` frame.
    #[inline(never)]
    fn resume_via_iret(
        frame: &SyscallFrame,
        rax: i64,
        rsp: u64,
        rcx: u64,
        r11: u64,
        gate: crate::percpu::Gated,
    ) -> ! {
        let mut g = *frame;
        g.rax = rax as u64;
        let img = PreemptFrame {
            rip: g.rcx,
            cs: USER_CS,
            rflags: g.r11,
            rsp,
            ss: USER_DS,
            g: SyscallFrame { rcx, r11, ..g },
        };
        // SAFETY: plan_sysret admitted RIP/RSP/RFLAGS (same checks as
        // sysretq); CS/SS are the Ring 3 selectors. IF is clear on the
        // syscall path, so abandoning this stack cannot race an interrupt.
        // `swapgs` undoes the entry swap exactly as `sysretq`'s path does.
        let e = ec();
        unsafe {
            asm!("swapgs", options(nostack, preserves_flags));
            iret_to_user(&img, e, gate)
        }
    }

    /// The only caller of `iret_resume`: requires the path's gate token.
    ///
    /// # Safety
    /// As `iret_resume`.
    #[inline(always)]
    unsafe fn iret_to_user(img: &PreemptFrame, e: *mut EntryCpu, gate: crate::percpu::Gated) -> ! {
        let _ = gate;
        // SAFETY: forwarded from the caller.
        unsafe { iret_resume(img, e) }
    }

    /// Load every GPR from `img.g` and `iretq` to `img`'s Ring 3 frame.
    /// KPTI: `img` is copied into this CPU's `e.exit` (in `.kdata`) first,
    /// so the pops and `iretq` after the user-CR3 load stay mapped.
    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn iret_resume(img: &PreemptFrame, e: *mut EntryCpu) -> ! {
        naked_asm!(
            // IF must be clear for the whole user-CR3 window: an interrupt
            // taken in Ring 0 under the shadow root cannot reach kernel data
            // (callers such as an idle AP in `sti; hlt` arrive with IF=1).
            "cli",
            "mov rax, rsi",
            "mov rsi, rdi",
            "lea rdi, [rax + {exit}]",
            "mov ecx, 20",
            "cld",
            "rep movsq",
            "lea rsp, [rax + {exit}]",
            "mov rax, [rax + 56]",
            "test rax, rax",
            "jz 93f",
            "mov cr3, rax",
            "93:",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop rcx",
            "pop r9",
            "pop r8",
            "pop r10",
            "pop rdx",
            "pop rsi",
            "pop rdi",
            "pop rax",
            "iretq",
            exit = const ENTRY_CPU_EXIT,
        );
    }

    static PREEMPT_HOOK: AtomicUsize = AtomicUsize::new(0);

    pub fn set_preempt_hook(hook: Option<PreemptHook>) {
        PREEMPT_HOOK.store(hook.map_or(0, |h| h as usize), Ordering::Release);
    }

    /// Timer interrupt from Ring 3 (`frame` = pushed GPRs + hardware iret
    /// frame, interrupts off). Hands the full interrupted image to the hook;
    /// on `Some((next, pml4))` switches CR3, FP/AVX state, FS.base and every
    /// register, so the `iretq` resumes `next`.
    pub(crate) extern "sysv64" fn preempt_user(frame: &mut PreemptFrame) {
        let ptr = PREEMPT_HOOK.load(Ordering::Acquire);
        if ptr == 0 {
            return;
        }
        // SAFETY: stored from a valid `PreemptHook` by `set_preempt_hook`.
        let hook: PreemptHook = unsafe { core::mem::transmute(ptr) };
        // The hook may switch CR3 raw (scheduler `switch_out`) and still
        // decline: the trap stub then `iretq`s `frame` ungated, so it must
        // resume on the root it was interrupted on (Verus `ring3_root`).
        let entry_root = crate::paging::active_pml4();
        let mut cur = capture_user_image(frame);
        // Soft-float kernel: the live FPU still holds the interrupted state.
        save_live_fx(&mut cur.fx_state);
        let Some((next, pml4)) = hook(&cur) else {
            restore_entry_root(entry_root);
            return;
        };
        if pml4 == super::PREEMPT_KILL_CURRENT {
            // Ring 3 timer frame: retire the task like a fatal trap.
            kill_current_from_trap(9);
            let code = crate::trap::user_fault_exit_code();
            if code != 0 {
                terminate_user_from_trap(code);
            }
            restore_entry_root(entry_root);
            return;
        }
        // The trap stub iretq's `frame` (behind this gate) on return.
        let _gated = load_next_image(frame, &next, pml4);
    }

    /// Ungated return to Ring 3: reload the entry root if a hook switched.
    fn restore_entry_root(entry_root: u64) {
        if let Some(root) =
            crate::ring3_root::fix_root(entry_root, crate::paging::active_pml4(), false)
        {
            // The entry root was loaded behind the gate for the tenant this
            // CPU still holds: re-fence for it and reload through the token.
            crate::percpu::ring3_resume().switch_pml4(root);
        }
    }

    /// The full interrupted Ring 3 image of a GPR-saving trap entry, minus
    /// the FP state (the caller saves the live FPU when it needs it).
    fn capture_user_image(frame: &PreemptFrame) -> UserRegs {
        let g = frame.g;
        UserRegs {
            r15: g.r15,
            r14: g.r14,
            r13: g.r13,
            r12: g.r12,
            rbp: g.rbp,
            rbx: g.rbx,
            r11: frame.rflags,
            rcx: frame.rip,
            r9: g.r9,
            r8: g.r8,
            r10: g.r10,
            rdx: g.rdx,
            rsi: g.rsi,
            rdi: g.rdi,
            rax: g.rax,
            rsp: frame.rsp,
            // SAFETY: Ring 0 read of IA32_FS_BASE.
            fs_base: unsafe { rdmsr(IA32_FS_BASE) },
            // Interrupts from Ring 3 do not swapgs: GS.base is the user's.
            // SAFETY: Ring 0 read of IA32_GS_BASE.
            gs_base: unsafe { rdmsr(IA32_GS_BASE) },
            user_rcx: g.rcx,
            user_r11: g.r11,
            iret: true,
            fx_state: FxState::new(),
        }
    }

    static USER_SIGNAL_HOOK: AtomicUsize = AtomicUsize::new(0);

    pub fn set_user_signal_hook(hook: Option<UserSignalHook>) {
        USER_SIGNAL_HOOK.store(hook.map_or(0, |h| h as usize), Ordering::Release);
    }

    /// Synchronous Ring 3 fault (`frame` = every GPR + iret frame, IF clear),
    /// entered from the trap stubs' user path. A resolved page fault returns
    /// to retry; otherwise the kernel hook may redirect this task into its
    /// signal handler, else the task gets the signal's default action.
    /// `fx` is the stub's FXSAVE of the interrupted Ring 3 x87/SSE state (live
    /// registers hold a reset image). Returns 1 when a new user image with
    /// its own FP state was loaded (the stub must not restore `fx`), else 0.
    pub(crate) extern "sysv64" fn user_trap(
        frame: &mut PreemptFrame,
        vector: u64,
        err: u64,
        fx: *const u8,
    ) -> u64 {
        let vector = vector as u8;
        // SAFETY: the stub passes its own 16-byte aligned 512-byte FXSAVE
        // area, live and unaliased for this call.
        let fx_img: &[u8; 512] = unsafe { &*fx.cast::<[u8; 512]>() };
        let Some(fault) = crate::trap::user_trap_fault(vector, err, frame.rip, fx_img) else {
            return 0; // demand-paged / CoW fault resolved: retry the instruction
        };
        let code = crate::trap::user_fault_exit_code();
        if code == 0 {
            crate::trap::fatal_exception(vector, err, frame.rip, frame.rsp);
        }
        crate::kprintln!(
            "[rust-kernel] user {} err={err:#x} rip={:#x} addr={:#x}: signo={} si_code={:#x}",
            crate::trap::exception_name(vector),
            frame.rip,
            fault.addr,
            fault.sig,
            fault.code
        );
        let ptr = USER_SIGNAL_HOOK.load(Ordering::Acquire);
        if ptr != 0 {
            // SAFETY: stored from a valid `UserSignalHook` by `set_user_signal_hook`.
            let hook: UserSignalHook = unsafe { core::mem::transmute(ptr) };
            // SAFETY: `fx` is the stub's 16-byte aligned 512-byte FXSAVE of
            // valid user state; restoring it lets XSAVE capture x87/SSE plus
            // the untouched AVX upper state in one image.
            unsafe {
                asm!("fxrstor64 [{}]", in(reg) fx, options(nostack, preserves_flags, readonly))
            };
            let mut cur = capture_user_image(frame);
            save_live_fx(&mut cur.fx_state);
            if let Some(next) = hook(&fault, &cur) {
                // Trap stub iretq's `frame` behind this gate.
                let _gated = load_next_image(frame, &next, crate::paging::active_pml4());
                return 1;
            }
        }
        kill_current_from_trap(fault.sig);
        terminate_user_from_trap(code);
    }

    /// Make `frame` resume `next` in `pml4`: CR3, FP/AVX, FS.base, every GPR.
    fn load_next_image(
        frame: &mut PreemptFrame,
        next: &UserRegs,
        pml4: u64,
    ) -> crate::percpu::Gated {
        let Some(ret) =
            crate::privilege::checked_return_state(next.rcx, next.r11, next.rsp, next.fs_base)
        else {
            terminate_user_from_trap(REJECTED_RETURN_EXIT);
        };
        let gate = crate::percpu::ring3_gate();
        gate.switch_pml4(pml4);
        load_live_fx(&next.fx_state);
        // SAFETY: checked_return_state admitted a canonical user FS.base.
        unsafe { wrmsr(IA32_FS_BASE, ret.fs_base) };
        // SAFETY: user_gs yields a canonical user address or 0 (no #GP);
        // returning to Ring 3 without swapgs, GS.base is the user's.
        unsafe { wrmsr(IA32_GS_BASE, user_gs(next.gs_base)) };
        let (rcx, r11) = if next.iret {
            (next.user_rcx, next.user_r11)
        } else {
            (ret.rip, ret.rflags)
        };
        frame.g = SyscallFrame {
            r15: next.r15,
            r14: next.r14,
            r13: next.r13,
            r12: next.r12,
            rbp: next.rbp,
            rbx: next.rbx,
            r11,
            rcx,
            r9: next.r9,
            r8: next.r8,
            r10: next.r10,
            rdx: next.rdx,
            rsi: next.rsi,
            rdi: next.rdi,
            rax: next.rax,
        };
        // CS/SS stay the Ring 3 selectors the CPU pushed.
        frame.rip = ret.rip;
        frame.rflags = ret.rflags;
        frame.rsp = ret.rsp;
        gate
    }

    static USER_FAULT_HOOK: AtomicUsize = AtomicUsize::new(0);

    pub fn set_user_fault_hook(hook: Option<UserFaultHook>) {
        USER_FAULT_HOOK.store(hook.map_or(0, |h| h as usize), Ordering::Release);
    }

    /// A Ring 3 trap is fatal for the current task (`sig`). If the kernel's
    /// hook retires it and names another runnable task, resume that task
    /// directly and never return; otherwise return so the caller terminates
    /// the whole user entry as before.
    pub(crate) fn kill_current_from_trap(sig: i32) {
        let ptr = USER_FAULT_HOOK.load(Ordering::Acquire);
        if ptr == 0 {
            return;
        }
        // SAFETY: stored from a valid `UserFaultHook` by `set_user_fault_hook`.
        let hook: UserFaultHook = unsafe { core::mem::transmute(ptr) };
        let Some((next, pml4)) = hook(sig) else {
            return;
        };
        let mut img = PreemptFrame {
            g: SyscallFrame::default(),
            rip: 0,
            cs: USER_CS,
            rflags: 0,
            rsp: 0,
            ss: USER_DS,
        };
        let gate = load_next_image(&mut img, &next, pml4);
        // SAFETY: load_next_image admitted RIP/RSP/RFLAGS via
        // checked_return_state (or terminated); CS/SS are the Ring 3
        // selectors. We run on the TSS RSP0 trap stack with IF clear, and
        // nothing on it needs unwinding (same as terminate_user_from_trap).
        unsafe { iret_to_user(&img, ec(), gate) }
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn exit_to_kernel(e: *mut EntryCpu) -> ! {
        naked_asm!(
            "mov rsp, [rdi + 16]",
            // Reload the FP state live at entry (the parent's user state for a
            // nested entry), then drop the aligned save area.
            "cmp byte ptr [rip + {xsave_on}], 0",
            "je 2f",
            "mov eax, {xcr0}",
            "xor edx, edx",
            "xrstor64 [rsp]",
            "jmp 3f",
            "2:",
            "fxrstor64 [rsp]",
            "3:",
            "mov rsp, [rsp + {fx_bytes}]",
            "mov eax, [rdi + 24]",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbx",
            "pop rbp",
            "ret",
            xsave_on = sym crate::xstate::XSAVE_ON,
            xcr0 = const crate::xstate::XCR0_MANAGED,
            fx_bytes = const core::mem::size_of::<FxState>(),
        );
    }

    /// Abandon the interrupted Ring 3 context and return `code` from the
    /// innermost `enter_user_mode`. Only for traps whose frame CS has RPL 3.
    pub(crate) fn terminate_user_from_trap(code: i32) -> ! {
        debug_assert!(super::entry_depth().load(Ordering::Acquire) > 0);
        // SAFETY: the caller observed a Ring 3 trap frame, so we are inside an
        // `enter_user_mode` invocation whose trampoline stored a valid
        // return_rsp frame; nothing on the trap stack must be unwound.
        unsafe {
            let e = ec();
            (*e).exit_code = code;
            exit_to_kernel(e);
        }
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn enter_user_trampoline(
        entry_rip: u64,
        user_rsp: u64,
        initial_fx: &FxState,
        e: *mut EntryCpu,
    ) -> i32 {
        // SysV ABI: rdi = entry_rip, rsi = user_rsp, rdx = initial FxState,
        // rcx = this CPU's entry slot (untouched until its return_rsp store).
        // Preserve the caller kernel FPU context separately from every user
        // syscall frame, including when entering a child from a parent syscall.
        naked_asm!(
            // IF must be clear for the whole user-CR3 window: an interrupt
            // taken in Ring 0 under the shadow root cannot reach kernel data
            // (callers such as an idle AP in `sti; hlt` arrive with IF=1).
            "cli",
            "push rbp",
            "push rbx",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            // 64-byte aligned FP save area with the pre-alignment RSP stored
            // right after it. With lazy FP the live state here is the parent's
            // user state for a nested entry, so it must include AVX (XSAVE).
            "mov rax, rsp",
            "sub rsp, {area}",
            "and rsp, -64",
            "mov [rsp + {fx_bytes}], rax",
            // XSAVE only updates the XSTATE_BV bits in RFBM and never writes
            // header bytes 8..63; XRSTOR #GPs on any stray header bit, and this
            // area is stack garbage, so zero the whole 64-byte header first.
            "mov qword ptr [rsp + 512], 0",
            "mov qword ptr [rsp + 520], 0",
            "mov qword ptr [rsp + 528], 0",
            "mov qword ptr [rsp + 536], 0",
            "mov qword ptr [rsp + 544], 0",
            "mov qword ptr [rsp + 552], 0",
            "mov qword ptr [rsp + 560], 0",
            "mov qword ptr [rsp + 568], 0",
            "cmp byte ptr [rip + {xsave_on}], 0",
            "je 4f",
            "mov r8, rdx",
            "mov eax, {xcr0}",
            "xor edx, edx",
            "cmp byte ptr [rip + {xsave_on}], {xsavec}",
            "je 6f",
            "xsave64 [rsp]",
            "jmp 7f",
            "6:",
            "xsavec64 [rsp]",
            "7:",
            "mov rdx, r8",
            "jmp 5f",
            "4:",
            "fxsave64 [rsp]",
            "5:",
            "mov [rcx + 16], rsp",
            "mov r9, rcx", // KPTI: keep the slot past the FP load
            // Load the fresh task image. With XSAVE its XSTATE_BV has AVX clear,
            // so XRSTOR puts the YMM upper halves in their zero init state.
            "mov rcx, rdx",
            "cmp byte ptr [rip + {xsave_on}], 0",
            "je 2f",
            "mov eax, {xcr0}",
            "xor edx, edx",
            "xrstor64 [rcx]",
            "jmp 3f",
            "2:",
            "fxrstor64 [rcx]",
            "3:",
            // KPTI: build the iret frame in this CPU's `.kdata` exit area
            // (mapped under the user CR3), then load the user CR3.
            "lea rsp, [r9 + {exit_end}]",
            "push {user_ds}",
            "push rsi",
            "push {user_rflags}",
            "push {user_cs}",
            "push rdi",
            "mov rax, [r9 + 56]",
            "test rax, rax",
            "jz 94f",
            "mov cr3, rax",
            "94:",
            "xor rax, rax",
            "xor rbx, rbx",
            "xor rcx, rcx",
            "xor rdx, rdx",
            "xor rsi, rsi",
            "xor rdi, rdi",
            "xor rbp, rbp",
            "xor r8, r8",
            "xor r9, r9",
            "xor r10, r10",
            "xor r11, r11",
            "xor r12, r12",
            "xor r13, r13",
            "xor r14, r14",
            "xor r15, r15",
            "iretq",
            exit_end = const ENTRY_CPU_EXIT + 160,
            user_ds = const USER_DS,
            user_cs = const USER_CS,
            user_rflags = const USER_RFLAGS,
            xsave_on = sym crate::xstate::XSAVE_ON,
            xcr0 = const crate::xstate::XCR0_MANAGED,
            fx_bytes = const core::mem::size_of::<FxState>(),
            area = const core::mem::size_of::<FxState>() + 64,
            xsavec = const crate::xstate::XSAVE_MODE_XSAVEC,
        );
    }

    /// `resume_user`: same kernel-context save as `enter_user_trampoline`
    /// (callee-saved GPRs, FP area, `return_rsp`), then load `fx` and every
    /// GPR from `img.g` and `iretq` to `img`'s Ring 3 frame.
    /// rdi = img, rsi unused, rdx = fx, rcx = this CPU's entry slot.
    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn resume_user_trampoline(
        img: &PreemptFrame,
        _unused: u64,
        fx: &FxState,
        e: *mut EntryCpu,
    ) -> i32 {
        naked_asm!(
            // IF must be clear for the whole user-CR3 window: an interrupt
            // taken in Ring 0 under the shadow root cannot reach kernel data
            // (callers such as an idle AP in `sti; hlt` arrive with IF=1).
            "cli",
            "push rbp",
            "push rbx",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            // 64-byte aligned FP save area with the pre-alignment RSP stored
            // right after it. With lazy FP the live state here is the parent's
            // user state for a nested entry, so it must include AVX (XSAVE).
            "mov rax, rsp",
            "sub rsp, {area}",
            "and rsp, -64",
            "mov [rsp + {fx_bytes}], rax",
            // XSAVE only updates the XSTATE_BV bits in RFBM and never writes
            // header bytes 8..63; XRSTOR #GPs on any stray header bit, and this
            // area is stack garbage, so zero the whole 64-byte header first.
            "mov qword ptr [rsp + 512], 0",
            "mov qword ptr [rsp + 520], 0",
            "mov qword ptr [rsp + 528], 0",
            "mov qword ptr [rsp + 536], 0",
            "mov qword ptr [rsp + 544], 0",
            "mov qword ptr [rsp + 552], 0",
            "mov qword ptr [rsp + 560], 0",
            "mov qword ptr [rsp + 568], 0",
            "cmp byte ptr [rip + {xsave_on}], 0",
            "je 4f",
            "mov r8, rdx",
            "mov eax, {xcr0}",
            "xor edx, edx",
            "cmp byte ptr [rip + {xsave_on}], {xsavec}",
            "je 6f",
            "xsave64 [rsp]",
            "jmp 7f",
            "6:",
            "xsavec64 [rsp]",
            "7:",
            "mov rdx, r8",
            "jmp 5f",
            "4:",
            "fxsave64 [rsp]",
            "5:",
            "mov [rcx + 16], rsp",
            "mov r9, rcx", // KPTI: keep the slot past the FP load
            // Load the fresh task image. With XSAVE its XSTATE_BV has AVX clear,
            // so XRSTOR puts the YMM upper halves in their zero init state.
            "mov rcx, rdx",
            "cmp byte ptr [rip + {xsave_on}], 0",
            "je 2f",
            "mov eax, {xcr0}",
            "xor edx, edx",
            "xrstor64 [rcx]",
            "jmp 3f",
            "2:",
            "fxrstor64 [rcx]",
            "3:",
            // KPTI: copy `img` into the `.kdata` exit area, load the user
            // CR3, then pop and `iretq` from the mapped copy.
            "mov rsi, rdi",
            "lea rdi, [r9 + {exit}]",
            "mov ecx, 20",
            "cld",
            "rep movsq",
            "lea rsp, [r9 + {exit}]",
            "mov rax, [r9 + 56]",
            "test rax, rax",
            "jz 95f",
            "mov cr3, rax",
            "95:",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop rcx",
            "pop r9",
            "pop r8",
            "pop r10",
            "pop rdx",
            "pop rsi",
            "pop rdi",
            "pop rax",
            "iretq",
            exit = const ENTRY_CPU_EXIT,
            xsave_on = sym crate::xstate::XSAVE_ON,
            xcr0 = const crate::xstate::XCR0_MANAGED,
            fx_bytes = const core::mem::size_of::<FxState>(),
            area = const core::mem::size_of::<FxState>() + 64,
            xsavec = const crate::xstate::XSAVE_MODE_XSAVEC,
        );
    }

    pub fn write_fs_base(addr: u64) -> bool {
        if !crate::privilege::is_user_fs_base(addr) {
            return false;
        }
        // SAFETY: `addr` is a canonical lower-half address (checked above), so
        // the WRMSR cannot #GP; IA32_FS_BASE only affects the user TLS base.
        unsafe {
            wrmsr(IA32_FS_BASE, addr);
        }
        true
    }

    /// IA32_APIC_BASE.BSP: set only on the bootstrap processor.
    fn on_bsp() -> bool {
        // SAFETY: Ring 0 read of an architectural MSR present on every x86_64 CPU.
        unsafe { rdmsr(0x1B) & (1 << 8) != 0 }
    }

    /// APs never run Ring 3: the syscall stack and saved user state in this
    /// module are single global instances, valid only under the serialized
    /// BSP-only entry contract. Make `syscall` on an AP raise #UD (EFER.SCE
    /// clear, LSTAR 0) instead of entering on the BSP's stack.
    pub fn ap_disable_syscall() {
        // SAFETY: Ring 0 on the calling AP during bring-up; clearing SCE only
        // disables SYSCALL/SYSRET, and LSTAR is unused while SCE is clear.
        unsafe {
            wrmsr(IA32_EFER, rdmsr(IA32_EFER) & !EFER_SCE);
            wrmsr(IA32_LSTAR, 0);
        }
        if rdmsr_efer_sce() {
            return;
        }
        AP_SYSCALL_DISABLED.fetch_add(1, Ordering::AcqRel);
    }

    fn rdmsr_efer_sce() -> bool {
        // SAFETY: Ring 0 read of IA32_EFER.
        unsafe { rdmsr(IA32_EFER) & EFER_SCE != 0 }
    }

    pub(super) static AP_SYSCALL_DISABLED: AtomicU64 = AtomicU64::new(0);
    pub(super) static NON_BSP_ENTRY_REFUSED: AtomicU64 = AtomicU64::new(0);
    /// CPUs whose SYSCALL MSRs point at the shared per-CPU (`gs:`) entry.
    static AP_ARMED: [core::sync::atomic::AtomicBool; crate::tlb::MAX_CPUS] =
        [const { core::sync::atomic::AtomicBool::new(false) }; crate::tlb::MAX_CPUS];

    /// AP, once `percpu::allow_ap_entry` opened the gate: program this
    /// CPU's SYSCALL MSRs. Requires a private syscall stack in this CPU's
    /// entry slot (claimed at bring-up); otherwise SYSCALL stays off.
    pub fn ap_enable_syscall() -> bool {
        let me = crate::percpu::cpu_id();
        if me == 0 || me >= crate::tlb::MAX_CPUS {
            return false;
        }
        if AP_ARMED[me].load(Ordering::Acquire) {
            return true;
        }
        let e = install_entry_cpu();
        // SAFETY: read of this CPU's own slot.
        if unsafe { (*e).stack_base } == 0 {
            return false;
        }
        // SAFETY: Ring 0 on this AP; same MSR values the BSP's `init`
        // programs. The entry stub is per-CPU via swapgs + `gs:` slot, and
        // `run_user` sets kernel_rsp from this CPU's own stack before Ring 3.
        unsafe {
            wrmsr(IA32_STAR, crate::privilege::STAR);
            wrmsr(IA32_LSTAR, syscall_entry as *const () as u64);
            wrmsr(IA32_FMASK, crate::privilege::SYSCALL_FMASK);
            wrmsr(IA32_EFER, rdmsr(IA32_EFER) | EFER_SCE);
        }
        check_syscall_msrs();
        AP_ARMED[me].store(true, Ordering::Release);
        true
    }

    /// Number of APs with SYSCALL armed.
    pub fn ap_armed_count() -> usize {
        AP_ARMED
            .iter()
            .filter(|a| a.load(Ordering::Acquire))
            .count()
    }

    fn entry_cpu_ok() -> bool {
        if on_bsp() {
            return true;
        }
        let me = crate::percpu::cpu_id();
        crate::percpu::ap_entry_allowed()
            && me < crate::tlb::MAX_CPUS
            && AP_ARMED[me].load(Ordering::Acquire)
    }

    pub fn enter_user_mode(entry_rip: u64, user_rsp: u64, handler: SyscallHandler) -> i32 {
        if let Err(e) = crate::privilege::checked_user_entry(entry_rip, user_rsp) {
            return e;
        }
        run_user(handler, |e, gate| {
            // Fresh image in the already-active root: entry behind `gate`.
            let _ = gate;
            let initial_fx = FxState::new();
            // SAFETY: entry RIP/RSP checked above; `e` is this CPU's slot
            // with its syscall stack bound and the GS pair set for Ring 3.
            unsafe { enter_user_trampoline(entry_rip, user_rsp, &initial_fx, e) }
        }).unwrap_or_else(|errno| errno)
    }

    /// Enter Ring 3 at a full saved task image in `pml4` (see the public
    /// wrapper). Validation is `plan_resume`, i.e. `plan_sysret`'s.
    pub fn resume_user(regs: &UserRegs, pml4: u64, handler: SyscallHandler) -> Result<i32, i32> {
        let mut fx = FxState::new();
        let Some(img) = plan_resume(regs, pml4, &mut fx) else {
            return Err(-22); // EINVAL: rejected return image
        };
        run_user(handler, |e, gate| {
            let frame = PreemptFrame {
                g: img.g,
                rip: img.rip,
                cs: USER_CS,
                rflags: img.rflags,
                rsp: img.rsp,
                ss: USER_DS,
            };
            gate.switch_pml4(img.pml4);
            // SAFETY: plan_resume admitted a canonical user FS.base (no
            // #GP), user RIP/RSP and sanitized RFLAGS (IF set, IOPL 0);
            // CS/SS are the Ring 3 selectors; `e` is this CPU's slot.
            unsafe {
                wrmsr(IA32_FS_BASE, img.fs_base);
                // run_user parked the slot in KERNEL_GS; GS.base is the
                // user's (canonical user or 0, see user_gs).
                wrmsr(IA32_GS_BASE, user_gs(regs.gs_base));
                resume_user_trampoline(&frame, 0, &fx, e)
            }
        })
    }

    /// Shared Ring 3 entry bookkeeping for `enter_user_mode`/`resume_user`:
    /// CPU gate, nesting depth, per-CPU slot save/restore, GS pair; `go`
    /// runs the trampoline and returns the exit code.
    fn run_user(
        handler: SyscallHandler,
        go: impl FnOnce(*mut EntryCpu, crate::percpu::Gated) -> i32,
    ) -> Result<i32, i32> {
        if !entry_cpu_ok() {
            // AP gate closed or this AP has no armed per-CPU entry.
            NON_BSP_ENTRY_REFUSED.fetch_add(1, Ordering::AcqRel);
            return Err(-1); // EPERM
        }
        if on_bsp() {
            init();
        }
        crate::boottime::first_user();
        let Ok(depth) =
            super::entry_depth().fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_ENTRY_DEPTH).then_some(n + 1)
            })
        else {
            return Err(-11);
        };
        let u = cu();
        // SAFETY: atomic in this CPU's own slot.
        let saved_handler = unsafe { (*u).handler.swap(handler as usize, Ordering::AcqRel) };
        // SAFETY: Save/restore per-invocation syscall/exit RSPs so Ring 3 entry is re-entrant
        // (enabling a Ring 3 parent to synchronously execve a child in an isolated PML4).
        unsafe {
            let e = install_entry_cpu();
            let saved_gs = rd_gs_pair();
            let saved_exit_rsp = (*e).return_rsp;
            let saved_user_rsp = (*e).user_rsp;
            let saved_kernel_rsp = (*e).kernel_rsp;
            let saved_exit_code = (*e).exit_code;
            let saved_regs = (*u).regs;
            let saved_rip = (*u).rip.load(Ordering::Acquire);
            let base = (*e).stack_base;
            if base == 0 {
                wr_gs_pair(saved_gs.0, saved_gs.1);
                (*u).handler.store(saved_handler, Ordering::Release);
                super::entry_depth().fetch_sub(1, Ordering::Release);
                return Err(-12); // ENOMEM: this CPU has no syscall stack
            }
            (*e).kernel_rsp = base + ((MAX_ENTRY_DEPTH - depth) * ENTRY_STACK_BYTES) as u64;
            // Ring 3 runs with GS.base = 0 (user) and the slot parked in
            // KERNEL_GS_BASE for `syscall_entry`'s swapgs. Restoring the pair
            // afterwards keeps an outer syscall's sysret swapgs balanced.
            wr_gs_pair(0, e as u64);
            // Core scheduling + cross-tenant barriers before any Ring 3 code.
            let gate = crate::percpu::ring3_enter();
            let status = go(e, gate);
            crate::percpu::ring3_exit();
            wr_gs_pair(saved_gs.0, saved_gs.1);
            (*e).return_rsp = saved_exit_rsp;
            (*e).user_rsp = saved_user_rsp;
            (*e).kernel_rsp = saved_kernel_rsp;
            (*e).exit_code = saved_exit_code;
            (*u).regs = saved_regs;
            (*u).rip.store(saved_rip, Ordering::Release);
            (*u).handler.store(saved_handler, Ordering::Release);
            super::entry_depth().fetch_sub(1, Ordering::Release);
            Ok(status)
        }
    }

    pub fn get_fs_base() -> u64 {
        // SAFETY: Ring 0 reads `IA32_FS_BASE`.
        unsafe { rdmsr(IA32_FS_BASE) }
    }

    /// GS.base a switch may load: a canonical user address outside the
    /// entry slots, else 0 (never a kernel pointer, never a WRMSR #GP).
    fn user_gs(g: u64) -> u64 {
        let (lo, n) = entry_slots();
        if crate::privilege::is_user_gs_base(g, lo, n) {
            g
        } else {
            0
        }
    }

    /// Syscall path only: the user GS.base is parked in KERNEL_GS_BASE
    /// between syscall_entry's swapgs and the exit swapgs.
    pub fn write_gs_base(addr: u64) -> bool {
        let (lo, n) = entry_slots();
        if !crate::privilege::is_user_gs_base(addr, lo, n) {
            return false;
        }
        // SAFETY: canonical user address (checked), so WRMSR cannot #GP; the
        // exit swapgs makes it the Ring 3 GS.base.
        unsafe { wrmsr(IA32_KERNEL_GS_BASE, addr) };
        true
    }

    pub fn get_gs_base() -> u64 {
        // SAFETY: Ring 0 read; on the syscall path this is the user GS.base.
        unsafe { rdmsr(IA32_KERNEL_GS_BASE) }
    }

    pub fn current_user_rip() -> u64 {
        // SAFETY: atomic in this CPU's own slot.
        unsafe { (*cu()).rip.load(Ordering::Acquire) }
    }

    pub fn current_user_regs() -> UserRegs {
        // SAFETY: Read-only copy of the current syscall's saved Ring 3 register snapshot.
        let mut r = unsafe { (*cu()).regs };
        // The kernel is soft-float and nested entries restore the parent's FP
        // state on return, so the live FPU holds this thread's user state.
        save_live_fx(&mut r.fx_state);
        r
    }
}

/// Return the full Ring 3 register snapshot saved on the most recent `syscall` entry.
pub fn current_user_regs() -> UserRegs {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::current_user_regs()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        UserRegs::default()
    }
}

/// Set the x86_64 `FS.base` MSR for userspace thread-local storage (`arch_prctl(ARCH_SET_FS)`).
/// Returns `false` without touching the MSR unless `addr` is a user address
/// below `uaccess::USER_MAX` (see `privilege::is_user_fs_base`).
pub fn write_fs_base(addr: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::write_fs_base(addr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        crate::privilege::is_user_fs_base(addr)
    }
}

/// `arch_prctl(ARCH_SET_GS)` from a syscall handler: set the Ring 3 GS.base
/// for the sysret. `false` (untouched) unless `addr` is a user address.
pub fn write_gs_base(addr: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::write_gs_base(addr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        crate::privilege::is_user_fs_base(addr)
    }
}

/// `arch_prctl(ARCH_GET_GS)` from a syscall handler.
pub fn get_gs_base() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::get_gs_base()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// Read the current user TLS base (`IA32_FS_BASE`).
pub fn get_fs_base() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::get_fs_base()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// Return the user-space RIP saved on the most recent `syscall` entry.
pub fn current_user_rip() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::current_user_rip()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// Initialize `syscall`/`sysretq` MSRs.
pub fn init() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::init();
}

/// Transition to Ring 3 at `(entry_rip, user_rsp)`, dispatching syscalls to `handler`,
/// and return the exit code once `handler` returns `SyscallAction::Exit(code)`.
/// Returns `-EFAULT` without entering Ring 3 if `entry_rip`/`user_rsp` fail
/// `privilege::checked_user_entry`. A `SwitchThread` image with a
/// noncanonical RIP/FS.base terminates the task with status 139.
/// Disable SYSCALL on the calling AP (BSP-only entry contract).
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn ap_disable_syscall() {
    x86_64::ap_disable_syscall()
}

/// BSP: allocate and park the next AP's guarded syscall stack.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn ap_prepare_syscall_stack() -> bool {
    x86_64::ap_prepare_syscall_stack()
}

/// AP: arm SYSCALL on the calling AP (gate must be open; see `percpu`).
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn ap_enable_syscall() -> bool {
    x86_64::ap_enable_syscall()
}

/// Number of APs with SYSCALL armed for Ring 3 entry.
pub fn ap_armed_count() -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::ap_armed_count();
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// AP: bind the parked syscall stack to this CPU's entry slot.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn ap_claim_syscall_stack() {
    x86_64::ap_claim_syscall_stack()
}

/// Host stub: no entry slots.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn distinct_syscall_stacks(_online: usize) -> usize {
    0
}

/// Number of online CPUs whose entry slot owns a distinct syscall stack.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn distinct_syscall_stacks(online: usize) -> usize {
    let mut n = 0;
    for i in 0..online.min(crate::tlb::MAX_CPUS) {
        let b = x86_64::syscall_stack_base(i);
        if b != 0 && (0..i).all(|j| x86_64::syscall_stack_base(j) != b) {
            n += 1;
        }
    }
    n
}

/// BSP-only entry contract evidence: `(APs with SYSCALL disabled, refused
/// non-BSP Ring 3 entries)`.
pub fn bsp_only_entry_stats() -> (u64, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return (
        x86_64::AP_SYSCALL_DISABLED.load(core::sync::atomic::Ordering::Acquire),
        x86_64::NON_BSP_ENTRY_REFUSED.load(core::sync::atomic::Ordering::Acquire),
    );
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    (0, 0)
}

pub fn enter_user_mode(entry_rip: u64, user_rsp: u64, handler: SyscallHandler) -> i32 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::enter_user_mode(entry_rip, user_rsp, handler)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (entry_rip, user_rsp, handler);
        0
    }
}

/// Enter Ring 3 on this CPU at a full saved task image: load CR3 = `pml4`
/// (a live user root sharing the kernel half), FS.base and the XSAVE image
/// in `regs.fx_state`, every GPR, and `iretq` (with `user_rcx`/`user_r11`
/// when `regs.iret`, else the sysret convention RCX=RIP, R11=RFLAGS).
/// Validation is exactly `plan_sysret`'s for `SwitchTask` (`plan_resume`);
/// a rejected image returns -EINVAL without entering. Syscalls then run
/// through `handler` on this CPU's entry stack; returns the code of
/// `SyscallAction::Exit` like `enter_user_mode` (same CPU gate, nesting
/// and per-CPU save/restore). CR3 is left at the last task's root.
pub fn resume_user(regs: &UserRegs, pml4: u64, handler: SyscallHandler) -> i32 {
    try_resume_user(regs, pml4, handler).unwrap_or_else(|errno| {
        if cfg!(any(target_os = "uefi", target_os = "none")) { errno } else { 0 }
    })
}

/// Err means no trampoline ran. An exit after entry is Ok even if its
/// numeric value equals an admission error. Never replay an entered image.
pub fn try_resume_user(regs: &UserRegs, pml4: u64, handler: SyscallHandler) -> Result<i32, i32> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::resume_user(regs, pml4, handler)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (regs, pml4, handler);
        Err(-1)
    }
}

#[cfg(kani)]
mod fx_init_proofs {
    use super::*;
    use crate::xstate::{XCR0_MANAGED, XSAVE_AVX_BYTES, XSAVE_AVX_OFFSET, XSAVE_HEADER_OFFSET};

    /// @proves_module:syscall
    /// The image every fresh Ring 3 entry XRSTORs carries no tenant data: x87
    /// and XMM payloads are zero, FCW/MXCSR are the reset values, XSTATE_BV is
    /// within XCR0 with AVX clear (upper YMM halves loaded as init = 0), the
    /// AVX save area is zero, and XCOMP_BV/reserved header bytes are zero so
    /// XRSTOR cannot #GP.
    #[kani::proof]
    fn prove_initial_fx_image_scrubbed() {
        let f = FxState::new();
        let b = &f.bytes;
        let i: usize = kani::any();
        kani::assume(i < 1024);
        let expected = match i {
            0 => 0x7f,
            1 => 0x03,
            24 => 0x80,
            25 => 0x1f,
            x if x == XSAVE_HEADER_OFFSET => 0b011,
            _ => 0,
        };
        assert!(b[i] == expected);
        let bv = b[XSAVE_HEADER_OFFSET] as u64;
        assert!(bv & !XCR0_MANAGED == 0 && bv & 0b100 == 0);
        assert!((XSAVE_AVX_OFFSET as usize) < XSAVE_AVX_BYTES && XSAVE_AVX_BYTES <= 1024);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn resume_plan_shares_sysret_validation() {
        let mut r = UserRegs {
            rcx: 0x40_1000,
            r11: 0x3202 | (1 << 14),
            rsp: 0x7fff_0000,
            fs_base: 0x50_0000,
            rax: 7,
            rdi: 1,
            r15: 15,
            user_rcx: 0xc,
            user_r11: 0xb,
            ..UserRegs::default()
        };
        r.fx_state.bytes[160] = 0xaa;
        let mut fx = FxState::new();
        let img = plan_resume(&r, 0x9000, &mut fx).unwrap();
        assert_eq!(
            (img.rip, img.rsp, img.fs_base, img.pml4),
            (0x40_1000, 0x7fff_0000, 0x50_0000, 0x9000)
        );
        assert_eq!(img.rflags, crate::privilege::sanitize_user_rflags(r.r11));
        assert_eq!((img.g.rcx, img.g.r11), (img.rip, img.rflags));
        assert_eq!((img.g.rax, img.g.rdi, img.g.r15), (7, 1, 15));
        assert_eq!(fx.bytes[160], 0xaa);
        r.iret = true;
        let img = plan_resume(&r, 0x9000, &mut fx).unwrap();
        assert_eq!((img.g.rcx, img.g.r11), (0xc, 0xb));
        for bad in [
            UserRegs {
                rcx: crate::uaccess::USER_MAX,
                ..r
            },
            UserRegs {
                rsp: crate::uaccess::USER_MAX + 1,
                ..r
            },
            UserRegs {
                fs_base: u64::MAX,
                ..r
            },
        ] {
            assert!(plan_resume(&bad, 0x9000, &mut fx).is_none());
        }
    }

    /// `resume_user_trampoline` saves the kernel context exactly like
    /// `enter_user_trampoline`, then pops the full image in `PreemptFrame`
    /// order and `iretq`s.
    #[test]
    fn resume_trampoline_shares_entry_prologue() {
        let ent = naked_asm_of("enter_user_trampoline");
        let res = naked_asm_of("resume_user_trampoline");
        let cut = ent.iter().position(|i| i == "3:").unwrap() + 1;
        assert_eq!(&res[..cut], &ent[..cut]);
        let pops: std::vec::Vec<_> = regs(&res[cut..], "pop ");
        let want: std::vec::Vec<_> = FRAME_FIELDS.iter().map(|s| s.to_string()).collect();
        assert_eq!(pops, want);
        // KPTI: the image is copied into the `.kdata` exit area and popped
        // from there after the user CR3 is loaded.
        assert_eq!(
            &res[cut..cut + 10],
            [
                "mov rsi, rdi",
                "lea rdi, [r9 + {exit}]",
                "mov ecx, 20",
                "cld",
                "rep movsq",
                "lea rsp, [r9 + {exit}]",
                "mov rax, [r9 + 56]",
                "test rax, rax",
                "jz 95f",
                "mov cr3, rax",
            ]
        );
        assert_eq!(res.last().unwrap(), "iretq");
        assert_eq!(size_of::<SyscallFrame>(), 15 * 8);
    }

    #[test]
    fn sigframe_fpstate_roundtrip_and_validation() {
        use crate::xstate::XSAVE_HEADER_OFFSET as H;
        let mut s = FxState::new();
        s.bytes[160] = 0xaa; // XMM0 byte
        s.bytes[600] = 0xbb; // YMM0 upper byte
        s.bytes[H] = 0b111;
        s.bytes[H + 15] = 0x80; // compacted XCOMP_BV must not leak out
        let (img, n) = s.to_sigframe_for(true);
        assert_eq!(n, SIGFRAME_FP_MAX);
        assert_eq!(rd32(&img, 464), FP_XSTATE_MAGIC1);
        assert_eq!(rd32(&img, 832), FP_XSTATE_MAGIC2);
        assert_eq!(rd64(&img, H + 8), 0);
        let back = FxState::from_sigframe_for(&img[..n], true, 0xffff).unwrap();
        assert_eq!(
            (back.bytes[160], back.bytes[600], back.bytes[H]),
            (0xaa, 0xbb, 0b111)
        );
        assert_eq!(rd64(&back.bytes, H + 8), 0);

        // Init components are materialized, never copied stale.
        s.bytes[H] = 0b001;
        let (img2, _) = s.to_sigframe_for(true);
        assert_eq!((img2[160], img2[600]), (0, 0));
        assert_eq!(rd32(&img2, 24), 0x1f80);

        // Corruptions that would #GP XRSTOR/FXRSTOR are rejected.
        let mut bad = img;
        bad[24..28].copy_from_slice(&0x1_0000u32.to_le_bytes());
        assert!(FxState::from_sigframe_for(&bad, true, 0xffff).is_none());
        assert!(FxState::from_sigframe_for(&bad, false, 0xffff).is_none());
        let mut bad = img;
        bad[H] = 0b1000_0111;
        assert!(FxState::from_sigframe_for(&bad, true, 0xffff).is_none());
        let mut bad = img;
        bad[H + 15] = 0x80;
        assert!(FxState::from_sigframe_for(&bad, true, 0xffff).is_none());
        // Missing magic: legacy-only restore, AVX back to init.
        let mut fx = img;
        fx[832] = 0;
        let r = FxState::from_sigframe_for(&fx, true, 0xffff).unwrap();
        assert_eq!((r.bytes[160], r.bytes[H]), (0xaa, 0b011));
        assert!(FxState::from_sigframe_for(&img[..100], true, 0xffff).is_none());
        assert_eq!(FxState::sigframe_size_for(false), 512);
    }

    #[test]
    fn nested_compiler_chain_has_distinct_stack_slices() {
        let mut end = ENTRY_STACK_BYTES * MAX_ENTRY_DEPTH;
        for depth in 0..MAX_ENTRY_DEPTH {
            let top = (MAX_ENTRY_DEPTH - depth) * ENTRY_STACK_BYTES;
            assert_eq!(top, end);
            assert_eq!(top % 16, 0);
            end = top.checked_sub(ENTRY_STACK_BYTES).unwrap();
        }
        assert_eq!(end, 0);
        assert!(MAX_ENTRY_DEPTH >= 3); // Cargo -> rustc -> linker
    }

    #[test]
    fn fxsave_layout_and_sysv_call_alignment() {
        assert_eq!(size_of::<FxState>(), 1024);
        assert_eq!(align_of::<FxState>(), 64);
        assert!(size_of::<FxState>() >= crate::xstate::XSAVE_AVX_BYTES);
        assert_eq!(offset_of!(UserRegs, fx_state), 192);
        assert_eq!(offset_of!(UserRegs, fx_state) % 64, 0);
        assert_eq!(size_of::<UserRegs>(), 1216);
        // SysV trampoline entry has RSP mod 16 = 8, then six pushes.
        assert_eq!((8_i32 - 6 * 8 - 520).rem_euclid(16), 0);
    }

    /// Instructions of the naked function `name`, read from this file's source,
    /// so the audit checks the asm that is actually assembled.
    fn naked_asm_of(name: &str) -> std::vec::Vec<std::string::String> {
        let src = include_str!("syscall.rs");
        let start = src
            .find(&std::format!("unsafe extern \"sysv64\" fn {name}("))
            .expect("naked fn");
        let body = &src[start..];
        let body = &body[body.find("naked_asm!(").unwrap()..];
        let body = &body[..body.find("\n        );").unwrap()];
        body.lines()
            .filter_map(|l| {
                let l = l.trim();
                let l = l.strip_prefix('"')?;
                Some(l[..l.find('"')?].to_string())
            })
            .collect()
    }

    fn regs(insns: &[std::string::String], op: &str) -> std::vec::Vec<std::string::String> {
        insns
            .iter()
            .filter_map(|i| i.strip_prefix(op).map(|r| r.trim().to_string()))
            .collect()
    }

    const FRAME_FIELDS: [&str; 15] = [
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "rcx", "r9", "r8", "r10", "rdx", "rsi",
        "rdi", "rax",
    ];

    fn frame_offset(f: &str) -> usize {
        match f {
            "r15" => offset_of!(SyscallFrame, r15),
            "r14" => offset_of!(SyscallFrame, r14),
            "r13" => offset_of!(SyscallFrame, r13),
            "r12" => offset_of!(SyscallFrame, r12),
            "rbp" => offset_of!(SyscallFrame, rbp),
            "rbx" => offset_of!(SyscallFrame, rbx),
            "r11" => offset_of!(SyscallFrame, r11),
            "rcx" => offset_of!(SyscallFrame, rcx),
            "r9" => offset_of!(SyscallFrame, r9),
            "r8" => offset_of!(SyscallFrame, r8),
            "r10" => offset_of!(SyscallFrame, r10),
            "rdx" => offset_of!(SyscallFrame, rdx),
            "rsi" => offset_of!(SyscallFrame, rsi),
            "rdi" => offset_of!(SyscallFrame, rdi),
            "rax" => offset_of!(SyscallFrame, rax),
            _ => panic!("unknown {f}"),
        }
    }

    /// Trust-boundary audit of `syscall_entry`: the push order yields exactly
    /// the `SyscallFrame` layout dispatch reads, pops mirror pushes (RAX is the
    /// only register not restored, it carries the return value), the stack is
    /// switched before any push and back to the user RSP only right before
    /// `sysretq`, FXSAVE/the call are 16-byte aligned, and `rdi` points at the frame.
    #[test]
    fn syscall_entry_asm_matches_frame_and_restores_user_state() {
        let a = naked_asm_of("syscall_entry");
        assert_eq!(a[0], "swapgs");
        assert_eq!(a[1], "mov qword ptr gs:[8], rsp");
        // KPTI: the kernel CR3 (gs:[48], 0 = KPTI off) is loaded through RSP
        // as scratch before the kernel stack, the first non-shadow memory.
        assert_eq!(
            &a[2..8],
            [
                "mov rsp, qword ptr gs:[48]",
                "test rsp, rsp",
                "jz 91f",
                "mov cr3, rsp",
                "91:",
                "mov rsp, qword ptr gs:[0]",
            ]
        );
        let pushes = regs(&a, "push ");
        assert_eq!(pushes.len(), 15);
        assert_eq!(size_of::<SyscallFrame>(), 15 * 8);
        // The last push lands at the lowest address (offset 0).
        for (k, r) in pushes.iter().enumerate() {
            assert_eq!(frame_offset(r), (14 - k) * 8, "slot of {r}");
        }
        let mut sorted = pushes.clone();
        sorted.sort();
        let mut want: std::vec::Vec<_> = FRAME_FIELDS.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(sorted, want);
        let pops = regs(&a, "pop ");
        let mut mirror = pushes.clone();
        mirror.reverse();
        mirror.pop(); // rax: skipped with `add rsp, 8`
        assert_eq!(pops, mirror);
        assert!(a.iter().any(|i| i.starts_with("add rsp, 8")));
        // Every pushed byte is released before the user RSP is reloaded.
        let n = a.len();
        assert_eq!(a[n - 3], "mov rsp, qword ptr gs:[8]");
        assert_eq!(a[n - 2], "swapgs");
        assert_eq!(a[n - 1], "sysretq");
        assert_eq!(a.iter().filter(|i| *i == "swapgs").count(), 2);
        // Lazy FP: RBP anchors the frame, RSP is 16-byte aligned for the call,
        // no FP state is saved or loaded on the hot path (the kernel is
        // soft-float), and RSP is restored from RBP before the pops.
        let anchor = a.iter().position(|i| i == "mov rbp, rsp").unwrap();
        assert_eq!(a[anchor - 1], "push r15");
        assert_eq!(a[anchor + 1], "and rsp, -16");
        assert_eq!(a[anchor + 2], "mov rdi, rbp");
        assert_eq!(a[anchor + 3], "cld");
        assert_eq!(a[anchor + 4], "call {dispatch}");
        assert_eq!(a[anchor + 5], "mov rsp, rbp");
        assert_eq!(a[anchor + 6], "pop r15");
        assert!(!a.iter().any(|i| i.contains("xsave")
            || i.contains("xrstor")
            || i.contains("fxsave")
            || i.contains("fxrstor")
            || i.contains("xmm")
            || i.contains("ymm")));
        // RBP is callee-saved in SysV, so it still anchors the frame after the call.
        for depth in 0..MAX_ENTRY_DEPTH {
            let top = (MAX_ENTRY_DEPTH - depth) * ENTRY_STACK_BYTES;
            assert_eq!(top % 64, 0);
        }
        // No stack-relative access other than the frame/FX area (no hidden slots).
        assert!(!a.iter().any(|i| i.contains("rsp -")));
    }

    /// `enter_user_trampoline`/`exit_to_kernel` pair: callee-saved registers
    /// are restored in mirror order, the iretq frame is SS,RSP,RFLAGS,CS,RIP
    /// with ring-3 selectors, and every GPR is zeroed before `iretq` so no
    /// kernel value reaches Ring 3.
    #[test]
    fn enter_and_exit_asm_mirror_and_scrub_kernel_registers() {
        let t = naked_asm_of("enter_user_trampoline");
        let x = naked_asm_of("exit_to_kernel");
        let saved: std::vec::Vec<_> = regs(&t, "push ")
            .into_iter()
            .take_while(|r| !r.starts_with('{'))
            .collect();
        assert_eq!(saved, ["rbp", "rbx", "r12", "r13", "r14", "r15"]);
        let mut mirror = saved.clone();
        mirror.reverse();
        assert_eq!(regs(&x, "pop "), mirror);
        assert_eq!(x[0], "mov rsp, [rdi + 16]");
        assert_eq!(x.last().unwrap(), "ret");
        let save = t.iter().position(|i| i == "mov [rcx + 16], rsp").unwrap();
        // The live (parent user) FP state is saved in full, AVX included, in a
        // 64-byte aligned area whose slot after it holds the caller RSP.
        assert_eq!(t[save - 1], "5:");
        let xs = t.iter().position(|i| i == "xsave64 [rsp]").unwrap();
        assert!(t[..xs].contains(&"and rsp, -64".to_string()));
        assert!(t[..xs].contains(&"mov [rsp + {fx_bytes}], rax".to_string()));
        assert_eq!(t[xs + 1], "jmp 7f");
        let xc = t.iter().position(|i| i == "xsavec64 [rsp]").unwrap();
        assert!(xc > xs && xc < save);
        assert_eq!(t[xc + 1], "7:");
        assert_eq!(t[xc + 2], "mov rdx, r8");
        for off in (512..576).step_by(8) {
            let z = format!("mov qword ptr [rsp + {off}], 0");
            assert!(t[..xs].contains(&z), "XSAVE header byte {off} not zeroed");
        }
        assert!(t[..save].contains(&"fxsave64 [rsp]".to_string()));
        assert!(x.contains(&"xrstor64 [rsp]".to_string()));
        assert!(x.contains(&"fxrstor64 [rsp]".to_string()));
        let back = x
            .iter()
            .position(|i| i == "mov rsp, [rsp + {fx_bytes}]")
            .unwrap();
        assert_eq!(x[back + 2], "pop r15");
        let iret: std::vec::Vec<_> = regs(&t, "push ").into_iter().skip(6).collect();
        assert_eq!(
            iret,
            ["{user_ds}", "rsi", "{user_rflags}", "{user_cs}", "rdi"]
        );
        assert_eq!(crate::privilege::USER_CS & 3, 3);
        assert_eq!(crate::privilege::USER_DS & 3, 3);
        let zeroed: std::vec::Vec<_> = regs(&t, "xor ");
        for r in [
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12",
            "r13", "r14", "r15",
        ] {
            assert!(
                zeroed.contains(&std::format!("{r}, {r}")),
                "{r} not scrubbed"
            );
        }
        let last_xor = t.iter().rposition(|i| i.starts_with("xor ")).unwrap();
        assert_eq!(t[last_xor + 1], "iretq");
        assert_eq!(t.last().unwrap(), "iretq");
    }

    #[test]
    fn default_context_has_clean_architectural_reset_state() {
        let regs = UserRegs::default();
        let state = regs.fx_state.bytes;
        // XSTATE_BV = x87|SSE: XRSTOR zeroes the YMM upper halves of fresh tasks.
        assert_eq!(state[512], 0b011);
        assert!(state[513..].iter().all(|&b| b == 0));
        let state = &state[..512];
        assert_eq!(u16::from_le_bytes([state[0], state[1]]), 0x037f);
        assert_eq!(
            u32::from_le_bytes(state[24..28].try_into().unwrap()),
            0x1f80
        );
        assert!(state[2..24].iter().all(|&b| b == 0));
        assert!(state[28..].iter().all(|&b| b == 0));
        assert_eq!(regs.rsp, 0);
        assert_eq!(regs.fs_base, 0);
    }

    #[test]
    fn switch_task_plans_cr3_and_rejects_bad_images() {
        // SAFETY: SyscallFrame is plain u64 fields; all-zero is valid.
        let frame0: SyscallFrame = unsafe { core::mem::zeroed() };
        let mut regs = UserRegs::default();
        regs.rcx = 0x40_1000;
        regs.rsp = 0x7fff_0000;
        regs.rax = 7;
        regs.r12 = 0x1234;
        regs.fx_state.bytes[200] = 0xab;
        let (mut f, mut fx) = (frame0, FxState::new());
        match plan_sysret(
            &mut f,
            &mut fx,
            SyscallAction::SwitchTask { regs, pml4: 0x5000 },
        ) {
            SysretPlan::Sysret {
                rax, switch, cr3, ..
            } => {
                assert_eq!(
                    (rax, switch, cr3),
                    (7, Some((0x7fff_0000, 0)), Some(0x5000))
                );
                assert_eq!((f.rcx, f.r12, fx.bytes[200]), (0x40_1000, 0x1234, 0xab));
            }
            SysretPlan::Exit(_) => panic!("valid image rejected"),
        }
        regs.rcx = 1 << 63;
        let (mut f, mut fx) = (frame0, FxState::new());
        assert!(matches!(
            plan_sysret(
                &mut f,
                &mut fx,
                SyscallAction::SwitchTask { regs, pml4: 0x5000 }
            ),
            SysretPlan::Exit(REJECTED_RETURN_EXIT)
        ));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::privilege::{RFLAGS_IF, RFLAGS_IOPL, RFLAGS_NT, RFLAGS_VM, sanitize_user_rflags};
    use crate::uaccess::USER_MAX;

    fn any_user_regs() -> UserRegs {
        let mut fx = FxState::new();
        // A few symbolic bytes are enough to observe the copy.
        fx.bytes[0] = kani::any();
        fx.bytes[511] = kani::any();
        UserRegs {
            r15: kani::any(),
            r14: kani::any(),
            r13: kani::any(),
            r12: kani::any(),
            rbp: kani::any(),
            rbx: kani::any(),
            r11: kani::any(),
            rcx: kani::any(),
            r9: kani::any(),
            r8: kani::any(),
            r10: kani::any(),
            rdx: kani::any(),
            rsi: kani::any(),
            rdi: kani::any(),
            rax: kani::any(),
            rsp: kani::any(),
            fs_base: kani::any(),
            gs_base: kani::any(),
            user_rcx: kani::any(),
            user_r11: kani::any(),
            iret: kani::any(),
            fx_state: fx,
        }
    }

    /// `resume_user`'s entry image: admitted iff `checked_return_state`
    /// admits it (the same check `plan_sysret` applies), and then RIP/RSP are
    /// user, RFLAGS sanitized (IF on, IOPL/NT/VM off), CR3 the requested
    /// root, FS.base canonical user, RCX/R11 the live pair for an iret
    /// image (else RIP/RFLAGS) and every other GPR restored exactly.
    #[kani::proof]
    fn prove_resume_plan_matches_sysret_validation() {
        let next = any_user_regs();
        let pml4: u64 = kani::any();
        let mut fx = FxState::new();
        let ok = crate::privilege::checked_return_state(next.rcx, next.r11, next.rsp, next.fs_base);
        match plan_resume(&next, pml4, &mut fx) {
            Some(img) => {
                let ret = ok.unwrap();
                assert!(img.rip < USER_MAX && img.rsp <= USER_MAX && img.fs_base < USER_MAX);
                assert_eq!(
                    (img.rip, img.rflags, img.rsp, img.fs_base),
                    (ret.rip, ret.rflags, ret.rsp, ret.fs_base)
                );
                assert!(img.rflags & RFLAGS_IF != 0);
                assert!(img.rflags & (RFLAGS_IOPL | RFLAGS_NT | RFLAGS_VM) == 0);
                assert_eq!(img.pml4, pml4);
                if next.iret {
                    assert_eq!((img.g.rcx, img.g.r11), (next.user_rcx, next.user_r11));
                } else {
                    assert_eq!((img.g.rcx, img.g.r11), (ret.rip, ret.rflags));
                }
                assert_eq!(img.g.rax, next.rax);
                assert_eq!(
                    (img.g.rdi, img.g.rsi, img.g.rdx),
                    (next.rdi, next.rsi, next.rdx)
                );
                assert_eq!(
                    (img.g.r8, img.g.r9, img.g.r10),
                    (next.r8, next.r9, next.r10)
                );
                assert_eq!(
                    (img.g.rbx, img.g.rbp, img.g.r12),
                    (next.rbx, next.rbp, next.r12)
                );
                assert_eq!(
                    (img.g.r13, img.g.r14, img.g.r15),
                    (next.r13, next.r14, next.r15)
                );
            }
            None => assert!(ok.is_none()),
        }
    }

    /// Every `sysretq` the syscall path can execute, for any saved frame and any
    /// handler action, has RCX < USER_MAX (no Ring 0 #GP on a user RSP), R11 with
    /// IF set and IOPL/NT/VM clear, and for a thread switch RSP <= USER_MAX and a
    /// canonical user FS.base for WRMSR. Rejected images exit with 128+SIGSEGV and
    /// leave the frame untouched. Switched register images are restored exactly.
    #[kani::proof]
    fn prove_sysret_plan_admits_only_safe_ring3_state() {
        let mut frame: SyscallFrame = kani::any();
        let before = frame;
        let mut fx = FxState::new();
        let fx_before = fx.bytes[0];
        let next = any_user_regs();
        let action = match kani::any::<u8>() % 4 {
            0 => SyscallAction::Return(kani::any()),
            1 => SyscallAction::SwitchThread(next),
            2 => SyscallAction::SwitchTask {
                regs: next,
                pml4: kani::any(),
            },
            _ => SyscallAction::Exit(kani::any()),
        };
        let plan = plan_sysret(&mut frame, &mut fx, action);
        match plan {
            SysretPlan::Sysret {
                rax, switch, cr3, ..
            } => {
                assert!(frame.rcx < USER_MAX);
                match action {
                    SyscallAction::SwitchTask { pml4, .. } => assert_eq!(cr3, Some(pml4)),
                    _ => assert!(cr3.is_none()),
                }
                let action = match action {
                    SyscallAction::SwitchTask { regs, .. } => SyscallAction::SwitchThread(regs),
                    a => a,
                };
                assert!(frame.r11 & RFLAGS_IF != 0);
                assert!(frame.r11 & (RFLAGS_IOPL | RFLAGS_NT | RFLAGS_VM) == 0);
                match action {
                    SyscallAction::Return(ret) => {
                        assert_eq!(rax, ret);
                        assert!(switch.is_none());
                        assert_eq!(frame.r11, sanitize_user_rflags(before.r11));
                        let mut expect = before;
                        expect.r11 = frame.r11;
                        assert!(frame == expect, "Return touches only RFLAGS");
                    }
                    SyscallAction::SwitchThread(n) => {
                        let (rsp, fs) = switch.unwrap();
                        assert!(rsp <= USER_MAX && rsp == n.rsp);
                        assert!(fs < USER_MAX && fs == n.fs_base);
                        assert_eq!(rax, n.rax as i64);
                        assert_eq!(frame.rcx, n.rcx);
                        assert_eq!(frame.r11, sanitize_user_rflags(n.r11));
                        assert!(
                            (
                                frame.r15, frame.r14, frame.r13, frame.r12, frame.rbp, frame.rbx
                            ) == (n.r15, n.r14, n.r13, n.r12, n.rbp, n.rbx)
                        );
                        assert!(
                            (
                                frame.r9, frame.r8, frame.r10, frame.rdx, frame.rsi, frame.rdi
                            ) == (n.r9, n.r8, n.r10, n.rdx, n.rsi, n.rdi)
                        );
                        assert!(fx.bytes[0] == n.fx_state.bytes[0]);
                        assert!(fx.bytes[511] == n.fx_state.bytes[511]);
                    }
                    SyscallAction::Exit(_) | SyscallAction::SwitchTask { .. } => unreachable!(),
                }
            }
            SysretPlan::Exit(code) => {
                assert!(
                    frame == before,
                    "rejected/exit paths leave the frame untouched"
                );
                assert!(fx.bytes[0] == fx_before);
                match action {
                    SyscallAction::Exit(c) => assert_eq!(code, c),
                    SyscallAction::Return(_) => {
                        assert!(before.rcx >= USER_MAX);
                        assert_eq!(code, REJECTED_RETURN_EXIT);
                    }
                    SyscallAction::SwitchThread(n) | SyscallAction::SwitchTask { regs: n, .. } => {
                        assert!(n.rcx >= USER_MAX || n.rsp > USER_MAX || n.fs_base >= USER_MAX);
                        assert_eq!(code, REJECTED_RETURN_EXIT);
                    }
                }
            }
        }
    }
}
