//! x86_64 `syscall`/`sysretq` fast path and Ring 3 execution trampoline.

// The serialized BSP execution path reserves a separate downward-growing stack
// region at each entry depth. Refuse another exec before allocating its image.
const MAX_ENTRY_DEPTH: usize = 4;
#[cfg(any(test, target_os = "uefi", target_os = "none"))]
const ENTRY_STACK_BYTES: usize = 32 * 1024;
static ENTRY_DEPTH: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn has_user_entry_capacity() -> bool {
    ENTRY_DEPTH.load(core::sync::atomic::Ordering::Acquire) < MAX_ENTRY_DEPTH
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

/// Legacy x87/MMX/SSE context in the architectural FXSAVE64 format.
///
/// This is deliberately not a complete XSAVE context: AVX upper lanes and other
/// extended state are NOT preserved across thread switches. The kernel must use
/// baseline x86_64 codegen without AVX. This is not production AVX isolation.
/// Bytes are private so safe callers cannot inject reserved MXCSR bits that
/// would fault FXRSTOR64. A future XSAVE implementation needs CPUID/XCR0 sizing.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy)]
pub struct FxState {
    bytes: [u8; 512],
}

impl FxState {
    pub const fn new() -> Self {
        let mut bytes = [0; 512];
        // Reset x87 control word (all exceptions masked), empty abridged tag
        // word, and reset MXCSR. All x87 and XMM payloads start zeroed.
        bytes[0] = 0x7f;
        bytes[1] = 0x03;
        bytes[24] = 0x80;
        bytes[25] = 0x1f;
        Self { bytes }
    }
}

impl Default for FxState {
    fn default() -> Self {
        Self::new()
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
    pub fx_state: FxState,
}

/// Action returned by the kernel syscall dispatcher.
#[derive(Debug, Clone, Copy)]
pub enum SyscallAction {
    /// Return `ret` in `RAX` to userspace via `sysretq`.
    Return(i64),
    /// Switch the active Ring 3 thread to `UserRegs` (including `RSP` and `FS.base`) before `sysretq`.
    SwitchThread(UserRegs),
    /// Terminate the current user task and return `exit_code` to the kernel caller.
    Exit(i32),
}

pub type SyscallHandler = fn(SyscallArgs) -> SyscallAction;

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod x86_64 {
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

    #[repr(align(16))]
    struct KernelSyscallStack([u8; ENTRY_STACK_BYTES * MAX_ENTRY_DEPTH]);

    static mut SYSCALL_STACK: KernelSyscallStack =
        KernelSyscallStack([0; ENTRY_STACK_BYTES * MAX_ENTRY_DEPTH]);

    #[unsafe(no_mangle)]
    static mut SYSCALL_KERNEL_RSP: u64 = 0;
    #[unsafe(no_mangle)]
    static mut SYSCALL_USER_RSP: u64 = 0;
    #[unsafe(no_mangle)]
    static mut KERNEL_RETURN_RSP: u64 = 0;
    #[unsafe(no_mangle)]
    static mut USER_EXIT_CODE: i32 = 0;

    static HANDLER_FN: AtomicUsize = AtomicUsize::new(0);
    static SYSCALL_INITIALIZED: AtomicU64 = AtomicU64::new(0);
    static KERNEL_FX_RESET: FxState = FxState::new();
    static LAST_USER_RIP: AtomicU64 = AtomicU64::new(0);
    static mut LAST_USER_REGS: UserRegs = UserRegs {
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
        fx_state: FxState::new(),
    };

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
        // SAFETY: Single-threaded early init in ring 0.
        unsafe {
            let stack_top = (&raw const SYSCALL_STACK.0 as u64)
                + (core::mem::size_of::<KernelSyscallStack>() as u64);
            SYSCALL_KERNEL_RSP = stack_top;

            let efer = rdmsr(IA32_EFER) | EFER_SCE;
            wrmsr(IA32_EFER, efer);

            // STAR[47:32] = 0x0008 (kernel CS=0x08, SS=0x10)
            // STAR[63:48] = 0x0010 (sysretq: user SS=0x18|3, user CS=0x20|3)
            wrmsr(IA32_STAR, crate::privilege::STAR);
            wrmsr(IA32_LSTAR, syscall_entry as *const () as u64);
            wrmsr(IA32_FMASK, crate::privilege::SYSCALL_FMASK); // IF/TF/DF/AC/NT
        }
    }

    #[repr(C)]
    struct SyscallFrame {
        r15: u64,
        r14: u64,
        r13: u64,
        r12: u64,
        rbp: u64,
        rbx: u64,
        r11: u64,
        rcx: u64,
        r9: u64,
        r8: u64,
        r10: u64,
        rdx: u64,
        rsi: u64,
        rdi: u64,
        rax: u64,
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn syscall_entry() {
        // On entry from Ring 3: RCX = user RIP, R11 = user RFLAGS, RSP = user RSP.
        naked_asm!(
            "mov [rip + SYSCALL_USER_RSP], rsp",
            "mov rsp, [rip + SYSCALL_KERNEL_RSP]",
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
            // Fifteen pushes leave RSP mod 16 = 8. Reserve 512 bytes plus
            // eight padding bytes so FXSAVE and the SysV call are aligned.
            "sub rsp, 520",
            "fxsave64 [rsp]",
            // Never run Rust with user-controlled exception masks/rounding.
            "fxrstor64 [rip + {kernel_fx}]",
            "lea rdi, [rsp + 520]",
            "mov rsi, rsp",
            "cld",
            "call {dispatch}",
            "fxrstor64 [rsp]",
            "add rsp, 520",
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
            "mov rsp, [rip + SYSCALL_USER_RSP]",
            "sysretq",
            dispatch = sym dispatch_syscall,
            kernel_fx = sym KERNEL_FX_RESET,
        );
    }

    extern "sysv64" fn dispatch_syscall(frame: &mut SyscallFrame, fx_state: &mut FxState) -> i64 {
        let ptr = HANDLER_FN.load(Ordering::Acquire);
        if ptr == 0 {
            return -38; // -ENOSYS
        }
        // SAFETY: `HANDLER_FN` was stored from a valid `SyscallHandler` function pointer.
        let handler: SyscallHandler = unsafe { core::mem::transmute(ptr) };
        LAST_USER_RIP.store(frame.rcx, Ordering::Release);
        // SAFETY: Single-threaded syscall entry on this CPU; snapshot current Ring 3 thread regs.
        unsafe {
            LAST_USER_REGS = UserRegs {
                r15: frame.r15,
                r14: frame.r14,
                r13: frame.r13,
                r12: frame.r12,
                rbp: frame.rbp,
                rbx: frame.rbx,
                r11: frame.r11,
                rcx: frame.rcx,
                r9: frame.r9,
                r8: frame.r8,
                r10: frame.r10,
                rdx: frame.rdx,
                rsi: frame.rsi,
                rdi: frame.rdi,
                rax: frame.rax,
                rsp: SYSCALL_USER_RSP,
                fs_base: rdmsr(IA32_FS_BASE),
                fx_state: *fx_state,
            };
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
        match handler(args) {
            SyscallAction::Return(ret) => {
                frame.r11 = crate::privilege::sanitize_user_rflags(frame.r11);
                ret
            }
            SyscallAction::SwitchThread(next) => {
                // Never `sysretq` to a noncanonical RIP (Ring 0 #GP on a user
                // RSP) or WRMSR a noncanonical FS.base. A rejected image kills
                // the task (128 + SIGSEGV) instead of executing the return.
                let Some(ret) = crate::privilege::checked_return_state(
                    next.rcx,
                    next.r11,
                    next.rsp,
                    next.fs_base,
                ) else {
                    // SAFETY: Unwind directly back to `enter_user_mode` via saved kernel RSP.
                    unsafe {
                        USER_EXIT_CODE = 128 + 11;
                        exit_to_kernel();
                    }
                };
                *fx_state = next.fx_state;
                frame.r15 = next.r15;
                frame.r14 = next.r14;
                frame.r13 = next.r13;
                frame.r12 = next.r12;
                frame.rbp = next.rbp;
                frame.rbx = next.rbx;
                frame.r11 = ret.rflags;
                frame.rcx = ret.rip;
                frame.r9 = next.r9;
                frame.r8 = next.r8;
                frame.r10 = next.r10;
                frame.rdx = next.rdx;
                frame.rsi = next.rsi;
                frame.rdi = next.rdi;
                // SAFETY: Switch Ring 3 user RSP and FS.base to the next runnable thread.
                unsafe {
                    SYSCALL_USER_RSP = ret.rsp;
                    wrmsr(IA32_FS_BASE, ret.fs_base);
                }
                next.rax as i64
            }
            SyscallAction::Exit(code) => {
                // SAFETY: Unwind directly back to `enter_user_mode` via saved kernel RSP.
                unsafe {
                    USER_EXIT_CODE = code;
                    exit_to_kernel();
                }
            }
        }
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn exit_to_kernel() -> ! {
        naked_asm!(
            "mov rsp, [rip + KERNEL_RETURN_RSP]",
            "fxrstor64 [rsp]",
            "add rsp, 520",
            "mov eax, [rip + USER_EXIT_CODE]",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbx",
            "pop rbp",
            "ret",
        );
    }

    #[unsafe(naked)]
    unsafe extern "sysv64" fn enter_user_trampoline(
        entry_rip: u64,
        user_rsp: u64,
        initial_fx: &FxState,
    ) -> i32 {
        // SysV ABI: rdi = entry_rip, rsi = user_rsp, rdx = initial FxState.
        // Preserve the caller kernel FPU context separately from every user
        // syscall frame, including when entering a child from a parent syscall.
        naked_asm!(
            "push rbp",
            "push rbx",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "sub rsp, 520",
            "fxsave64 [rsp]",
            "mov [rip + KERNEL_RETURN_RSP], rsp",
            "fxrstor64 [rdx]",
            "push {user_ds}",
            "push rsi",
            "push {user_rflags}",
            "push {user_cs}",
            "push rdi",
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
            user_ds = const USER_DS,
            user_cs = const USER_CS,
            user_rflags = const USER_RFLAGS,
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

    pub fn enter_user_mode(entry_rip: u64, user_rsp: u64, handler: SyscallHandler) -> i32 {
        if let Err(e) = crate::privilege::checked_user_entry(entry_rip, user_rsp) {
            return e;
        }
        init();
        let Ok(depth) = ENTRY_DEPTH.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_ENTRY_DEPTH).then_some(n + 1)
        }) else {
            return -11;
        };
        let saved_handler = HANDLER_FN.swap(handler as usize, Ordering::AcqRel);
        // SAFETY: Save/restore per-invocation syscall/exit RSPs so Ring 3 entry is re-entrant
        // (enabling a Ring 3 parent to synchronously execve a child in an isolated PML4).
        unsafe {
            let saved_exit_rsp = KERNEL_RETURN_RSP;
            let saved_user_rsp = SYSCALL_USER_RSP;
            let saved_kernel_rsp = SYSCALL_KERNEL_RSP;
            let saved_exit_code = USER_EXIT_CODE;
            let saved_regs = LAST_USER_REGS;
            let saved_rip = LAST_USER_RIP.load(Ordering::Acquire);
            let initial_fx = FxState::new();
            let base = &raw const SYSCALL_STACK.0 as u64;
            SYSCALL_KERNEL_RSP = base + ((MAX_ENTRY_DEPTH - depth) * ENTRY_STACK_BYTES) as u64;
            let status = enter_user_trampoline(entry_rip, user_rsp, &initial_fx);
            KERNEL_RETURN_RSP = saved_exit_rsp;
            SYSCALL_USER_RSP = saved_user_rsp;
            SYSCALL_KERNEL_RSP = saved_kernel_rsp;
            USER_EXIT_CODE = saved_exit_code;
            LAST_USER_REGS = saved_regs;
            LAST_USER_RIP.store(saved_rip, Ordering::Release);
            HANDLER_FN.store(saved_handler, Ordering::Release);
            ENTRY_DEPTH.fetch_sub(1, Ordering::Release);
            status
        }
    }

    pub fn get_fs_base() -> u64 {
        // SAFETY: Ring 0 reads `IA32_FS_BASE`.
        unsafe { rdmsr(IA32_FS_BASE) }
    }

    pub fn current_user_rip() -> u64 {
        LAST_USER_RIP.load(Ordering::Acquire)
    }

    pub fn current_user_regs() -> UserRegs {
        // SAFETY: Read-only copy of the current syscall's saved Ring 3 register snapshot.
        unsafe { LAST_USER_REGS }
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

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
        assert_eq!(size_of::<FxState>(), 512);
        assert_eq!(align_of::<FxState>(), 16);
        assert_eq!(offset_of!(UserRegs, fx_state), 144);
        assert_eq!(size_of::<UserRegs>(), 656);
        assert_eq!((32 * 1024 - 15 * 8 - 520) % 16, 0);
        // SysV trampoline entry has RSP mod 16 = 8, then six pushes.
        assert_eq!((8_i32 - 6 * 8 - 520).rem_euclid(16), 0);
    }

    #[test]
    fn default_context_has_clean_architectural_reset_state() {
        let regs = UserRegs::default();
        let state = regs.fx_state.bytes;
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
}
