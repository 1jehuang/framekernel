//! x86_64 GDT, TSS (with IST1 for Double Fault), and IDT exception handling.

#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
const PAGE_FAULT_GPR_BYTES: usize = 10 * 8;

#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
// The page-fault path saves only the 512-byte FXSAVE legacy region: the kernel
// never executes VEX code, so live user YMM upper halves survive untouched.
const PAGE_FAULT_FX_BYTES: usize = 512;

/// Linux signal numbers and `si_code`s for synchronous CPU exceptions.
pub mod fault_sig {
    pub const SIGILL: i32 = 4;
    pub const SIGBUS: i32 = 7;
    pub const SIGFPE: i32 = 8;
    pub const SIGSEGV: i32 = 11;
    pub const ILL_ILLOPN: i32 = 2;
    pub const FPE_INTDIV: i32 = 1;
    pub const FPE_FLTDIV: i32 = 3;
    pub const FPE_FLTOVF: i32 = 4;
    pub const FPE_FLTUND: i32 = 5;
    pub const FPE_FLTRES: i32 = 6;
    pub const FPE_FLTINV: i32 = 7;
    pub const BUS_ADRALN: i32 = 1;
    pub const SI_KERNEL: i32 = 0x80;
}

/// Exception vectors that get a dedicated "other user exception" gate (all
/// architectural faults/traps besides NMI, #BP, #DF, #GP and #PF, which have
/// their own entries). Without a gate the CPU raises #GP(vector*8+2|1),
/// turning `ud2` or `idiv 0` into SIGSEGV.
pub const EXTRA_EXCEPTION_VECTORS: [u8; 13] = [0, 1, 4, 5, 6, 7, 10, 11, 12, 16, 17, 18, 19];

/// Vectors among `EXTRA_EXCEPTION_VECTORS` whose CPU frame carries an error code.
pub const fn exception_has_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10 | 11 | 12 | 13 | 14 | 17 | 21 | 29 | 30)
}

/// Mnemonic for a CPU exception vector (FATAL kernel-mode reports).
pub const fn exception_name(vector: u8) -> &'static str {
    match vector {
        0 => "#DE",
        1 => "#DB",
        2 => "NMI",
        3 => "#BP",
        4 => "#OF",
        5 => "#BR",
        6 => "#UD",
        7 => "#NM",
        8 => "#DF",
        10 => "#TS",
        11 => "#NP",
        12 => "#SS",
        13 => "#GP",
        14 => "#PF",
        16 => "#MF",
        17 => "#AC",
        18 => "#MC",
        19 => "#XM",
        _ => "#??",
    }
}

/// Linux `fpu__exception_code`: the highest-priority unmasked, raised
/// exception in `status` (x87 SW or MXCSR flags, bits 0..5) given the mask
/// bits `masks` (x87 CW bits 0..5, or MXCSR bits 7..12 shifted down).
pub const fn fpu_si_code(status: u32, masks: u32) -> i32 {
    use fault_sig::*;
    let err = status & !masks & 0x3f;
    if err & 0x001 != 0 {
        FPE_FLTINV
    } else if err & 0x004 != 0 {
        FPE_FLTDIV
    } else if err & 0x008 != 0 {
        FPE_FLTOVF
    } else if err & 0x012 != 0 {
        FPE_FLTUND
    } else if err & 0x020 != 0 {
        FPE_FLTRES
    } else {
        0
    }
}

/// Linux x86_64 mapping of a Ring 3 CPU exception to `(signo, si_code,
/// si_addr_is_rip)`, matching arch/x86/kernel/traps.c. `fp_status`/`fp_masks`
/// are the x87 SW/CW (vector 16) or MXCSR flags/masks (vector 19).
pub const fn user_exception_signal(vector: u8, fp_status: u32, fp_masks: u32) -> (i32, i32, bool) {
    use fault_sig::*;
    match vector {
        0 => (SIGFPE, FPE_INTDIV, true),
        6 => (SIGILL, ILL_ILLOPN, true),
        16 | 19 => (SIGFPE, fpu_si_code(fp_status, fp_masks), true),
        17 => (SIGBUS, BUS_ADRALN, false),
        // #DB without a debugger is SIGTRAP in Linux; with no ptrace here a
        // stray single-step (user TF) is TRAP_TRACE-killed the same way.
        1 => (5, 2, true),
        // #OF, #BR, #NM, #TS, #NP, #SS, #MC: force_sig(SIGSEGV) (SI_KERNEL).
        _ => (SIGSEGV, SI_KERNEL, false),
    }
}

/// Linux `force_sig_fault` arguments for an unresolved Ring 3 fault on
/// `vector`: #PF is SIGSEGV with SEGV_MAPERR (not-present) or SEGV_ACCERR
/// (protection) at CR2; #GP is SIGSEGV/SI_KERNEL; the rest follow
/// `user_exception_signal` (si_addr = RIP where Linux reports it).
pub const fn user_fault_info(
    vector: u8,
    err: u64,
    cr2: u64,
    rip: u64,
    fp_status: u32,
    fp_masks: u32,
) -> crate::syscall::UserFault {
    let (sig, code, addr) = match vector {
        14 => (fault_sig::SIGSEGV, if err & 1 != 0 { 2 } else { 1 }, cr2),
        13 => (fault_sig::SIGSEGV, fault_sig::SI_KERNEL, 0),
        _ => {
            let (sig, code, at_rip) = user_exception_signal(vector, fp_status, fp_masks);
            (sig, code, if at_rip { rip } else { 0 })
        }
    };
    crate::syscall::UserFault {
        sig,
        code,
        addr,
        trapno: vector as u64,
        err,
        cr2: if vector == 14 { cr2 } else { 0 },
    }
}

/// Ring 3 fault on `vector`: `None` if it was a resolvable page fault (retry),
/// else the Linux signal to raise. Reads CR2 / FP status as the vector needs.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn user_trap_fault(
    vector: u8,
    err: u64,
    rip: u64,
    fx: &[u8; 512],
) -> Option<crate::syscall::UserFault> {
    x86_64::user_trap_fault(vector, err, rip, fx)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn user_fault_exit_code() -> i32 {
    x86_64::USER_FAULT_EXIT_CODE.load(core::sync::atomic::Ordering::Acquire)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn fatal_exception(vector: u8, err: u64, rip: u64, rsp: u64) -> ! {
    crate::kprintln!(
        "[rust-kernel] FATAL {} (vector {vector}) err={err:#x} rip={rip:#x} rsp={rsp:#x}",
        exception_name(vector)
    );
    crate::exit_qemu(0x11)
}

#[repr(C, packed)]
pub(crate) struct Tss64 {
    _reserved0: u32,
    pub(crate) rsp: [u64; 3],
    _reserved1: u64,
    pub(crate) ist: [u64; 7],
    _reserved2: u64,
    _reserved3: u16,
    pub(crate) iomap_base: u16,
}

impl Tss64 {
    pub(crate) const fn new() -> Self {
        Self {
            _reserved0: 0,
            rsp: [0; 3],
            _reserved1: 0,
            ist: [0; 7],
            _reserved2: 0,
            _reserved3: 0,
            iomap_base: core::mem::size_of::<Self>() as u16,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct IdtEntry {
    pub(crate) offset_low: u16,
    pub(crate) selector: u16,
    pub(crate) ist: u8,
    pub(crate) type_attr: u8,
    pub(crate) offset_mid: u16,
    pub(crate) offset_high: u32,
    _reserved: u32,
}

impl IdtEntry {
    pub(crate) const MISSING: Self = Self {
        offset_low: 0,
        selector: 0,
        ist: 0,
        type_attr: 0,
        offset_mid: 0,
        offset_high: 0,
        _reserved: 0,
    };

    pub(crate) fn interrupt_gate(handler: usize, ist: u8) -> Self {
        let (lo, mid, hi) = plan::gate_offsets(handler as u64);
        Self {
            offset_low: lo,
            selector: crate::privilege::KERNEL_CS,
            ist: plan::gate_ist(ist),
            type_attr: plan::GATE_TYPE_ATTR, // Present, DPL=0, 64-bit interrupt gate
            offset_mid: mid,
            offset_high: hi,
            _reserved: 0,
        }
    }
}

// IDT gate / TSS descriptor encodings: Verus-proved for every input
// (root `crates/hal/verus/trap_plan.rs`).
#[path = "trap_plan.rs"]
mod plan;
#[cfg_attr(
    not(any(kani, target_os = "uefi", target_os = "none")),
    allow(unused_imports)
)]
pub(crate) use plan::tss_descriptor;

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) mod x86_64 {
    use core::arch::{asm, naked_asm};
    use core::sync::atomic::{AtomicU64, Ordering};

    use crate::{exit_qemu, kprintln};

    use super::{IdtEntry, Tss64};

    /// KPTI per-stack slot block just above every TSS stack top the CPU
    /// loads (RSP0, #DF IST, NMI IST): `[kcr3][ucr3][nmi restore][-]`.
    /// A Ring 3 interrupt frame ends exactly at the block, so the stubs reach
    /// it at a fixed offset without GS or any unmapped memory.
    pub(crate) const KPTI_SLOT_BYTES: u64 = 32;

    /// KPTI entry from Ring 3: the very first instructions of a non-IST stub
    /// (before any non-stack memory access). Loads this CPU's kernel CR3 from
    /// the RSP0 slot block when the interrupted CS is Ring 3 and KPTI is on.
    ///
    /// From Ring 0 it checks that CR3 is not a KPTI user (shadow) root: every
    /// published user CR3 carries `tlb::KPTI_USER_PCID_BIT` (bit 11, ignored
    /// by the MMU when CR4.PCIDE=0), kernel roots never do. A Ring 0 entry
    /// under a user root cannot touch kernel data, so it jumps to
    /// `rk_kpti_ring0_fatal` (kernel root, private stack, printed panic)
    /// instead of faulting recursively into a silent triple fault.
    macro_rules! kpti_enter {
        (noerr) => {
            kpti_enter!(@ "8", "48")
        };
        (err) => {
            kpti_enter!(@ "16", "56")
        };
        (@ $cs:literal, $k:literal) => {
            concat!(
                "test byte ptr [rsp + ", $cs, "], 3\n",
                "jz 60f\n",
                "push rax\n",
                "mov rax, [rsp + ", $k, "]\n",
                "test rax, rax\n",
                "jz 61f\n",
                "mov cr3, rax\n",
                "61:\n",
                "pop rax\n",
                "jmp 62f\n",
                "60:\n",
                "push rax\n",
                "mov rax, cr3\n",
                "test eax, 0x800\n",
                "pop rax\n",
                "jnz rk_kpti_ring0_fatal\n",
                "62:\n"
            )
        };
    }

    /// Kernel root for [`rk_kpti_ring0_fatal`] (`.kdata`: readable under a
    /// user root). Set with the kernel root in `tlb::set_kernel_root`.
    #[unsafe(link_section = ".kdata")]
    pub(crate) static KPTI_FATAL_CR3: AtomicU64 = AtomicU64::new(0);
    /// First CPU to take the fatal path owns its stack; others halt.
    #[unsafe(link_section = ".kdata")]
    static KPTI_FATAL_OWNER: AtomicU64 = AtomicU64::new(0);
    const KPTI_FATAL_STACK_BYTES: usize = 16 * 1024;
    #[repr(C, align(16))]
    struct FatalStack([u8; KPTI_FATAL_STACK_BYTES]);
    static mut KPTI_FATAL_STACK: FatalStack = FatalStack([0; KPTI_FATAL_STACK_BYTES]);

    /// Ring 0 entry found a KPTI user root live (see `kpti_enter`). Runs
    /// under that root until `mov cr3`, so it touches only `.kentry` code and
    /// `.kdata` statics first; RSP (the interrupted frame) is never written.
    #[unsafe(naked)]
    #[unsafe(no_mangle)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn rk_kpti_ring0_fatal() -> ! {
        naked_asm!(
            "cli",
            "mov rdi, rsp",
            "mov rsi, cr3",
            "mov rax, [rip + {cr3}]",
            "test rax, rax",
            "jz 2f",
            "mov cr3, rax",
            "mov eax, 1",
            "xchg rax, [rip + {owner}]",
            "test rax, rax",
            "jnz 2f",
            "lea rsp, [rip + {stack}]",
            "add rsp, {bytes}",
            "cld",
            "call {report}",
            "2:",
            "cli",
            "hlt",
            "jmp 2b",
            cr3 = sym KPTI_FATAL_CR3,
            owner = sym KPTI_FATAL_OWNER,
            stack = sym KPTI_FATAL_STACK,
            bytes = const KPTI_FATAL_STACK_BYTES,
            report = sym kpti_ring0_fatal_report,
        );
    }

    /// Print the interrupted frame and stop (never resumes).
    extern "sysv64" fn kpti_ring0_fatal_report(frame: *const u64, user_cr3: u64) -> ! {
        let mut w = [0u64; 6];
        for (i, v) in w.iter_mut().enumerate() {
            // SAFETY: `frame` is the Ring 0 RSP at exception entry: a kernel
            // stack (or `.kdata` exit area) mapped under the kernel root now
            // in CR3; the CPU pushed at least the 5-word iret frame (plus an
            // error code for some vectors) there, and the 6th word is the
            // stack above it, still kernel memory.
            *v = unsafe { frame.add(i).read_volatile() };
        }
        let cr2: u64;
        // SAFETY: reading CR2 has no side effects.
        unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
        kprintln!(
            "[rust-kernel] FATAL: Ring 0 entry under KPTI user CR3 {:#x} cpu={} cr2={:#x} frame={:#x} [{:#x} {:#x} {:#x} {:#x} {:#x} {:#x}]",
            user_cr3,
            crate::percpu::cpu_id(),
            cr2,
            frame as u64,
            w[0],
            w[1],
            w[2],
            w[3],
            w[4],
            w[5]
        );
        panic!("Ring 0 exception under a KPTI user CR3");
    }

    /// Test build only: switch to `stack` (if nonzero) and the KPTI user root
    /// `cr3`, then `ud2` in Ring 0. The #UD stub must divert to
    /// [`rk_kpti_ring0_fatal`].
    #[cfg(feature = "kpti-fatal-test")]
    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn kpti_fatal_test_asm(cr3: u64, stack: u64) -> ! {
        naked_asm!(
            "cli",
            "test rsi, rsi",
            "jz 2f",
            "mov rsp, rsi",
            "2:",
            "mov cr3, rdi",
            "ud2",
            "3:",
            "hlt",
            "jmp 3b",
        );
    }

    #[cfg(feature = "kpti-fatal-test")]
    pub(crate) fn kpti_fatal_test(cr3: u64, stack: u64) -> ! {
        // SAFETY: deliberate fatal test; never returns (the #UD stub takes
        // `rk_kpti_ring0_fatal`, which panics). `stack` is 0 or an entry
        // stack top mapped in the shadow root `cr3`; code is in `.kentry`.
        unsafe { kpti_fatal_test_asm(cr3, stack) }
    }

    /// KPTI exit: replaces `iretq` with RSP at the iret frame. Returning to
    /// Ring 3 loads the user (shadow) CR3 from the slot block first; after
    /// the switch only the frame (mapped stack top) is touched.
    macro_rules! kpti_iretq {
        () => {
            concat!(
                "test byte ptr [rsp + 8], 3\n",
                "jz 64f\n",
                "push rax\n",
                "mov rax, [rsp + 56]\n",
                "test rax, rax\n",
                "jz 63f\n",
                "mov cr3, rax\n",
                "63:\n",
                "pop rax\n",
                "64:\n",
                "iretq\n"
            )
        };
    }

    /// Paranoid KPTI entry for IST stubs (NMI: `noerr`, #DF: `err`), which
    /// can land in an exit window with the user CR3 live in Ring 0. Switches
    /// to the kernel CR3 iff CR3 is this CPU's published user CR3, recording
    /// in the slot block the value to restore (0 = none). Preserves every GPR.
    macro_rules! kpti_paranoid_enter {
        (noerr) => {
            kpti_paranoid_enter!(@ "56", "64", "72")
        };
        (err) => {
            kpti_paranoid_enter!(@ "64", "72", "80")
        };
        (@ $k:literal, $u:literal, $r:literal) => {
            concat!(
                "push rax\n",
                "push rcx\n",
                "xor ecx, ecx\n",
                "mov [rsp + ", $r, "], rcx\n",
                "mov rax, cr3\n",
                // Any KPTI user root (bit 11, see `kpti_enter`); one that is
                // not this CPU's published user CR3 cannot be resumed, so it
                // takes the printed fatal path instead of the Rust handler.
                "test eax, 0x800\n",
                "jz 65f\n",
                "mov rcx, [rsp + ", $u, "]\n",
                "btr rcx, 63\n",
                "cmp rax, rcx\n",
                "jne rk_kpti_ring0_fatal\n",
                "mov rcx, [rsp + ", $u, "]\n",
                "mov [rsp + ", $r, "], rcx\n",
                "mov rcx, [rsp + ", $k, "]\n",
                "test rcx, rcx\n",
                "jz 65f\n",
                "mov cr3, rcx\n",
                "65:\n",
                "pop rcx\n",
                "pop rax\n"
            )
        };
    }

    /// Paranoid exit (RSP at the iret frame): reload the user CR3 recorded
    /// by `kpti_paranoid_enter`, then `iretq`.
    macro_rules! kpti_paranoid_iretq {
        () => {
            concat!(
                "push rax\n",
                "mov rax, [rsp + 64]\n",
                "test rax, rax\n",
                "jz 66f\n",
                "mov cr3, rax\n",
                "66:\n",
                "pop rax\n",
                "iretq\n"
            )
        };
    }

    /// Ring 3 path shared by every synchronous-fault stub. Entered with the
    /// stack at `[err][iret frame]` (err present) or `[iret frame]`, it
    /// builds a `PreemptFrame` (every GPR in timer-entry order above the iret
    /// frame; RAX takes the error-code slot via `xchg`), calls
    /// `syscall::user_trap(frame, vector, err)`, which may rewrite the image
    /// (signal handler / retry), and resumes it with `iretq`.
    macro_rules! user_trap_asm {
        (err) => {
            concat!("xchg rax, [rsp]\n", user_trap_asm!(body))
        };
        (noerr) => {
            concat!("push rax\n", "xor eax, eax\n", user_trap_asm!(body))
        };
        (body) => {
            concat!(
                "push rdi\n",
                "push rsi\n",
                "push rdx\n",
                "push r10\n",
                "push r8\n",
                "push r9\n",
                "push rcx\n",
                "push r11\n",
                "push rbx\n",
                "push rbp\n",
                "push r12\n",
                "push r13\n",
                "push r14\n",
                "push r15\n",
                "mov rdi, rsp\n",
                "mov rdx, rax\n",
                "mov esi, {vec}\n",
                "mov rbp, rsp\n",
                "and rsp, -16\n",
                "sub rsp, 512\n",
                // Ring 3 x87/SSE survives the (SSE-capable) HAL Rust code;
                // user_trap reloads it from here before a signal capture and
                // returns nonzero when it installed a new FP image instead.
                "fxsave64 [rsp]\n",
                "fxrstor64 [rip + {fx_reset}]\n",
                "mov rcx, rsp\n",
                "cld\n",
                "call {user_trap}\n",
                "test eax, eax\n",
                "jnz 70f\n",
                "fxrstor64 [rsp]\n",
                "70:\n",
                "mov rsp, rbp\n",
                "pop r15\n",
                "pop r14\n",
                "pop r13\n",
                "pop r12\n",
                "pop rbp\n",
                "pop rbx\n",
                "pop r11\n",
                "pop rcx\n",
                "pop r9\n",
                "pop r8\n",
                "pop r10\n",
                "pop rdx\n",
                "pop rsi\n",
                "pop rdi\n",
                "pop rax\n",
                kpti_iretq!()
            )
        };
    }

    use crate::privilege::{KERNEL_CS, KERNEL_DS, TSS_SEL};
    const DOUBLE_FAULT_IST_INDEX: u8 = 1;
    /// NMIs run on their own IST stack so an NMI that lands on a bad or
    /// half-switched kernel RSP (e.g. right after `syscall`) is still safe.
    const NMI_IST_INDEX: u8 = 2;
    const LAPIC_TIMER_VECTOR: u8 = 0x20;
    const LAPIC_SPURIOUS_VECTOR: u8 = 0xFF;

    static BREAKPOINT_COUNT: AtomicU64 = AtomicU64::new(0);
    pub(super) static TIMER_TICKS: AtomicU64 = AtomicU64::new(0);
    /// LAPIC ticks taken on APs (their per-CPU preempt timers) since boot.
    pub(super) static AP_TICKS: AtomicU64 = AtomicU64::new(0);
    pub(super) static LAPIC_BASE: AtomicU64 = AtomicU64::new(0xFEE0_0000);

    #[repr(C, packed)]
    struct DescriptorTablePointer {
        limit: u16,
        base: u64,
    }

    /// 64 KiB of usable stack above a 4 KiB unmapped guard page (lowest page,
    /// installed by `paging::init`). Fatal user traps retire the task and
    /// pick the next one on this stack.
    #[repr(align(4096))]
    struct IstStack([u8; 68 * 1024]);

    static mut DOUBLE_FAULT_STACK: IstStack = IstStack([0; 68 * 1024]);
    static mut RING0_TRAP_STACK: IstStack = IstStack([0; 68 * 1024]);
    static mut NMI_STACK: IstStack = IstStack([0; 68 * 1024]);

    /// Guard pages of the BSP #DF/NMI IST stacks and Ring 3 -> Ring 0 trap stack.
    pub(crate) fn guard_pages() -> [u64; 3] {
        [
            &raw const DOUBLE_FAULT_STACK as u64,
            &raw const RING0_TRAP_STACK as u64,
            &raw const NMI_STACK as u64,
        ]
    }

    /// NMIs taken (any CPU).
    pub(super) static NMI_COUNT: AtomicU64 = AtomicU64::new(0);
    /// NMIs whose interrupted context was Ring 3 (frame CS RPL 3).
    pub(super) static NMI_USER: AtomicU64 = AtomicU64::new(0);
    /// RSP at the most recent NMI handler entry (for the IST2 check).
    pub(super) static NMI_LAST_RSP: AtomicU64 = AtomicU64::new(0);
    /// Set once the per-AP NMI self-test is done (gates the test-only storm,
    /// whose BSP NMIs would race `NMI_LAST_RSP`).
    pub static NMI_SELFTEST_DONE: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    /// NMIs taken from Ring 0 with a user GS live (the `swapgs` windows of
    /// `syscall_entry` / the user-entry trampoline): paranoid entry swapped.
    pub(super) static NMI_GS_WINDOW: AtomicU64 = AtomicU64::new(0);
    /// Ring 0 NMIs whose saved RIP is exactly `syscall_entry` (before its swapgs).
    pub(super) static NMI_AT_ENTRY: AtomicU64 = AtomicU64::new(0);
    /// NMIs where, after the paranoid decision, GS.base was a slot whose
    /// self-pointer did not match (must stay 0).
    pub(super) static NMI_GS_BAD: AtomicU64 = AtomicU64::new(0);
    /// NMIs where no kernel GS was available at all (early boot only).
    pub(super) static NMI_GS_NONE: AtomicU64 = AtomicU64::new(0);
    /// NMI IST2 stack top of each AP (index = `percpu::cpu_id`).
    static AP_NMI_TOP: [AtomicU64; crate::tlb::MAX_CPUS] =
        [const { AtomicU64::new(0) }; crate::tlb::MAX_CPUS];

    /// KP-1 ledger: the `[#DF IST, RSP0, NMI IST]` TSS values of each CPU, as
    /// computed by the Verus-proved `kpti_plan::{tss_slot, ap_stack_slots}`
    /// and written to that CPU's TSS. `entry_stack_tops` reports these (and
    /// panics if the live TSS ever disagrees), so the KPTI template maps
    /// pages derived from the proved layout, not from raw TSS reads.
    static STACK_SLOTS: [[AtomicU64; 3]; crate::tlb::MAX_CPUS] =
        [const { [const { AtomicU64::new(0) }; 3] }; crate::tlb::MAX_CPUS];

    fn record_slots(cpu: usize, s: (u64, u64, u64)) {
        STACK_SLOTS[cpu][0].store(s.0, Ordering::Release);
        STACK_SLOTS[cpu][1].store(s.1, Ordering::Release);
        STACK_SLOTS[cpu][2].store(s.2, Ordering::Release);
    }

    /// NMI, paranoid entry (like Linux): an NMI can land anywhere, including
    /// between `syscall` and `swapgs`, so GS.base is read from the MSR and
    /// `swapgs` runs only if it is not a kernel entry slot
    /// (`privilege::paranoid_needs_swapgs`: `gs - lo >= bytes`, unsigned),
    /// and again before `iretq`. Then GS is checked against the slot's
    /// self-pointer and the event counted. Saves every GPR it touches.
    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_nmi() {
        naked_asm!(
            kpti_paranoid_enter!(noerr),
            "mov qword ptr [rip + {last}], rsp",
            "push rax",
            "push rcx",
            "push rdx",
            "push rbx",
            "xor ebx, ebx",
            "mov ecx, 0xC0000101",
            "rdmsr",
            "shl rdx, 32",
            "or rax, rdx",
            "lea rcx, [rip + {slots}]",
            "sub rax, rcx",
            "cmp rax, {bytes}",
            "jb 1f",
            "swapgs",
            "mov ebx, 1",
            "1:",
            "test byte ptr [rsp + 40], 3",
            "jz 2f",
            "lock inc qword ptr [rip + {user}]",
            "jmp 4f",
            "2:",
            "test ebx, ebx",
            "jz 3f",
            "lock inc qword ptr [rip + {window}]",
            "3:",
            "lea rax, [rip + {entry}]",
            "cmp qword ptr [rsp + 32], rax",
            "jne 4f",
            "lock inc qword ptr [rip + {at_entry}]",
            "4:",
            "mov ecx, 0xC0000101",
            "rdmsr",
            "shl rdx, 32",
            "or rax, rdx",
            "lea rcx, [rip + {slots}]",
            "mov rdx, rax",
            "sub rdx, rcx",
            "cmp rdx, {bytes}",
            "jae 5f",
            "cmp rax, qword ptr gs:[{selfp}]",
            "je 6f",
            "lock inc qword ptr [rip + {bad}]",
            "jmp 6f",
            "5:",
            "lock inc qword ptr [rip + {none}]",
            "6:",
            "lock inc qword ptr [rip + {n}]",
            "test ebx, ebx",
            "jz 7f",
            "swapgs",
            "7:",
            "pop rbx",
            "pop rdx",
            "pop rcx",
            "pop rax",
            kpti_paranoid_iretq!(),
            last = sym NMI_LAST_RSP,
            user = sym NMI_USER,
            n = sym NMI_COUNT,
            window = sym NMI_GS_WINDOW,
            at_entry = sym NMI_AT_ENTRY,
            bad = sym NMI_GS_BAD,
            none = sym NMI_GS_NONE,
            slots = sym crate::syscall::x86_64::ENTRY_CPU,
            bytes = const crate::syscall::x86_64::ENTRY_CPU_BYTES,
            selfp = const crate::syscall::ENTRY_CPU_SELF,
            entry = sym crate::syscall::x86_64::syscall_entry,
        );
    }

    /// Ring 0 #DBs dropped by `isr_db` (a held single-step delivered at the
    /// first instruction of an entry, CVE-2018-8897 class).
    pub(super) static DB_RING0_DROPPED: AtomicU64 = AtomicU64::new(0);
    /// RIP and RSP of the most recent dropped Ring 0 #DB (selftest evidence).
    pub(super) static DB_RING0_LAST_RIP: AtomicU64 = AtomicU64::new(0);
    pub(super) static DB_RING0_LAST_RSP: AtomicU64 = AtomicU64::new(0);
    /// #DBs that nested at `isr_db`'s own first instruction (the outer Ring 3
    /// frame was overwritten on IST1): the task is killed.
    pub(super) static DB_LOST_USER: AtomicU64 = AtomicU64::new(0);

    /// IST1 slot block word 3 (`[kcr3][ucr3][restore][rsp0]`): this CPU's
    /// TSS.RSP0 value, so `isr_db` can move a Ring 3 frame to the RSP0 stack
    /// under any CR3 (the IST1 top page is mapped in the KPTI shadow).
    fn publish_db_rsp0(slots: (u64, u64, u64)) {
        // SAFETY: `slots.0` is this CPU's IST1 TSS value from the Verus
        // `tss_slot`/`ap_stack_slots` plan: a 16-aligned address with a
        // KPTI_SLOT_BYTES (32) block above it inside that stack, of which
        // words 0-2 are the CR3 pair and the paranoid restore slot. Word 3 is
        // written only here, before the TSS is loaded.
        unsafe { (slots.0 as *mut u64).add(3).write_volatile(slots.1) };
    }

    /// #DB on IST1 (shared with #DF, which never returns). A #DB that MOV SS
    /// / POP SS held over SYSCALL, INT n or a faulting instruction is
    /// delivered at CPL 0 at the first instruction of that entry, before
    /// `syscall_entry` switches off the user RSP and before any `swapgs`
    /// (CVE-2018-8897). Data breakpoints are never armed (`debugreg`) and the
    /// kernel never runs with TF (IA32_FMASK, interrupt gates), so every
    /// Ring 0 #DB is such a held trap: it is dropped (TF cleared in the
    /// frame) without touching GS. A Ring 3 #DB is moved, frame and RAX, to
    /// the top of the RSP0 stack (empty while Ring 3 runs, the same place the
    /// CPU would have pushed it) and continues in the ordinary
    /// `isr_exc_db` path. A #DB at this stub's own first instruction means
    /// the held trap overwrote an outer Ring 3 frame on IST1: that task is
    /// killed from the RSP0 stack. Checked by `scripts/verify-entry-asm.py`.
    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_db() {
        naked_asm!(
            "test byte ptr [rsp + 8], 3",
            "jz 20f",
            // Ring 3, any CR3: touch only this IST1 top page and the RSP0
            // top page (both mapped in the KPTI shadow tables).
            "push rax",
            "push rcx",
            "mov rax, qword ptr [rsp + 80]",
            "mov rcx, qword ptr [rsp + 16]",
            "mov qword ptr [rax - 40], rcx",
            "mov rcx, qword ptr [rsp + 24]",
            "mov qword ptr [rax - 32], rcx",
            "mov rcx, qword ptr [rsp + 32]",
            "mov qword ptr [rax - 24], rcx",
            "mov rcx, qword ptr [rsp + 40]",
            "mov qword ptr [rax - 16], rcx",
            "mov rcx, qword ptr [rsp + 48]",
            "mov qword ptr [rax - 8], rcx",
            "mov rcx, qword ptr [rsp + 8]",
            "mov qword ptr [rax - 48], rcx",
            "mov rcx, qword ptr [rsp]",
            "lea rsp, [rax - 48]",
            "pop rax",
            "jmp {exc_db}",
            "20:",
            kpti_paranoid_enter!(noerr),
            "push rax",
            "lea rax, [rip + {me}]",
            "cmp qword ptr [rsp + 8], rax",
            "je 30f",
            "mov rax, qword ptr [rsp + 8]",
            "mov qword ptr [rip + {last_rip}], rax",
            "mov qword ptr [rip + {last_rsp}], rsp",
            "lock inc qword ptr [rip + {dropped}]",
            "mov rax, qword ptr [rsp + 24]",
            "btr rax, 8",
            "mov qword ptr [rsp + 24], rax",
            "pop rax",
            kpti_paranoid_iretq!(),
            "30:",
            "pop rax",
            "mov rax, qword ptr [rsp + 64]",
            "lea rsp, [rax - 16]",
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            // Paranoid GS (as #DF): the outer entry never reached its swapgs.
            "mov ecx, 0xC0000101",
            "rdmsr",
            "shl rdx, 32",
            "or rax, rdx",
            "lea rcx, [rip + {slots}]",
            "sub rax, rcx",
            "cmp rax, {bytes}",
            "jb 1f",
            "swapgs",
            "1:",
            "cld",
            "call {lost}",
            "ud2",
            exc_db = sym isr_exc_db,
            me = sym isr_db,
            last_rip = sym DB_RING0_LAST_RIP,
            last_rsp = sym DB_RING0_LAST_RSP,
            dropped = sym DB_RING0_DROPPED,
            smap = sym crate::uaccess::SMAP_ACTIVE,
            slots = sym crate::syscall::x86_64::ENTRY_CPU,
            bytes = const crate::syscall::x86_64::ENTRY_CPU_BYTES,
            lost = sym db_lost_user_frame,
        );
    }

    /// `isr_db` nested at its own entry: the interrupted Ring 3 context is
    /// gone. Kill the current task (as an uncatchable SIGKILL) from the RSP0
    /// stack with the kernel GS live, like a fatal Ring 3 #GP.
    extern "sysv64" fn db_lost_user_frame() -> ! {
        DB_LOST_USER.fetch_add(1, Ordering::AcqRel);
        kprintln!("[rust-kernel] #DB nested at its IST entry: Ring 3 frame lost, SIGKILL");
        crate::syscall::x86_64::kill_current_from_trap(9);
        let code = USER_FAULT_EXIT_CODE.load(Ordering::Acquire);
        crate::syscall::x86_64::terminate_user_from_trap(if code != 0 { code } else { 137 })
    }

    /// Ring 0 selftest of `isr_db`'s drop path: single-step a `jmp` to
    /// `isr_spurious` (an entry's first instruction) with IF clear, the way a
    /// held trap lands there. Returns `(dropped on IST1 at that RIP, RSP)`.
    pub fn db_ring0_selftest() -> (bool, u64) {
        let n0 = DB_RING0_DROPPED.load(Ordering::Acquire);
        // SAFETY: Ring 0. A five-word iret frame back to label 2 (current
        // SS/RSP/RFLAGS/CS) is pushed on this stack, TF is set with IF clear,
        // and `jmp isr_spurious` traps at isr_spurious's first instruction:
        // `isr_db` drops the #DB (clearing TF) and resumes there, and
        // isr_spurious's `iretq` consumes the frame, restoring RSP and the
        // original RFLAGS. No memory other than that frame is written.
        unsafe {
            asm!(
                "pushfq",
                "pop {f}",
                "cli",
                "mov {s}, rsp",
                "mov {t:x}, ss",
                "push {t}",
                "push {s}",
                "push {f}",
                "mov {t:x}, cs",
                "push {t}",
                "lea {t}, [rip + 2f]",
                "push {t}",
                "pushfq",
                "or qword ptr [rsp], 0x100",
                "popfq",
                "jmp {spurious}",
                "2:",
                f = out(reg) _,
                s = out(reg) _,
                t = out(reg) _,
                spurious = sym isr_spurious,
            );
        }
        let rip = DB_RING0_LAST_RIP.load(Ordering::Acquire);
        let rsp = DB_RING0_LAST_RSP.load(Ordering::Acquire);
        let ist1 = STACK_SLOTS[0][0].load(Ordering::Acquire);
        let ok = DB_RING0_DROPPED.load(Ordering::Acquire) == n0 + 1
            && rip == isr_spurious as *const () as u64
            && rsp + 48 == ist1;
        (ok, rsp)
    }

    /// Whether `rsp` lies inside the NMI IST stack whose top is `top`
    /// (above its guard page).
    pub(crate) const fn on_nmi_stack(rsp: u64, top: u64) -> bool {
        let usable = (core::mem::size_of::<IstStack>() - 4096) as u64;
        top != 0 && rsp < top && rsp >= top - usable
    }

    /// Send a real NMI IPI to each AP in turn (they are parked in Ring 0),
    /// and count the APs where it was taken on that AP's own IST2 stack.
    pub fn nmi_ap_selftest() -> usize {
        let n = crate::percpu::online();
        let mut ok = 0;
        for c in 1..n {
            let before = NMI_COUNT.load(Ordering::Acquire);
            crate::tlb::send_nmi(c);
            let mut spins = 0u64;
            while NMI_COUNT.load(Ordering::Acquire) == before && spins < 50_000_000 {
                core::hint::spin_loop();
                spins += 1;
            }
            let rsp = NMI_LAST_RSP.load(Ordering::Acquire);
            if NMI_COUNT.load(Ordering::Acquire) == before + 1
                && on_nmi_stack(rsp, AP_NMI_TOP[c].load(Ordering::Acquire))
            {
                ok += 1;
            }
        }
        NMI_SELFTEST_DONE.store(true, Ordering::Release);
        ok
    }

    /// Per-AP GDT + TSS (the TSS descriptor lives in the GDT and `ltr` marks
    /// it busy, so neither can be shared). Index = `percpu::cpu_id`.
    #[unsafe(link_section = ".kdata")]
    static mut AP_GDT: [Gdt; crate::tlb::MAX_CPUS] =
        [const { Gdt(crate::privilege::GDT_TEMPLATE) }; crate::tlb::MAX_CPUS];
    #[unsafe(link_section = ".kdata")]
    static mut AP_TSS: [Tss64; crate::tlb::MAX_CPUS] =
        [const { Tss64::new() }; crate::tlb::MAX_CPUS];
    /// Three guarded IST-size stacks (#DF, RSP0, NMI) parked for the next AP.
    static PENDING_AP_TRAP_STACKS: AtomicU64 = AtomicU64::new(0);
    /// APs that loaded a private TSS whose #DF/NMI/RSP0 stacks are distinct.
    pub(super) static AP_PRIVATE_TSS: AtomicU64 = AtomicU64::new(0);
    const IST_PAGES: u64 = (core::mem::size_of::<IstStack>() / 4096) as u64;

    /// BSP, before an AP's SIPI: allocate its #DF, RSP0 and NMI stacks, each
    /// with an unmapped lowest guard page (registered for `paging::init`).
    pub fn ap_prepare_trap_stacks() -> bool {
        let Some(st) = crate::mm::alloc_contiguous(3 * IST_PAGES) else {
            PENDING_AP_TRAP_STACKS.store(0, Ordering::Release);
            return false;
        };
        for k in 0..3 {
            crate::kstack::register_ap_guard(st.addr() + k * IST_PAGES * 4096);
        }
        PENDING_AP_TRAP_STACKS.store(crate::phys::p2v(st.addr()), Ordering::Release);
        core::mem::forget(st);
        true
    }

    /// AP (after `percpu::init_cpu`): build this CPU's GDT/TSS from the parked
    /// stacks and load them. Without stacks the AP keeps the shared GDT and no
    /// TR, so it must not run Ring 3 (`ap_has_private_tss` stays false).
    pub(super) fn ap_install_tss(index: usize) -> bool {
        let base = PENDING_AP_TRAP_STACKS.swap(0, Ordering::AcqRel);
        if base == 0 || index == 0 || index >= crate::tlb::MAX_CPUS {
            return false;
        }
        let top = |k: u64| base + (k + 1) * IST_PAGES * 4096;
        // Verus (KP-1): three disjoint stacks, slot k in region k.
        let Some(slots) = crate::kpti_plan::ap_stack_slots(base, IST_PAGES * 4096, KPTI_SLOT_BYTES)
        else {
            return false;
        };
        // SAFETY: slot `index` belongs to this AP alone (indices are unique
        // per online CPU) and is written before the GDT/TR load that makes the
        // CPU use it. The descriptors are the BSP template plus a TSS
        // descriptor for this slot; CS/DS selectors are unchanged, so the
        // live segment caches stay valid across `lgdt`.
        unsafe {
            let tss = &raw mut AP_TSS[index];
            (*tss).ist[(DOUBLE_FAULT_IST_INDEX - 1) as usize] = slots.0;
            (*tss).rsp[0] = slots.1;
            (*tss).ist[(NMI_IST_INDEX - 1) as usize] = slots.2;
            record_slots(index, slots);
            publish_db_rsp0(slots);
            AP_NMI_TOP[index].store(top(2), Ordering::Release);
            let gdt = &raw mut AP_GDT[index];
            let (lo, hi) =
                super::tss_descriptor(tss as u64, (core::mem::size_of::<Tss64>() - 1) as u64);
            (*gdt).0[5] = lo;
            (*gdt).0[6] = hi;
            let gdt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Gdt>() - 1) as u16,
                base: gdt as u64,
            };
            asm!(
                "lgdt [{p}]",
                "ltr {t:x}",
                p = in(reg) &gdt_ptr,
                t = in(reg) TSS_SEL,
                options(nostack, preserves_flags),
            );
            let tr: u16;
            asm!("str {:x}", out(reg) tr, options(nomem, nostack, preserves_flags));
            let ok = tr == TSS_SEL && top(0) != top(1) && top(1) != top(2);
            if ok {
                AP_PRIVATE_TSS.fetch_add(1, Ordering::AcqRel);
            }
            ok
        }
    }

    /// Whether `rsp` lies in (or just above) a registered stack guard page.
    fn in_stack_guard(rsp: u64) -> bool {
        let syscall = crate::syscall::x86_64::guard_pages();
        guard_pages()
            .iter()
            .chain(syscall.iter())
            .any(|&g| rsp >= g && rsp < g + 4096 + 64)
            || crate::kstack::in_guard(rsp)
    }
    /// Top (exclusive) of every Ring 3 -> Ring 0 hardware-push stack loaded
    /// in a TSS (RSP0 and the #DF/NMI ISTs) on the BSP and every AP with a
    /// private TSS. KPTI maps the page below each top in the user tables:
    /// the CPU pushes the interrupt frame there before the CR3 switch.
    /// KPTI: publish the (kernel, user) CR3 pair into the slot block above
    /// each of this CPU's TSS stacks (RSP0, #DF and NMI IST).
    pub(crate) fn set_stack_cr3_pair(kcr3: u64, ucr3: u64) {
        let i = crate::percpu::cpu_id();
        let tss: *const Tss64 = if i == 0 {
            &raw const TSS
        } else if i < crate::tlb::MAX_CPUS {
            // SAFETY: in-bounds address of a static; no reference formed.
            unsafe { &raw const AP_TSS[i] }
        } else {
            return;
        };
        // SAFETY: plain reads of this CPU's own TSS (packed: unaligned).
        let (rsp0, ist) = unsafe {
            (
                (&raw const (*tss).rsp).read_unaligned()[0],
                (&raw const (*tss).ist).read_unaligned(),
            )
        };
        for slot in [
            rsp0,
            ist[(DOUBLE_FAULT_IST_INDEX - 1) as usize],
            ist[(NMI_IST_INDEX - 1) as usize],
        ] {
            if slot == 0 {
                continue;
            }
            // SAFETY: `slot` is a TSS stack value set at bring-up to
            // `top - KPTI_SLOT_BYTES`; the 32-byte block above it is reserved
            // in that CPU's own stack and never part of a frame. Only this
            // CPU writes it (with IF clear or before Ring 3), and its stubs
            // read it with 8-byte loads.
            unsafe {
                let p = slot as *mut u64;
                p.write_volatile(kcr3);
                p.add(1).write_volatile(ucr3);
            }
        }
    }

    pub(crate) fn entry_stack_tops(mut f: impl FnMut(u64)) {
        let mut each = |cpu: usize, tss: *const Tss64| {
            // SAFETY: reads of plain fields of a static TSS (packed: unaligned
            // reads). Written only during bring-up before the AP goes online.
            let (rsp0, ist) = unsafe {
                (
                    (&raw const (*tss).rsp).read_unaligned()[0],
                    (&raw const (*tss).ist).read_unaligned(),
                )
            };
            let live = [
                ist[(DOUBLE_FAULT_IST_INDEX - 1) as usize],
                rsp0,
                ist[(NMI_IST_INDEX - 1) as usize],
            ];
            for (k, &raw_top) in live.iter().enumerate() {
                // Report the proved ledger value; the raw TSS read is only a
                // cross-check (a mismatch means the TSS was written outside
                // the proved layout).
                let top = STACK_SLOTS[cpu][k].load(Ordering::Acquire);
                assert!(
                    top == raw_top,
                    "KP-1: TSS stack differs from the proved layout"
                );
                if top != 0 {
                    f(top);
                }
            }
        };
        each(0, &raw const TSS);
        for i in 1..crate::tlb::MAX_CPUS {
            // SAFETY: in-bounds address of a static; no reference formed.
            each(i, unsafe { &raw const AP_TSS[i] });
        }
    }

    // KPTI: hardware reads the IDT/GDT/TSS under the user CR3, so they live
    // in `.kdata`, the only data section the user page tables map.
    #[unsafe(link_section = ".kdata")]
    static mut TSS: Tss64 = Tss64::new();

    /// 7 u64 entries: null, kcode, kdata, udata, ucode, tss_low, tss_high.
    #[repr(align(16))]
    struct Gdt([u64; 7]);

    #[unsafe(link_section = ".kdata")]
    static mut GDT: Gdt = Gdt(crate::privilege::GDT_TEMPLATE);

    #[repr(align(16))]
    struct Idt([IdtEntry; 256]);

    #[unsafe(link_section = ".kdata")]
    static mut IDT: Idt = Idt([IdtEntry::MISSING; 256]);

    #[repr(C)]
    struct InterruptFrame {
        rip: u64,
        cs: u64,
        rflags: u64,
        rsp: u64,
        ss: u64,
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_breakpoint() {
        // Save caller-saved registers, call Rust handler, restore, iretq.
        naked_asm!(
            kpti_enter!(noerr),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "lea rdi, [rsp + 9*8]",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            kpti_iretq!(),
            handler = sym handle_breakpoint,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    extern "sysv64" fn handle_breakpoint(frame: &InterruptFrame) {
        let count = BREAKPOINT_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
        kprintln!(
            "[rust-kernel] caught #BP (count={count}) at rip={:#x}",
            frame.rip
        );
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_lapic_timer() {
        // SAFETY: interrupt gate (IF clear). From Ring 3 (CS RPL 3 at [rsp+8])
        // save every GPR in `PreemptFrame` order on the TSS RSP0 trap stack and
        // let `preempt_user` rewrite the image; a kernel tick only needs the
        // caller-saved registers.
        naked_asm!(
            kpti_enter!(noerr),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "test qword ptr [rsp + 8], 3",
            "jz 2f",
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
            "mov rbp, rsp",
            "and rsp, -16",
            "cld",
            "call {tick}",
            "mov rdi, rbp",
            "call {preempt}",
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
            "pop rax",
            kpti_iretq!(),
            "2:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            kpti_iretq!(),
            handler = sym handle_kernel_tick,
            tick = sym handle_lapic_timer,
            preempt = sym crate::syscall::x86_64::preempt_user,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    extern "sysv64" fn handle_lapic_timer() {
        // Only the BSP tick feeds the global count (`stop_preempt_timer`,
        // tick budgets); AP preempt ticks just ack.
        if crate::percpu::cpu_id() == 0 {
            TIMER_TICKS.fetch_add(1, Ordering::SeqCst);
        } else {
            AP_TICKS.fetch_add(1, Ordering::Relaxed);
        }
        let base = LAPIC_BASE.load(Ordering::Relaxed);
        // Writing 0 to the EOI register (0xB0 / x2APIC MSR 0x80B) acks the IRQ.
        crate::lapic::write(base, 0xB0, 0);
    }

    pub(super) static KERNEL_TICK_HOOK: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    /// Tick that interrupted Ring 0 (e.g. an idle `hlt`): ack, then run the
    /// kernel tick hook (sleep deadlines). Never switches context.
    extern "sysv64" fn handle_kernel_tick() {
        handle_lapic_timer();
        if crate::percpu::cpu_id() != 0 {
            // The kernel tick hook (sleep deadlines) stays BSP-only.
            return;
        }
        let h = KERNEL_TICK_HOOK.load(Ordering::Acquire);
        if h != 0 {
            // SAFETY: stored from a valid `fn()` by `set_kernel_tick_hook`.
            let f: fn() = unsafe { core::mem::transmute(h) };
            f();
        }
    }

    extern "sysv64" fn device_irq_handler() {
        let icr = super::DEVICE_IRQ_ACK.load(Ordering::Acquire);
        if icr != 0 {
            // SAFETY: `icr` was registered by a NIC driver as its own mapped
            // interrupt-cause register (read-to-clear, side effect intended).
            unsafe { core::ptr::read_volatile(crate::phys::ptr::<u32>(icr) as *const u32) };
        }
        super::DEVICE_IRQS.fetch_add(1, Ordering::Relaxed);
        super::DEVICE_IRQ_PENDING.store(true, Ordering::Release);
        crate::lapic::eoi();
    }

    /// Device MSI/MSI-X vector: save caller-saved registers, EOI, return.
    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_device_irq() {
        naked_asm!(
            kpti_enter!(noerr),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            kpti_iretq!(),
            handler = sym device_irq_handler,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_tlb_shootdown() {
        naked_asm!(
            kpti_enter!(noerr),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            kpti_iretq!(),
            handler = sym crate::tlb::handle_ipi,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_resched() {
        // SAFETY: interrupt gate (IF clear). From Ring 3 save every GPR in
        // `PreemptFrame` order on the TSS RSP0 trap stack (same layout as the
        // Ring 3 timer path), ack, then let `preempt_user` switch or retire
        // the task so a cross-CPU kill or wakeup lands without waiting a tick.
        naked_asm!(
            kpti_enter!(noerr),
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "test qword ptr [rsp + 8], 3",
            "jz 2f",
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
            "mov rbp, rsp",
            "and rsp, -16",
            "cld",
            "call {handler}",
            "mov rdi, rbp",
            "call {preempt}",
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
            "pop rax",
            kpti_iretq!(),
            "2:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            kpti_iretq!(),
            handler = sym crate::percpu::handle_resched_ipi,
            preempt = sym crate::syscall::x86_64::preempt_user,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    /// Load the BSP's GDT and IDT on an AP (no TSS: APs never leave ring 0
    /// and the IPI gates use no IST).
    pub fn ap_load_tables() {
        // SAFETY: GDT and IDT are fully initialized by `init` on the BSP before
        // any AP starts and are never modified afterwards; this only loads them
        // and reloads CS/data selectors that exist in that GDT.
        unsafe {
            let gdt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Gdt>() - 1) as u16,
                base: &raw const GDT as u64,
            };
            let idt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Idt>() - 1) as u16,
                base: &raw const IDT as u64,
            };
            asm!(
                "lgdt [{gp}]",
                "push {cs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ds, {ds:x}",
                "mov es, {ds:x}",
                "mov ss, {ds:x}",
                "lidt [{ip}]",
                gp = in(reg) &gdt_ptr,
                ip = in(reg) &idt_ptr,
                cs = const KERNEL_CS as u64,
                ds = in(reg) KERNEL_DS,
                out("rax") _,
            );
        }
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "C" fn isr_spurious() {
        naked_asm!("iretq");
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_double_fault() {
        naked_asm!(
            kpti_paranoid_enter!(err),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            // Paranoid GS (as `isr_nmi`): #DF can hit inside a swapgs
            // window; make the kernel slot live. The handler never returns.
            "push rax",
            "push rcx",
            "push rdx",
            "mov ecx, 0xC0000101",
            "rdmsr",
            "shl rdx, 32",
            "or rax, rdx",
            "lea rcx, [rip + {slots}]",
            "sub rax, rcx",
            "cmp rax, {bytes}",
            "jb 1f",
            "swapgs",
            "1:",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "pop rdi", // error code (always 0)
            "mov rsi, rsp",
            // Noreturn handler: realign for SysV (RSP is 8 mod 16 after `pop rdi`).
            "and rsp, -16",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            handler = sym handle_double_fault,
            smap = sym crate::uaccess::SMAP_ACTIVE,
            slots = sym crate::syscall::x86_64::ENTRY_CPU,
            bytes = const crate::syscall::x86_64::ENTRY_CPU_BYTES,
        );
    }

    extern "sysv64" fn handle_double_fault(err: u64, frame: &InterruptFrame) -> ! {
        if in_stack_guard(frame.rsp) {
            kprintln!(
                "[rust-kernel] FATAL kernel stack overflow into guard page: #DF rip={:#x} rsp={:#x}",
                frame.rip,
                frame.rsp
            );
            #[cfg(feature = "stack-guard-test")]
            exit_qemu(0x10);
        }
        kprintln!(
            "[rust-kernel] FATAL #DF err={err:#x} rip={:#x} rsp={:#x}",
            frame.rip,
            frame.rsp
        );
        exit_qemu(0x11)
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_general_protection() {
        naked_asm!(
            kpti_enter!(err),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "test qword ptr [rsp + 16], 3",
            "jz 80f",
            user_trap_asm!(err),
            "80:",
            "pop rdi", // error code
            "mov rsi, rsp",
            // Noreturn handler: realign for SysV (RSP is 8 mod 16 after `pop rdi`).
            "and rsp, -16",
            "cld", // interrupt gates keep Ring 3/kernel DF; the SysV ABI needs DF=0
            "call {handler}",
            handler = sym handle_general_protection,
            user_trap = sym crate::syscall::x86_64::user_trap,
            fx_reset = sym PAGE_FAULT_FX_RESET,
            vec = const 13,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    extern "sysv64" fn handle_general_protection(err: u64, frame: &InterruptFrame) -> ! {
        let code = USER_FAULT_EXIT_CODE.load(core::sync::atomic::Ordering::Acquire);
        if frame.cs & 3 == 3 && code != 0 {
            kprintln!(
                "[rust-kernel] user #GP err={err:#x} rip={:#x}: SIGSEGV",
                frame.rip
            );
            crate::syscall::x86_64::kill_current_from_trap(11);
            crate::syscall::x86_64::terminate_user_from_trap(code);
        }
        kprintln!(
            "[rust-kernel] FATAL #GP err={err:#x} rip={:#x} rsp={:#x}",
            frame.rip,
            frame.rsp
        );
        exit_qemu(0x11)
    }

    /// Ring 3 fault classification for `syscall::user_trap` (see the
    /// crate-level `user_trap_fault`).
    pub(super) fn user_trap_fault(
        vector: u8,
        err: u64,
        rip: u64,
        fx: &[u8; 512],
    ) -> Option<crate::syscall::UserFault> {
        let (mut status, mut masks, mut cr2) = (0u32, 0u32, 0u64);
        match vector {
            14 => {
                // SAFETY: Reading CR2 in ring 0 during a page fault is always valid.
                unsafe {
                    asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags))
                };
                // KPTI: the shadow's PML4 slot may only be stale.
                if crate::paging::kpti_sync_fault(cr2) {
                    return None;
                }
                let h_ptr = PAGE_FAULT_HANDLER.load(core::sync::atomic::Ordering::Acquire);
                if h_ptr != 0 {
                    // SAFETY: `h_ptr` was stored from a valid `fn(u64, u64) -> bool` pointer.
                    let handler: fn(u64, u64) -> bool = unsafe { core::mem::transmute(h_ptr) };
                    if handler(cr2, err) {
                        return None;
                    }
                }
            }
            // FP status comes from the stub's FXSAVE image of the Ring 3
            // state (FCW @0, FSW @2, MXCSR @24); live registers are reset.
            19 => {
                let mxcsr = u32::from_le_bytes([fx[24], fx[25], fx[26], fx[27]]);
                status = mxcsr & 0x3f;
                masks = (mxcsr >> 7) & 0x3f;
            }
            16 => {
                status = u32::from(u16::from_le_bytes([fx[2], fx[3]]));
                masks = u32::from(u16::from_le_bytes([fx[0], fx[1]]));
            }
            _ => {}
        }
        Some(super::user_fault_info(vector, err, cr2, rip, status, masks))
    }

    /// One entry per `EXTRA_EXCEPTION_VECTORS` vector: normalize the frame to
    /// `[error code][InterruptFrame]` (a dummy 0 when the CPU pushes none) and
    /// call the noreturn `handle_cpu_exception(vector, err, frame)`.
    macro_rules! exception_entry {
        ($name:ident, $vec:expr, $has_err:expr) => {
            #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
            unsafe extern "sysv64" fn $name() {
                naked_asm!(
                    ".if {has_err} == 0",
                    kpti_enter!(noerr),
                    ".else",
                    kpti_enter!(err),
                    ".endif",
                    // SMAP: clear a user/usercopy RFLAGS.AC (as isr_general_protection).
                    "cmp byte ptr [rip + {smap}], 0",
                    "je 90f",
                    "clac",
                    "90:",
                    ".if {has_err} == 0",
                    "test qword ptr [rsp + 8], 3",
                    "jz 80f",
                    user_trap_asm!(noerr),
                    "80:",
                    "push 0",
                    ".else",
                    "test qword ptr [rsp + 16], 3",
                    "jz 80f",
                    user_trap_asm!(err),
                    "80:",
                    ".endif",
                    // Kernel mode: noreturn FATAL report.
                    "pop rsi", // error code
                    "mov rdx, rsp", // &InterruptFrame
                    "mov edi, {vec}",
                    // Noreturn handler: realign for SysV.
                    "and rsp, -16",
                    "cld",
                    "call {handler}",
                    "ud2",
                    handler = sym handle_cpu_exception,
                    user_trap = sym crate::syscall::x86_64::user_trap,
                    fx_reset = sym PAGE_FAULT_FX_RESET,
                    smap = sym crate::uaccess::SMAP_ACTIVE,
                    vec = const $vec,
                    has_err = const $has_err as u32,
                );
            }
        };
    }
    exception_entry!(isr_exc_de, 0, false);
    exception_entry!(isr_exc_db, 1, false);
    exception_entry!(isr_exc_of, 4, false);
    exception_entry!(isr_exc_br, 5, false);
    exception_entry!(isr_exc_ud, 6, false);
    exception_entry!(isr_exc_nm, 7, false);
    exception_entry!(isr_exc_ts, 10, true);
    exception_entry!(isr_exc_np, 11, true);
    exception_entry!(isr_exc_ss, 12, true);
    exception_entry!(isr_exc_mf, 16, false);
    exception_entry!(isr_exc_ac, 17, true);
    exception_entry!(isr_exc_mc, 18, false);
    exception_entry!(isr_exc_xm, 19, false);

    fn extra_exception_entries() -> [(u8, usize); 13] {
        [
            (0, isr_exc_de as *const () as usize),
            (1, isr_exc_db as *const () as usize),
            (4, isr_exc_of as *const () as usize),
            (5, isr_exc_br as *const () as usize),
            (6, isr_exc_ud as *const () as usize),
            (7, isr_exc_nm as *const () as usize),
            (10, isr_exc_ts as *const () as usize),
            (11, isr_exc_np as *const () as usize),
            (12, isr_exc_ss as *const () as usize),
            (16, isr_exc_mf as *const () as usize),
            (17, isr_exc_ac as *const () as usize),
            (18, isr_exc_mc as *const () as usize),
            (19, isr_exc_xm as *const () as usize),
        ]
    }

    /// Kernel-mode exception (Ring 3 takes `user_trap_asm!`): FATAL report.
    extern "sysv64" fn handle_cpu_exception(vector: u32, err: u64, frame: &InterruptFrame) -> ! {
        super::fatal_exception(vector as u8, err, frame.rip, frame.rsp)
    }

    static PAGE_FAULT_HANDLER: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    static PAGE_FAULT_FX_RESET: crate::syscall::FxState = crate::syscall::FxState::new();

    pub fn set_page_fault_handler(handler: fn(u64, u64) -> bool) {
        PAGE_FAULT_HANDLER.store(handler as usize, core::sync::atomic::Ordering::Release);
    }

    #[unsafe(naked)]
    #[unsafe(link_section = ".kentry")]
    unsafe extern "sysv64" fn isr_page_fault() {
        // SAFETY: The interrupt gate supplies a writable kernel stack. Save all
        // caller-clobbered GPRs plus RBX before using RBX as the original stack
        // anchor. SysV preserves RBX across Rust dispatch. Align dynamically so
        // both user and kernel faults get aligned FXSAVE storage and call sites.
        // Each nested fault owns its own stack image, never a shared FP buffer.
        // This preserves legacy x87/SSE only, NOT AVX upper/extended state.
        naked_asm!(
            kpti_enter!(err),
            // SMAP: an interrupt gate keeps the interrupted RFLAGS.AC, which a
            // usercopy or Ring 3 may have set. Clear it before any handler code;
            // IRETQ restores the saved flags.
            "cmp byte ptr [rip + {smap}], 0",
            "je 90f",
            "clac",
            "90:",
            "test qword ptr [rsp + 16], 3",
            "jz 80f",
            user_trap_asm!(err),
            "80:",
            "push rax",
            "push rcx",
            "push rdx",
            "push rsi",
            "push rdi",
            "push r8",
            "push r9",
            "push r10",
            "push r11",
            "push rbx",
            "mov rbx, rsp",
            "mov rdi, [rbx + {gpr_bytes}]", // hardware error code
            "lea rsi, [rbx + {gpr_bytes} + 8]", // &InterruptFrame
            "and rsp, -16",
            "sub rsp, {fx_bytes}",
            "fxsave64 [rsp]",
            // Do not run Rust with interrupted userspace FP exception masks.
            "fxrstor64 [rip + {fx_reset}]",
            "cld",
            "call {handler}",
            "fxrstor64 [rsp]",
            "mov rsp, rbx",
            "pop rbx",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rdi",
            "pop rsi",
            "pop rdx",
            "pop rcx",
            "pop rax",
            "add rsp, 8",          // discard hardware error code
            kpti_iretq!(),
            handler = sym handle_page_fault,
            user_trap = sym crate::syscall::x86_64::user_trap,
            vec = const 14,
            gpr_bytes = const super::PAGE_FAULT_GPR_BYTES,
            fx_bytes = const super::PAGE_FAULT_FX_BYTES,
            fx_reset = sym PAGE_FAULT_FX_RESET,
            smap = sym crate::uaccess::SMAP_ACTIVE,
        );
    }

    extern "sysv64" fn handle_page_fault(err: u64, frame: &mut InterruptFrame) {
        let cr2: u64;
        // SAFETY: Reading CR2 in ring 0 during a page fault is always valid.
        unsafe {
            asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
        }
        // KPTI: a Ring 3 fault may only mean the shadow's PML4 slot is stale.
        if frame.cs & 3 == 3 && crate::paging::kpti_sync_fault(cr2) {
            return;
        }
        if let Some(target) = crate::uaccess::fault_recovery_target(frame.rip, frame.cs, err, cr2) {
            // Fork CoW: a kernel usercopy write (P|W, ring 0) into a CoW user
            // page is broken here, lock-free, and the copy instruction
            // retried, as Linux does. Needs CR0.WP=1 (asserted at boot).
            if err & 3 == 3 && frame.cs & 3 == 0 {
                match crate::paging::cow_fault(cr2) {
                    crate::paging::CowFault::Resolved => return,
                    crate::paging::CowFault::OverLimit => crate::uaccess::note_memcg_oom(),
                    _ => {}
                }
            }
            frame.rip = target;
            return;
        }
        let h_ptr = PAGE_FAULT_HANDLER.load(core::sync::atomic::Ordering::Acquire);
        if h_ptr != 0 {
            // SAFETY: `h_ptr` was stored from a valid `fn(u64, u64) -> bool` pointer.
            let handler: fn(u64, u64) -> bool = unsafe { core::mem::transmute(h_ptr) };
            if handler(cr2, err) {
                return;
            }
        }
        let code = USER_FAULT_EXIT_CODE.load(core::sync::atomic::Ordering::Acquire);
        if frame.cs & 3 == 3 && code != 0 {
            kprintln!(
                "[rust-kernel] user #PF addr={cr2:#x} err={err:#x} rip={:#x}: SIGSEGV",
                frame.rip
            );
            crate::syscall::x86_64::kill_current_from_trap(11);
            crate::syscall::x86_64::terminate_user_from_trap(code);
        }
        kprintln!(
            "[rust-kernel] FATAL #PF addr={cr2:#x} err={err:#x} rip={:#x}",
            frame.rip
        );
        exit_qemu(0x11)
    }

    pub(super) static USER_FAULT_EXIT_CODE: core::sync::atomic::AtomicI32 =
        core::sync::atomic::AtomicI32::new(0);

    pub fn init() {
        // SAFETY: Single-threaded early boot; initializing static GDT, TSS, and IDT once.
        unsafe {
            // Verus (KP-1): each slot is its own stack's `end - 32`, with the
            // interrupt frame inside that stack's last page.
            let slot = |s: u64| {
                crate::kpti_plan::tss_slot(
                    s,
                    core::mem::size_of::<IstStack>() as u64,
                    KPTI_SLOT_BYTES,
                )
                .expect("KP-1: BSP trap stack layout")
            };
            let slots = (
                slot(&raw const DOUBLE_FAULT_STACK.0 as u64),
                slot(&raw const RING0_TRAP_STACK.0 as u64),
                slot(&raw const NMI_STACK.0 as u64),
            );
            TSS.ist[(DOUBLE_FAULT_IST_INDEX - 1) as usize] = slots.0;
            TSS.rsp[0] = slots.1;
            TSS.ist[(NMI_IST_INDEX - 1) as usize] = slots.2;
            record_slots(0, slots);
            publish_db_rsp0(slots);

            let tss_addr = &raw const TSS as u64;
            let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
            let (tss_low, tss_high) = super::tss_descriptor(tss_addr, tss_limit);
            GDT.0[5] = tss_low;
            GDT.0[6] = tss_high;

            let gdt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Gdt>() - 1) as u16,
                base: &raw const GDT as u64,
            };
            asm!(
                "lgdt [{ptr}]",
                // Reload CS via far return
                "push {cs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ds, {ds:x}",
                "mov es, {ds:x}",
                "mov ss, {ds:x}",
                "xor eax, eax",
                "mov fs, ax",
                "mov gs, ax",
                "ltr {tss:x}",
                ptr = in(reg) &gdt_ptr,
                cs = const KERNEL_CS as u64,
                ds = in(reg) KERNEL_DS,
                tss = in(reg) TSS_SEL,
                out("rax") _,
            );

            for (vector, entry) in extra_exception_entries() {
                IDT.0[vector as usize] = IdtEntry::interrupt_gate(entry, 0);
            }
            // #DB on IST1 (CVE-2018-8897 class); `isr_exc_db` stays the
            // Ring 3 continuation that `isr_db` jumps to.
            IDT.0[1] =
                IdtEntry::interrupt_gate(isr_db as *const () as usize, DOUBLE_FAULT_IST_INDEX);
            IDT.0[2] = IdtEntry::interrupt_gate(isr_nmi as *const () as usize, NMI_IST_INDEX);
            IDT.0[3] = IdtEntry::interrupt_gate(isr_breakpoint as *const () as usize, 0);
            IDT.0[8] = IdtEntry::interrupt_gate(
                isr_double_fault as *const () as usize,
                DOUBLE_FAULT_IST_INDEX,
            );
            IDT.0[13] = IdtEntry::interrupt_gate(isr_general_protection as *const () as usize, 0);
            IDT.0[14] = IdtEntry::interrupt_gate(isr_page_fault as *const () as usize, 0);
            IDT.0[LAPIC_TIMER_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_lapic_timer as *const () as usize, 0);
            IDT.0[LAPIC_SPURIOUS_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_spurious as *const () as usize, 0);
            // Remapped 8259 spurious IRQ7/IRQ15 (see `disable_legacy_pic`): no EOI.
            IDT.0[0x37] = IdtEntry::interrupt_gate(isr_spurious as *const () as usize, 0);
            IDT.0[0x3F] = IdtEntry::interrupt_gate(isr_spurious as *const () as usize, 0);
            IDT.0[crate::lapic::DEVICE_IRQ_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_device_irq as *const () as usize, 0);
            IDT.0[crate::tlb::TLB_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_tlb_shootdown as *const () as usize, 0);
            IDT.0[crate::percpu::RESCHED_VECTOR as usize] =
                IdtEntry::interrupt_gate(isr_resched as *const () as usize, 0);

            let idt_ptr = DescriptorTablePointer {
                limit: (core::mem::size_of::<Idt>() - 1) as u16,
                base: &raw const IDT as u64,
            };
            asm!("lidt [{}]", in(reg) &idt_ptr, options(readonly, nostack, preserves_flags));
        }
    }

    pub fn trigger_breakpoint_selftest() -> u64 {
        // SAFETY: IDT vector 3 (#BP) is installed and returns cleanly via iretq.
        unsafe {
            asm!("int3", options(nomem, nostack));
        }
        BREAKPOINT_COUNT.load(Ordering::SeqCst)
    }

    /// `int 2` through the NMI gate (IST2) on the calling CPU; returns
    /// whether the handler ran on the NMI IST and returned.
    pub fn nmi_gate_selftest() -> bool {
        let before = NMI_COUNT.load(Ordering::Acquire);
        // SAFETY: vector 2 is an interrupt gate to `isr_nmi`, which only
        // increments a counter and `iretq`s.
        unsafe { asm!("int 2", options(nomem, nostack)) };
        NMI_COUNT.load(Ordering::Acquire) == before + 1
    }

    /// Arm the periodic LAPIC timer (divide 16, `initial_count` bus ticks,
    /// vector 0x20). Ticks that interrupt Ring 3 run the preemption hook.
    /// APIC id + 1 of the CPU whose LAPIC timer is armed (0 = none). The
    /// LAPIC is per-CPU, so only that CPU may HLT waiting for a tick.
    pub(super) static TIMER_ARMED: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);
    /// Per-AP preempt tick armed (index = CPU; the BSP uses `TIMER_ARMED`).
    pub(super) static AP_TIMER_ARMED: [core::sync::atomic::AtomicBool; crate::percpu::MAX_CPUS] =
        [const { core::sync::atomic::AtomicBool::new(false) }; crate::percpu::MAX_CPUS];

    /// Start (`on`) or stop the calling AP's LAPIC periodic preempt tick.
    /// Programs the LAPIC only on a transition (`super::ap_tick_plan`), so a
    /// parked AP takes no ticks and a running one pays no MMIO per dispatch.
    pub fn set_ap_preempt_tick(initial_count: u32, on: bool) {
        let cpu = crate::percpu::cpu_id();
        if cpu == 0 {
            return;
        }
        let Some(want) = super::ap_tick_plan(AP_TIMER_ARMED[cpu].load(Ordering::Acquire), on)
        else {
            return;
        };
        let base = LAPIC_BASE.load(Ordering::Relaxed);
        // Local APIC registers are per CPU: these writes program only this
        // AP's divider (/16) and periodic LVT timer on the existing vector,
        // or mask it and zero its count (timer stopped).
        if want {
            crate::lapic::write(base, 0x3E0, 0x3);
            crate::lapic::write(base, 0x320, (1 << 17) | (LAPIC_TIMER_VECTOR as u32));
            crate::lapic::write(base, 0x380, initial_count);
        } else {
            crate::lapic::write(base, 0x320, 1 << 16);
            crate::lapic::write(base, 0x380, 0);
        }
        AP_TIMER_ARMED[cpu].store(want, Ordering::Release);
    }

    pub(super) fn apic_id(base: u64) -> u32 {
        let raw = crate::lapic::read(base, 0x20);
        if crate::lapic::is_x2apic() {
            raw
        } else {
            raw >> 24
        }
    }

    /// Take the legacy 8259 PICs out of the interrupt path. An IMR mask alone is
    /// not enough: the PIC still raises spurious IRQ7/IRQ15, which with the reset
    /// vector base 8 arrives as vector 15 (an exception slot with no gate) and
    /// faulted as #GP(0x7b) on c8a.metal right after the LAPIC was enabled. So
    /// remap both PICs to 0x30..0x3F (outside the exception range), mask them,
    /// and mask LAPIC LVT LINT0 (where firmware routes the PIC as ExtINT).
    fn disable_legacy_pic(lapic_addr: u64) {
        // SAFETY: standard 8259A ICW1-4 init on ports 0x20/0x21/0xA0/0xA1, then
        // OCW1 mask-all; ring 0 port I/O with no memory effects. Idempotent.
        unsafe {
            for (port, val) in [
                (0x20u16, 0x11u8), // ICW1: init, ICW4 needed
                (0xA0, 0x11),
                (0x21, 0x30), // ICW2: master base 0x30
                (0xA1, 0x38), // ICW2: slave base 0x38
                (0x21, 0x04), // ICW3: slave on IRQ2
                (0xA1, 0x02),
                (0x21, 0x01), // ICW4: 8086 mode
                (0xA1, 0x01),
                (0x21, 0xFF), // OCW1: mask all
                (0xA1, 0xFF),
            ] {
                asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
            }
        }
        let lint0 = crate::lapic::read(lapic_addr, 0x350);
        crate::lapic::write(lapic_addr, 0x350, lint0 | (1 << 16));
    }

    /// BSP periodic preempt tick count, restored after a tickless idle halt.
    pub(super) static BSP_PERIOD: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);
    /// LAPIC timer counts (divide 16) per millisecond; 0 until calibrated.
    pub(super) static LAPIC_PER_MS: core::sync::atomic::AtomicU32 =
        core::sync::atomic::AtomicU32::new(0);
    /// BSP idle halts by armed timer kind: [kept periodic, masked, one-shot].
    pub(super) static IDLE_ARMS: [core::sync::atomic::AtomicU64; 3] =
        [const { core::sync::atomic::AtomicU64::new(0) }; 3];

    /// Count LAPIC timer decrements (divide 16, masked one-shot) over 1 ms
    /// of TSC time. Runs once, on the first `start_preempt_timer`.
    fn calibrate_lapic(lapic_addr: u64) {
        use crate::lapic;
        if LAPIC_PER_MS.load(Ordering::Relaxed) != 0 {
            return;
        }
        let hz = crate::rng::tsc_hz().0;
        if hz < 1_000_000 {
            return; // stays uncalibrated: idle keeps the periodic tick
        }
        lapic::write(lapic_addr, 0x320, (1 << 16) | (LAPIC_TIMER_VECTOR as u32));
        lapic::write(lapic_addr, 0x380, u32::MAX);
        let t0 = crate::rng::rdtsc();
        while crate::rng::rdtsc().wrapping_sub(t0) < hz / 1000 {
            core::hint::spin_loop();
        }
        let n = u32::MAX - lapic::read(lapic_addr, 0x390);
        lapic::write(lapic_addr, 0x380, 0);
        LAPIC_PER_MS.store(n, Ordering::Relaxed);
    }

    /// BSP idle halt with the timer `idle_timer_plan` chooses for `left_ns`,
    /// then the periodic preempt tick restored. `false`: the BSP tick is not
    /// armed on this CPU (caller falls back to `idle_until_interrupt`).
    pub(super) fn idle_until_deadline(left_ns: Option<u64>) -> bool {
        use crate::idle_timer::{IdleTimer, LVT_TIMER, TIMER_INIT, idle_halt};
        let base = LAPIC_BASE.load(Ordering::Relaxed);
        let armed = TIMER_ARMED.load(Ordering::Acquire);
        if armed == 0 || apic_id(base) + 1 != armed {
            return false;
        }
        // Every LAPIC value below comes from Verus-proved `idle_halt`
        // (symbolic calibration); `scripts/verify-idle-arm.py` checks no
        // other timer write or plan reaches this halt.
        let halt = idle_halt(
            left_ns,
            LAPIC_PER_MS.load(Ordering::Relaxed),
            LAPIC_TIMER_VECTOR as u32,
            BSP_PERIOD.load(Ordering::Relaxed),
        );
        let kind = match halt.plan {
            IdleTimer::Keep => 0,
            IdleTimer::Off => 1,
            IdleTimer::OneShot(_) => 2,
        };
        if let Some(a) = halt.arm {
            crate::lapic::write(base, LVT_TIMER, a.lvt);
            crate::lapic::write(base, TIMER_INIT, a.count);
        }
        IDLE_ARMS[kind].fetch_add(1, Ordering::Relaxed);
        // SAFETY: as `idle_until_interrupt`: the Ring 0 timer/IPI/device
        // paths ack and return, `sti; hlt` is atomic w.r.t. the interrupt
        // window and `cli` restores the caller's IF=0.
        unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) };
        if let Some(a) = halt.arm {
            // Back to the periodic preempt tick before any task runs.
            crate::lapic::write(base, LVT_TIMER, a.restore_lvt);
            crate::lapic::write(base, TIMER_INIT, a.restore_count);
        }
        true
    }

    pub fn start_preempt_timer(lapic_addr: u64, initial_count: u32) {
        LAPIC_BASE.store(lapic_addr, Ordering::Relaxed);
        crate::lapic::detect();
        use crate::lapic;
        disable_legacy_pic(lapic_addr);
        lapic::write(lapic_addr, 0xF0, 0x100 | (LAPIC_SPURIOUS_VECTOR as u32));
        lapic::write(lapic_addr, 0x3E0, 0x3);
        calibrate_lapic(lapic_addr);
        BSP_PERIOD.store(initial_count, Ordering::Relaxed);
        TIMER_ARMED.store(apic_id(lapic_addr) + 1, Ordering::Release);
        lapic::write(lapic_addr, 0x320, (1 << 17) | (LAPIC_TIMER_VECTOR as u32));
        lapic::write(lapic_addr, 0x380, initial_count);
    }

    /// Mask the LAPIC timer and return the total tick count.
    pub fn stop_preempt_timer() -> u64 {
        TIMER_ARMED.store(0, Ordering::Release);
        let base = LAPIC_BASE.load(Ordering::Relaxed);
        crate::lapic::write(base, 0x320, 1 << 16);
        crate::lapic::write(base, 0x380, 0);
        TIMER_TICKS.load(Ordering::SeqCst)
    }

    pub fn lapic_timer_selftest(lapic_addr: u64, target_ticks: u64) -> u64 {
        LAPIC_BASE.store(lapic_addr, Ordering::Relaxed);
        crate::lapic::detect();
        TIMER_TICKS.store(0, Ordering::SeqCst);

        // SAFETY: Under UEFI identity mapping, `lapic_addr` is the Local APIC MMIO page.
        // We mask legacy 8259 PIC IRQs, enable the LAPIC SVR, configure the periodic timer,
        // wait for `target_ticks` interrupts, then mask the timer and disable interrupts.
        unsafe {
            // Legacy 8259 PICs off (remapped, masked, LINT0 masked).
            disable_legacy_pic(lapic_addr);

            use crate::lapic;
            // Enable LAPIC + set spurious vector 0xFF.
            lapic::write(lapic_addr, 0xF0, 0x100 | (LAPIC_SPURIOUS_VECTOR as u32));
            // Divide by 16.
            lapic::write(lapic_addr, 0x3E0, 0x3);
            // Periodic mode (bit 17) on vector 0x20.
            lapic::write(lapic_addr, 0x320, (1 << 17) | (LAPIC_TIMER_VECTOR as u32));
            // Initial count (fast enough for ~ms ticks in QEMU).
            lapic::write(lapic_addr, 0x380, 0x1_0000);

            asm!("sti", options(nomem, nostack, preserves_flags));
            while TIMER_TICKS.load(Ordering::SeqCst) < target_ticks {
                asm!("hlt", options(nomem, nostack, preserves_flags));
            }
            asm!("cli", options(nomem, nostack, preserves_flags));

            // Mask timer (bit 16) and zero initial count.
            lapic::write(lapic_addr, 0x320, 1 << 16);
            lapic::write(lapic_addr, 0x380, 0);
        }

        TIMER_TICKS.load(Ordering::SeqCst)
    }
}

/// Register a safe kernel page-fault handler (`fn(cr2, err_code) -> handled`).
pub fn set_page_fault_handler(handler: fn(u64, u64) -> bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::set_page_fault_handler(handler);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = handler;
}

/// Set the `enter_user_mode` status returned when a Ring 3 `#PF`/`#GP` is not
/// resolved by the page-fault handler (the kernel's "killed by SIGSEGV").
/// Zero (the default) keeps the fatal halt.
pub fn set_user_fault_exit_code(code: i32) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::USER_FAULT_EXIT_CODE.store(code, core::sync::atomic::Ordering::Release);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = code;
}

/// Load the shared GDT/IDT on an application processor.
pub fn ap_load_tables() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::ap_load_tables();
}

/// BSP: allocate the next AP's guarded #DF/RSP0/NMI stacks.
pub fn ap_prepare_trap_stacks() -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::ap_prepare_trap_stacks();
    #[allow(unreachable_code)]
    false
}

/// AP: load a private GDT/TSS built from the parked stacks.
pub(crate) fn ap_install_tss(index: usize) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::ap_install_tss(index);
    #[allow(unreachable_code)]
    {
        let _ = index;
        false
    }
}

/// Real NMI IPIs to every AP; number taken on that AP's own IST2 stack.
pub fn nmi_ap_selftest() -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::nmi_ap_selftest();
    #[allow(unreachable_code)]
    0
}

/// `(NMIs taken, NMIs that interrupted Ring 3)`.
pub fn nmi_counts() -> (u64, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return (
        x86_64::NMI_COUNT.load(core::sync::atomic::Ordering::Acquire),
        x86_64::NMI_USER.load(core::sync::atomic::Ordering::Acquire),
    );
    #[allow(unreachable_code)]
    (0, 0)
}

/// Paranoid NMI GS evidence: `(Ring 0 NMIs with a user GS live,
/// Ring 0 NMIs at syscall_entry's first instruction, GS self-pointer
/// mismatches after the decision, NMIs with no kernel GS)`.
pub fn nmi_gs_counts() -> (u64, u64, u64, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::sync::atomic::Ordering::Acquire;
        return (
            x86_64::NMI_GS_WINDOW.load(Acquire),
            x86_64::NMI_AT_ENTRY.load(Acquire),
            x86_64::NMI_GS_BAD.load(Acquire),
            x86_64::NMI_GS_NONE.load(Acquire),
        );
    }
    #[allow(unreachable_code)]
    (0, 0, 0, 0)
}

/// `(Ring 0 #DBs taken, of those dropped at an entry stub's first
/// instruction)`: the CVE-2018-8897 class evidence.
pub fn db_entry_counts() -> (u64, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::sync::atomic::Ordering::Acquire;
        return (
            x86_64::DB_RING0_DROPPED.load(Acquire) + x86_64::DB_LOST_USER.load(Acquire),
            x86_64::DB_RING0_DROPPED.load(Acquire),
        );
    }
    #[allow(unreachable_code)]
    (0, 0)
}

/// `isr_db` Ring 0 drop selftest: `(ok, RSP in the stub)` (see
/// `x86_64::db_ring0_selftest`).
pub fn db_ring0_selftest() -> (bool, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::db_ring0_selftest();
    #[allow(unreachable_code)]
    (false, 0)
}

/// `(APs with a private TSS/IST, NMI gate selftest ok on the caller)`.
pub fn trap_tables_report() -> (u64, bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return (
        x86_64::AP_PRIVATE_TSS.load(core::sync::atomic::Ordering::Acquire),
        x86_64::nmi_gate_selftest(),
    );
    #[allow(unreachable_code)]
    (0, false)
}

/// Initialize CPU descriptor tables (GDT, TSS with IST1, IDT).
pub fn init() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::init();
}

/// Trigger a controlled `#BP` (`int3`) exception and return the total count handled.
pub fn trigger_breakpoint_selftest() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::trigger_breakpoint_selftest()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// LAPIC preempt ticks taken on APs since boot (0 on hosted builds).
pub fn ap_ticks() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::AP_TICKS.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// LAPIC reprogramming for an AP preempt tick currently `armed` that should
/// be `want`: `Some(state)` to program, `None` for no work. Cost contract
/// K-d (`cost_idle_ap_takes_no_ticks`): a parked AP's tick is stopped and
/// staying parked or staying busy costs zero LAPIC writes.
#[inline]
pub const fn ap_tick_plan(armed: bool, want: bool) -> Option<bool> {
    if armed == want { None } else { Some(want) }
}

/// Run (`on`, before an AP enters Ring 3: a CPU hog must stay preemptible)
/// or stop (the AP parks with nothing runnable: no periodic idle work) the
/// calling AP's preempt tick. No-op on the BSP and on hosted builds.
pub fn set_ap_preempt_tick(initial_count: u32, on: bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::set_ap_preempt_tick(initial_count, on);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = (initial_count, on);
}

#[cfg(kani)]
mod tick_cost_proofs {
    /// @proves_module:trap
    /// K-d (AP half): drive production `ap_tick_plan` through any sequence
    /// of dispatch decisions (run a task / park). Ghost counts: LAPIC
    /// programmings and ticks taken while parked. After every step the
    /// timer state equals the decision, a parked AP takes zero ticks, and
    /// LAPIC writes == number of run/park transitions (none while steady).
    #[kani::proof]
    #[kani::unwind(7)]
    fn cost_idle_ap_takes_no_ticks() {
        let mut armed = false;
        let mut prev = false;
        let (mut writes, mut transitions, mut idle_ticks) = (0u32, 0u32, 0u32);
        for _ in 0..6 {
            let want: bool = kani::any();
            if let Some(s) = super::ap_tick_plan(armed, want) {
                armed = s;
                writes += 1;
            }
            if want != prev {
                transitions += 1;
            }
            prev = want;
            assert_eq!(armed, want);
            if !want && armed {
                idle_ticks += 1;
            }
            assert_eq!(writes, transitions);
        }
        assert_eq!(idle_ticks, 0);
    }
}

/// Arm the periodic LAPIC timer for Ring 3 preemption (see
/// `syscall::set_preempt_hook`). QEMU: bus 1 GHz / 16, so 250_000 ~= 4 ms.
pub fn start_preempt_timer(lapic_addr: u64, initial_count: u32) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::start_preempt_timer(lapic_addr, initial_count);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = (lapic_addr, initial_count);
}

/// Hook run on timer ticks that interrupt Ring 0 (idle `hlt`, kernel code
/// with IF set). Runs with interrupts off; must not block or switch tasks.
pub fn set_kernel_tick_hook(hook: Option<fn()>) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::KERNEL_TICK_HOOK.store(
        hook.map_or(0, |h| h as usize),
        core::sync::atomic::Ordering::Release,
    );
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = hook;
}

/// Idle the CPU until the next interrupt (`sti; hlt; cli`) when the periodic
/// preemption timer is armed, so the wait is bounded by one tick. Returns
/// `false` without halting when no timer is armed (the caller must spin).
/// Called from syscall context; the Ring 0 tick path only acks and runs the
/// kernel tick hook, never switching tasks.
pub fn idle_until_interrupt() -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::sync::atomic::Ordering;
        let armed = x86_64::TIMER_ARMED.load(Ordering::Acquire);
        let base = x86_64::LAPIC_BASE.load(Ordering::Relaxed);
        let ap_armed = x86_64::AP_TIMER_ARMED[crate::percpu::cpu_id()].load(Ordering::Acquire);
        if !ap_armed && (armed == 0 || x86_64::apic_id(base) + 1 != armed) {
            return false;
        }
        // SAFETY: the IDT has a Ring 0 LAPIC timer path that acks and returns;
        // `sti; hlt` is atomic w.r.t. the interrupt window, and `cli`
        // restores the syscall path's IF=0 invariant before returning.
        unsafe { core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack)) };
        true
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    false
}

/// Tickless idle (K-d): halt this CPU until an interrupt with the LAPIC
/// timer armed by Verus-proved `idle_timer::idle_timer_plan`: masked when
/// nothing is due (`left_ns == None`), one-shot at or before the deadline
/// otherwise; the periodic preempt tick is restored on wake. Falls back to
/// `idle_until_interrupt` off the BSP tick. `false`: did not halt.
pub fn idle_until_deadline(left_ns: Option<u64>) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    if x86_64::idle_until_deadline(left_ns) {
        return true;
    }
    let _ = left_ns;
    idle_until_interrupt()
}

/// BSP idle halts by timer armed: (periodic kept, masked, one-shot).
pub fn idle_arms() -> (u64, u64, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::sync::atomic::Ordering::Relaxed;
        let a = &x86_64::IDLE_ARMS;
        return (a[0].load(Relaxed), a[1].load(Relaxed), a[2].load(Relaxed));
    }
    #[allow(unreachable_code)]
    (0, 0, 0)
}

/// BSP LAPIC timer interrupts since boot (periodic + idle one-shots).
pub fn bsp_timer_irqs() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::TIMER_TICKS.load(core::sync::atomic::Ordering::SeqCst);
    #[allow(unreachable_code)]
    0
}

/// Device MSI/MSI-X deliveries on `DEVICE_IRQ_VECTOR` since boot.
static DEVICE_IRQS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Set by the device IRQ handler, consumed by the scheduler's idle loop.
static DEVICE_IRQ_PENDING: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
/// Physical address of a read-to-clear interrupt cause register the handler
/// reads to re-arm the device (e1000 ICR); 0 = none.
static DEVICE_IRQ_ACK: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Register a NIC's read-to-clear cause register (hal drivers only).
pub(crate) fn set_device_irq_ack(phys: u64) {
    DEVICE_IRQ_ACK.store(phys, core::sync::atomic::Ordering::Release);
}

/// True once the external NIC's RX/TX completions raise a live MSI, so I/O
/// waiters may sleep until an interrupt instead of polling.
static NET_IRQ_LIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub(crate) fn set_net_irq_live(live: bool) {
    NET_IRQ_LIVE.store(live, core::sync::atomic::Ordering::Release);
}

/// Whether NIC completions are interrupt-driven (see `set_net_irq_live`).
pub fn net_irq_live() -> bool {
    NET_IRQ_LIVE.load(core::sync::atomic::Ordering::Acquire)
}

/// Total device interrupts delivered.
pub fn device_irqs() -> u64 {
    DEVICE_IRQS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Consume the "a device interrupt arrived" flag (idle-loop wakeups).
pub fn take_device_irq() -> bool {
    DEVICE_IRQ_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel)
}

/// LAPIC MMIO base recorded by the last timer setup (0xFEE0_0000 default).
pub fn lapic_base() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::LAPIC_BASE.load(core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// Mask the preemption timer; returns total timer ticks so far.
pub fn stop_preempt_timer() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::stop_preempt_timer();
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    0
}

/// Enable the Local APIC periodic timer, wait for `target_ticks` interrupts, and return total ticks.
pub fn lapic_timer_selftest(lapic_addr: u64, target_ticks: u64) -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let r = x86_64::lapic_timer_selftest(lapic_addr, target_ticks);
        crate::boottime::mark(crate::boottime::Phase::TimerSelftest);
        r
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (lapic_addr, target_ticks);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_exceptions_map_to_linux_signals() {
        use fault_sig::*;
        assert_eq!(user_exception_signal(0, 0, 0), (SIGFPE, FPE_INTDIV, true));
        assert_eq!(user_exception_signal(6, 0, 0), (SIGILL, ILL_ILLOPN, true));
        assert_eq!(user_exception_signal(17, 0, 0), (SIGBUS, BUS_ADRALN, false));
        for v in [4, 5, 7, 10, 11, 12, 18] {
            assert_eq!(user_exception_signal(v, 0, 0), (SIGSEGV, SI_KERNEL, false));
        }
        // MXCSR ZE raised, all others masked -> FPE_FLTDIV; masked raise -> 0.
        assert_eq!(
            user_exception_signal(19, 0x4, 0x3f & !0x4),
            (SIGFPE, FPE_FLTDIV, true)
        );
        assert_eq!(fpu_si_code(0x4, 0x3f), 0);
        // Priority: invalid beats divide-by-zero; denormal counts as underflow.
        assert_eq!(fpu_si_code(0x5, 0), FPE_FLTINV);
        assert_eq!(fpu_si_code(0x2, 0), FPE_FLTUND);
        assert_eq!(fpu_si_code(0x28, 0), FPE_FLTOVF);
        assert_eq!(fpu_si_code(0x20, 0), FPE_FLTRES);
    }

    #[test]
    fn every_architectural_exception_has_a_gate() {
        // 2/3/8/13/14 have dedicated entries; 9/15/20+ are reserved/unused.
        let mut covered: std::vec::Vec<u8> = EXTRA_EXCEPTION_VECTORS.to_vec();
        covered.extend([2, 3, 8, 13, 14]);
        for v in [
            0u8, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 16, 17, 18, 19,
        ] {
            assert!(covered.contains(&v), "vector {v} has no IDT gate");
            assert_ne!(exception_name(v), "#??");
        }
        let src = include_str!("trap.rs");
        for v in EXTRA_EXCEPTION_VECTORS {
            let has = exception_has_error_code(v);
            assert!(
                src.contains(&std::format!(", {v}, {has});")),
                "exception_entry for vector {v} must use has_err={has}"
            );
        }
    }

    fn trap_naked_asm(name: &str) -> std::vec::Vec<std::string::String> {
        let src = include_str!("trap.rs");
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

    /// The asm form of `privilege::paranoid_needs_swapgs`: GS.base from the
    /// MSR, minus the slot base, unsigned-compared with the slot bytes; swap
    /// only when not below (`jb` skips the swapgs).
    const PARANOID_DECISION: [&str; 9] = [
        "mov ecx, 0xC0000101",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "lea rcx, [rip + {slots}]",
        "sub rax, rcx",
        "cmp rax, {bytes}",
        "jb 1f",
        "swapgs",
    ];

    #[test]
    fn paranoid_entries_decide_gs_from_msr_and_restore() {
        for name in ["isr_nmi", "isr_double_fault"] {
            let a = trap_naked_asm(name);
            let pos = a
                .windows(PARANOID_DECISION.len())
                .position(|w| w.iter().zip(PARANOID_DECISION).all(|(x, y)| x == y))
                .unwrap_or_else(|| panic!("{name}: no paranoid GS decision"));
            // Nothing before the decision touches GS or calls out.
            assert!(
                a[..pos]
                    .iter()
                    .all(|i| !i.contains("gs") && !i.starts_with("call"))
            );
            let gs_uses = a.iter().filter(|i| i.contains("gs:")).count();
            assert_eq!(gs_uses, usize::from(name == "isr_nmi"));
        }
        let a = trap_naked_asm("isr_nmi");
        // Swap flag: cleared before the decision, set right after the
        // conditional swapgs, consumed by the exit swapgs before iretq.
        let s = a.iter().position(|i| i == "swapgs").unwrap();
        assert_eq!(a[5], "xor ebx, ebx");
        assert_eq!(a[s + 1], "mov ebx, 1");
        let n = a.len();
        let tail = [
            "test ebx, ebx",
            "jz 7f",
            "swapgs",
            "7:",
            "pop rbx",
            "pop rdx",
            "pop rcx",
            "pop rax",
        ];
        assert_eq!(&a[n - tail.len()..], tail);
        // The exit is the paranoid KPTI iretq (restores the entry CR3), which
        // is a macro and so not in the quoted-string listing.
        let src = include_str!("trap.rs");
        let body = &src[src.find("unsafe extern \"sysv64\" fn isr_nmi(").unwrap()..];
        let body = &body[..body.find("\n        );").unwrap()];
        assert!(body.contains("\"pop rax\",\n            kpti_paranoid_iretq!(),"));
        assert_eq!(a.iter().filter(|i| *i == "swapgs").count(), 2);
        // rbx is only read between the decision and the exit.
        for i in &a[s + 2..n - tail.len()] {
            assert!(!i.contains("bx") || i == "test ebx, ebx", "{i}");
        }
        // 4 pushes, so the hardware frame's RIP is at +32 and CS at +40.
        assert_eq!(a.iter().filter(|i| i.starts_with("push ")).count(), 4);
        assert!(a.iter().any(|i| i == "test byte ptr [rsp + 40], 3"));
        assert!(a.iter().any(|i| i == "cmp qword ptr [rsp + 32], rax"));
    }

    #[test]
    fn page_fault_fx_storage_and_call_are_aligned_for_every_entry_rsp() {
        assert_eq!(PAGE_FAULT_FX_BYTES, 512);
        assert_eq!(PAGE_FAULT_GPR_BYTES, 80);
        for residue in 0..16 {
            let hardware_error_rsp = 0x10000 + residue;
            let saved_gpr_rsp = hardware_error_rsp - PAGE_FAULT_GPR_BYTES;
            let fx_rsp = (saved_gpr_rsp & !15) - PAGE_FAULT_FX_BYTES;
            assert_eq!(fx_rsp % 16, 0);
            assert!(fx_rsp + PAGE_FAULT_FX_BYTES <= saved_gpr_rsp);
            assert!(saved_gpr_rsp - (fx_rsp + PAGE_FAULT_FX_BYTES) < 16);
            // RBX anchors the GPR stack, independent of the alignment padding.
            assert_eq!(saved_gpr_rsp + PAGE_FAULT_GPR_BYTES, hardware_error_rsp);
            assert_eq!(
                saved_gpr_rsp + PAGE_FAULT_GPR_BYTES + 8,
                hardware_error_rsp + 8
            );
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::privilege::{GDT_TEMPLATE, KERNEL_CS, TSS_SEL};

    /// @proves_module:trap
    /// Production `IdtEntry::interrupt_gate`: the handler address round-trips
    /// exactly, the selector is the ring-0 64-bit code segment of the
    /// production GDT, the gate is present, DPL 0 (so user `int n` raises #GP
    /// instead of entering a kernel handler) and a 64-bit interrupt gate
    /// (IF cleared on entry), IST index <= 7 and reserved fields are zero.
    #[kani::proof]
    fn prove_interrupt_gate_encoding() {
        let h: usize = kani::any();
        let ist: u8 = kani::any();
        let g = IdtEntry::interrupt_gate(h, ist);
        let back = g.offset_low as u64 | (g.offset_mid as u64) << 16 | (g.offset_high as u64) << 32;
        assert_eq!(back, h as u64);
        assert_eq!(g.selector, KERNEL_CS);
        let cs = GDT_TEMPLATE[(KERNEL_CS >> 3) as usize];
        assert!(
            (cs >> 47) & 1 == 1
                && (cs >> 45) & 3 == 0
                && (cs >> 53) & 1 == 1
                && (cs >> 43) & 1 == 1
        );
        assert_eq!(g.type_attr & 0x80, 0x80);
        assert_eq!((g.type_attr >> 5) & 3, 0);
        assert_eq!(g.type_attr & 0xF, 0xE);
        assert!(g.ist <= 7 && (ist > 7 || g.ist == ist));
        assert_eq!(core::mem::size_of::<IdtEntry>(), 16);
    }

    /// @proves_module:trap
    /// Production `tss_descriptor` + `Tss64` layout: base and limit round-trip,
    /// type is a present 64-bit available TSS at DPL 0, the TSS is the
    /// architectural 104 bytes, and the I/O bitmap base points past the
    /// limit so Ring 3 has no I/O-port permission. The production GDT slot
    /// for `TSS_SEL` is the descriptor's low half.
    #[kani::proof]
    fn prove_tss_descriptor_encoding() {
        let addr: u64 = kani::any();
        let limit = (core::mem::size_of::<Tss64>() - 1) as u64;
        let (lo, hi) = tss_descriptor(addr, limit);
        let base = ((lo >> 16) & 0xFF_FFFF) | ((lo >> 56) & 0xFF) << 24 | hi << 32;
        let lim = (lo & 0xFFFF) | ((lo >> 48) & 0xF) << 16;
        assert_eq!(base, addr);
        assert_eq!(lim, limit);
        assert_eq!((lo >> 40) & 0xFF, 0x89);
        assert_eq!(hi >> 32, 0);
        assert_eq!(core::mem::size_of::<Tss64>(), 104);
        let t = Tss64::new();
        let io = t.iomap_base;
        assert!(io as u64 > limit);
        assert_eq!(TSS_SEL >> 3, 5);
        assert_eq!(GDT_TEMPLATE.len(), 7);
    }
}
