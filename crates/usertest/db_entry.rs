//! P0.5 #DB-on-entry fixture (CVE-2018-8897 class). Ring 3 sets RFLAGS.TF and
//! enters the kernel through SYSCALL, through `mov ss` + SYSCALL (a held
//! single-step is delivered at CPL 0 on AMD), through `mov ss` + INT3 and
//! `mov ss` + INT1. Data breakpoints are never armed (`hal::debugreg`), so TF
//! and INT1 are the only #DB sources Ring 3 controls. The kernel must survive
//! every variant; the user sees ordinary SIGTRAPs (a handler clears TF in the
//! ucontext) or a SIGSEGV for the DPL0 INT3 gate. Exit code = first failing
//! step (0 = pass).
#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};

const SYS_RT_SIGACTION: usize = 13;
const SYS_GETPID: usize = 39;
const SIGSEGV: usize = 11;
const SIGTRAP: usize = 5;
const SA_SIGINFO: u64 = 4;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_NODEFER: u64 = 0x4000_0000;
/// `ucontext_t.uc_mcontext.gregs[REG_EFL]` / `[REG_RIP]`.
const UC_EFL: usize = 40 + 17 * 8;
const UC_RIP: usize = 40 + 16 * 8;

static TRAPS: AtomicU64 = AtomicU64::new(0);
static SEGVS: AtomicU64 = AtomicU64::new(0);
/// Where a SIGSEGV handler resumes (after the faulting `int3`).
static SKIP_TO: AtomicU64 = AtomicU64::new(0);

fn exit(code: usize) -> ! {
    unsafe {
        asm!("syscall", in("rax") 231usize, in("rdi") code, options(noreturn, nostack));
    }
}

#[repr(C)]
struct KSigaction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

#[unsafe(naked)]
unsafe extern "C" fn restorer() {
    core::arch::naked_asm!("mov eax, 15", "syscall", "ud2");
}

extern "C" fn on_trap(_sig: i32, _info: *mut u8, uc: *mut u8) {
    TRAPS.fetch_add(1, Ordering::Relaxed);
    // Stop single-stepping when the handler returns.
    unsafe {
        let efl = uc.add(UC_EFL) as *mut u64;
        efl.write_volatile(efl.read_volatile() & !0x100);
    }
}

extern "C" fn on_segv(_sig: i32, _info: *mut u8, uc: *mut u8) {
    SEGVS.fetch_add(1, Ordering::Relaxed);
    unsafe {
        let efl = uc.add(UC_EFL) as *mut u64;
        efl.write_volatile(efl.read_volatile() & !0x100);
        (uc.add(UC_RIP) as *mut u64).write_volatile(SKIP_TO.load(Ordering::Relaxed));
    }
}

fn sigaction(sig: usize, h: extern "C" fn(i32, *mut u8, *mut u8)) -> isize {
    let act = KSigaction {
        handler: h as usize as u64,
        flags: SA_SIGINFO | SA_RESTORER | SA_NODEFER,
        restorer: restorer as usize as u64,
        mask: 0,
    };
    let r: isize;
    unsafe {
        asm!("syscall", inout("rax") SYS_RT_SIGACTION as isize => r,
            in("rdi") sig, in("rsi") &act as *const KSigaction, in("rdx") 0usize, in("r10") 8usize,
            out("rcx") _, out("r11") _, options(nostack));
    }
    r
}

/// TF set, then SYSCALL(getpid).
fn tf_syscall() {
    unsafe {
        asm!(
            "pushfq", "or qword ptr [rsp], 0x100", "popfq",
            "syscall",
            "nop",
            inout("rax") SYS_GETPID => _, out("rcx") _, out("r11") _,
        );
    }
}

/// TF set, then `mov ss` immediately followed by SYSCALL.
fn tf_movss_syscall() {
    unsafe {
        asm!(
            "mov {s:x}, ss",
            "pushfq", "or qword ptr [rsp], 0x100", "popfq",
            "mov ss, {s:x}",
            "syscall",
            "nop",
            s = out(reg) _,
            inout("rax") SYS_GETPID => _, out("rcx") _, out("r11") _,
        );
    }
}

/// TF set, then `mov ss` + INT3 (DPL0 gate: #GP, SIGSEGV; the held #DB lands
/// on the kernel's #GP entry on AMD).
fn tf_movss_int3() {
    unsafe {
        asm!(
            "lea {t}, [rip + 2f]",
            "mov [{skip}], {t}",
            "mov {s:x}, ss",
            "pushfq", "or qword ptr [rsp], 0x100", "popfq",
            "mov ss, {s:x}",
            "int3",
            "2:",
            "nop",
            t = out(reg) _,
            s = out(reg) _,
            skip = in(reg) SKIP_TO.as_ptr(),
        );
    }
}

/// `mov ss` + INT1 (ICEBP): a #DB from Ring 3 regardless of gate DPL.
fn movss_int1() {
    unsafe {
        asm!(
            "mov {s:x}, ss",
            "mov ss, {s:x}",
            ".byte 0xf1",
            "nop",
            s = out(reg) _,
        );
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor rbp, rbp", "call {main}", main = sym rust_start);
}

extern "C" fn rust_start() -> ! {
    if sigaction(SIGTRAP, on_trap) != 0 || sigaction(SIGSEGV, on_segv) != 0 {
        exit(1);
    }
    tf_syscall();
    if TRAPS.load(Ordering::Relaxed) == 0 {
        exit(2);
    }
    let t = TRAPS.load(Ordering::Relaxed);
    tf_movss_syscall();
    if TRAPS.load(Ordering::Relaxed) == t {
        exit(3);
    }
    tf_movss_int3();
    if SEGVS.load(Ordering::Relaxed) == 0 {
        exit(4);
    }
    let t = TRAPS.load(Ordering::Relaxed);
    movss_int1();
    if TRAPS.load(Ordering::Relaxed) == t {
        exit(5);
    }
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(99)
}
