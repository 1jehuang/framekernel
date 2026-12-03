//! P0.5 user GS.base fixture: `arch_prctl(ARCH_SET_GS/ARCH_GET_GS/ARCH_GET_FS)`.
//! Starts with GS.base = 0 (no leak from a previous task), sets GS to a user
//! static, reads it through the `gs:` segment across many syscalls (so the
//! swapgs pairs preserve it), and checks that kernel/noncanonical bases are
//! refused with EPERM and a bad GET pointer gives EFAULT. Exit code = first
//! failing step (0 = pass).
#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_ARCH_PRCTL: usize = 158;
const SYS_GETPID: usize = 39;
const ARCH_SET_GS: usize = 0x1001;
const ARCH_GET_FS: usize = 0x1003;
const ARCH_GET_GS: usize = 0x1004;

fn exit(code: usize) -> ! {
    unsafe {
        asm!("syscall", in("rax") 231usize, in("rdi") code, options(noreturn, nostack));
    }
}

fn sys2(nr: usize, a: usize, b: usize) -> isize {
    let r: isize;
    unsafe {
        asm!("syscall", inout("rax") nr as isize => r, in("rdi") a, in("rsi") b,
            out("rcx") _, out("r11") _, options(nostack));
    }
    r
}

fn get(code: usize) -> (isize, u64) {
    let mut v: u64 = 0xdead;
    let r = sys2(SYS_ARCH_PRCTL, code, &raw mut v as usize);
    (r, v)
}

fn gs_word() -> u64 {
    let v: u64;
    unsafe { asm!("mov {}, qword ptr gs:[0]", out(reg) v, options(nostack, readonly)) };
    v
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor rbp, rbp", "call {main}", main = sym rust_start);
}

static mut TLS: [u64; 2] = [0x6a5_6a5_6a5, 0];

extern "C" fn rust_start() -> ! {
    // 1. A fresh task starts with GS.base = 0.
    if get(ARCH_GET_GS) != (0, 0) {
        exit(1);
    }
    // 2. GET_FS reports the live FS.base (0 for this static no-TLS binary).
    if get(ARCH_GET_FS).0 != 0 {
        exit(2);
    }
    // 3. Set GS to a user static and read through the segment.
    let base = &raw mut TLS as usize;
    if sys2(SYS_ARCH_PRCTL, ARCH_SET_GS, base) != 0 {
        exit(3);
    }
    if get(ARCH_GET_GS) != (0, base as u64) || gs_word() != 0x6a5_6a5_6a5 {
        exit(4);
    }
    // 4. Survives many swapgs round trips.
    for _ in 0..1000 {
        sys2(SYS_GETPID, 0, 0);
        if gs_word() != 0x6a5_6a5_6a5 {
            exit(5);
        }
    }
    // 5. Kernel-half and noncanonical bases are refused (EPERM), GS unchanged.
    for bad in [0xffff_8000_0000_0000usize, 0x0000_8000_0000_0000, usize::MAX] {
        if sys2(SYS_ARCH_PRCTL, ARCH_SET_GS, bad) != -1 {
            exit(6);
        }
    }
    if get(ARCH_GET_GS).1 != base as u64 {
        exit(7);
    }
    // 6. Bad output pointer: EFAULT, no kernel fault.
    if sys2(SYS_ARCH_PRCTL, ARCH_GET_GS, 0) != -14 {
        exit(8);
    }
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(99)
}
