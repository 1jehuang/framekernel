//! P0.5 NMI-window fixture: issue many back-to-back `getpid` syscalls so a
//! concurrent NMI storm (feature `nmi-user-test`) lands inside
//! `syscall_entry`'s swapgs windows. Exits 0 if every syscall returned the
//! same pid and the callee-saved registers survived.
#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

fn exit(code: usize) -> ! {
    unsafe {
        asm!("syscall", in("rax") 231usize, in("rdi") code, options(noreturn, nostack));
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor rbp, rbp", "call {main}", main = sym rust_start);
}

const ITERS: usize = 200_000;

extern "C" fn rust_start() -> ! {
    let first: usize;
    unsafe {
        asm!("syscall", inout("rax") 39usize => first, out("rcx") _, out("r11") _, options(nostack));
    }
    let mut bad = 0usize;
    for i in 0..ITERS {
        let pid: usize;
        let keep: usize;
        unsafe {
            asm!(
                "mov r12, {i}",
                "syscall",
                "mov {k}, r12",
                i = in(reg) i,
                k = lateout(reg) keep,
                inout("rax") 39usize => pid,
                out("rcx") _, out("r11") _, out("r12") _,
                options(nostack),
            );
        }
        if pid != first || keep != i {
            bad += 1;
        }
    }
    exit(if bad == 0 { 0 } else { 1 })
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(99)
}
