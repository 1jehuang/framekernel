#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_READ: usize = 0;
const SYS_WRITE: usize = 1;
const SYS_CLOSE: usize = 3;
const SYS_LSEEK: usize = 8;
const SYS_BRK: usize = 12;
const SYS_EXIT_GROUP: usize = 231;
const SYS_OPENAT: usize = 257;
const SYS_PIPE2: usize = 293;
const SYS_GETRANDOM: usize = 318;

const AT_FDCWD: usize = (-100isize) as usize;
const O_CREAT_RDWR: usize = 0x42;

#[inline(always)]
unsafe fn syscall3(nr: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    unsafe {
        asm!(
            "syscall",
            inout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack),
        );
    }
    ret
}

fn write_str(s: &str) {
    unsafe {
        let _ = syscall3(SYS_WRITE, 1, s.as_ptr() as usize, s.len());
    }
}

fn exit(code: usize) -> ! {
    unsafe {
        let _ = syscall3(SYS_EXIT_GROUP, code, 0, 0);
    }
    loop {}
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!("xor rbp, rbp", "call {main}", main = sym rust_start);
}

extern "C" fn rust_start() -> ! {
    write_str("[usertest] real rustc x86_64-unknown-linux-musl ELF64 in Ring 3!\n");

    // Linux syscalls and recoverable page faults must not clobber user XMM
    // registers, even if a Rust kernel handler uses SIMD internally.
    let canary = [0x1122_3344_5566_7788u64, 0x99aa_bbcc_ddee_ff00];
    let mut observed = [0u64; 2];
    unsafe {
        asm!(
            "movdqu xmm0, [r8]", "syscall", "movdqu [r9], xmm0",
            inout("rax") 39usize => _,
            in("r8") canary.as_ptr(), in("r9") observed.as_mut_ptr(),
            out("rcx") _, out("r11") _, out("xmm0") _,
            options(nostack),
        );
    }
    if observed != canary { exit(15); }
    let page: isize;
    unsafe {
        asm!("syscall", inout("rax") 9usize => page,
            in("rdi") 0usize, in("rsi") 4096usize, in("rdx") 3usize,
            in("r10") 0x22usize, in("r8") usize::MAX, in("r9") 0usize,
            out("rcx") _, out("r11") _, options(nostack));
    }
    if page < 0 { exit(16); }
    unsafe {
        asm!(
            "movdqu xmm0, [{expected}]", "mov byte ptr [{page}], 7",
            "movdqu [{observed}], xmm0",
            expected = in(reg) canary.as_ptr(), page = in(reg) page as usize,
            observed = in(reg) observed.as_mut_ptr(), out("xmm0") _, options(nostack),
        );
    }
    if observed != canary { exit(17); }
    if unsafe { syscall3(11, page as usize, 4096, 0) } != 0 { exit(18); }
    write_str("[usertest] SSE canary preserved across syscall + demand page fault!\n");

    // 1. Test getrandom(2)
    let mut rnd = [0u8; 16];
    let n = unsafe { syscall3(SYS_GETRANDOM, rnd.as_mut_ptr() as usize, rnd.len(), 0) };
    if n != 16 || rnd.iter().all(|&b| b == 0) {
        exit(1);
    }

    // 2. Test openat + write + lseek + read + close on CoW VFS
    let path = b"/workspace/ring3_vfs.txt\0";
    let fd = unsafe { syscall3(SYS_OPENAT, AT_FDCWD, path.as_ptr() as usize, O_CREAT_RDWR) };
    if fd < 3 {
        exit(2);
    }
    let payload = b"ring3-vfs-ok";
    if unsafe { syscall3(SYS_WRITE, fd as usize, payload.as_ptr() as usize, payload.len()) }
        != payload.len() as isize
    {
        exit(3);
    }
    if unsafe { syscall3(SYS_LSEEK, fd as usize, 0, 0) } != 0 {
        exit(4);
    }
    let mut rbuf = [0u8; 16];
    let rn = unsafe { syscall3(SYS_READ, fd as usize, rbuf.as_mut_ptr() as usize, payload.len()) };
    if rn != payload.len() as isize || &rbuf[..payload.len()] != payload {
        exit(5);
    }
    if unsafe { syscall3(SYS_CLOSE, fd as usize, 0, 0) } != 0 {
        exit(6);
    }

    // 3. Test pipe2 + write + read + close
    let mut fds = [0i32; 2];
    if unsafe { syscall3(SYS_PIPE2, fds.as_mut_ptr() as usize, 0, 0) } != 0 {
        exit(7);
    }
    let pmsg = b"pipe-ok";
    if unsafe { syscall3(SYS_WRITE, fds[1] as usize, pmsg.as_ptr() as usize, pmsg.len()) }
        != pmsg.len() as isize
    {
        exit(8);
    }
    let mut pbuf = [0u8; 16];
    let pn = unsafe { syscall3(SYS_READ, fds[0] as usize, pbuf.as_mut_ptr() as usize, pmsg.len()) };
    if pn != pmsg.len() as isize || &pbuf[..pmsg.len()] != pmsg {
        exit(9);
    }
    let _ = unsafe { syscall3(SYS_CLOSE, fds[0] as usize, 0, 0) };
    let _ = unsafe { syscall3(SYS_CLOSE, fds[1] as usize, 0, 0) };

    // 4. Test brk(2) heap expansion + write/read
    let brk0 = unsafe { syscall3(SYS_BRK, 0, 0, 0) };
    let brk1 = unsafe { syscall3(SYS_BRK, (brk0 as usize) + 8192, 0, 0) };
    if brk1 != brk0 + 8192 {
        exit(10);
    }
    unsafe {
        let p = brk0 as *mut u64;
        core::ptr::write_volatile(p, 0x1122_3344_5566_7788);
        if core::ptr::read_volatile(p) != 0x1122_3344_5566_7788 {
            exit(11);
        }
    }

    // 5. Security hardening: bad user/kernel pointers must return -EFAULT (-14),
    // and denied syscalls (bpf=321) must return -ENOSYS (-38) without panicking kernel.
    let efault_k = unsafe { syscall3(SYS_WRITE, 1, 0xffff_8000_0000_0000usize, 16) };
    if efault_k != -14 {
        exit(12);
    }
    let efault_u = unsafe { syscall3(SYS_WRITE, 1, 0x0000_0000_dead_beefusize, 16) };
    if efault_u != -14 {
        exit(13);
    }
    let denied_bpf = unsafe { syscall3(321, 0, 0, 0) };
    if denied_bpf != -38 {
        exit(14);
    }

    write_str("[usertest] getrandom + VFS + pipe2 + brk + EFAULT/deny-policy all passed in Ring 3!\n");
    exit(0)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(99)
}
