//! Linux x86_64 syscall dispatcher (100% safe Rust).

use hal::syscall::{SyscallAction, SyscallArgs};
use hal::uaccess;

// Linux x86_64 syscall numbers
const SYS_WRITE: u64 = 1;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_EXIT_GROUP: u64 = 231;

// Linux errno values
const EBADF: i64 = 9;
const ENOSYS: i64 = 38;

/// Dispatch a Linux x86_64 syscall from Ring 3.
pub fn handle_syscall(args: SyscallArgs) -> SyscallAction {
    match args.nr {
        SYS_WRITE => SyscallAction::Return(sys_write(args.a1, args.a2, args.a3)),
        SYS_GETPID => SyscallAction::Return(1),
        SYS_EXIT | SYS_EXIT_GROUP => SyscallAction::Exit(args.a1 as i32),
        _ => SyscallAction::Return(-ENOSYS),
    }
}

fn sys_write(fd: u64, buf_ptr: u64, count: u64) -> i64 {
    if fd != 1 && fd != 2 {
        return -EBADF;
    }
    let total = (count as usize).min(4096);
    if total == 0 {
        return 0;
    }

    let mut kbuf = [0u8; 256];
    let mut written = 0usize;
    while written < total {
        let chunk = (total - written).min(kbuf.len());
        if let Err(errno) = uaccess::copy_from_user(buf_ptr + written as u64, &mut kbuf[..chunk]) {
            return if written > 0 { written as i64 } else { errno };
        }
        if let Ok(s) = core::str::from_utf8(&kbuf[..chunk]) {
            hal::serial_write_str(s);
        } else {
            for &b in &kbuf[..chunk] {
                if b.is_ascii() {
                    let ch = [b];
                    if let Ok(s) = core::str::from_utf8(&ch) {
                        hal::serial_write_str(s);
                    }
                }
            }
        }
        written += chunk;
    }
    written as i64
}
