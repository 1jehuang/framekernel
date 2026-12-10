//! Linux x86_64 user-visible struct layouts written by `linux_abi.rs`.
//!
//! The kernel encodes these structs as byte arrays with literal offsets
//! (`st[24..28]`, `stx[28..30]`, `events_ptr + i * 12`, ...). Each row below is
//! an offset/width the kernel writes, checked against glibc's definition of
//! the same field via `libc` on the x86_64 host. Change a literal in the kernel
//! without changing this table (or vice versa) and review catches it here.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use core::mem::{offset_of, size_of};

macro_rules! field {
    ($t:ty, $f:ident, $off:expr, $w:expr) => {{
        let u: $t = unsafe { core::mem::zeroed() };
        assert_eq!(
            offset_of!($t, $f),
            $off,
            concat!(stringify!($t), ".", stringify!($f), " offset")
        );
        assert_eq!(
            size_of_val(&u.$f),
            $w,
            concat!(stringify!($t), ".", stringify!($f), " width")
        );
    }};
}

#[test]
fn struct_stat_matches_kernel_encoder() {
    // sys_fstat / path_fd_stat / fstat_file_* use a [u8; 144] buffer.
    assert_eq!(size_of::<libc::stat>(), 144);
    field!(libc::stat, st_dev, 0, 8);
    field!(libc::stat, st_ino, 8, 8);
    field!(libc::stat, st_nlink, 16, 8);
    field!(libc::stat, st_mode, 24, 4);
    field!(libc::stat, st_size, 48, 8);
    field!(libc::stat, st_blksize, 56, 8);
}

#[test]
fn struct_statx_matches_kernel_encoder() {
    // sys_statx uses a [u8; 256] buffer.
    assert_eq!(size_of::<libc::statx>(), 256);
    field!(libc::statx, stx_mask, 0, 4);
    field!(libc::statx, stx_nlink, 16, 4);
    field!(libc::statx, stx_mode, 28, 2);
    field!(libc::statx, stx_ino, 32, 8);
    field!(libc::statx, stx_size, 40, 8);
    field!(libc::statx, stx_dev_minor, 140, 4);
}

#[test]
fn epoll_event_is_packed_12_bytes() {
    // sys_epoll_wait strides by 12 and writes events at 0..4, data at 4..12.
    assert_eq!(size_of::<libc::epoll_event>(), 12);
    assert_eq!(offset_of!(libc::epoll_event, events), 0);
    assert_eq!(offset_of!(libc::epoll_event, u64), 4);
}

#[test]
fn dirent64_header_is_19_bytes() {
    // sys_getdents64: d_ino(8) d_off(8) d_reclen(2) d_type(1), name at 19.
    field!(libc::dirent64, d_ino, 0, 8);
    field!(libc::dirent64, d_off, 8, 8);
    field!(libc::dirent64, d_reclen, 16, 2);
    field!(libc::dirent64, d_type, 18, 1);
    assert_eq!(offset_of!(libc::dirent64, d_name), 19);
}

#[test]
fn rusage_is_144_bytes() {
    // getrusage is served by sys_zero_struct(_, 144).
    assert_eq!(size_of::<libc::rusage>(), 144);
}

#[test]
fn timespec_is_two_i64() {
    // clock::timespec returns [u8; 16].
    assert_eq!(size_of::<libc::timespec>(), 16);
    field!(libc::timespec, tv_sec, 0, 8);
    field!(libc::timespec, tv_nsec, 8, 8);
}
