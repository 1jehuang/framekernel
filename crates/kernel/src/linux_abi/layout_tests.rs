//! Linux x86_64 struct-layout conformance for the worker `stat`/`statx`
//! surface, checked against glibc's definitions in the `libc` crate.
use super::*;
use core::mem::{offset_of, size_of};

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// `fstat_file_slow` fills a 144-byte buffer by hand. Decode it at libc's
/// field offsets and compare with the VFS: a shifted offset fails here.
#[test]
fn fstat_buffer_matches_linux_struct_stat() {
    assert_eq!(size_of::<libc::stat>(), 144);
    let mut p = ProcessContext::new(9, CowVfs::new(1 << 20));
    p.vfs.mkdir("/", "/d").unwrap();
    p.vfs.write_file("/", "/d/f", b"hello world").unwrap();
    p.vfs.chmod("/", "/d/f", 0o640).unwrap();
    p.vfs.link("/", "/d/f", "/d/h", false).unwrap();
    for (path, mode, size, nlink) in [
        ("/d/f", 0o100640u32, 11u64, 2u64),
        ("/d", 0o040000, 4096, 0),
    ] {
        let mut st = [0u8; 144];
        p.fstat_file_slow(path, &mut st);
        let m = u32::from_le_bytes(
            st[offset_of!(libc::stat, st_mode)..][..4]
                .try_into()
                .unwrap(),
        );
        if path == "/d" {
            assert_eq!(m & 0o170000, mode, "{path} type");
        } else {
            assert_eq!(m, mode, "{path} mode");
            assert_eq!(u64_at(&st, offset_of!(libc::stat, st_nlink)), nlink);
        }
        assert_eq!(
            u64_at(&st, offset_of!(libc::stat, st_size)),
            size,
            "{path} size"
        );
        assert_eq!(u64_at(&st, offset_of!(libc::stat, st_ino)), p.vfs.ino(path));
        assert_eq!(u64_at(&st, offset_of!(libc::stat, st_dev)), 1);
        assert_eq!(u64_at(&st, offset_of!(libc::stat, st_blksize)), 4096);
    }
}

/// Offsets `sys_statx` and `sys_fstat` write as literals, against glibc.
#[test]
fn hardcoded_statx_and_epoll_offsets_match_linux() {
    assert_eq!(size_of::<libc::statx>(), 256);
    assert_eq!(offset_of!(libc::statx, stx_mask), 0);
    assert_eq!(offset_of!(libc::statx, stx_nlink), 16);
    assert_eq!(offset_of!(libc::statx, stx_mode), 28);
    assert_eq!(offset_of!(libc::statx, stx_ino), 32);
    assert_eq!(offset_of!(libc::statx, stx_size), 40);
    assert_eq!(offset_of!(libc::statx, stx_dev_minor), 140);
    assert_eq!(libc::STATX_BASIC_STATS, 0x7ff);
    // Packed on x86_64: events(u32) then data(u64), 12 bytes.
    assert_eq!(size_of::<libc::epoll_event>(), 12);
}
