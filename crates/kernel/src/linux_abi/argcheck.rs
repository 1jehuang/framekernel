//! Linux-exact argument validation for syscalls whose checks run before any
//! side effect. Each returns `Err(-errno)` exactly where Linux rejects the
//! call (see the cited kernel function), so callers return it unchanged.
//!
//! Verus (`crates/kernel/verus/argcheck.rs`, all 2^64 / 2^128 inputs): each
//! function is panic-free and accepts exactly Linux's domain; mutants in
//! `scripts/verify-verus.sh`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
const EINVAL: i64 = 22;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const EOPNOTSUPP: i64 = 95;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const EAFNOSUPPORT: i64 = 97;

/// Numeric admission after text decoding for a cgroup v2 `cpu.weight` write.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == if 1 <= w && w <= 10_000 { Ok::<u64, i64>(w) } else { Err::<u64, i64>(-34i64) }))]
pub const fn cpu_weight(w: u64) -> Result<u64, i64> {
    if w == 0 || w > 10_000 {
        Err(-34)
    } else {
        Ok(w)
    }
}

/// `UIO_MAXIOV`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const UIO_MAXIOV: u64 = 1024;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const GRND_NONBLOCK: u64 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const GRND_RANDOM: u64 = 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const GRND_INSECURE: u64 = 4;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const AT_EACCESS: u64 = 0x200;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const AT_EMPTY_PATH: u64 = 0x1000;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const AF_UNIX: u64 = 1;

/// `import_iovec`: `nr_segs` is an `unsigned long` from an `int`, so a
/// negative count is huge; anything above UIO_MAXIOV is EINVAL.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_ok() == (n <= 1024), r.is_ok() ==> r.unwrap() as u64 == n, r.is_err() ==> r == Err::<usize, i64>(-22i64)))]
pub const fn iovcnt(n: u64) -> Result<usize, i64> {
    if n > UIO_MAXIOV {
        Err(-EINVAL)
    } else {
        Ok(n as usize)
    }
}

/// `getrandom(2)`: GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE, and
/// INSECURE together with RANDOM is EINVAL.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_ok() == (flags <= 5), r.is_err() ==> r == Err::<(), i64>(-22i64)))]
pub const fn getrandom_flags(flags: u64) -> Result<(), i64> {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((flags & !(1u64 | 2u64 | 4u64)) != 0 || (flags & (2u64 | 4u64)) == (2u64 | 4u64)) == !(flags <= 5u64)) by (bit_vector);
    }
    if flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) != 0
        || flags & (GRND_RANDOM | GRND_INSECURE) == (GRND_RANDOM | GRND_INSECURE)
    {
        Err(-EINVAL)
    } else {
        Ok(())
    }
}

/// `do_faccessat`: mode beyond S_IRWXO (7) and flags beyond
/// AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH are EINVAL.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_ok() == (mode <= 7 && flags & !0x1300u64 == 0), r.is_err() ==> r == Err::<(), i64>(-22i64)))]
pub const fn access_args(mode: u64, flags: u64) -> Result<(), i64> {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((mode & !7u64) != 0) == !(mode <= 7u64)) by (bit_vector);
        assert((flags & !(0x200u64 | 0x100u64 | 0x1000u64)) == (flags & !0x1300u64)) by (bit_vector);
    }
    if mode & !7 != 0 || flags & !(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
        Err(-EINVAL)
    } else {
        Ok(())
    }
}

/// `__sys_socketpair` domain check: AF_UNIX is the only family with a
/// `socketpair` op here. Families that exist but lack the op (AF_INET,
/// AF_INET6, AF_NETLINK, AF_PACKET) fail in `sock_no_socketpair` with
/// EOPNOTSUPP; unknown families fail in `__sock_create` with EAFNOSUPPORT.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_ok() == (domain == 1), r.is_err() ==> (r == Err::<(), i64>(-95i64) || r == Err::<(), i64>(-97i64))))]
pub const fn socketpair_domain(domain: u64) -> Result<(), i64> {
    match domain {
        AF_UNIX => Ok(()),
        2 | 10 | 16 | 17 => Err(-EOPNOTSUPP),
        _ => Err(-EAFNOSUPPORT),
    }
}

/// `do_mmap` map type: MAP_SHARED (1), MAP_PRIVATE (2) or
/// MAP_SHARED_VALIDATE (3); none of them is EINVAL.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_ok() == (flags & 3 != 0), r.is_err() ==> r == Err::<(), i64>(-22i64)))]
pub const fn mmap_type(flags: u64) -> Result<(), i64> {
    if flags & 3 == 0 {
        Err(-EINVAL)
    } else {
        Ok(())
    }
}

/// `ksys_pread64`/`ksys_pwrite64`: a negative `loff_t` is EINVAL (after
/// the fd checks).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.is_ok() == (pos <= 0x7fff_ffff_ffff_ffffu64), r.is_err() ==> r == Err::<(), i64>(-22i64)))]
pub const fn file_pos(pos: u64) -> Result<(), i64> {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((pos as i64) < 0) == !(pos <= 0x7fff_ffff_ffff_ffffu64)) by (bit_vector);
    }
    if (pos as i64) < 0 {
        Err(-EINVAL)
    } else {
        Ok(())
    }
}

/// `statx(2)` (`vfs_statx` + `do_statx`): flags beyond AT_SYMLINK_NOFOLLOW |
/// AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE, SYNC_TYPE equal to
/// FORCE|DONT, or a mask with STATX__RESERVED (bit 31) set are EINVAL.
/// Only the low 32 bits of each syscall argument participate.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_ok() == ((flags as u32) & !0x7900u32 == 0
        && (flags as u32) & 0x6000u32 != 0x6000u32
        && (mask as u32) < 0x8000_0000u32),
    r.is_err() ==> r == Err::<(), i64>(-22i64)))]
pub const fn statx_args(flags: u64, mask: u64) -> Result<(), i64> {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((mask as u32) & 0x8000_0000u32 == 0) == ((mask as u32) < 0x8000_0000u32)) by (bit_vector);
    }
    let f = flags as u32;
    if f & !0x7900 != 0 || f & 0x6000 == 0x6000 || mask as u32 & 0x8000_0000 != 0 {
        Err(-EINVAL)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_file_pos_is_einval() {
        assert_eq!(file_pos(0), Ok(()));
        assert_eq!(file_pos(i64::MAX as u64), Ok(()));
        assert_eq!(file_pos(-1i64 as u64), Err(-EINVAL));
    }

    #[test]
    fn iovcnt_matches_import_iovec() {
        assert_eq!(iovcnt(0), Ok(0));
        assert_eq!(iovcnt(1024), Ok(1024));
        assert_eq!(iovcnt(1025), Err(-EINVAL));
        assert_eq!(iovcnt(-1i64 as u64), Err(-EINVAL));
    }

    #[test]
    fn getrandom_flags_match_linux() {
        for ok in [0, 1, 2, 3, 4, 5] {
            assert_eq!(getrandom_flags(ok), Ok(()), "{ok}");
        }
        assert_eq!(getrandom_flags(6), Err(-EINVAL));
        assert_eq!(getrandom_flags(0x40), Err(-EINVAL));
    }

    #[test]
    fn access_args_match_do_faccessat() {
        assert_eq!(access_args(7, 0), Ok(()));
        assert_eq!(access_args(0x40, 0), Err(-EINVAL));
        assert_eq!(access_args(0, 0x200 | 0x100 | 0x1000), Ok(()));
        assert_eq!(access_args(0, 0x800), Err(-EINVAL));
    }

    #[test]
    fn socketpair_domains() {
        assert_eq!(socketpair_domain(1), Ok(()));
        assert_eq!(socketpair_domain(2), Err(-EOPNOTSUPP));
        assert_eq!(socketpair_domain(10), Err(-EOPNOTSUPP));
        assert_eq!(socketpair_domain(1234), Err(-EAFNOSUPPORT));
    }

    #[test]
    fn mmap_needs_a_map_type() {
        assert_eq!(mmap_type(0x20), Err(-EINVAL));
        assert_eq!(mmap_type(0x22), Ok(()));
        assert_eq!(mmap_type(0x21), Ok(()));
        assert_eq!(mmap_type(0x03), Ok(()));
    }

    #[test]
    fn statx_args_match_vfs_statx() {
        // glibc stat()/fstatat() via statx: AT_NO_AUTOMOUNT, mask BASIC_STATS.
        assert_eq!(statx_args(0x800, 0x7ff), Ok(()));
        assert_eq!(statx_args(0x1000 | 0x100 | 0x2000, 0xfff), Ok(()));
        assert_eq!(statx_args(0x6000, 0x7ff), Err(-EINVAL));
        assert_eq!(statx_args(0x200, 0x7ff), Err(-EINVAL));
        assert_eq!(statx_args(0, 0x8000_0000), Err(-EINVAL));
        // syscall ints: upper 32 bits are ignored by Linux.
        assert_eq!(statx_args(1 << 40, 1 << 63), Ok(()));
    }
}

/// Panic-freedom for every argument decoder above over all 2^64 inputs, and
/// each accepts exactly Linux's domain (the mutant gate
/// `scripts/kani-nopanic-mutants.sh` flips each bound and must fail).
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_argcheck_total_and_exact() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        assert_eq!(iovcnt(a).is_ok(), a <= UIO_MAXIOV);
        if let Ok(n) = iovcnt(a) {
            assert!(n as u64 == a);
        }
        assert_eq!(getrandom_flags(a).is_ok(), a <= 5 && a != 6);
        assert_eq!(access_args(a, b).is_ok(), a <= 7 && b & !0x1300 == 0);
        assert_eq!(socketpair_domain(a).is_ok(), a == 1);
        assert_eq!(mmap_type(a).is_ok(), a & 3 != 0);
        assert_eq!(file_pos(a).is_ok(), a <= i64::MAX as u64);
        let (f, m) = (a as u32, b as u32);
        assert_eq!(
            statx_args(a, b).is_ok(),
            f & !0x7900 == 0 && f & 0x6000 != 0x6000 && m < 0x8000_0000
        );
        for r in [
            iovcnt(a).map(|_| ()),
            getrandom_flags(a),
            access_args(a, b),
            socketpair_domain(a),
            mmap_type(a),
            file_pos(a),
            statx_args(a, b),
        ] {
            if let Err(e) = r {
                assert!(e == -EINVAL || e == -EOPNOTSUPP || e == -EAFNOSUPPORT);
            }
        }
    }
}
