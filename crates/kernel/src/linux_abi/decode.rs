//! Panic-free little-endian field decoders for syscall argument buffers
//! (msghdr, iovec, timespec, pollfd, cmsg chains, flock, ...).
//!
//! Every reader is total: it never indexes out of bounds or unwraps, for any
//! slice and any offset. A read that does not fit returns 0 (fixed-layout
//! callers always read in-bounds constant offsets, so the fallback is dead
//! there and the value is exact; proved by the Kani harnesses below).
//! `cmsg_next` walks a userspace control-message chain and only ever yields
//! payload ranges inside the buffer.

use core::ops::Range;

#[inline]
fn bytes<const N: usize>(b: &[u8], o: usize) -> [u8; N] {
    match o.checked_add(N).and_then(|e| b.get(o..e)) {
        Some(s) => {
            let mut a = [0u8; N];
            a.copy_from_slice(s);
            a
        }
        None => [0u8; N],
    }
}

#[inline]
pub(crate) fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes(bytes(b, o))
}
#[inline]
pub(crate) fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(bytes(b, o))
}
#[inline]
pub(crate) fn i32_at(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes(bytes(b, o))
}
#[inline]
pub(crate) fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(bytes(b, o))
}
#[inline]
pub(crate) fn i64_at(b: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(bytes(b, o))
}

/// One parsed `struct cmsghdr` (Linux x86_64: 8-byte len, 4-byte level,
/// 4-byte type, payload, next header aligned to 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cmsg {
    pub level: i32,
    pub kind: i32,
    pub data: Range<usize>,
}

/// Parse the control message at `*off` and advance `*off`. `Ok(None)` ends
/// the chain (fewer than 16 bytes left), `Err(())` is Linux's EINVAL for a
/// `cmsg_len` below the header size or past the end of the buffer.
pub(crate) fn cmsg_next(ctl: &[u8], off: &mut usize) -> Result<Option<Cmsg>, ()> {
    let o = *off;
    let left = match ctl.len().checked_sub(o) {
        Some(l) if l >= 16 => l,
        _ => return Ok(None),
    };
    let clen = u64_at(ctl, o);
    if clen < 16 || clen > left as u64 {
        return Err(());
    }
    let clen = clen as usize;
    let c = Cmsg {
        level: i32_at(ctl, o + 8),
        kind: i32_at(ctl, o + 12),
        data: o + 16..o + clen,
    };
    // clen <= left <= len, so neither sum overflows.
    *off = o + ((clen + 7) & !7);
    Ok(Some(c))
}

/// One `struct iovec` (base, len) at index `i` of a raw user iovec array.
#[inline]
pub(crate) fn iovec_at(raw: &[u8], i: usize) -> (u64, u64) {
    let o = i.saturating_mul(16);
    // A truncated trailing entry is not an iovec: decode it as empty.
    if raw.len() / 16 <= i {
        return (0, 0);
    }
    (u64_at(raw, o), u64_at(raw, o + 8))
}

/// Linux `import_iovec` length rule: the running sum of `iov_len` must stay
/// within `ssize_t` (MAX_RW_COUNT clamping happens later), else EINVAL.
/// Returns the total. Work is one pass over `raw.len() / 16` entries.
pub(crate) fn iovec_total(raw: &[u8]) -> Result<u64, ()> {
    let mut total = 0u64;
    for i in 0..raw.len() / 16 {
        let (_, len) = iovec_at(raw, i);
        total = match total.checked_add(len) {
            Some(t) if t <= i64::MAX as u64 => t,
            _ => return Err(()),
        };
    }
    Ok(total)
}

/// Linux x86_64 `struct epoll_event` is packed: `events: u32`, `data: u64`.
#[inline]
pub(crate) fn epoll_event(ev: &[u8]) -> (u32, u64) {
    (u32_at(ev, 0), u64_at(ev, 4))
}

/// `ioctl(FIONBIO, int *)`: nonzero enables O_NONBLOCK.
#[inline]
pub(crate) fn ioctl_int_flag(arg: &[u8]) -> bool {
    i32_at(arg, 0) != 0
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// iovec decode: any bytes, panic-free, bounded work, and `iovec_total`
    /// is exactly the ssize_t-checked sum of the entry lengths.
    #[kani::proof]
    #[kani::unwind(17)]
    fn prove_iovec_total_exact() {
        let buf: [u8; 48] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let raw = &buf[..len];
        let n = len / 16;
        let l0 = if n > 0 { iovec_at(raw, 0).1 as u128 } else { 0 };
        let l1 = if n > 1 { iovec_at(raw, 1).1 as u128 } else { 0 };
        let l2 = if n > 2 { iovec_at(raw, 2).1 as u128 } else { 0 };
        // prefix sums must each fit; with non-negative terms the final sum
        // fitting implies every prefix fits.
        let sum = l0 + l1 + l2;
        match iovec_total(raw) {
            Ok(t) => assert!(t as u128 == sum && sum <= i64::MAX as u128),
            Err(()) => assert!(sum > i64::MAX as u128),
        }
        let i: usize = kani::any();
        let (b, l) = iovec_at(raw, i);
        if i < n {
            assert!(b == u64::from_le_bytes(buf[i * 16..i * 16 + 8].try_into().unwrap()));
            assert!(l == u64::from_le_bytes(buf[i * 16 + 8..i * 16 + 16].try_into().unwrap()));
        } else {
            assert!(b == 0 && l == 0);
        }
    }

    /// epoll_event / ioctl int args: total on any length, exact packed layout.
    #[kani::proof]
    fn prove_epoll_ioctl_args_exact() {
        let buf: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let (ev, data) = epoll_event(&buf[..len]);
        if len == 12 {
            assert!(ev == u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
            assert!(data == u64::from_le_bytes(buf[4..12].try_into().unwrap()));
        }
        let on = ioctl_int_flag(&buf[..len]);
        if len >= 4 {
            assert!(on == (buf[0] | buf[1] | buf[2] | buf[3] != 0));
        }
    }

    /// Any slice, any offset: no panic, and an in-range read is the exact
    /// little-endian value (an out-of-range read is 0).
    #[kani::proof]
    fn prove_le_readers_total_and_exact() {
        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let b = &buf[..len];
        let o: usize = kani::any();
        let v = u64_at(b, o);
        if o <= len && len - o >= 8 {
            assert!(v == u64::from_le_bytes(buf[o..o + 8].try_into().unwrap()));
        } else {
            assert!(v == 0);
        }
        let w = u32_at(b, o);
        if o <= len && len - o >= 4 {
            assert!(w == u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()));
        } else {
            assert!(w == 0);
        }
        let _ = (u16_at(b, o), i32_at(b, o), i64_at(b, o));
    }

    /// The cmsg walk is panic-free on any bytes and only yields payloads
    /// inside the buffer, with the cursor strictly advancing.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_cmsg_walk_in_bounds() {
        let buf: [u8; 40] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let ctl = &buf[..len];
        let mut off = 0usize;
        for _ in 0..3 {
            let before = off;
            match cmsg_next(ctl, &mut off) {
                Ok(Some(c)) => {
                    assert!(c.data.start == before + 16);
                    assert!(c.data.start <= c.data.end && c.data.end <= len);
                    assert!(off > before && off % 8 == 0);
                    let _ = &ctl[c.data];
                }
                Ok(None) => {
                    assert!(len < before + 16 || before > len);
                    break;
                }
                Err(()) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!(u32_at(&b, 0), 0x04030201);
        assert_eq!(u64_at(&b, 1), 0x0908070605040302);
        assert_eq!(u64_at(&b, 2), 0);
        assert_eq!(u16_at(&b, usize::MAX), 0);
    }

    #[test]
    fn iovec_and_epoll() {
        let mut r = [0u8; 32];
        r[0] = 0x10;
        r[8] = 5;
        r[24..32].copy_from_slice(&(i64::MAX as u64 - 5).to_le_bytes());
        assert_eq!(iovec_at(&r, 0), (0x10, 5));
        assert_eq!(iovec_total(&r), Ok(i64::MAX as u64));
        r[8] = 6;
        assert_eq!(iovec_total(&r), Err(()));
        assert_eq!(iovec_at(&r, usize::MAX), (0, 0));
        let mut e = [0u8; 12];
        e[0] = 1; // EPOLLIN
        e[4] = 7;
        e[11] = 0x80;
        assert_eq!(epoll_event(&e), (1, 0x8000_0000_0000_0007));
        assert!(ioctl_int_flag(&[0, 0, 0, 1]) && !ioctl_int_flag(&[0; 4]));
    }

    #[test]
    fn cmsg_chain() {
        let mut c = [0u8; 40];
        c[0] = 20; // len 20, level 1, type 1, one fd
        c[8] = 1;
        c[12] = 1;
        c[24] = 16; // second header at 24 (20 rounded to 8)
        let mut off = 0;
        let a = cmsg_next(&c, &mut off).unwrap().unwrap();
        assert_eq!((a.level, a.kind, a.data), (1, 1, 16..20));
        assert_eq!(off, 24);
        let b = cmsg_next(&c, &mut off).unwrap().unwrap();
        assert_eq!(b.data, 40..40);
        assert_eq!(cmsg_next(&c, &mut off), Ok(None));
        let mut off = 0;
        c[0] = 41;
        assert_eq!(cmsg_next(&c, &mut off), Err(()));
        c[0] = 15;
        assert_eq!(cmsg_next(&c, &mut off), Err(()));
    }
}
