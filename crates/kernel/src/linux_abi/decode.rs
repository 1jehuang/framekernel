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

#[cfg(kani)]
mod proofs {
    use super::*;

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
