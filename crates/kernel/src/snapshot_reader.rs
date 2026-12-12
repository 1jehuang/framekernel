//! Bounds-checked little-endian reader under every snapshot-image decoder
//! (`snapshot_image`). Verus (`crates/kernel/verus/snapshot_reader.rs`)
//! proves, for inputs of ANY length: no operation panics, a successful read
//! consumes exactly its width from the front, a failed read consumes
//! nothing it should not, and `count` never exceeds `max` or the bytes left.
//! `bytes` returns exactly the payload named by the little-endian prefix,
//! leaving the original suffix intact even on rejection (only a complete
//! prefix is consumed on error).
//! The decoders are loops of finite compositions of these operations (Kani
//! step harnesses in `proofs.rs`), so decode is panic-free and every
//! allocation is bounded by the input at every length.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

// The kernel is no_std; the Verus root is a std crate with `Vec` in its prelude
// and no `extern crate alloc`, so the import must be cfg-gated.
#[cfg(not(verus_keep_ghost))]
use alloc::vec::Vec;

/// Why a read failed (mapped to `snapshot_image::ImageError`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ReadErr {
    Truncated,
    TooLarge,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Reader<'a> {
    pub(crate) b: &'a [u8],
}

/// libcore `split_at` (trusted: its contract is exactly this).
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires n <= b.len(),
    ensures r.0.len() == n, r.1.len() == b.len() - n,
        r.0@ == b@.subrange(0, n as int), r.1@ == b@.subrange(n as int, b@.len() as int),
))]
fn split<'a>(b: &'a [u8], n: usize) -> (&'a [u8], &'a [u8]) {
    b.split_at(n)
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<'a> Reader<'a> {
    /// The next `n` bytes.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r {
            Ok(h) => n <= old(self).b.len() && h.len() == n
                && h@ == old(self).b@.subrange(0, n as int)
                && final(self).b@ == old(self).b@.subrange(n as int, old(self).b@.len() as int),
            Err(e) => e == ReadErr::Truncated && old(self).b.len() < n
                && final(self).b@ == old(self).b@,
        },
    ))]
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], ReadErr> {
        if self.b.len() < n {
            return Err(ReadErr::Truncated);
        }
        let (h, t) = split(self.b, n);
        self.b = t;
        Ok(h)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r {
            Ok(x) => old(self).b.len() >= 1
                && x == old(self).b@[0]
                && final(self).b@ == old(self).b@.skip(1),
            Err(e) => e == ReadErr::Truncated && old(self).b.len() < 1
                && final(self).b@ == old(self).b@,
        },
    ))]
    pub(crate) fn u8(&mut self) -> Result<u8, ReadErr> {
        let h = self.take(1)?;
        Ok(h[0])
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r {
            Ok(x) => old(self).b.len() >= 8
                && x == vstd::bytes::spec_u64_from_le_bytes(old(self).b@.subrange(0, 8))
                && final(self).b@ == old(self).b@.skip(8),
            Err(e) => e == ReadErr::Truncated && old(self).b.len() < 8
                && final(self).b@ == old(self).b@,
        },
    ))]
    pub(crate) fn u64(&mut self) -> Result<u64, ReadErr> {
        let h = self.take(8)?;
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(h);
        Ok(u64::from_le_bytes(bytes))
    }

    /// A count bounded by `max` (and by the bytes left, at >= 1 byte each).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).b.len() <= old(self).b.len(),
            match r {
                Ok(n) => n <= max && n <= final(self).b.len()
                    && old(self).b.len() >= 8
                    && n == vstd::bytes::spec_u64_from_le_bytes(old(self).b@.subrange(0, 8))
                    && final(self).b@ == old(self).b@.skip(8),
                Err(e) => if old(self).b.len() < 8 {
                    e == ReadErr::Truncated && final(self).b@ == old(self).b@
                } else {
                    let n = vstd::bytes::spec_u64_from_le_bytes(old(self).b@.subrange(0, 8));
                    final(self).b@ == old(self).b@.skip(8)
                        && (if n > max { e == ReadErr::TooLarge }
                            else { n > final(self).b.len() && e == ReadErr::Truncated })
                },
            },
    ))]
    pub(crate) fn count(&mut self, max: usize) -> Result<usize, ReadErr> {
        let n = self.u64()?;
        if n > max as u64 {
            return Err(ReadErr::TooLarge);
        }
        if n > self.b.len() as u64 {
            return Err(ReadErr::Truncated);
        }
        Ok(n as usize)
    }

    /// A length-prefixed byte string of at most `max` bytes.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).b.len() <= old(self).b.len(),
            match r {
                Ok(s) => s.len() <= max && 8 + s.len() <= old(self).b.len()
                    && s.len() == vstd::bytes::spec_u64_from_le_bytes(old(self).b@.subrange(0, 8))
                    && s@ == old(self).b@.subrange(8, 8 + s.len())
                    && final(self).b@ == old(self).b@.skip(8 + s.len()),
                Err(e) => if old(self).b.len() < 8 {
                    e == ReadErr::Truncated && final(self).b@ == old(self).b@
                } else {
                    let n = vstd::bytes::spec_u64_from_le_bytes(old(self).b@.subrange(0, 8));
                    final(self).b@ == old(self).b@.skip(8)
                        && (if n > max { e == ReadErr::TooLarge }
                            else { n > final(self).b.len() && e == ReadErr::Truncated })
                },
            },
    ))]
    pub(crate) fn bytes(&mut self, max: usize) -> Result<&'a [u8], ReadErr> {
        let n = self.count(max)?;
        self.take(n)
    }
}

/// Why [`records`] stopped: a record decoder failed, or it returned without
/// consuming input (impossible for every production record, each at least
/// 8 bytes; checked at run time so the bound below needs no step contract).
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum SeqErr<E> {
    Step(E),
    Stall,
}

/// Decode `n` records with `step` (input, carried state) -> (record, state,
/// rest). The loop shape of every snapshot section decoder. Verus proves
/// for inputs of ANY length and ANY `n`: it never panics, each record
/// consumes at least one byte, so on success `n` records fit in the bytes
/// consumed, the result has exactly `n` records, and the up-front capacity
/// is at most `cap` (allocation is bounded by the input, not by `n`).
/// Per-record panic freedom is the step's own proof (Kani step harnesses).
#[cfg_attr(verus_keep_ghost, verus_spec(res =>
    requires
        forall|x: &'a [u8], s: S| step.requires((x, s)),
    ensures
        final(r).b.len() <= old(r).b.len(),
        match res {
            Ok(v) => v.len() == n && n + final(r).b.len() <= old(r).b.len(),
            Err(_) => true,
        },
))]
pub(crate) fn records<'a, T, S: Copy, E, F>(
    r: &mut Reader<'a>,
    n: usize,
    cap: usize,
    init: S,
    step: F,
) -> Result<Vec<T>, SeqErr<E>>
where
    F: Fn(&'a [u8], S) -> Result<(T, S, &'a [u8]), E>,
{
    let mut v: Vec<T> = Vec::with_capacity(if n < cap { n } else { cap });
    let mut s = init;
    let start = r.b.len();
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= n,
            v.len() == i,
            start == old(r).b.len(),
            r.b.len() + i <= start,
            forall|x: &'a [u8], s: S| step.requires((x, s)),
        decreases n - i,
    ))]
    while i < n {
        let before = r.b.len();
        match step(r.b, s) {
            Err(e) => return Err(SeqErr::Step(e)),
            Ok((x, ns, rest)) => {
                if rest.len() >= before {
                    return Err(SeqErr::Stall);
                }
                r.b = rest;
                s = ns;
                v.push(x);
            }
        }
        i += 1;
    }
    Ok(v)
}
