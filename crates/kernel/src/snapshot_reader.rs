//! Bounds-checked little-endian reader under every snapshot-image decoder
//! (`snapshot_image`). Verus (`crates/kernel/verus/snapshot_reader.rs`)
//! proves, for inputs of ANY length: no operation panics, a successful read
//! consumes exactly its width from the front, a failed read consumes
//! nothing it should not, and `count` never exceeds `max` or the bytes left.
//! The decoders are loops of finite compositions of these operations (Kani
//! step harnesses in `proofs.rs`), so decode is panic-free and every
//! allocation is bounded by the input at every length.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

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
            Ok(_) => old(self).b.len() >= 1 && final(self).b.len() == old(self).b.len() - 1,
            Err(_) => final(self).b@ == old(self).b@,
        },
    ))]
    pub(crate) fn u8(&mut self) -> Result<u8, ReadErr> {
        let h = self.take(1)?;
        Ok(h[0])
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures match r {
            Ok(_) => old(self).b.len() >= 8 && final(self).b.len() == old(self).b.len() - 8,
            Err(_) => final(self).b@ == old(self).b@,
        },
    ))]
    pub(crate) fn u64(&mut self) -> Result<u64, ReadErr> {
        let h = self.take(8)?;
        Ok(u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]))
    }

    /// A count bounded by `max` (and by the bytes left, at >= 1 byte each).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).b.len() <= old(self).b.len(),
            match r {
                Ok(n) => n <= max && n <= final(self).b.len()
                    && final(self).b.len() + 8 == old(self).b.len(),
                Err(_) => true,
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
                Ok(s) => s.len() <= max && final(self).b.len() + 8 + s.len() == old(self).b.len(),
                Err(_) => true,
            },
    ))]
    pub(crate) fn bytes(&mut self, max: usize) -> Result<&'a [u8], ReadErr> {
        let n = self.count(max)?;
        self.take(n)
    }
}
