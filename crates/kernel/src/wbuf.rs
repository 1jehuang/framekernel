//! Chunked write-back file buffer.
//!
//! Growing a contiguous `Vec<u8>` while a compiler streams an 8 MiB rlib
//! through `write(2)` reallocates and copies the whole file every doubling
//! (hundreds of MB copied per `cargo build`). Fixed-size chunks never move,
//! so appends cost only the bytes written; the file is made contiguous once,
//! at flush time, directly into the VFS `Arc<[u8]>`.

use alloc::sync::Arc;
use alloc::vec::Vec;

/// Chunk size. Large enough that most files fit in a handful of chunks.
pub const CHUNK: usize = 64 * 1024;

#[derive(Default)]
pub struct ChunkBuf {
    len: usize,
    chunks: Vec<Vec<u8>>,
}

impl ChunkBuf {
    pub fn from_slice(data: &[u8]) -> Self {
        let mut b = Self::default();
        b.resize(data.len());
        b.write_at(0, data);
        b
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Grow (zero-filled) or shrink to `n` bytes.
    pub fn resize(&mut self, n: usize) {
        if n <= self.len {
            self.truncate(n);
            return;
        }
        let mut need = n - self.len;
        while need > 0 {
            if self.chunks.last().is_none_or(|c| c.len() == CHUNK) {
                self.chunks
                    .push(Vec::with_capacity(CHUNK.min(need.next_power_of_two())));
            }
            let last = self.chunks.last_mut().unwrap();
            let take = need.min(CHUNK - last.len());
            if last.capacity() < last.len() + take {
                // Small first chunk grows geometrically up to CHUNK.
                let want = (last.len() + take).next_power_of_two().min(CHUNK);
                last.reserve_exact(want - last.len());
            }
            last.resize(last.len() + take, 0);
            need -= take;
        }
        self.len = n;
    }

    pub fn truncate(&mut self, n: usize) {
        if n >= self.len {
            return;
        }
        let keep = n.div_ceil(CHUNK);
        self.chunks.truncate(keep);
        if let Some(last) = self.chunks.last_mut() {
            last.truncate(n - (keep - 1) * CHUNK);
        }
        self.len = n;
    }

    /// Visit the mutable byte ranges covering `start..end` in order.
    pub fn try_for_each_mut<E>(
        &mut self,
        start: usize,
        end: usize,
        mut f: impl FnMut(usize, &mut [u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        debug_assert!(start <= end && end <= self.len);
        let mut pos = start;
        while pos < end {
            let (ci, off) = (pos / CHUNK, pos % CHUNK);
            let n = (CHUNK - off).min(end - pos);
            f(pos - start, &mut self.chunks[ci][off..off + n])?;
            pos += n;
        }
        Ok(())
    }

    /// Copy `src` to `offset`; the range must already be within `len`.
    pub fn write_at(&mut self, offset: usize, src: &[u8]) {
        let _ = self.try_for_each_mut::<()>(offset, offset + src.len(), |o, dst| {
            dst.copy_from_slice(&src[o..o + dst.len()]);
            Ok(())
        });
    }

    /// The contents as one shared slice (a single copy).
    pub fn to_arc(&self) -> Arc<[u8]> {
        // `repeat_n` is TrustedLen, so this allocates the Arc in place with
        // no intermediate Vec (and without `unsafe` uninit APIs).
        let mut a: Arc<[u8]> = core::iter::repeat_n(0u8, self.len).collect();
        let dst = Arc::get_mut(&mut a).unwrap();
        let mut pos = 0;
        for c in &self.chunks {
            dst[pos..pos + c.len()].copy_from_slice(c);
            pos += c.len();
        }
        debug_assert_eq!(pos, self.len);
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn chunked_writes_match_contiguous_model() {
        let mut model: Vec<u8> = Vec::new();
        let mut b = ChunkBuf::from_slice(b"seed");
        model.extend_from_slice(b"seed");
        let mut x = 7u32;
        for _ in 0..400 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let off = (x as usize >> 3) % (model.len() + 3 * CHUNK / 2);
            let n = (x as usize >> 13) % (CHUNK + 5000);
            let byte = x as u8;
            let end = off + n;
            if end > model.len() {
                model.resize(end, 0);
                b.resize(end);
            }
            model[off..end].fill(byte);
            b.write_at(off, &vec![byte; n]);
            if x % 17 == 0 {
                let t = model.len() / 2;
                model.truncate(t);
                b.truncate(t);
            }
            assert_eq!(b.len(), model.len());
        }
        assert_eq!(&*b.to_arc(), &model[..]);
        let mut seen = 0;
        b.try_for_each_mut::<()>(3, model.len(), |o, s| {
            assert_eq!(o, seen);
            assert_eq!(s, &model[3 + o..3 + o + s.len()]);
            seen += s.len();
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, model.len() - 3);
    }
}
