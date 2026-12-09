//! Frame-backed file contents for the RAM VFS (tmpfs/page cache).
//!
//! File bytes live in `hal::pagebuf::PageBuf` frames from the unified
//! physical allocator rather than one contiguous kernel-heap allocation, so a
//! large build tree (`target/`) costs frames, not heap (ARCHITECTURE
//! invariant 5). Pages are `Arc`-shared: cloning a file (snapshot, fork,
//! `write_file_arc`) is O(pages) refcount bumps, and a write copies only the
//! pages it touches.

use alloc::sync::Arc;
use alloc::vec::Vec;
use hal::pagebuf::PageBuf;

const PAGE: usize = 4096;

#[derive(Clone, Default)]
pub struct FileData {
    len: usize,
    pages: Vec<Arc<PageBuf>>,
    digest: DigestCache,
}

/// Memoized `FileData::digest` (SHA-256 is ~14 us per 4 KiB page in
/// software, so an unchanged mapped file is hashed once, not per image
/// export/import). Every content or length change goes through
/// `invalidate` (`page_mut`, `reserve_pages`, `set_len`). Racing readers may
/// both compute and store the same value; a reader trusts the words only
/// after observing `ok` with Acquire.
#[derive(Default)]
struct DigestCache {
    ok: core::sync::atomic::AtomicBool,
    w: [core::sync::atomic::AtomicU64; 4],
}

impl DigestCache {
    const fn new() -> Self {
        use core::sync::atomic::{AtomicBool, AtomicU64};
        Self {
            ok: AtomicBool::new(false),
            w: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
        }
    }
    fn get(&self) -> Option<crate::cas::CasDigest> {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        if !self.ok.load(Acquire) {
            return None;
        }
        Some(crate::cas::CasDigest(core::array::from_fn(|i| {
            self.w[i].load(Relaxed)
        })))
    }
    fn put(&self, d: crate::cas::CasDigest) {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        for (a, v) in self.w.iter().zip(d.0) {
            a.store(v, Relaxed);
        }
        self.ok.store(true, Release);
    }
    fn invalidate(&mut self) {
        *self.ok.get_mut() = false;
    }
}

impl Clone for DigestCache {
    fn clone(&self) -> Self {
        let c = Self::new();
        if let Some(d) = self.get() {
            c.put(d);
        }
        c
    }
}

impl core::fmt::Debug for FileData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FileData({} bytes)", self.len)
    }
}

impl PartialEq<[u8]> for FileData {
    fn eq(&self, other: &[u8]) -> bool {
        self.len == other.len()
            && (0..self.pages.len())
                .all(|i| self.page(i) == &other[i * PAGE..(i * PAGE + PAGE).min(self.len)])
    }
}

impl PartialEq for FileData {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len
            && (0..self.pages.len()).all(|i| {
                Arc::ptr_eq(&self.pages[i], &other.pages[i]) || self.page(i) == other.page(i)
            })
    }
}

impl Eq for FileData {}

impl<const N: usize> PartialEq<[u8; N]> for FileData {
    fn eq(&self, other: &[u8; N]) -> bool {
        *self == other[..]
    }
}

impl PartialEq<Vec<u8>> for FileData {
    fn eq(&self, other: &Vec<u8>) -> bool {
        *self == other[..]
    }
}

impl FileData {
    pub const fn new() -> Self {
        Self {
            len: 0,
            pages: Vec::new(),
            digest: DigestCache::new(),
        }
    }

    /// Non-owning witness for the one-page exit/reap boot fixtures.
    pub(crate) fn exit_selftest_page(&self) -> Option<alloc::sync::Weak<PageBuf>> {
        let [page] = self.pages.as_slice() else {
            return None;
        };
        Some(Arc::downgrade(page))
    }

    /// Copy `bytes` into fresh frames. `None` when physical memory runs out.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut f = Self::new();
        f.write_at(0, bytes)?;
        Some(f)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes of page `i` that belong to the file (the last page is partial).
    pub fn page(&self, i: usize) -> &[u8] {
        let Some(p) = self.pages.get(i) else {
            return &[];
        };
        let end = self.len.saturating_sub(i * PAGE).min(PAGE);
        &p.as_slice()[..end]
    }

    /// Copy up to `buf.len()` bytes from `off`; returns the count (0 at EOF).
    pub fn read_at(&self, off: usize, buf: &mut [u8]) -> usize {
        if off >= self.len {
            return 0;
        }
        let n = buf.len().min(self.len - off);
        let mut done = 0;
        while done < n {
            let pos = off + done;
            let src = &self.pages[pos / PAGE].as_slice()[pos % PAGE..];
            let k = src.len().min(n - done);
            buf[done..done + k].copy_from_slice(&src[..k]);
            done += k;
        }
        n
    }

    /// Write `data` at `off`, growing (zero-filled) as needed. Shared pages
    /// are copied before modification. `None` on frame exhaustion (the file
    /// keeps whatever prefix was written, like a short write).
    pub fn write_at(&mut self, off: usize, data: &[u8]) -> Option<()> {
        let end = off.checked_add(data.len())?;
        self.reserve_pages(end.div_ceil(PAGE))?;
        let mut done = 0;
        while done < data.len() {
            let pos = off + done;
            let page = self.page_mut(pos / PAGE)?;
            let k = (PAGE - pos % PAGE).min(data.len() - done);
            page[pos % PAGE..pos % PAGE + k].copy_from_slice(&data[done..done + k]);
            done += k;
        }
        self.len = self.len.max(end);
        Some(())
    }

    /// Linux `truncate`: shrink drops pages and zeroes the tail of the last
    /// one; grow reads back as zeros.
    pub fn set_len(&mut self, len: usize) -> Option<()> {
        self.digest.invalidate();
        if len < self.len {
            self.pages.truncate(len.div_ceil(PAGE));
            if len % PAGE != 0 {
                let tail = len % PAGE;
                self.page_mut(len / PAGE)?[tail..].fill(0);
            }
        } else {
            self.reserve_pages(len.div_ceil(PAGE))?;
        }
        self.len = len;
        Some(())
    }

    /// The contiguous run of file bytes starting at `off`, up to the end of
    /// its page (empty at or past EOF). Iterate with it to avoid a bounce copy.
    pub fn chunk(&self, off: usize) -> &[u8] {
        if off >= self.len {
            return &[];
        }
        &self.page(off / PAGE)[off % PAGE..]
    }

    /// Visit `[start, end)` (which must lie within `len`) as writable
    /// page-bounded slices, breaking CoW sharing only for touched pages.
    /// `f` gets the offset relative to `start`. Fails with `None` on OOM.
    pub fn try_for_each_mut<E>(
        &mut self,
        start: usize,
        end: usize,
        mut f: impl FnMut(usize, &mut [u8]) -> Result<(), E>,
    ) -> Option<Result<(), E>> {
        debug_assert!(start <= end && end <= self.len);
        let mut pos = start;
        while pos < end {
            let n = (PAGE - pos % PAGE).min(end - pos);
            let page = self.page_mut(pos / PAGE)?;
            if let Err(e) = f(pos - start, &mut page[pos % PAGE..pos % PAGE + n]) {
                return Some(Err(e));
            }
            pos += n;
        }
        Some(Ok(()))
    }

    /// Exact content equality, page by page (`cas_admit::same_bytes`).
    /// Dedup and "unchanged" decisions use this, never a digest match.
    pub fn same_content(&self, other: &Self) -> bool {
        self.len() == other.len()
            && self.page_count() == other.page_count()
            && (0..self.page_count())
                .all(|i| crate::cas_admit::same_bytes(self.page(i), other.page(i)))
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    /// Content digest, equal to `CasDigest::of(&self.to_vec())` without the copy.
    /// Memoized until the next mutation (`DigestCache`).
    pub fn digest(&self) -> crate::cas::CasDigest {
        if let Some(d) = self.digest.get() {
            return d;
        }
        let d = crate::cas::CasDigest::of_chunks((0..self.pages.len()).map(|i| self.page(i)));
        self.digest.put(d);
        d
    }

    /// Contiguous copy (tests and cold whole-file consumers).
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.len);
        for i in 0..self.pages.len() {
            v.extend_from_slice(self.page(i));
        }
        v
    }

    fn reserve_pages(&mut self, n: usize) -> Option<()> {
        self.digest.invalidate();
        while self.pages.len() < n {
            self.pages.push(Arc::new(PageBuf::new_zeroed()?));
        }
        Some(())
    }

    fn page_mut(&mut self, i: usize) -> Option<&mut [u8]> {
        self.digest.invalidate();
        let slot = self.pages.get_mut(i)?;
        if Arc::get_mut(slot).is_none() {
            *slot = Arc::new(slot.try_clone()?);
        }
        Some(Arc::get_mut(slot)?.as_mut_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_read_across_pages_and_sparse_growth() {
        let mut f = FileData::new();
        f.write_at(4090, b"0123456789").unwrap();
        assert_eq!(f.len(), 4100);
        let mut b = [9u8; 16];
        assert_eq!(f.read_at(4088, &mut b), 12);
        assert_eq!(&b[..12], b"\0\x000123456789");
        assert_eq!(f.read_at(4100, &mut b), 0);
        assert!(f.page(0)[..4090].iter().all(|&x| x == 0));
        assert_eq!(f.page(1), b"6789");
    }

    #[test]
    fn digest_matches_contiguous() {
        for n in [0, 5, PAGE, PAGE + 33, 3 * PAGE - 1] {
            let v: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
            let f = FileData::from_bytes(&v).unwrap();
            assert_eq!(f.digest(), crate::cas::CasDigest::of(&v));
        }
    }

    /// The memoized digest tracks every mutation path (write, CoW clone
    /// then write, truncate, grow, try_for_each_mut).
    #[test]
    fn digest_cache_invalidated_by_every_mutation() {
        let fresh = |f: &FileData| crate::cas::CasDigest::of(&f.to_vec());
        let mut f = FileData::from_bytes(&[3u8; 9000]).unwrap();
        assert_eq!(f.digest(), fresh(&f));
        let g = f.clone();
        f.write_at(100, b"x").unwrap();
        assert_eq!(f.digest(), fresh(&f));
        assert_eq!(g.digest(), fresh(&g));
        assert_ne!(f.digest(), g.digest());
        f.set_len(4096).unwrap();
        assert_eq!(f.digest(), fresh(&f));
        f.set_len(5000).unwrap();
        assert_eq!(f.digest(), fresh(&f));
        let len = f.len();
        f.try_for_each_mut(0, len, |_, s| {
            s.fill(7);
            Ok::<(), ()>(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(f.digest(), fresh(&f));
    }

    #[test]
    fn chunk_and_for_each_mut_cow() {
        let mut a = FileData::from_bytes(&[3u8; 2 * PAGE + 5]).unwrap();
        let b = a.clone();
        assert_eq!(a.chunk(PAGE - 2).len(), 2);
        assert_eq!(a.chunk(2 * PAGE).len(), 5);
        assert!(a.chunk(2 * PAGE + 5).is_empty());
        let mut seen = Vec::new();
        a.try_for_each_mut::<()>(PAGE - 1, PAGE + 1, |o, s| {
            seen.push((o, s.len()));
            s.fill(9);
            Ok(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(seen, [(0, 1), (1, 1)]);
        assert_eq!(a.to_vec()[PAGE - 2..PAGE + 2], [3, 9, 9, 3]);
        assert!(*b.to_vec() == [3u8; 2 * PAGE + 5][..]);
        assert!(a != b.to_vec()[..] && b == b.to_vec()[..]);
        assert!(Arc::ptr_eq(&a.pages[2], &b.pages[2]));
    }

    #[test]
    fn clone_is_cow_per_page() {
        let mut a = FileData::from_bytes(&[1u8; 3 * PAGE]).unwrap();
        let b = a.clone();
        a.write_at(PAGE, b"x").unwrap();
        assert_eq!(b.page(1)[0], 1);
        assert_eq!(a.page(1)[0], b'x');
        assert!(Arc::ptr_eq(&a.pages[0], &b.pages[0]));
        assert!(!Arc::ptr_eq(&a.pages[1], &b.pages[1]));
    }

    #[test]
    fn truncate_zeroes_tail_then_regrow_reads_zero() {
        let mut f = FileData::from_bytes(&[7u8; PAGE + 10]).unwrap();
        f.set_len(5).unwrap();
        f.set_len(PAGE + 10).unwrap();
        let v = f.to_vec();
        assert_eq!(&v[..5], &[7; 5]);
        assert!(v[5..].iter().all(|&x| x == 0));
    }
}
