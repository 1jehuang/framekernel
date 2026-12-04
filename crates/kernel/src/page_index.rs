//! Per-file page index for the shared read-only CAS page cache.
//!
//! Replaces one global `BTreeMap<(file, file_pos), page>` with a map from
//! file to a two-level radix of page slots indexed by `file_pos / PAGE`.
//! A fault costs one lookup keyed by the file (few hundred entries, not
//! ~100k pages) plus two array indexings; a 16-page fault-around window is
//! one file lookup and a slice walk. Each file's payload (the pinned
//! `FileRef`) is stored once, not once per page.
//!
//! Positions that are not page-aligned (never produced by mmap or the ELF
//! loader, kept for exact equivalence with the old index) go to a small
//! per-file side map.
//!
//! The index is host-wide state, not per-tenant state: snapshots never copy
//! it (frames are shared by reference count), so it adds nothing to
//! snapshot/fork cost. `page_index_matches_btreemap` checks that every
//! operation agrees with the old `BTreeMap<(K, usize), V>` index.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

const PAGE: usize = 4096;
/// Slots per leaf chunk (64 pages = 256 KiB of file).
const CHUNK: usize = 64;

struct FileSlots<F, V> {
    payload: F,
    chunks: Vec<Option<Box<[Option<V>; CHUNK]>>>,
    unaligned: BTreeMap<usize, V>,
    pages: usize,
}

impl<F, V> FileSlots<F, V> {
    fn new(payload: F) -> Self {
        FileSlots {
            payload,
            chunks: Vec::new(),
            unaligned: BTreeMap::new(),
            pages: 0,
        }
    }

    #[inline]
    fn get(&self, pos: usize) -> Option<&V> {
        if pos % PAGE != 0 {
            return self.unaligned.get(&pos);
        }
        let i = pos / PAGE;
        self.chunks.get(i / CHUNK)?.as_ref()?[i % CHUNK].as_ref()
    }

    fn slot(&mut self, i: usize) -> &mut Option<V> {
        let c = i / CHUNK;
        if self.chunks.len() <= c {
            self.chunks.resize_with(c + 1, || None);
        }
        &mut self.chunks[c].get_or_insert_with(|| Box::new([const { None }; CHUNK]))[i % CHUNK]
    }

    fn insert(&mut self, pos: usize, v: V) -> Option<V> {
        let old = if pos % PAGE != 0 {
            self.unaligned.insert(pos, v)
        } else {
            self.slot(pos / PAGE).replace(v)
        };
        if old.is_none() {
            self.pages += 1;
        }
        old
    }

    fn remove(&mut self, pos: usize) -> Option<V> {
        let old = if pos % PAGE != 0 {
            self.unaligned.remove(&pos)
        } else {
            let i = pos / PAGE;
            match self.chunks.get_mut(i / CHUNK) {
                Some(Some(ch)) => ch[i % CHUNK].take(),
                _ => None,
            }
        };
        if old.is_some() {
            self.pages -= 1;
        }
        old
    }

    fn drain(self, out: &mut impl FnMut(usize, V)) {
        for (c, ch) in self.chunks.into_iter().enumerate() {
            if let Some(ch) = ch {
                for (j, v) in Vec::from(ch as Box<[Option<V>]>).into_iter().enumerate() {
                    if let Some(v) = v {
                        out((c * CHUNK + j) * PAGE, v);
                    }
                }
            }
        }
        for (pos, v) in self.unaligned {
            out(pos, v);
        }
    }
}

/// `(file key, file_pos) -> V`, with one `F` payload per file.
pub struct PageIndex<K, F, V> {
    files: BTreeMap<K, FileSlots<F, V>>,
    len: usize,
}

impl<K: Ord + Copy, F, V> Default for PageIndex<K, F, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord + Copy, F, V> PageIndex<K, F, V> {
    pub const fn new() -> Self {
        PageIndex {
            files: BTreeMap::new(),
            len: 0,
        }
    }

    /// Cached pages.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Cached files.
    pub fn files(&self) -> usize {
        self.files.len()
    }

    #[inline]
    pub fn get(&self, k: K, pos: usize) -> Option<&V> {
        self.files.get(&k)?.get(pos)
    }

    /// Calls `f(pos, v)` for each page-aligned `pos` in `[lo, hi)` that is
    /// present, in increasing order (one file lookup for the whole window).
    #[inline]
    pub fn for_each_aligned_in(&self, k: K, lo: usize, hi: usize, mut f: impl FnMut(usize, &V)) {
        let Some(fs) = self.files.get(&k) else { return };
        let mut i = lo.div_ceil(PAGE);
        let end = hi.div_ceil(PAGE);
        while i < end {
            let c = i / CHUNK;
            let next = ((c + 1) * CHUNK).min(end);
            match fs.chunks.get(c) {
                None => return,
                Some(None) => {}
                Some(Some(ch)) => {
                    for j in i..next {
                        if let Some(v) = &ch[j % CHUNK] {
                            f(j * PAGE, v);
                        }
                    }
                }
            }
            i = next;
        }
    }

    /// Inserts `v` at `(k, pos)`; `payload` is called only when `k` is new.
    /// Returns the previous value.
    pub fn insert(&mut self, k: K, pos: usize, v: V, payload: impl FnOnce() -> F) -> Option<V> {
        let fs = self
            .files
            .entry(k)
            .or_insert_with(|| FileSlots::new(payload()));
        let old = fs.insert(pos, v);
        if old.is_none() {
            self.len += 1;
        }
        old
    }

    /// Removes `(k, pos)`; drops the file (and its payload) when it has no
    /// pages left.
    pub fn remove(&mut self, k: K, pos: usize) -> Option<V> {
        let fs = self.files.get_mut(&k)?;
        let old = fs.remove(pos);
        if old.is_some() {
            self.len -= 1;
            if fs.pages == 0 {
                self.files.remove(&k);
            }
        }
        old
    }

    /// Removes every file for which `dead(k, payload)` holds, handing each
    /// of its pages to `out`. Returns pages removed.
    pub fn remove_files_where(
        &mut self,
        mut dead: impl FnMut(&K, &F) -> bool,
        mut out: impl FnMut(K, usize, V),
    ) -> usize {
        let keys: Vec<K> = self
            .files
            .iter()
            .filter(|(k, fs)| dead(k, &fs.payload))
            .map(|(k, _)| *k)
            .collect();
        let mut n = 0;
        for k in keys {
            if let Some(fs) = self.files.remove(&k) {
                n += fs.pages;
                fs.drain(&mut |pos, v| out(k, pos, v));
            }
        }
        self.len -= n;
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Every operation on `PageIndex` agrees with the old global
    /// `BTreeMap<(file, file_pos), V>` index, including the fault-around
    /// range scan (old: `range((k, lo)..(k, hi))` filtered to page-aligned
    /// offsets from `lo`, here `lo` is aligned) and whole-file sweeps.
    #[test]
    fn page_index_matches_btreemap() {
        for seed in 1..=64u64 {
            let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut new: PageIndex<usize, usize, u64> = PageIndex::new();
            let mut old: BTreeMap<(usize, usize), u64> = BTreeMap::new();
            for step in 0..4000u64 {
                let k = r.below(6) as usize * 0x40;
                // mostly aligned, near chunk edges, sometimes far or unaligned
                let page = match r.below(8) {
                    0 => r.below(4096) as usize,
                    1 => CHUNK - 1 + r.below(3) as usize,
                    _ => r.below(200) as usize,
                };
                let pos = page * PAGE
                    + if r.below(20) == 0 {
                        1 + r.below(4095) as usize
                    } else {
                        0
                    };
                match r.below(10) {
                    0..=3 => {
                        let v = step;
                        assert_eq!(new.insert(k, pos, v, || k), old.insert((k, pos), v));
                    }
                    4 => assert_eq!(new.remove(k, pos), old.remove(&(k, pos))),
                    5..=7 => assert_eq!(new.get(k, pos), old.get(&(k, pos))),
                    8 => {
                        let lo = (page & !15) * PAGE;
                        let hi = lo + 16 * PAGE;
                        let mut a = Vec::new();
                        new.for_each_aligned_in(k, lo, hi, |p, v| a.push((p, *v)));
                        let b: Vec<(usize, u64)> = old
                            .range((k, lo)..(k, hi))
                            .filter(|((_, p), _)| (p - lo) % PAGE == 0)
                            .map(|((_, p), v)| (*p, *v))
                            .collect();
                        assert_eq!(a, b);
                    }
                    _ => {
                        let victim = r.below(6) as usize * 0x40;
                        let mut a = Vec::new();
                        let n = new.remove_files_where(
                            |f, payload| {
                                assert_eq!(f, payload);
                                *f == victim
                            },
                            |f, p, v| a.push((f, p, v)),
                        );
                        let b: Vec<(usize, usize, u64)> = old
                            .range((victim, 0)..(victim + 1, 0))
                            .map(|((f, p), v)| (*f, *p, *v))
                            .collect();
                        old.retain(|(f, _), _| *f != victim);
                        a.sort();
                        assert_eq!(n, b.len());
                        assert_eq!(a, b);
                    }
                }
                assert_eq!(new.len(), old.len());
                let files: alloc::collections::BTreeSet<usize> =
                    old.keys().map(|(f, _)| *f).collect();
                assert_eq!(new.files(), files.len(), "empty files are dropped");
            }
        }
    }
}
