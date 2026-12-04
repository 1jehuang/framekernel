//! Sorted, non-overlapping VMA list (Linux `mm->mm_mt`): lookups are a
//! binary search, O(log n) comparisons, instead of a scan of every VMA.
//!
//! Invariant: entries are sorted by `start`, non-empty and pairwise
//! disjoint. A new mapping replaces what it overlaps (Linux `MAP_FIXED`
//! semantics), so "the newest VMA at an address wins" holds by
//! construction. Mutations go through [`VmaList`] methods; the slice it
//! derefs to may change other fields but must not move a VMA's bounds.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};

/// A half-open address span that can be split.
pub(crate) trait Span: Sized {
    fn start(&self) -> u64;
    fn end(&self) -> u64;
    /// Keep `[start, at)` in `self` and return `[at, end)` (file offsets
    /// follow). Requires `start < at < end`.
    fn split_at(&mut self, at: u64) -> Self;
}

pub(crate) struct VmaList<T> {
    v: Vec<T>,
}

impl<T: Clone> Clone for VmaList<T> {
    fn clone(&self) -> Self {
        Self { v: self.v.clone() }
    }
}

impl<T> Default for VmaList<T> {
    fn default() -> Self {
        Self { v: Vec::new() }
    }
}

impl<T> Deref for VmaList<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.v
    }
}

impl<T> DerefMut for VmaList<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.v
    }
}

impl<T: Span> VmaList<T> {
    pub(crate) const fn new() -> Self {
        Self { v: Vec::new() }
    }

    /// Index of the first VMA ending after `addr` (binary search). Adds the
    /// comparisons made to `probes` (ghost cost).
    fn first_ending_after(&self, addr: u64, probes: &mut usize) -> usize {
        self.v.partition_point(|x| {
            *probes += 1;
            x.end() <= addr
        })
    }

    /// Index of the first VMA starting at or after `addr`.
    fn first_starting_at(&self, addr: u64, probes: &mut usize) -> usize {
        self.v.partition_point(|x| {
            *probes += 1;
            x.start() < addr
        })
    }

    fn index_of_counted(&self, addr: u64, probes: &mut usize) -> Option<usize> {
        let i = self.first_ending_after(addr, probes);
        (i < self.v.len() && self.v[i].start() <= addr).then_some(i)
    }

    /// Index of the VMA containing `addr`.
    pub(crate) fn index_of(&self, addr: u64) -> Option<usize> {
        self.index_of_counted(addr, &mut 0)
    }

    /// The VMA containing `addr`: O(log n).
    pub(crate) fn find(&self, addr: u64) -> Option<&T> {
        self.index_of(addr).map(|i| &self.v[i])
    }

    /// The VMA containing `addr`, mutably (bounds must not change).
    pub(crate) fn find_mut(&mut self, addr: u64) -> Option<&mut T> {
        self.index_of(addr).map(|i| &mut self.v[i])
    }

    fn bounds(&self, start: u64, end: u64, probes: &mut usize) -> (usize, usize) {
        let i = self.first_ending_after(start, probes);
        let j = self.first_starting_at(end, probes).max(i);
        (i, j)
    }

    /// The VMAs overlapping `[start, end)`, in address order: O(log n).
    pub(crate) fn overlapping(&self, start: u64, end: u64) -> &[T] {
        let (i, j) = self.bounds(start, end, &mut 0);
        &self.v[i..j]
    }

    /// Does any VMA overlap `[start, end)`? O(log n).
    pub(crate) fn overlaps(&self, start: u64, end: u64) -> bool {
        start < end && !self.overlapping(start, end).is_empty()
    }

    /// Split the VMAs straddling `start` and `end` so `[start, end)` is a
    /// whole run of entries, and return that run's index range.
    fn isolate(&mut self, start: u64, end: u64) -> (usize, usize) {
        if start >= end {
            return (0, 0);
        }
        let (i, mut j) = self.bounds(start, end, &mut 0);
        if i == j {
            return (i, i);
        }
        let mut i = i;
        if self.v[i].start() < start {
            let tail = self.v[i].split_at(start);
            i += 1;
            j += 1;
            self.v.insert(i, tail);
        }
        if self.v[j - 1].end() > end {
            let tail = self.v[j - 1].split_at(end);
            self.v.insert(j, tail);
        }
        (i, j)
    }

    /// Remove `[start, end)`, trimming or splitting straddling VMAs.
    pub(crate) fn carve(&mut self, start: u64, end: u64) {
        let (i, j) = self.isolate(start, end);
        self.v.drain(i..j);
    }

    /// Apply `f` to every VMA piece inside `[start, end)` after splitting
    /// the straddling ones (`mprotect`).
    pub(crate) fn update_range(&mut self, start: u64, end: u64, mut f: impl FnMut(&mut T)) {
        let (i, j) = self.isolate(start, end);
        self.v[i..j].iter_mut().for_each(&mut f);
    }

    /// Map `vma`, replacing whatever it overlaps (newest wins). Returns its
    /// index. O(log n) comparisons plus the vector shift.
    pub(crate) fn insert(&mut self, vma: T) -> usize {
        if vma.start() >= vma.end() {
            return self.v.len();
        }
        self.carve(vma.start(), vma.end());
        let i = self.first_starting_at(vma.start(), &mut 0);
        self.v.insert(i, vma);
        i
    }

    /// Is the list sorted and disjoint? (tests)
    #[cfg(test)]
    pub(crate) fn well_formed(&self) -> bool {
        self.v.iter().all(|x| x.start() < x.end())
            && self.v.windows(2).all(|w| w[0].end() <= w[1].start())
    }
}

impl<T: Span> FromIterator<T> for VmaList<T> {
    fn from_iter<I: IntoIterator<Item = T>>(it: I) -> Self {
        let mut l = Self::new();
        for x in it {
            l.insert(x);
        }
        l
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    struct S(u64, u64, u64); // start, end, tag (offset-like)

    impl Span for S {
        fn start(&self) -> u64 {
            self.0
        }
        fn end(&self) -> u64 {
            self.1
        }
        fn split_at(&mut self, at: u64) -> Self {
            let t = S(at, self.1, self.2 + (at - self.0));
            self.1 = at;
            t
        }
    }

    /// Reference model: a push-ordered list where the newest VMA at an
    /// address wins (the old `Vec<Vma>` semantics).
    fn model_find(m: &[S], a: u64) -> Option<u64> {
        let s = m.iter().rev().find(|s| s.0 <= a && a < s.1)?;
        (s.2 != u64::MAX).then(|| s.2 + (a - s.0))
    }

    #[test]
    fn insert_carve_match_newest_wins_model() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for _ in 0..200 {
            let mut l = VmaList::new();
            let mut model: Vec<S> = Vec::new();
            for k in 0..24 {
                let a = rnd(64);
                let b = a + 1 + rnd(12);
                if rnd(4) == 0 {
                    l.carve(a, b);
                    model.push(S(a, b, u64::MAX)); // hole marker
                } else {
                    let tag = 1000 * (k + 1);
                    l.insert(S(a, b, tag));
                    model.push(S(a, b, tag));
                }
                assert!(l.well_formed());
                for x in 0..80 {
                    let want = model_find(&model, x);
                    let got = l.find(x).map(|s| s.2 + (x - s.0));
                    assert_eq!(got, want, "addr {x}");
                    assert_eq!(l.overlaps(x, x + 1), want.is_some());
                }
            }
        }
    }

    #[test]
    fn update_range_splits_only_the_edges() {
        let mut l: VmaList<S> = [S(0, 10, 0), S(10, 20, 100)].into_iter().collect();
        l.update_range(5, 15, |s| s.2 += 1);
        assert_eq!(
            &l[..],
            &[S(0, 5, 0), S(5, 10, 6), S(10, 15, 101), S(15, 20, 105)]
        );
        assert!(l.well_formed());
    }

    /// K-a cost: find/overlaps (mmap NOREPLACE, range_is_mapped, the fault
    /// path) make at most ceil(log2(n+1)) comparisons per binary search,
    /// not n. A linear-scan mutant makes up to n.
    #[test]
    fn lookup_is_logarithmic() {
        let n = 4096u64;
        let l: VmaList<S> = (0..n).map(|i| S(i * 2, i * 2 + 1, 0)).collect();
        let bound = (64 - n.leading_zeros()) as usize; // ceil(log2(n+1))
        for a in [0, 1, 2, 4095, 4096, 8190, 8191, 9000] {
            let mut p = 0;
            let _ = l.index_of_counted(a, &mut p);
            assert!(p <= bound, "find({a}): {p} probes > {bound}");
            let mut p = 0;
            let _ = l.bounds(a, a + 7, &mut p);
            assert!(p <= 2 * bound, "overlaps({a}): {p} probes");
        }
    }
}
