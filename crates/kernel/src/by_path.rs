//! K-b3: the `ByPath` reverse index (`path -> ino` overrides plus
//! `ino -> paths`), with its consistency proved by Verus (root
//! `crates/kernel/verus/by_path.rs`).
//!
//! [`Rev`] is the only code that edits the two maps, and its well-formedness (`wf`, required and re-established by every mutator)
//! is: `fwd(p) == i` exactly when `(i, p)` is in the reverse relation. So
//! the names rollback re-homing probes for inode `ino` (`ByPath::paths_of`,
//! the relation's `ino` row) are exactly the paths the forward map gives `ino` (lemma
//! [`Rev::paths_exact`]): the rollback candidate count
//! `n_fd = 2 + |names(ino)| + |paths_of(ino)|` contains no table scan and no
//! stale or missing name.
//!
//! Trusted glue: the [`Store`] implementation over std `BTreeMap` /
//! `BTreeSet` (`vfs.rs`, `Maps`) meets the map/relation specs below; Verus
//! has no std BTreeMap spec here, so that layer is reviewed and unit-tested
//! (`by_path_reverse_index_stays_consistent`), not proved.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Fresh inode numbers for [`Rev::reissue`] (any values, no spec).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Issue {
    fn next(&mut self) -> u64;
}

/// Forward map `fwd: K -> u64` and reverse relation `has(ino, p)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Store: Sized {
    type K;
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn fwd(&self) -> Map<Self::K, u64>;
        uninterp spec fn has(&self, i: u64, p: Self::K) -> bool;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r.fwd() == Map::<Self::K, u64>::empty(),
        forall|i: u64, p: Self::K| !#[trigger] r.has(i, p),
    ))]
    fn empty() -> Self;

    /// `fwd[k] = v`, returning the old value. Reverse relation unchanged.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        final(self).fwd() == old(self).fwd().insert(*k, v),
        r == (if old(self).fwd().dom().contains(*k) { Some(old(self).fwd()[*k]) } else { None }),
        forall|i: u64, p: Self::K| #[trigger] final(self).has(i, p) == old(self).has(i, p),
    ))]
    fn fwd_set(&mut self, k: &Self::K, v: u64) -> Option<u64>;

    /// Add `(ino, k)` to the reverse relation.
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).fwd() == old(self).fwd(),
        forall|i: u64, p: Self::K| #[trigger] final(self).has(i, p)
            == (old(self).has(i, p) || (i == ino && p == *k)),
    ))]
    fn rev_add(&mut self, k: &Self::K, ino: u64);

    /// Remove `(ino, k)` from the reverse relation.
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).fwd() == old(self).fwd(),
        forall|i: u64, p: Self::K| #[trigger] final(self).has(i, p)
            == (old(self).has(i, p) && !(i == ino && p == *k)),
    ))]
    fn rev_del(&mut self, k: &Self::K, ino: u64);

    /// Remove and return (without duplicates) every `p` with `has(ino, p)`.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        final(self).fwd() == old(self).fwd(),
        forall|i: u64, p: Self::K| #[trigger] final(self).has(i, p)
            == (old(self).has(i, p) && i != ino),
        r@.no_duplicates(),
        forall|p: Self::K| r@.contains(p) == #[trigger] old(self).has(ino, p),
    ))]
    fn rev_take(&mut self, ino: u64) -> alloc::vec::Vec<Self::K>;
}

/// The reverse index: a [`Store`] whose relation mirrors its forward map.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Debug)]
pub(crate) struct Rev<S: Store> {
    s: S,
}

#[cfg(verus_keep_ghost)]
verus! {
/// `has` is exactly the graph of `fwd`, inverted.
pub(crate) open spec fn cons<S: Store>(s: S) -> bool {
    &&& forall|p: S::K| s.fwd().dom().contains(p) ==> #[trigger] s.has(s.fwd()[p], p)
    &&& forall|i: u64, p: S::K| #[trigger] s.has(i, p)
        ==> s.fwd().dom().contains(p) && s.fwd()[p] == i
}

impl<S: Store> Rev<S> {
    pub(crate) closed spec fn view_store(self) -> S { self.s }

    /// Well-formed: the relation is the inverse of the forward map. Every
    /// mutator of [`Rev`] requires and re-establishes it (fields private).
    pub(crate) closed spec fn wf(self) -> bool { cons(self.s) }

    /// The names the reverse index gives `i` are exactly the paths the
    /// forward map sends to `i`.
    pub(crate) proof fn paths_exact(self, i: u64, p: S::K)
        requires self.wf(),
        ensures
            self.view_store().has(i, p) <==> (self.view_store().fwd().dom().contains(p)
                && self.view_store().fwd()[p] == i),
    {
    }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<S: Store> Rev<S> {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r.wf(), r.view_store().fwd() == Map::<S::K, u64>::empty()))]
    pub(crate) fn new() -> Rev<S> {
        Rev { s: S::empty() }
    }

    /// Read-only access (cannot break the invariant).
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures *r == self.view_store()))]
    pub(crate) fn store(&self) -> &S {
        &self.s
    }

    /// `fwd[p] = ino`, keeping the reverse relation in step.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures final(self).wf(),
        final(self).view_store().fwd() == old(self).view_store().fwd().insert(*p, ino),
        r == (if old(self).view_store().fwd().dom().contains(*p) {
            Some(old(self).view_store().fwd()[*p]) } else { None }),
    ))]
    pub(crate) fn insert(&mut self, p: &S::K, ino: u64) -> Option<u64> {
        let old = self.s.fwd_set(p, ino);
        if let Some(o) = old {
            self.s.rev_del(p, o);
        }
        self.s.rev_add(p, ino);
        old
    }

    /// Give every path numbered `from` a fresh number from `f`.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).wf(),
        ensures final(self).wf(),
        forall|p: S::K| #[trigger] final(self).view_store().fwd().dom().contains(p)
            == old(self).view_store().fwd().dom().contains(p),
        forall|p: S::K| old(self).view_store().fwd().dom().contains(p)
            && old(self).view_store().fwd()[p] != from
            ==> #[trigger] final(self).view_store().fwd()[p] == old(self).view_store().fwd()[p],
    ))]
    pub(crate) fn reissue<F: Issue>(&mut self, from: u64, f: &mut F) {
        let paths = self.s.rev_take(from);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(cons(old(self).s));
            assert forall|j: int| 0 <= j < paths@.len() implies
                self.s.fwd().dom().contains(#[trigger] paths@[j])
                && self.s.fwd()[paths@[j]] == from by {
                assert(paths@.contains(paths@[j]));
                assert(old(self).s.has(from, paths@[j]));
            }
            assert forall|j: int, k: u64| 0 <= j < paths@.len() implies
                !#[trigger] self.s.has(k, paths@[j]) by {
                assert(paths@.contains(paths@[j]));
                assert(old(self).s.has(from, paths@[j]));
                if old(self).s.has(k, paths@[j]) {
                    assert(k == from);
                }
            }
            assert(paths@.subrange(0, paths@.len() as int) =~= paths@);
            assert forall|q: S::K| self.s.fwd().dom().contains(q) && !paths@.contains(q)
                implies #[trigger] self.s.has(self.s.fwd()[q], q) by {
                assert(old(self).s.has(old(self).s.fwd()[q], q));
            }
        }
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant
            i <= paths@.len(),
            paths@.no_duplicates(),
            forall|q: S::K| paths@.contains(q) == old(self).s.has(from, q),
            forall|q: S::K| #[trigger] self.s.fwd().dom().contains(q)
                == old(self).s.fwd().dom().contains(q),
            forall|q: S::K| old(self).s.fwd().dom().contains(q) && old(self).s.fwd()[q] != from
                ==> #[trigger] self.s.fwd()[q] == old(self).s.fwd()[q],
            // Paths not yet reissued: still `from`, absent from the relation.
            forall|j: int| i <= j < paths@.len() ==> self.s.fwd().dom().contains(#[trigger] paths@[j])
                && self.s.fwd()[paths@[j]] == from,
            forall|j: int, k: u64| i <= j < paths@.len() ==> !#[trigger] self.s.has(k, paths@[j]),
            // Everything else is consistent.
            forall|q: S::K| self.s.fwd().dom().contains(q) && !paths@.subrange(i as int, paths@.len() as int).contains(q)
                ==> #[trigger] self.s.has(self.s.fwd()[q], q),
            forall|k: u64, q: S::K| #[trigger] self.s.has(k, q)
                ==> self.s.fwd().dom().contains(q) && self.s.fwd()[q] == k,
            decreases paths@.len() - i,
        ))]
        while i < paths.len() {
            let n = f.next();
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(paths@.subrange(i as int, paths@.len() as int)
                    =~= seq![paths@[i as int]].add(paths@.subrange(i + 1, paths@.len() as int)));
                assert forall|j: int| i < j < paths@.len() implies paths@[j] != paths@[i as int] by {}
            }
            self.s.fwd_set(&paths[i], n);
            self.s.rev_add(&paths[i], n);
            i += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(paths@.subrange(i as int, paths@.len() as int) =~= Seq::<S::K>::empty());
        }
    }
}
