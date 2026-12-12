//! K-b3: hard-link groups `names(ino)` kept inside the `ByPath` forward map,
//! proved by Verus (root `crates/kernel/verus/ino_names.rs`).
//!
//! [`Links`] owns both the `ByPath` reverse index ([`Rev`]) and the hard-link
//! groups ([`Groups`]) and is the only code that edits either. Its
//! well-formedness `wf` (required and re-established by every mutator) is:
//! the reverse index is exact (`by_path`'s `cons`), and every name in group
//! `i` is numbered `i` by the forward map. So (lemma
//! [`Links::names_within`]) `names(ino)` is a subset of `paths_of(ino)`, and
//! the rollback candidate count of an open fd,
//! `n_fd = 2 + |names(ino)| + |paths_of(ino)| <= 2 + 2 |fwd^-1(ino)|`,
//! counts only names of that fd's own inode: no stale group member of a
//! renamed, unlinked or reissued name, no term in the workspace size.
//!
//! Trusted glue: the [`Groups`] implementation over std
//! `BTreeMap<u64, BTreeSet<String>>` (`vfs.rs`, `NameSets`) meets the
//! relation specs below (reviewed, `link_groups_stay_within_by_path`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use super::by_path::{Issue, Rev, Store};

/// Hard-link groups: the relation `mem(ino, p)` ("`p` is a name of `ino`").
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Groups: Sized {
    type K;
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn mem(&self, i: u64, p: Self::K) -> bool;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        forall|i: u64, p: Self::K| !#[trigger] r.mem(i, p),
    ))]
    fn empty() -> Self;

    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        forall|i: u64, p: Self::K| #[trigger] final(self).mem(i, p)
            == (old(self).mem(i, p) || (i == ino && p == *k)),
    ))]
    fn add(&mut self, ino: u64, k: &Self::K);

    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        forall|i: u64, p: Self::K| #[trigger] final(self).mem(i, p)
            == (old(self).mem(i, p) && !(i == ino && p == *k)),
    ))]
    fn del(&mut self, ino: u64, k: &Self::K);

    /// Remove the whole group `ino`.
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        forall|i: u64, p: Self::K| #[trigger] final(self).mem(i, p)
            == (old(self).mem(i, p) && i != ino),
    ))]
    fn drop_group(&mut self, ino: u64);

    /// Whether group `ino` exists (any answer is sound for `wf`).
    fn exists(&self, ino: u64) -> bool;

    /// Group size (any answer is sound for `wf`).
    fn size(&self, ino: u64) -> usize;

    /// Some member of group `ino`.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r matches Some(p) ==> self.mem(ino, p),
    ))]
    fn first(&self, ino: u64) -> Option<Self::K>;
}

/// `ByPath` reverse index plus the hard-link groups it bounds.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Debug)]
pub(crate) struct Links<S: Store, G: Groups<K = S::K>> {
    rev: Rev<S>,
    g: G,
}

#[cfg(verus_keep_ghost)]
verus! {
impl<S: Store, G: Groups<K = S::K>> Links<S, G> {
    pub(crate) closed spec fn view_rev(self) -> Rev<S> { self.rev }
    pub(crate) closed spec fn view_groups(self) -> G { self.g }

    /// Exact reverse index, and every group member carries its group's number.
    pub(crate) closed spec fn wf(self) -> bool {
        &&& self.rev.wf()
        &&& forall|i: u64, p: S::K| #[trigger] self.g.mem(i, p)
            ==> self.rev.view_store().fwd().dom().contains(p)
                && self.rev.view_store().fwd()[p] == i
    }

    /// `names(i)` is within `paths_of(i)` (the reverse index row `i`), which
    /// is exactly `fwd^-1(i)`.
    pub(crate) proof fn names_within(self, i: u64, p: S::K)
        requires self.wf(), self.view_groups().mem(i, p),
        ensures
            self.view_rev().view_store().has(i, p),
            self.view_rev().view_store().fwd().dom().contains(p),
            self.view_rev().view_store().fwd()[p] == i,
    {
        self.rev.paths_exact(i, p);
    }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<S: Store, G: Groups<K = S::K>> Links<S, G> {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.wf()))]
    pub(crate) fn new() -> Links<S, G> {
        Links {
            rev: Rev::new(),
            g: G::empty(),
        }
    }

    /// Read-only views (cannot break the invariant).
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures *r == self.view_rev()))]
    pub(crate) fn rev(&self) -> &Rev<S> {
        &self.rev
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures *r == self.view_groups()))]
    pub(crate) fn groups(&self) -> &G {
        &self.g
    }

    /// `fwd[p] = ino`; `p` leaves the group of the number it had.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures final(self).wf(),
        final(self).view_rev().view_store().fwd()
            == old(self).view_rev().view_store().fwd().insert(*p, ino),
        r == (if old(self).view_rev().view_store().fwd().dom().contains(*p) {
            Some(old(self).view_rev().view_store().fwd()[*p]) } else { None }),
        forall|i: u64, q: S::K| #[trigger] final(self).view_groups().mem(i, q)
            == (old(self).view_groups().mem(i, q) && !(q == *p && i != ino)),
    ))]
    pub(crate) fn set(&mut self, p: &S::K, ino: u64) -> Option<u64> {
        let old = self.rev.insert(p, ino);
        if let Some(o) = old {
            if o != ino {
                self.g.del(o, p);
            }
        }
        old
    }

    /// `link(a, b)`: both name `ino`, and both join its group.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).wf(),
        ensures final(self).wf(),
        final(self).view_rev().view_store().fwd()
            == old(self).view_rev().view_store().fwd().insert(*a, ino).insert(*b, ino),
        forall|i: u64, q: S::K| q != *a && q != *b ==>
            #[trigger] final(self).view_groups().mem(i, q) == old(self).view_groups().mem(i, q),
        final(self).view_groups().mem(ino, *a), final(self).view_groups().mem(ino, *b),
    ))]
    pub(crate) fn link(&mut self, a: &S::K, b: &S::K, ino: u64) {
        self.set(a, ino);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost g1 = self.view_groups(); }
        self.set(b, ino);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost g2 = self.view_groups(); }
        self.g.add(ino, a);
        self.g.add(ino, b);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|i: u64, q: S::K| q != *a && q != *b implies
                #[trigger] self.g.mem(i, q) == old(self).g.mem(i, q) by {
                assert(g1.mem(i, q) == old(self).g.mem(i, q));
                assert(g2.mem(i, q) == g1.mem(i, q));
            }
        }
    }

    /// Rename of one name: `from` gets the number `fresh`, `to` carries
    /// `ino` and replaces `from` in `ino`'s group (if it has one).
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).wf(),
        ensures final(self).wf(),
        final(self).view_rev().view_store().fwd()
            == old(self).view_rev().view_store().fwd().insert(*from, fresh).insert(*to, ino),
        forall|i: u64, q: S::K| q != *from && q != *to ==>
            #[trigger] final(self).view_groups().mem(i, q) == old(self).view_groups().mem(i, q),
        !final(self).view_groups().mem(ino, *from) || *from == *to,
    ))]
    pub(crate) fn move_name(&mut self, from: &S::K, to: &S::K, ino: u64, fresh: u64) {
        let grouped = self.g.exists(ino);
        self.g.del(ino, from);
        self.set(from, fresh);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost g1 = self.view_groups(); }
        self.set(to, ino);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost g2 = self.view_groups(); }
        if grouped {
            self.g.add(ino, to);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            if *from != *to {
                assert(!g1.mem(ino, *from));
                assert(!g2.mem(ino, *from));
                assert(!self.g.mem(ino, *from));
            }
        }
    }

    /// `p` stops naming `ino` (it gets `fresh`). Returns a surviving member
    /// of `ino`'s group; a group of one or none is dissolved.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures final(self).wf(),
        final(self).view_rev().view_store().fwd()
            == old(self).view_rev().view_store().fwd().insert(*p, fresh),
        !final(self).view_groups().mem(ino, *p),
        forall|i: u64, q: S::K| i != ino && q != *p ==>
            #[trigger] final(self).view_groups().mem(i, q) == old(self).view_groups().mem(i, q),
        r matches Some(h) ==> old(self).view_groups().mem(ino, h) && h != *p,
    ))]
    pub(crate) fn forget(&mut self, p: &S::K, ino: u64, fresh: u64) -> Option<S::K> {
        self.set(p, fresh);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost g1 = self.view_groups(); }
        self.g.del(ino, p);
        let heir = self.g.first(ino);
        #[cfg(verus_keep_ghost)]
        proof! {
            if heir.is_some() {
                let h = heir.unwrap();
                assert(self.g.mem(ino, h));
                assert(g1.mem(ino, h));
                assert(old(self).g.mem(ino, h));
                assert(h != *p);
            }
        }
        if self.g.size(ino) <= 1 {
            self.g.drop_group(ino);
        }
        heir
    }

    /// Give every path numbered `from` a fresh number; `from`'s group goes.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).wf(),
        ensures final(self).wf(),
        forall|i: u64, q: S::K| #[trigger] final(self).view_groups().mem(i, q)
            == (old(self).view_groups().mem(i, q) && i != from),
    ))]
    pub(crate) fn reissue<F: Issue>(&mut self, from: u64, f: &mut F) {
        self.g.drop_group(from);
        self.rev.reissue(from, f);
    }
}
