//! Directory pins (`DirectoryPin`, O_PATH/dirfd/RESOLVE_IN_ROOT bases and
//! bind-mount sources): the two maps `name -> id` and `id -> name` that let
//! a rooted lookup re-derive a pinned directory's CURRENT name, under the
//! VFS state lock, at the moment it walks. Verus-proved in place (root
//! `crates/kernel/verus/pin_index.rs`).
//!
//! [`Pins`] is the only code that edits the maps, and its well-formedness
//! (`wf`: the maps are mutually inverse) is required and re-established by
//! every mutator. On top of `wf`, each operation's effect on `id -> name`
//! is exact:
//! - [`Pins::pin`] returns the existing id of a pinned name or binds a
//!   fresh one, touching no other id;
//! - [`Pins::forget`] (unlink, rmdir, rename-over: the name stops naming
//!   its directory) drops the one id naming it, so NO id names that path
//!   afterwards: a later directory created at the same name is never
//!   reached through an old pin (fail closed, `ENOENT`);
//! - [`Pins::rename`] moves the id of `from` (if any) to `to` and drops any
//!   id previously naming `to`; every other id keeps its name.
//!
//! Hence (`lemma_name_follows_inode`, any history): an id's name changes
//! only by a rename of exactly that name, i.e. a pin follows its directory
//! and nothing else. Concurrent authority: `vfs_rooted` reads `name(id)`
//! and walks beneath it while holding the mount and VFS state locks that
//! every rename/unlink also holds (lint `scripts/verify-pin-authority.py`),
//! so a resolve linearizes either before or after a racing rename/unlink
//! and the walk result is beneath the pinned directory's name in that one
//! state (Verus `pathwalk` containment).
//!
//! Trusted glue: the [`PinStore`] implementation over std `BTreeMap`
//! (`vfs.rs`, `PinMaps`) meets the map specs below, and ids come from the
//! monotonic `fresh_ino` counter (never reissued), which `pin` requires
//! only as "not currently bound".

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// The two maps: `ids: K -> u64` and `names: u64 -> K`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait PinStore: Sized {
    type K;
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn ids(&self) -> Map<Self::K, u64>;
        uninterp spec fn names(&self) -> Map<u64, Self::K>;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r == (if self.ids().dom().contains(*k) { Some(self.ids()[*k]) } else { None }),
    ))]
    fn id_get(&self, k: &Self::K) -> Option<u64>;

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        final(self).ids() == old(self).ids().remove(*k),
        final(self).names() == old(self).names(),
        r == (if old(self).ids().dom().contains(*k) { Some(old(self).ids()[*k]) } else { None }),
    ))]
    fn id_remove(&mut self, k: &Self::K) -> Option<u64>;

    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).ids() == old(self).ids().insert(*k, v),
        final(self).names() == old(self).names(),
    ))]
    fn id_insert(&mut self, k: &Self::K, v: u64);

    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).names() == old(self).names().remove(i),
        final(self).ids() == old(self).ids(),
    ))]
    fn name_remove(&mut self, i: u64);

    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).names() == old(self).names().insert(i, *k),
        final(self).ids() == old(self).ids(),
    ))]
    fn name_insert(&mut self, i: u64, k: &Self::K);
}

/// The pin index over a [`PinStore`].
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Debug, Default)]
pub(crate) struct Pins<S: PinStore> {
    s: S,
}

#[cfg(verus_keep_ghost)]
verus! {
/// The maps are mutually inverse.
pub(crate) open spec fn inv<S: PinStore>(s: S) -> bool {
    &&& forall|p: S::K| #[trigger] s.ids().dom().contains(p)
        ==> s.names().dom().contains(s.ids()[p]) && s.names()[s.ids()[p]] == p
    &&& forall|i: u64| #[trigger] s.names().dom().contains(i)
        ==> s.ids().dom().contains(s.names()[i]) && s.ids()[s.names()[i]] == i
}

/// `names` after `forget(p)`.
pub(crate) open spec fn forgot<S: PinStore>(s: S, p: S::K) -> Map<u64, S::K> {
    if s.ids().dom().contains(p) { s.names().remove(s.ids()[p]) } else { s.names() }
}

impl<S: PinStore> Pins<S> {
    pub(crate) closed spec fn view(self) -> S { self.s }
    pub(crate) closed spec fn wf(self) -> bool { inv(self.s) }
}

/// No id names a forgotten path.
pub(crate) proof fn lemma_forgot_unnamed<S: PinStore>(s: S, p: S::K, i: u64)
    requires inv(s),
    ensures forgot(s, p).dom().contains(i) ==> forgot(s, p)[i] != p,
{
    if s.names().dom().contains(i) && s.names()[i] == p {
        assert(s.ids()[p] == i);
    }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<S: PinStore> Pins<S> {
    /// Read-only access (cannot break the invariant).
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures *r == self.view()))]
    pub(crate) fn store(&self) -> &S {
        &self.s
    }

    /// The id pinning `p`, binding `fresh` if `p` has none.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(), !old(self).view().names().dom().contains(fresh),
        ensures final(self).wf(),
            edit(old(self).view(), Op::Pin(*p, fresh), final(self).view()),
            final(self).view().ids().dom().contains(*p),
            final(self).view().ids()[*p] == r,
            final(self).view().names()[r] == *p,
            old(self).view().ids().dom().contains(*p) ==> final(self).view() == old(self).view(),
            !old(self).view().ids().dom().contains(*p) ==> r == fresh
                && final(self).view().names() == old(self).view().names().insert(fresh, *p),
    ))]
    pub(crate) fn pin(&mut self, p: &S::K, fresh: u64) -> u64 {
        if let Some(id) = self.s.id_get(p) {
            return id;
        }
        self.s.id_insert(p, fresh);
        self.s.name_insert(fresh, p);
        #[cfg(verus_keep_ghost)]
        proof! {
            let o = old(self).s;
            assert forall|q: S::K| #[trigger] self.s.ids().dom().contains(q)
                implies self.s.names().dom().contains(self.s.ids()[q])
                    && self.s.names()[self.s.ids()[q]] == q by {
                if q != *p {
                    assert(o.ids().dom().contains(q));
                    assert(o.names().dom().contains(o.ids()[q]));
                }
            }
            assert forall|i: u64| #[trigger] self.s.names().dom().contains(i)
                implies self.s.ids().dom().contains(self.s.names()[i])
                    && self.s.ids()[self.s.names()[i]] == i by {
                if i != fresh {
                    assert(o.names().dom().contains(i));
                    assert(o.ids()[o.names()[i]] == i);
                    assert(o.names()[i] != *p);
                }
            }
        }
        fresh
    }

    /// `p` stops naming its directory: drop the id naming it.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).wf(),
        ensures final(self).wf(),
            edit(old(self).view(), Op::Forget(*p), final(self).view()),
            old(self).view().ids().dom().contains(*p) ==>
                !final(self).view().names().dom().contains(old(self).view().ids()[*p]),
            final(self).view().ids() == old(self).view().ids().remove(*p),
            final(self).view().names() == forgot(old(self).view(), *p),
    ))]
    pub(crate) fn forget(&mut self, p: &S::K) {
        if let Some(id) = self.s.id_remove(p) {
            self.s.name_remove(id);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let o = old(self).s;
            assert forall|q: S::K| #[trigger] self.s.ids().dom().contains(q)
                implies self.s.names().dom().contains(self.s.ids()[q])
                    && self.s.names()[self.s.ids()[q]] == q by {
                assert(o.ids().dom().contains(q));
                assert(o.names()[o.ids()[q]] == q);
            }
            assert forall|i: u64| #[trigger] self.s.names().dom().contains(i)
                implies self.s.ids().dom().contains(self.s.names()[i])
                    && self.s.ids()[self.s.names()[i]] == i by {
                assert(o.names().dom().contains(i));
                assert(o.ids()[o.names()[i]] == i);
            }
        }
    }

    /// Directory `from` is now named `to`: its id (if pinned) moves with
    /// it; whatever pinned `to` before is dropped.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).wf(), *from != *to,
        ensures final(self).wf(),
            edit(old(self).view(), Op::Rename(*from, *to), final(self).view()),
            old(self).view().ids().dom().contains(*to) ==>
                !final(self).view().names().dom().contains(old(self).view().ids()[*to]),
            !final(self).view().ids().dom().contains(*from),
            old(self).view().ids().dom().contains(*from) ==> {
                let id = old(self).view().ids()[*from];
                &&& final(self).view().ids().dom().contains(*to)
                &&& final(self).view().ids()[*to] == id
                &&& final(self).view().names()
                    == forgot(old(self).view(), *to).insert(id, *to)
            },
            !old(self).view().ids().dom().contains(*from) ==>
                final(self).view().names() == forgot(old(self).view(), *to)
                && !final(self).view().ids().dom().contains(*to),
    ))]
    pub(crate) fn rename(&mut self, from: &S::K, to: &S::K) {
        self.forget(to);
        if let Some(id) = self.s.id_remove(from) {
            self.s.id_insert(to, id);
            self.s.name_insert(id, to);
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(self.s.names() == forgot(old(self).s, *to).insert(id, *to));
            }
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let o = old(self).s;
            assert forall|q: S::K| #[trigger] self.s.ids().dom().contains(q)
                implies self.s.names().dom().contains(self.s.ids()[q])
                    && self.s.names()[self.s.ids()[q]] == q by {
                if q != *to {
                    assert(o.ids().dom().contains(q));
                    assert(o.names()[o.ids()[q]] == q);
                }
            }
            assert forall|i: u64| #[trigger] self.s.names().dom().contains(i)
                implies self.s.ids().dom().contains(self.s.names()[i])
                    && self.s.ids()[self.s.names()[i]] == i by {
                assert(o.names().dom().contains(i));
                assert(o.ids()[o.names()[i]] == i);
            }
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {
/// One pin-index edit (the history the VFS applies).
pub(crate) enum Op<K> {
    Pin(K, u64),
    Forget(K),
    Rename(K, K),
}

/// A pinned id's name after one edit (the exact effect proved above).
pub(crate) open spec fn step_name<S: PinStore>(s: S, op: Op<S::K>, i: u64) -> Option<S::K> {
    let n = s.names();
    match op {
        Op::Pin(p, f) => if n.dom().contains(i) { Some(n[i]) }
            else if i == f && !s.ids().dom().contains(p) { Some(p) } else { None },
        Op::Forget(p) => if forgot(s, p).dom().contains(i) { Some(forgot(s, p)[i]) } else { None },
        Op::Rename(a, b) =>
            if s.ids().dom().contains(a) && s.ids()[a] == i { Some(b) }
            else if forgot(s, b).dom().contains(i) { Some(forgot(s, b)[i]) } else { None },
    }
}

/// Pointwise history link discharged by each production mutator.
pub(crate) open spec fn edit<S: PinStore>(s: S, op: Op<S::K>, t: S) -> bool {
    inv(s) && forall|i: u64| #[trigger] step_name(s, op, i) ==
        (if t.names().dom().contains(i) { Some(t.names()[i]) } else { None })
}

/// Once unlinked or overwritten, a stale dirfd stays unresolved across
/// any number of edits, even if its old path is recreated. Non-reissue
/// is a caller obligation, stronger than freshness among live pins.
pub(crate) proof fn lemma_no_resurrection<S: PinStore>(
    states: Seq<S>, ops: Seq<Op<S::K>>, stale: u64, end: int,
)
    requires
        states.len() == ops.len() + 1,
        0 <= end <= ops.len(),
        !states[0].names().dom().contains(stale),
        forall|j: int| 0 <= j < ops.len() ==> {
            &&& edit(states[j], #[trigger] ops[j], states[j + 1])
            &&& ops[j] is Pin ==> ops[j]->Pin_1 != stale
        },
    ensures !states[end].names().dom().contains(stale),
    decreases end,
{
    if end > 0 {
        lemma_no_resurrection(states, ops, stale, end - 1);
        let s = states[end - 1];
        let op = ops[end - 1];
        assert(step_name(s, op, stale) == None);
    }
}

/// An existing pin's name changes only by a rename of exactly that name:
/// a forget never renames it, a pin never touches it, and a rename of
/// another name leaves it (or, renaming over it, drops it).
pub(crate) proof fn lemma_name_follows_inode<S: PinStore>(s: S, op: Op<S::K>, i: u64)
    requires inv(s), s.names().dom().contains(i),
    ensures
        step_name(s, op, i) is Some && step_name(s, op, i)->0 != s.names()[i] ==> (op is Rename
            && op->Rename_0 == s.names()[i] && step_name(s, op, i)->0 == op->Rename_1),
{
    match op {
        Op::Rename(a, b) => {
            if s.ids().dom().contains(a) && s.ids()[a] == i {
                assert(s.names()[i] == a);
            }
        }
        _ => {}
    }
}
} // verus!
