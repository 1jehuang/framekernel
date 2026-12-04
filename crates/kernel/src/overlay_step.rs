//! The decision that makes `vfs::VfsState` a copy-on-write overlay: which
//! source a path lookup reads (`visible`, used by `lookup_entry`). The
//! snapshot fold (`merge_spec` below: a whiteout removes, anything else
//! inserts) is the spec of guppy's production `vfs_index_merge::index_edit`
//! (proved there, index == layer walk).
//!
//! Verus (`crates/kernel/verus/overlay_step.rs`) proves, for all inputs,
//! that the production decision equals its spec, and that the overlay
//! state machine they induce REFINES an abstract POSIX namespace
//! (path -> contents map) for histories of ANY length of write/create,
//! unlink/rmdir, snapshot, rollback-to-any-earlier-snapshot and fork:
//! - every lookup of the overlay+index state returns exactly what the
//!   abstract map holds;
//! - `snapshot` changes no lookup, leaves an empty overlay and an index
//!   holding no whiteouts;
//! - rollback/fork to snapshot `i` yields exactly the abstract state that
//!   was current when `i` was taken, whatever happened since (snapshots
//!   are immutable).
//!
//! Trusted, not proved here: `BTreeMap`/persistent-index container
//! operations (`get`/`insert`/`remove` behave as maps), path
//! normalization (Verus `pathwalk`), and errno selection
//! (`vfs_refine` randomized model test).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// What the mutable overlay holds for a path.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// No overlay entry: the frozen layers decide.
    Absent,
    /// Deleted in this overlay.
    Whiteout,
    /// Created or modified in this overlay.
    Present,
}

/// Where a lookup's answer comes from.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Overlay,
    Hidden,
    Base,
}

/// How one frozen overlay entry updates the merged index.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merge {
    Remove,
    Insert,
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn visible_spec(s: Slot) -> Source {
    match s {
        Slot::Present => Source::Overlay,
        Slot::Whiteout => Source::Hidden,
        Slot::Absent => Source::Base,
    }
}

pub open spec fn merge_spec(whiteout: bool) -> Merge {
    if whiteout { Merge::Remove } else { Merge::Insert }
}

/// Namespaces as total functions path -> Option<contents>.
pub type Ns = spec_fn(int) -> Option<int>;

/// Pointwise equality of two namespaces (what every lookup observes).
pub open spec fn same(x: Ns, y: Ns) -> bool {
    forall|k: int| #[trigger] x(k) == y(k)
}

/// Concrete overlay state: overlay path -> None (no entry) |
/// Some(None) (whiteout) | Some(Some(content)); merged index of the
/// frozen layers.
pub struct St {
    pub ov: spec_fn(int) -> Option<Option<int>>,
    pub idx: Ns,
}

pub open spec fn slot(s: St, k: int) -> Slot {
    match (s.ov)(k) {
        None => Slot::Absent,
        Some(None) => Slot::Whiteout,
        Some(Some(_)) => Slot::Present,
    }
}

/// `lookup_entry`, through the production decision `visible`.
pub open spec fn look(s: St, k: int) -> Option<int> {
    match visible_spec(slot(s, k)) {
        Source::Overlay => (s.ov)(k).unwrap(),
        Source::Hidden => None,
        Source::Base => (s.idx)(k),
    }
}

/// `snapshot`: fold every overlay entry into the index through `merge`.
pub open spec fn snap_idx(s: St) -> Ns {
    |k: int| match (s.ov)(k) {
        None => (s.idx)(k),
        Some(e) => match merge_spec(e.is_none()) {
            Merge::Remove => None,
            Merge::Insert => e,
        },
    }
}

/// A frozen layer is looked up with an empty overlay.
pub open spec fn frozen(idx: Ns) -> St {
    St { ov: |k: int| None::<Option<int>>, idx }
}

pub proof fn lemma_snapshot_preserves_view(s: St)
    ensures forall|k: int| #[trigger] look(frozen(snap_idx(s)), k) == look(s, k),
{
}

pub proof fn lemma_frozen_view(idx: Ns)
    ensures forall|k: int| #[trigger] look(frozen(idx), k) == idx(k),
{
}

/// Operations of the abstract namespace and of the overlay.
pub enum Op {
    Write(int, int),
    Remove(int),
    Snapshot,
    Rollback(nat),
}

/// Abstract POSIX namespace: the current map plus all snapshots taken.
pub struct Abs {
    pub m: Ns,
    pub snaps: Seq<Ns>,
}

/// Concrete: overlay state plus the frozen layer index of each snapshot
/// (`VfsSnapshot.layer`; rollback/fork/fork_from install it as `base`
/// with an empty overlay).
pub struct Conc {
    pub s: St,
    pub snaps: Seq<Ns>,
}

pub open spec fn abs_step(a: Abs, op: Op) -> Abs {
    match op {
        Op::Write(k, c) => Abs { m: |j: int| if j == k { Some(c) } else { (a.m)(j) }, snaps: a.snaps },
        Op::Remove(k) => Abs { m: |j: int| if j == k { None } else { (a.m)(j) }, snaps: a.snaps },
        Op::Snapshot => Abs { m: a.m, snaps: a.snaps.push(a.m) },
        Op::Rollback(i) => if i < a.snaps.len() { Abs { m: a.snaps[i as int], snaps: a.snaps } } else { a },
    }
}

pub open spec fn conc_step(c: Conc, op: Op) -> Conc {
    match op {
        Op::Write(k, v) => Conc {
            s: St { ov: |j: int| if j == k { Some(Some(v)) } else { (c.s.ov)(j) }, idx: c.s.idx },
            snaps: c.snaps,
        },
        Op::Remove(k) => Conc {
            s: St { ov: |j: int| if j == k { Some(None::<int>) } else { (c.s.ov)(j) }, idx: c.s.idx },
            snaps: c.snaps,
        },
        Op::Snapshot => {
            let n = snap_idx(c.s);
            Conc { s: frozen(n), snaps: c.snaps.push(n) }
        },
        Op::Rollback(i) => if i < c.snaps.len() { Conc { s: frozen(c.snaps[i as int]), snaps: c.snaps } } else { c },
    }
}

pub open spec fn abs_run(a: Abs, ops: Seq<Op>) -> Abs
    decreases ops.len(),
{
    if ops.len() == 0 { a } else { abs_step(abs_run(a, ops.drop_last()), ops.last()) }
}

pub open spec fn conc_run(c: Conc, ops: Seq<Op>) -> Conc
    decreases ops.len(),
{
    if ops.len() == 0 { c } else { conc_step(conc_run(c, ops.drop_last()), ops.last()) }
}

/// Refinement relation: every lookup agrees now and in every snapshot.
pub open spec fn refines(c: Conc, a: Abs) -> bool {
    &&& forall|k: int| #[trigger] look(c.s, k) == (a.m)(k)
    &&& c.snaps.len() == a.snaps.len()
    &&& forall|i: int, k: int| 0 <= i < a.snaps.len() ==> #[trigger] (c.snaps[i])(k) == #[trigger] (a.snaps[i])(k)
}

pub proof fn lemma_step(c: Conc, a: Abs, op: Op)
    requires refines(c, a),
    ensures refines(conc_step(c, op), abs_step(a, op)),
{
    let c2 = conc_step(c, op);
    let a2 = abs_step(a, op);
    match op {
        Op::Write(k, v) => {
            assert forall|j: int| #[trigger] look(c2.s, j) == (a2.m)(j) by {
                if j != k { assert(look(c.s, j) == (a.m)(j)); }
            }
        },
        Op::Remove(k) => {
            assert forall|j: int| #[trigger] look(c2.s, j) == (a2.m)(j) by {
                if j != k { assert(look(c.s, j) == (a.m)(j)); }
            }
        },
        Op::Snapshot => {
            lemma_snapshot_preserves_view(c.s);
            lemma_frozen_view(snap_idx(c.s));
            assert forall|j: int| #[trigger] look(c2.s, j) == (a2.m)(j) by {
                assert(look(c.s, j) == (a.m)(j));
                assert(look(frozen(snap_idx(c.s)), j) == look(c.s, j));
            }
            assert forall|i: int, k: int| 0 <= i < a2.snaps.len() implies #[trigger] (c2.snaps[i])(k) == #[trigger] (a2.snaps[i])(k) by {
                if i < a.snaps.len() {
                    assert(c2.snaps[i] == c.snaps[i]);
                    assert(a2.snaps[i] == a.snaps[i]);
                    assert((c.snaps[i])(k) == (a.snaps[i])(k));
                } else {
                    assert(c2.snaps[i] == snap_idx(c.s));
                    assert(a2.snaps[i] == a.m);
                    assert(look(frozen(snap_idx(c.s)), k) == look(c.s, k));
                    assert(look(c.s, k) == (a.m)(k));
                }
            }
        },
        Op::Rollback(i) => {
            if i < c.snaps.len() {
                lemma_frozen_view(c.snaps[i as int]);
                assert forall|j: int| #[trigger] look(c2.s, j) == (a2.m)(j) by {
                    assert((c.snaps[i as int])(j) == (a.snaps[i as int])(j));
                }
            }
        },
    }
}

/// Refinement for histories of any length, from any related start (a
/// fresh namespace, a fork, or a thaw).
pub proof fn lemma_history(c: Conc, a: Abs, ops: Seq<Op>)
    requires refines(c, a),
    ensures refines(conc_run(c, ops), abs_run(a, ops)),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_history(c, a, ops.drop_last());
        lemma_step(conc_run(c, ops.drop_last()), abs_run(a, ops.drop_last()), ops.last());
    }
}

/// Fork/thaw: a namespace started from any snapshot layer refines that
/// snapshot's abstract namespace, so `lemma_history` applies to it too.
pub proof fn lemma_fork(c: Conc, a: Abs, i: int)
    requires refines(c, a), 0 <= i < a.snaps.len(),
    ensures refines(Conc { s: frozen(c.snaps[i]), snaps: c.snaps }, Abs { m: a.snaps[i], snaps: a.snaps }),
{
    lemma_frozen_view(c.snaps[i]);
    assert forall|j: int| #[trigger] look(frozen(c.snaps[i]), j) == (a.snaps[i])(j) by {
        assert((c.snaps[i])(j) == (a.snaps[i])(j));
    }
}

/// An empty namespace refines the empty map.
pub proof fn lemma_init()
    ensures refines(
        Conc { s: frozen(|k: int| None::<int>), snaps: Seq::empty() },
        Abs { m: |k: int| None::<int>, snaps: Seq::empty() },
    ),
{
}

} // verus!

/// `lookup_entry`: which source answers for a path whose overlay slot is `s`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == visible_spec(s),
))]
pub const fn visible(s: Slot) -> Source {
    match s {
        Slot::Present => Source::Overlay, // exec
        Slot::Whiteout => Source::Hidden, // exec
        Slot::Absent => Source::Base,
    }
}
