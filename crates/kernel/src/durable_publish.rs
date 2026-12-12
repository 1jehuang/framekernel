//! Verus crash-state model of durable snapshot publication: the
//! content-addressed object + workspace head protocol of
//! `scripts/xboot_store.py::publish_stream` (the production durable store;
//! the kernel itself keeps live snapshots only in RAM, published by one
//! insert under the table lock after all fallible preparation).
//!
//! Binding: `scripts/check-xboot-store-crash.py` executes the unmodified
//! production `publish` on its simulated filesystem, records the
//! durability-relevant operations, and fails unless they equal
//! `publish_steps()` below (parsed from this file). That checker covers a
//! single crash per run; this proof extends it to unbounded histories:
//! any number of publishes of any digests, interrupted by any number of
//! crashes (including crashes during a retry after a crash).
//!
//! Filesystem assumptions (the same POSIX model as the checker): file data
//! is durable only after its `fsync`; after a crash each directory holds
//! its last synced entries plus a prefix of later entry operations (heads
//! directory), or any subset of later links (objects directory, weaker
//! than prefix); `rename` is an atomic single entry operation. One writer
//! at a time (the store's flock, process-tested only).
//!
//! Proved (`lemma_trace`): in every reachable state, every possible
//! post-crash durable state recovers either nothing (only if no publish was
//! ever acknowledged) or a complete object whose digest is the last
//! acknowledged head or one of the publishes started since then. Never a
//! torn head or a head naming a missing/unsynced object. Once a publish is
//! acknowledged with nothing in flight, every crash recovers exactly it
//! (`lemma_ack_survives`). Even unreferenced synced objects survive every
//! later event and crash (`lemma_object_retained`).
//!
//! Includes the unchanged-head retry after a crash, which skips staging
//! and replacement but still syncs the head directory. Process-only failures
//! leaving unsynced entries visible to a retry are not modelled, nor are
//! restore/`read` copying, GC (none exists), or whether
//! real filesystems and disk caches honour the POSIX assumptions.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub enum Step {
    /// Create `objects/.stage-N` and write the image.
    StageObj,
    FsyncObj,
    /// `os.link(tmp, objects/<digest>)` (no-op if the digest exists).
    LinkObj,
    SyncObjDir,
    /// Create `heads/.stage-N` and write `<digest>\n`.
    StageHead,
    FsyncHead,
    /// `os.replace(tmp, heads/<ws>)`.
    ReplaceHead,
    UnlinkHead,
    LinkHead,
    SyncHeadDir,
}

/// Production order of `publish_stream` (pinned by the crash checker).
pub open spec fn publish_steps() -> Seq<Step> {
    seq![Step::StageObj, Step::FsyncObj, Step::LinkObj, Step::SyncObjDir, Step::StageHead, Step::FsyncHead, Step::ReplaceHead, Step::SyncHeadDir]
}

/// A head directory entry: none, an earlier run's inode (digest, data
/// durable), or this run's staged head inode.
pub enum Ent { Absent, Old(nat, bool), Cur }

/// Unsynced head-directory entry operation.
pub enum HOp { PutCur, Put(nat, bool), Del }

pub struct S {
    /// Synced object entries: digest -> data durable.
    pub objs: Map<nat, bool>,
    /// Earlier runs' unsynced links.
    pub opend: Map<nat, bool>,
    /// This run's object link is unsynced / synced (data: `cur_ok`).
    pub ocur_pend: bool,
    pub ocur_synced: bool,
    pub cur_ok: bool,
    pub head: Ent,
    pub hpend: Seq<HOp>,
    pub hino_ok: bool,
    pub busy: bool,
    pub pc: nat,
    pub cur: nat,
    /// Ghost: last acknowledged digest, and publishes started since.
    pub acked: Option<nat>,
    pub inflight: Set<nat>,
}

pub open spec fn init() -> S {
    S {
        objs: Map::empty(), opend: Map::empty(), ocur_pend: false, ocur_synced: false,
        cur_ok: false, head: Ent::Absent, hpend: seq![], hino_ok: false, busy: false,
        pc: 0, cur: 0, acked: None, inflight: Set::empty(),
    }
}

/// Volatile (pre-crash) objects directory entry for `d`.
pub open spec fn has_obj(s: S, d: nat) -> bool {
    s.objs.contains_key(d) || s.opend.contains_key(d) || ((s.ocur_pend || s.ocur_synced) && d == s.cur)
}

pub open spec fn op_ent(o: HOp) -> Ent {
    match o { HOp::PutCur => Ent::Cur, HOp::Put(d, ok) => Ent::Old(d, ok), HOp::Del => Ent::Absent }
}

pub open spec fn last_ent(e: Ent, ops: Seq<HOp>) -> Ent {
    if ops.len() == 0 { e } else { op_ent(ops.last()) }
}

pub open spec fn exec(s: S, st: Step) -> S {
    match st {
        Step::StageObj => S { cur_ok: false, ..s },
        Step::FsyncObj => S { cur_ok: true, ..s },
        Step::LinkObj => if has_obj(s, s.cur) { s } else { S { ocur_pend: true, ..s } },
        Step::SyncObjDir => S {
            objs: s.objs.union_prefer_right(s.opend), opend: Map::empty(),
            ocur_synced: s.ocur_synced || s.ocur_pend, ocur_pend: false, ..s
        },
        Step::StageHead => S { hino_ok: false, ..s },
        Step::FsyncHead => S { hino_ok: true, ..s },
        Step::ReplaceHead => S { hpend: s.hpend.push(HOp::PutCur), ..s },
        Step::LinkHead => S { hpend: s.hpend.push(HOp::PutCur), ..s },
        Step::UnlinkHead => S { hpend: s.hpend.push(HOp::Del), ..s },
        Step::SyncHeadDir => S { head: last_ent(s.head, s.hpend), hpend: seq![], ..s },
    }
}

pub open spec fn resolve(e: Ent, s: S) -> Option<(nat, bool)> {
    match e { Ent::Absent => None, Ent::Old(d, ok) => Some((d, ok)), Ent::Cur => Some((s.cur, s.hino_ok)) }
}

pub open spec fn fix(o: HOp, s: S) -> HOp {
    match o { HOp::PutCur => HOp::Put(s.cur, s.hino_ok), _ => o }
}

pub open spec fn concrete(r: Option<(nat, bool)>) -> Ent {
    match r { None => Ent::Absent, Some((d, ok)) => Ent::Old(d, ok) }
}

/// Durable objects after a crash in which the unsynced links in `pick` landed.
pub open spec fn dobjs(s: S, pick: Set<nat>) -> Map<nat, bool> {
    let m = s.objs.union_prefer_right(s.opend.restrict(pick));
    if s.ocur_synced || (s.ocur_pend && pick.contains(s.cur)) { m.insert(s.cur, s.cur_ok) } else { m }
}

/// Durable head after a crash in which the first `ph` head ops landed.
pub open spec fn dhead(s: S, ph: nat) -> Option<(nat, bool)> {
    resolve(last_ent(s.head, s.hpend.take(ph as int)), s)
}

pub enum Rec { Absent, Torn, Missing, Got(nat) }

/// `read`: parse the head, then return the object with that digest.
pub open spec fn recover(objs: Map<nat, bool>, h: Option<(nat, bool)>) -> Rec {
    match h {
        None => Rec::Absent,
        Some((d, ok)) => if !ok { Rec::Torn } else if objs.contains_key(d) && objs[d] { Rec::Got(d) } else { Rec::Missing },
    }
}

pub open spec fn allowed(s: S, d: nat) -> bool {
    s.acked == Some(d) || s.inflight.contains(d)
}

pub open spec fn good(s: S, r: Rec) -> bool {
    match r { Rec::Got(d) => allowed(s, d), Rec::Absent => s.acked is None, _ => false }
}

pub open spec fn crash_rec(s: S, pick: Set<nat>, ph: nat) -> Rec {
    recover(dobjs(s, pick), dhead(s, ph))
}

pub open spec fn crash(s: S, pick: Set<nat>, ph: nat) -> S {
    S {
        objs: dobjs(s, pick), opend: Map::empty(), ocur_pend: false, ocur_synced: false,
        head: concrete(dhead(s, ph)), hpend: seq![], busy: false, pc: 0, ..s
    }
}

/// Start a publish of `d`: this run's inodes become earlier-run inodes.
pub open spec fn begin(s: S, d: nat) -> S {
    S {
        objs: if s.ocur_synced { s.objs.insert(s.cur, s.cur_ok) } else { s.objs },
        opend: if s.ocur_pend { s.opend.insert(s.cur, s.cur_ok) } else { s.opend },
        ocur_pend: false, ocur_synced: false, cur_ok: false,
        head: concrete(resolve(s.head, s)),
        hpend: s.hpend.map_values(|o: HOp| fix(o, s)),
        hino_ok: false, busy: true, pc: 0, cur: d, inflight: s.inflight.insert(d), ..s
    }
}

/// Execute the next step; the last one acknowledges (returns the digest).
pub open spec fn advance(s: S) -> S {
    // With one writer the head read before staging is still current after
    // SyncObjDir. An identical digest goes directly to SyncHeadDir.
    let unchanged = resolve(s.head, s) == Some((s.cur, true));
    let pc = if s.pc == 4 && unchanged { 7nat } else { s.pc };
    let t = exec(s, publish_steps()[pc as int]);
    if pc + 1 == publish_steps().len() {
        S { pc: 0, busy: false, acked: Some(s.cur), inflight: Set::empty(), ..t }
    } else {
        S { pc: s.pc + 1, ..t }
    }
}

pub enum Ev { Begin(nat), Step, Crash(Set<nat>, nat) }

pub open spec fn enabled(s: S, e: Ev) -> bool {
    match e { Ev::Begin(_) => !s.busy, Ev::Step => s.busy && s.pc < publish_steps().len(), Ev::Crash(_, ph) => ph <= s.hpend.len() }
}

pub open spec fn next(s: S, e: Ev) -> S {
    match e { Ev::Begin(d) => begin(s, d), Ev::Step => advance(s), Ev::Crash(pick, ph) => crash(s, pick, ph) }
}

pub open spec fn head_ok(s: S) -> bool {
    match s.head {
        Ent::Absent => s.acked is None,
        Ent::Old(d, ok) => ok && s.objs.contains_key(d) && allowed(s, d),
        Ent::Cur => !s.busy && s.hino_ok && (s.ocur_synced || s.objs.contains_key(s.cur)) && allowed(s, s.cur),
    }
}

pub open spec fn inv(s: S) -> bool {
    &&& forall|d: nat| #[trigger] s.objs.contains_key(d) ==> s.objs[d]
    &&& s.opend == Map::<nat, bool>::empty()
    &&& (s.ocur_pend || s.ocur_synced) ==> s.cur_ok && !s.objs.contains_key(s.cur)
    &&& !(s.ocur_pend && s.ocur_synced)
    &&& head_ok(s)
    &&& !s.busy ==> s.pc == 0 && !s.ocur_pend && s.hpend.len() == 0
    &&& s.busy ==> {
        &&& s.pc < 8 && s.inflight.contains(s.cur)
        &&& s.pc <= 2 ==> !s.ocur_pend && !s.ocur_synced
        &&& s.pc >= 2 ==> s.cur_ok
        &&& s.pc == 3 ==> !s.ocur_synced && (s.ocur_pend || s.objs.contains_key(s.cur))
        &&& s.pc >= 4 ==> !s.ocur_pend && (s.ocur_synced || s.objs.contains_key(s.cur))
        &&& s.pc <= 6 ==> s.hpend.len() == 0
        &&& s.pc >= 6 ==> s.hino_ok
        &&& s.pc == 7 ==> s.hpend == seq![HOp::PutCur]
    }
}

/// No torn head, no missing object, only acknowledged or in-flight digests.
pub proof fn lemma_crash_good(s: S, pick: Set<nat>, ph: nat)
    requires inv(s), ph <= s.hpend.len(),
    ensures good(s, crash_rec(s, pick, ph)),
{
    let m = dobjs(s, pick);
    assert(s.opend.restrict(pick) =~= Map::<nat, bool>::empty());
    assert(s.objs.union_prefer_right(s.opend.restrict(pick)) =~= s.objs);
    assert forall|d: nat| s.objs.contains_key(d) implies m.contains_key(d) && m[d] by {}
    if ph > 0 {
        assert(s.hpend.take(ph as int) =~= seq![HOp::PutCur]);
    } else {
        assert(s.hpend.take(0) =~= Seq::<HOp>::empty());
    }
}

pub proof fn lemma_next_inv(s: S, e: Ev)
    requires inv(s), enabled(s, e),
    ensures inv(next(s, e)),
{
    match e {
        Ev::Begin(d) => {
            let t = begin(s, d);
            assert(s.hpend.map_values(|o: HOp| fix(o, s)) =~= Seq::<HOp>::empty());
            assert forall|x: nat| #[trigger] t.objs.contains_key(x) implies t.objs[x] by {}
            assert(inv(t));
        }
        Ev::Step => {
            let t = advance(s);
            assert(s.opend.union_prefer_right(Map::<nat, bool>::empty()) =~= s.opend);
            assert(s.objs.union_prefer_right(s.opend) =~= s.objs);
            if s.pc == 7 {
                assert(last_ent(s.head, s.hpend) == Ent::Cur);
            }
            if s.pc == 6 {
                assert(s.hpend =~= Seq::<HOp>::empty());
                assert(Seq::<HOp>::empty().push(HOp::PutCur) =~= seq![HOp::PutCur]);
            }
            if s.pc == 0 { assert(inv(t)); }
            else if s.pc == 1 { assert(inv(t)); }
            else if s.pc == 2 { assert(inv(t)); }
            else if s.pc == 3 { assert(inv(t)); }
            else if s.pc == 4 { assert(inv(t)); }
            else if s.pc == 5 { assert(inv(t)); }
            else if s.pc == 6 { assert(inv(t)); }
            else { assert(inv(t)); }
        }
        Ev::Crash(pick, ph) => {
            lemma_crash_good(s, pick, ph);
            let t = crash(s, pick, ph);
            assert(s.opend.restrict(pick) =~= Map::<nat, bool>::empty());
            assert(s.objs.union_prefer_right(s.opend.restrict(pick)) =~= s.objs);
            assert forall|x: nat| #[trigger] t.objs.contains_key(x) implies t.objs[x] by {}
        }
    }
}

pub open spec fn valid(evs: Seq<Ev>) -> bool
    decreases evs.len(),
{
    evs.len() == 0 || (valid(evs.drop_last()) && enabled(reach(evs.drop_last()), evs.last()))
}

pub open spec fn reach(evs: Seq<Ev>) -> S
    decreases evs.len(),
{
    if evs.len() == 0 { init() } else { next(reach(evs.drop_last()), evs.last()) }
}

/// An unchanged-head retry acknowledges without replacing the inode, even
/// if a crash installed this digest before the previous writer could ack.
pub proof fn lemma_retry(s: S, pick: Set<nat>)
    requires inv(s), s.busy, s.pc == 4, resolve(s.head, s) == Some((s.cur, true)),
    ensures
        !advance(s).busy, advance(s).acked == Some(s.cur), advance(s).inflight.is_empty(),
        advance(s).head == s.head, crash_rec(advance(s), pick, 0) == Rec::Got(s.cur),
{
    lemma_next_inv(s, Ev::Step);
    lemma_crash_good(advance(s), pick, 0);
    assert(advance(s).inflight =~= Set::<nat>::empty());
}

/// Any history of publishes, steps and crashes keeps every crash recoverable.
pub proof fn lemma_trace(evs: Seq<Ev>, pick: Set<nat>, ph: nat)
    requires valid(evs), ph <= reach(evs).hpend.len(),
    ensures inv(reach(evs)), good(reach(evs), crash_rec(reach(evs), pick, ph)),
    decreases evs.len(),
{
    if evs.len() > 0 {
        lemma_trace(evs.drop_last(), pick, 0);
        lemma_next_inv(reach(evs.drop_last()), evs.last());
    } else {
        assert(init().objs =~= Map::<nat, bool>::empty());
    }
    lemma_crash_good(reach(evs), pick, ph);
}

/// An acknowledged publish with none in flight is exactly what every crash recovers.
pub proof fn lemma_ack_survives(evs: Seq<Ev>, pick: Set<nat>, ph: nat, a: nat)
    requires
        valid(evs), ph <= reach(evs).hpend.len(),
        reach(evs).acked == Some(a), reach(evs).inflight.is_empty(),
    ensures crash_rec(reach(evs), pick, ph) == Rec::Got(a),
{
    lemma_trace(evs, pick, ph);
    assert(!reach(evs).inflight.contains(a));
}

/// With no GC, even an orphan left by an interrupted publication remains
/// available for deduplication. Empty pick counts only guaranteed links.
pub proof fn lemma_object_retained(s: S, e: Ev, d: nat, pick: Set<nat>)
    requires
        inv(s), enabled(s, e),
        dobjs(s, Set::empty()).contains_key(d),
    ensures
        dobjs(next(s, e), pick).contains_key(d),
        dobjs(next(s, e), pick)[d],
{
    lemma_next_inv(s, e);
    assert(s.objs.contains_key(d) || (s.ocur_synced && s.cur == d));
    let t = next(s, e);
    match e {
        Ev::Begin(_) => {},
        Ev::Step => {
            if s.pc == 3 {
                assert(s.objs.union_prefer_right(s.opend) =~= s.objs);
            }
        },
        Ev::Crash(_, _) => {},
    }
    assert(t.objs.contains_key(d) || (t.ocur_synced && t.cur == d));
}

} // verus!
