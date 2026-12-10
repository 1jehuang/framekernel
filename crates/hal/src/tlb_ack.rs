//! Acknowledgement logic of the TLB shootdown ([`crate::tlb`] protocol
//! `shootdown`/`all_acked`/`respond`), for any number of CPUs.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/tlb_ack.rs`).
//!
//! In place: [`blocks`] is the per-CPU test `all_acked` applies and
//! [`after_publish`] the generation an acknowledgement carries; both are
//! called by the production protocol (`tlb_protocol.rs`, shared verbatim with
//! the Loom/Shuttle models).
//!
//! Protocol theorem (`lemma_trace_acked_implies_flushed`, any CPU count, any
//! interleaving, any number of in-flight and nested responder instances):
//! the initiator changes the PTE, then publishes generation `g`; a responder
//! reads the generation, flushes its whole TLB, then stores the value it read
//! as its acknowledgement. If every target CPU other than the initiator has
//! `ack >= g` (what [`blocks`] scanning all CPUs establishes), then every one
//! of them completed a full flush after `g` was published, so none caches a
//! translation from before the PTE change. Trusted: the hooks provide
//! sequentially consistent publish/read and release/acquire ack (Loom checks
//! that for the production orderings, `tests/loom_tlb.rs`) and `flush_all`
//! really invalidates every PCID (hardware).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Never reuse a generation: stale ACK cells can survive indefinitely.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(g) => g as int == old_gen as int + 1,
        None => old_gen == u64::MAX,
    },
))]
#[inline]
pub fn next_generation(old_gen: u64) -> Option<u64> {
    if old_gen == u64::MAX {
        None // exhausted
    } else {
        Some(old_gen + 1)
    }
}

/// CPU `c` still holds up generation `g`: it is a target other than the
/// initiator `me` and has not acknowledged `g`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (c != me && target && acked < g),
))]
#[inline]
pub fn blocks(c: usize, me: usize, target: bool, acked: u64, g: u64) -> bool {
    c != me && target && acked < g
}

/// The acknowledgement a responder stores: exactly the generation it read
/// *before* its flush (never a later one, which it might not have covered).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == read_before_flush,
))]
#[inline]
pub fn after_publish(read_before_flush: u64) -> u64 {
    read_before_flush
}

#[cfg(verus_keep_ghost)]
verus! {

/// Compose the actual issuer, responder stamp, and scan predicate. Even a
/// delayed responder that completes after publication cannot certify this
/// request with a generation read before publication. No generation wraps.
fn check_delayed_responder(previous: u64, sampled: u64, remote: usize, me: usize)
    requires sampled <= previous, remote != me,
{
    if let Some(request) = next_generation(previous) {
        let stamp = after_publish(sampled);
        let waiting = blocks(remote, me, true, stamp, request);
        assert(waiting);
    } else {
        assert(previous == u64::MAX);
    }
}

/// One responder instance (an IPI handler run, possibly nested in another
/// on the same CPU, or a lock waiter answering): CPU, the generation it read,
/// and whether its full flush has completed.
pub struct Inst { pub cpu: int, pub v: int, pub flushed: bool }

pub struct St {
    /// Published request generation (`REQ_GEN`).
    pub gen: int,
    /// Per-CPU acknowledgement (`ACK[c]`).
    pub ack: Map<int, int>,
    /// Ghost: the largest generation `G` such that CPU `c` completed a full
    /// flush after `G` was published (so it caches nothing older).
    pub fresh: Map<int, int>,
    /// In-flight responder instances.
    pub inst: Map<int, Inst>,
}

pub open spec fn cpu_ok(s: St, n: int, c: int) -> bool {
    0 <= c < n ==> s.ack.contains_key(c) && s.fresh.contains_key(c)
        && s.ack[c] <= s.fresh[c] && s.fresh[c] <= s.gen
}

pub open spec fn inv(s: St, n: int) -> bool {
    &&& 0 <= s.gen
    &&& forall|c: int| #[trigger] cpu_ok(s, n, c)
    &&& forall|i: int| #[trigger] s.inst.contains_key(i) ==> {
        let x = s.inst[i];
        &&& 0 <= x.cpu < n
        &&& x.v <= s.gen
        &&& x.flushed ==> x.v <= s.fresh[x.cpu]
    }
}

pub open spec fn init(s: St, n: int) -> bool {
    &&& s.gen == 0
    &&& s.inst.is_empty()
    &&& forall|c: int| 0 <= c < n ==> s.ack.contains_key(c) && s.fresh.contains_key(c)
        && #[trigger] s.ack[c] == 0 && s.fresh[c] == 0
}

/// Initiator: the PTE was changed, then `publish(gen + 1)`.
pub open spec fn publish(s: St, t: St) -> bool {
    t == St { gen: s.gen + 1, ..s }
}

/// Responder `i` on CPU `c` starts: `read_gen()`.
pub open spec fn read(s: St, t: St, n: int, i: int, c: int) -> bool {
    &&& 0 <= c < n
    &&& !s.inst.contains_key(i)
    &&& t == St { inst: s.inst.insert(i, Inst { cpu: c, v: s.gen, flushed: false }), ..s }
}

/// Responder `i`: `flush_all()` (every PCID) completes.
pub open spec fn flush(s: St, t: St, i: int) -> bool {
    &&& s.inst.contains_key(i)
    &&& !s.inst[i].flushed
    &&& t == St {
        inst: s.inst.insert(i, Inst { flushed: true, ..s.inst[i] }),
        fresh: s.fresh.insert(s.inst[i].cpu, s.gen),
        ..s
    }
}

/// Responder `i`: `ack(cpu, after_publish(v))` (only once flushed: `respond`
/// is straight-line read, flush, ack).
pub open spec fn ack(s: St, t: St, i: int) -> bool {
    &&& s.inst.contains_key(i)
    &&& s.inst[i].flushed
    &&& t == St {
        ack: s.ack.insert(s.inst[i].cpu, s.inst[i].v),
        inst: s.inst.remove(i),
        ..s
    }
}

pub open spec fn step(s: St, t: St, n: int) -> bool {
    ||| publish(s, t)
    ||| exists|i: int, c: int| read(s, t, n, i, c)
    ||| exists|i: int| flush(s, t, i)
    ||| exists|i: int| ack(s, t, i)
}

pub proof fn lemma_init_inv(s: St, n: int)
    requires init(s, n),
    ensures inv(s, n),
{
    assert forall|c: int| #[trigger] cpu_ok(s, n, c) by {
        if 0 <= c < n { assert(s.ack[c] == 0 && s.fresh[c] == 0); }
    }
}

pub proof fn lemma_step_inv(s: St, t: St, n: int)
    requires inv(s, n), step(s, t, n),
    ensures inv(t, n),
{
    if publish(s, t) {
        assert forall|c: int| #[trigger] cpu_ok(t, n, c) by { assert(cpu_ok(s, n, c)); }
        assert forall|i: int| #[trigger] t.inst.contains_key(i) implies {
            let x = t.inst[i];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by { assert(s.inst.contains_key(i)); }
    } else if exists|i: int, c: int| read(s, t, n, i, c) {
        let (i, c) = choose|i: int, c: int| read(s, t, n, i, c);
        assert forall|c2: int| #[trigger] cpu_ok(t, n, c2) by { assert(cpu_ok(s, n, c2)); }
        assert forall|j: int| #[trigger] t.inst.contains_key(j) implies {
            let x = t.inst[j];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by { if j != i { assert(s.inst.contains_key(j)); } }
    } else if exists|i: int| flush(s, t, i) {
        let i = choose|i: int| flush(s, t, i);
        let c = s.inst[i].cpu;
        assert forall|c2: int| #[trigger] cpu_ok(t, n, c2) by {
            assert(cpu_ok(s, n, c2));
            assert(cpu_ok(s, n, c));
        }
        assert forall|j: int| #[trigger] t.inst.contains_key(j) implies {
            let x = t.inst[j];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by {
            assert(s.inst.contains_key(j));
            assert(cpu_ok(s, n, s.inst[j].cpu));
            assert(cpu_ok(s, n, c));
        }
    } else {
        let i = choose|i: int| ack(s, t, i);
        let c = s.inst[i].cpu;
        assert forall|c2: int| #[trigger] cpu_ok(t, n, c2) by {
            assert(cpu_ok(s, n, c2));
            assert(cpu_ok(s, n, c));
        }
        assert forall|j: int| #[trigger] t.inst.contains_key(j) implies {
            let x = t.inst[j];
            &&& 0 <= x.cpu < n &&& x.v <= t.gen &&& x.flushed ==> x.v <= t.fresh[x.cpu]
        } by { assert(s.inst.contains_key(j)); }
    }
}

/// What `all_acked` returning true means: no CPU [`blocks`] `g`.
pub open spec fn all_acked(s: St, n: int, me: int, target: spec_fn(int) -> bool, g: int) -> bool {
    forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==> s.ack[c] >= g
}

/// Every target other than the initiator flushed after `g` was published.
pub open spec fn all_flushed(s: St, n: int, me: int, target: spec_fn(int) -> bool, g: int) -> bool {
    forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==> s.fresh[c] >= g
}

pub proof fn lemma_acked_implies_flushed(s: St, n: int, me: int, target: spec_fn(int) -> bool, g: int)
    requires inv(s, n), all_acked(s, n, me, target, g),
    ensures all_flushed(s, n, me, target, g),
{
    assert forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) implies s.fresh[c] >= g by {
        assert(cpu_ok(s, n, c));
    }
}

/// Any execution from the initial state, any CPU count `n`.
pub proof fn lemma_trace_inv(tr: Seq<St>, n: int, k: int)
    requires
        tr.len() > 0, init(tr[0], n), 0 <= k < tr.len(),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
    ensures inv(tr[k], n),
    decreases k,
{
    if k == 0 {
        lemma_init_inv(tr[0], n);
    } else {
        lemma_trace_inv(tr, n, k - 1);
        lemma_step_inv(tr[k - 1], tr[k], n);
    }
}

/// The shootdown theorem: on any execution, once `all_acked` holds for
/// generation `g`, every target CPU flushed after `g` was published.
pub proof fn lemma_trace_acked_implies_flushed(
    tr: Seq<St>, n: int, k: int, me: int, target: spec_fn(int) -> bool, g: int,
)
    requires
        tr.len() > 0, init(tr[0], n), 0 <= k < tr.len(),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
        all_acked(tr[k], n, me, target, g),
    ensures all_flushed(tr[k], n, me, target, g),
{
    lemma_trace_inv(tr, n, k);
    lemma_acked_implies_flushed(tr[k], n, me, target, g);
}

/// The production scan reads each target at a different instant. A nested
/// responder may subsequently overwrite an ack with an older generation, so
/// a successful scan need not imply a simultaneous all_acked snapshot.
/// Completed flushes, unlike ack slots, cannot go backwards.
pub proof fn lemma_fresh_persists(tr: Seq<St>, n: int, c: int, a: int, b: int)
    requires
        0 <= c < n, 0 <= a <= b < tr.len(), init(tr[0], n),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
    ensures tr[a].fresh[c] <= tr[b].fresh[c],
    decreases b - a,
{
    if a < b {
        lemma_fresh_persists(tr, n, c, a, b - 1);
        let s = tr[b - 1];
        let t = tr[b];
        lemma_trace_inv(tr, n, b - 1);
        assert(cpu_ok(s, n, c));
        assert(step(s, t, n));
        if exists|i: int| flush(s, t, i) {
            let i = choose|i: int| flush(s, t, i);
        }
    }
}

pub proof fn lemma_scan_implies_flushed(tr: Seq<St>, n: int, end: int, me: int,
    target: spec_fn(int) -> bool, observed: spec_fn(int) -> int, g: int)
    requires
        0 <= end < tr.len(), init(tr[0], n),
        forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n),
        forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) ==>
            0 <= observed(c) <= end && tr[observed(c)].ack[c] >= g,
    ensures all_flushed(tr[end], n, me, target, g),
{
    assert forall|c: int| 0 <= c < n && c != me && #[trigger] target(c) implies tr[end].fresh[c] >= g by {
        lemma_trace_inv(tr, n, observed(c));
        assert(cpu_ok(tr[observed(c)], n, c));
        lemma_fresh_persists(tr, n, c, observed(c), end);
    }
}

} // verus!
