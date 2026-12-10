//! Verus: frame lifetime across CPUs under the production lock discipline,
//! composed with the TLB shootdown acknowledgement protocol (FA-1, FA-2,
//! FA-4; row "Frame allocator: arbitrary histories, concurrency").
//!
//! Extends [`crate::frame_lock_model`] (any number of threads and frames,
//! locked alloc/free, unlocked scrub/use) with any number of CPUs whose TLBs
//! may cache a translation of a held, user-mapped frame:
//! - `Map(t, c)`: CPU `c` caches a translation of the frame thread `t`
//!   mapped (only a scrubbed frame is ever mapped, FA-2);
//! - `Unmap(t)`: the holder clears the PTE, then publishes the fresh
//!   shootdown generation `g = gen + 1` (`tlb_ack::shootdown`: local flush,
//!   `next_generation`, publish); from then on no CPU can newly cache it;
//! - `Respond(c, v)`: responder on `c` read generation `v <= gen`, flushed
//!   its whole TLB, then stored `v` as its acknowledgement
//!   (`tlb_ack::after_publish`; out-of-order nested responders may store an
//!   older `v`);
//! - `Free(t)` of a retiring frame is enabled only when every CPU's ack is
//!   `>= g`, the `scan_acked` postcondition (`scanned`) that the production
//!   `shootdown` returns `true` with; a frame that was never mapped is freed
//!   without a shootdown.
//!
//! Proved for any CPU, thread and frame count and any interleaving
//! (`lemma_trace_inv`): FA-1 (no frame both free and held, no two holders),
//! FA-2 (every use is of a frame its holder scrubbed) and FA-4 (no CPU
//! caches a translation of a free frame, so `Alloc` never hands a new holder
//! a frame another CPU can still reach through a stale TLB entry).
//!
//! Trusted (not proved here): the production `SpinLock` gives mutual
//! exclusion so `Alloc`/`Free` are atomic (Loom `loom_spinlock`); the TLB
//! protocol theorem in `tlb_ack` (ack `>= g` implies a full flush after
//! `g` was published, any interleaving) justifies treating `Respond` as
//! read-flush-store; the alloc/scrub side refines to these steps only by the
//! Loom bound `loom_frame_alloc`. The free side is tied to production below:
//! `refine_may_release`/`refine_reclaim_leaf` run the rustc-compiled
//! `tlb_retire` gates and prove a release is an enabled `Free`;
//! `scripts/verify-frame-release-sites.py` checks every `paging.rs` release
//! decides through those gates.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub enum Pc {
    Idle,
    Got(u64),
    /// Scrubbed; `mapped`: a user PTE may have been installed.
    Scrubbed(u64, bool),
    /// PTE cleared and generation `g` published; waiting for acks.
    Retiring(u64, nat),
}

pub struct St {
    pub free: Set<u64>,
    pub pc: Map<nat, Pc>,
    /// Last published shootdown generation.
    pub gen: nat,
    /// Per-CPU acknowledged generation (`ack.len()` = CPU count).
    pub ack: Seq<nat>,
    /// `(cpu, frame)`: CPU may cache a translation of the frame.
    pub cached: Set<(nat, u64)>,
}

pub open spec fn holds(p: Pc, f: u64) -> bool {
    match p {
        Pc::Idle => false,
        Pc::Got(g) => g == f,
        Pc::Scrubbed(g, _) => g == f,
        Pc::Retiring(g, _) => g == f,
    }
}

pub open spec fn held(p: Pc) -> u64 {
    match p {
        Pc::Idle => 0,
        Pc::Got(g) => g,
        Pc::Scrubbed(g, _) => g,
        Pc::Retiring(g, _) => g,
    }
}

/// No CPU caches `f`.
pub open spec fn uncached(s: St, f: u64) -> bool {
    forall|c: nat| !#[trigger] s.cached.contains((c, f))
}

pub open spec fn inv(s: St) -> bool {
    // FA-1.
    &&& forall|t: nat, f: u64| s.pc.dom().contains(t) && #[trigger] holds(s.pc[t], f)
            ==> !s.free.contains(f)
    &&& forall|t: nat, u: nat, f: u64|
            s.pc.dom().contains(t) && s.pc.dom().contains(u) && t != u
            && #[trigger] holds(s.pc[t], f) && #[trigger] holds(s.pc[u], f) ==> false
    // FA-4: a free frame is cached nowhere.
    &&& forall|c: nat, f: u64| #[trigger] s.cached.contains((c, f)) ==> !s.free.contains(f)
                && c < s.ack.len()
    // Unmapped holders: not cached.
    &&& forall|t: nat, c: nat| s.pc.dom().contains(t) && (s.pc[t] is Got
            || s.pc[t] == Pc::Scrubbed(held(s.pc[t]), false))
            ==> !#[trigger] s.cached.contains((c, held(s.pc[t])))
    // Retiring at `g`: a CPU still caching it has not acknowledged `g`.
    &&& forall|t: nat, c: nat| s.pc.dom().contains(t) && #[trigger] s.cached.contains((c, held(s.pc[t])))
            && s.pc[t] is Retiring ==> s.ack[c as int] < s.pc[t]->Retiring_1
    // Acks and pending generations never exceed the published one.
    &&& forall|c: int| 0 <= c < s.ack.len() ==> #[trigger] s.ack[c] <= s.gen
}

pub enum Step {
    /// Under the lock: pop free frame `f`.
    Alloc(nat, u64),
    /// Lock dropped: zero the held frame.
    Scrub(nat),
    /// Lock dropped: use the held frame.
    Use(nat),
    /// Map the frame into user space; CPU `c` caches the translation.
    Map(nat, nat),
    /// Clear the PTE and publish generation `gen + 1`.
    Unmap(nat),
    /// Responder on CPU `c`: read `v`, flush all, store ack `v`.
    Respond(nat, nat),
    /// Under the lock: push the held frame back.
    Free(nat),
}

/// `scan_acked` postcondition: every CPU acknowledged `g`.
pub open spec fn scanned(s: St, g: nat) -> bool {
    forall|c: int| 0 <= c < s.ack.len() ==> #[trigger] s.ack[c] >= g
}

pub open spec fn enabled(s: St, x: Step) -> bool {
    match x {
        Step::Alloc(t, f) => s.pc.dom().contains(t) && s.pc[t] == Pc::Idle && s.free.contains(f),
        Step::Scrub(t) => s.pc.dom().contains(t) && s.pc[t] is Got,
        Step::Use(t) => s.pc.dom().contains(t) && s.pc[t] is Scrubbed,
        Step::Map(t, c) => s.pc.dom().contains(t) && s.pc[t] is Scrubbed && c < s.ack.len(),
        Step::Unmap(t) => s.pc.dom().contains(t) && s.pc[t] is Scrubbed,
        Step::Respond(c, v) => c < s.ack.len() && v <= s.gen,
        Step::Free(t) => s.pc.dom().contains(t) && match s.pc[t] {
            Pc::Idle => false,
            Pc::Got(_) => true,
            Pc::Scrubbed(_, mapped) => !mapped,
            Pc::Retiring(_, g) => scanned(s, g),
        },
    }
}

pub open spec fn next(s: St, x: Step) -> St {
    match x {
        Step::Alloc(t, f) => St { free: s.free.remove(f), pc: s.pc.insert(t, Pc::Got(f)), ..s },
        Step::Scrub(t) => St { pc: s.pc.insert(t, Pc::Scrubbed(held(s.pc[t]), false)), ..s },
        Step::Use(t) => s,
        Step::Map(t, c) => St {
            pc: s.pc.insert(t, Pc::Scrubbed(held(s.pc[t]), true)),
            cached: s.cached.insert((c, held(s.pc[t]))),
            ..s
        },
        Step::Unmap(t) => St {
            pc: s.pc.insert(t, Pc::Retiring(held(s.pc[t]), (s.gen + 1) as nat)),
            gen: (s.gen + 1) as nat,
            ..s
        },
        Step::Respond(c, v) => St {
            ack: s.ack.update(c as int, v),
            cached: s.cached.filter(|p: (nat, u64)| p.0 != c),
            ..s
        },
        Step::Free(t) => St { free: s.free.insert(held(s.pc[t])), pc: s.pc.insert(t, Pc::Idle), ..s },
    }
}

/// FA-2 at each use and map: the frame was scrubbed by its holder.
pub open spec fn exposure_safe(s: St, x: Step) -> bool {
    match x {
        Step::Use(t) => s.pc[t] is Scrubbed,
        Step::Map(t, _) => s.pc[t] is Scrubbed,
        _ => true,
    }
}

pub proof fn lemma_step_inv(s: St, x: Step)
    requires inv(s), enabled(s, x),
    ensures
        inv(next(s, x)),
        exposure_safe(s, x),
        // FA-4 at allocation: the issued frame is cached by no CPU.
        x is Alloc ==> uncached(s, x->Alloc_1),
{
    let n = next(s, x);
    match x {
        Step::Alloc(t, f) => {
            assert forall|c: nat| !#[trigger] s.cached.contains((c, f)) by {}
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by {
                if a != t { assert(holds(s.pc[a], g)); }
            }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                if a == t { assert(holds(s.pc[b], g)); }
                else if b == t { assert(holds(s.pc[a], g)); }
                else { assert(holds(s.pc[a], g) && holds(s.pc[b], g)); }
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a) && (n.pc[a] is Got
                || n.pc[a] == Pc::Scrubbed(held(n.pc[a]), false))
                implies !#[trigger] n.cached.contains((c, held(n.pc[a]))) by {
                if a != t { assert(s.pc[a] == n.pc[a]); }
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a)
                && #[trigger] n.cached.contains((c, held(n.pc[a]))) && n.pc[a] is Retiring
                implies n.ack[c as int] < n.pc[a]->Retiring_1 by {
                assert(a != t);
                assert(s.pc[a] == n.pc[a]);
            }
        },
        Step::Scrub(t) => {
            let f = held(s.pc[t]);
            assert(holds(s.pc[t], f));
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by { assert(holds(s.pc[a], g)); }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                assert(holds(s.pc[a], g) && holds(s.pc[b], g));
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a) && (n.pc[a] is Got
                || n.pc[a] == Pc::Scrubbed(held(n.pc[a]), false))
                implies !#[trigger] n.cached.contains((c, held(n.pc[a]))) by {
                if a != t { assert(s.pc[a] == n.pc[a]); }
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a)
                && #[trigger] n.cached.contains((c, held(n.pc[a]))) && n.pc[a] is Retiring
                implies n.ack[c as int] < n.pc[a]->Retiring_1 by {
                assert(s.pc[a] == n.pc[a]);
            }
        },
        Step::Use(t) => {},
        Step::Map(t, c0) => {
            let f = held(s.pc[t]);
            assert(holds(s.pc[t], f));
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by { assert(holds(s.pc[a], g)); }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                assert(holds(s.pc[a], g) && holds(s.pc[b], g));
            }
            assert forall|c: nat, g: u64| #[trigger] n.cached.contains((c, g))
                implies !n.free.contains(g) && c < n.ack.len() by {
                if (c, g) != (c0, f) { assert(s.cached.contains((c, g))); }
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a) && (n.pc[a] is Got
                || n.pc[a] == Pc::Scrubbed(held(n.pc[a]), false))
                implies !#[trigger] n.cached.contains((c, held(n.pc[a]))) by {
                assert(a != t);
                assert(s.pc[a] == n.pc[a]);
                assert(holds(s.pc[a], held(s.pc[a])));
                if held(s.pc[a]) == f { assert(holds(s.pc[a], f)); }
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a)
                && #[trigger] n.cached.contains((c, held(n.pc[a]))) && n.pc[a] is Retiring
                implies n.ack[c as int] < n.pc[a]->Retiring_1 by {
                assert(a != t);
                assert(s.pc[a] == n.pc[a]);
                assert(holds(s.pc[a], held(s.pc[a])));
            }
        },
        Step::Unmap(t) => {
            let f = held(s.pc[t]);
            assert(holds(s.pc[t], f));
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by { assert(holds(s.pc[a], g)); }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                assert(holds(s.pc[a], g) && holds(s.pc[b], g));
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a) && (n.pc[a] is Got
                || n.pc[a] == Pc::Scrubbed(held(n.pc[a]), false))
                implies !#[trigger] n.cached.contains((c, held(n.pc[a]))) by {
                assert(s.pc[a] == n.pc[a]);
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a)
                && #[trigger] n.cached.contains((c, held(n.pc[a]))) && n.pc[a] is Retiring
                implies n.ack[c as int] < n.pc[a]->Retiring_1 by {
                if a != t {
                    assert(s.pc[a] == n.pc[a]);
                } else {
                    assert(n.ack[c as int] <= s.gen);
                }
            }
        },
        Step::Respond(c0, v) => {
            assert forall|c: nat, g: u64| #[trigger] n.cached.contains((c, g))
                implies !n.free.contains(g) && c < n.ack.len() by {
                assert(s.cached.contains((c, g)));
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a) && (n.pc[a] is Got
                || n.pc[a] == Pc::Scrubbed(held(n.pc[a]), false))
                implies !#[trigger] n.cached.contains((c, held(n.pc[a]))) by {
                assert(s.cached.contains((c, held(s.pc[a]))) || !n.cached.contains((c, held(n.pc[a]))));
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a)
                && #[trigger] n.cached.contains((c, held(n.pc[a]))) && n.pc[a] is Retiring
                implies n.ack[c as int] < n.pc[a]->Retiring_1 by {
                assert(s.cached.contains((c, held(s.pc[a]))));
                assert(c != c0);
            }
            assert forall|c: int| 0 <= c < n.ack.len() implies #[trigger] n.ack[c] <= n.gen by {
                if c != c0 { assert(n.ack[c] == s.ack[c]); }
            }
        },
        Step::Free(t) => {
            let f = held(s.pc[t]);
            assert(holds(s.pc[t], f));
            assert forall|c: nat| !#[trigger] s.cached.contains((c, f)) by {
                if s.cached.contains((c, f)) {
                    if s.pc[t] is Retiring {
                        assert(s.ack[c as int] >= s.pc[t]->Retiring_1);
                    }
                }
            }
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by {
                assert(a != t);
                assert(holds(s.pc[a], g));
                if g == f { assert(holds(s.pc[t], g)); }
            }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                assert(holds(s.pc[a], g) && holds(s.pc[b], g));
            }
            assert forall|c: nat, g: u64| #[trigger] n.cached.contains((c, g))
                implies !n.free.contains(g) && c < n.ack.len() by {
                assert(s.cached.contains((c, g)));
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a) && (n.pc[a] is Got
                || n.pc[a] == Pc::Scrubbed(held(n.pc[a]), false))
                implies !#[trigger] n.cached.contains((c, held(n.pc[a]))) by {
                assert(a != t);
                assert(s.pc[a] == n.pc[a]);
            }
            assert forall|a: nat, c: nat| n.pc.dom().contains(a)
                && #[trigger] n.cached.contains((c, held(n.pc[a]))) && n.pc[a] is Retiring
                implies n.ack[c as int] < n.pc[a]->Retiring_1 by {
                assert(a != t);
                assert(s.pc[a] == n.pc[a]);
            }
        },
    }
}

pub open spec fn run(s: St, h: Seq<Step>) -> St
    decreases h.len(),
{
    if h.len() == 0 { s } else { run(next(s, h[0]), h.drop_first()) }
}

pub open spec fn valid(s: St, h: Seq<Step>) -> bool
    decreases h.len(),
{
    h.len() == 0 || (enabled(s, h[0]) && valid(next(s, h[0]), h.drop_first()))
}

/// Along `h`: every use/map is of a scrubbed frame and every allocation
/// issues a frame no CPU caches.
pub open spec fn trace_safe(s: St, h: Seq<Step>) -> bool
    decreases h.len(),
{
    h.len() == 0 || (exposure_safe(s, h[0])
        && (h[0] is Alloc ==> uncached(s, h[0]->Alloc_1))
        && trace_safe(next(s, h[0]), h.drop_first()))
}

/// Start: threads idle, nothing cached, acks at the published generation.
pub open spec fn init(s: St) -> bool {
    &&& forall|t: nat| #[trigger] s.pc.dom().contains(t) ==> s.pc[t] == Pc::Idle
    &&& s.cached == Set::<(nat, u64)>::empty()
    &&& forall|c: int| 0 <= c < s.ack.len() ==> #[trigger] s.ack[c] <= s.gen
}

pub proof fn lemma_init_inv(s: St)
    requires init(s),
    ensures inv(s),
{
}

/// Any CPU, thread and frame count, any interleaving: FA-1, FA-2 and FA-4
/// hold in every reachable state and every allocation is TLB-clean.
pub proof fn lemma_trace_inv(s: St, h: Seq<Step>)
    requires inv(s), valid(s, h),
    ensures inv(run(s, h)), trace_safe(s, h),
    decreases h.len(),
{
    if h.len() > 0 {
        lemma_step_inv(s, h[0]);
        lemma_trace_inv(next(s, h[0]), h.drop_first());
    }
}


// ---------------------------------------------------------------------------
// Refinement: the production release gates (`crate::tlb_retire`, the exact
// functions every page-table free path calls; call-site completeness is
// `scripts/verify-frame-release-sites.py`) only free when the model's
// `Free` step is enabled.
//
// Abstraction of a production gate call for holder `t`:
// - the leaf was cleared before the gate (`unmap_4k_entry_in`, walk
//   replace), so `t` is not `Scrubbed(_, true)` (still mapped);
// - a frame some CPU may cache (`Retiring`) was a present or PROT_NONE leaf
//   (`was_present`/`live`; a never-present leaf is never cached, SDM 4.10.2.3);
// - `acked` is the `tlb_ack::shootdown` result, whose postcondition is the
//   model's `scanned(s, g)` for the generation `g` published at `Unmap`.

/// Production view of holder state `p` at a gate.
pub open spec fn gate_abs(s: St, p: Pc, was_present: bool, acked: bool) -> bool {
    &&& !(p is Idle)
    &&& p != Pc::Scrubbed(held(p), true)
    &&& (p is Retiring ==> was_present)
    &&& (p is Retiring && acked ==> scanned(s, p->Retiring_1))
}

/// `may_release` (map/replace, CoW break, destroy, deferred tables).
pub(crate) fn refine_may_release(was_present: bool, acked: bool, Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>) -> (r: bool)
    requires
        inv(s), s.pc.dom().contains(t), gate_abs(s, s.pc[t], was_present, acked),
    ensures
        r ==> enabled(s, Step::Free(t)),
{
    crate::tlb_retire::may_release(was_present, acked)
}

/// `reclaim_leaf` (munmap, batched unmap, stale retire via `may_retire`):
/// a frame handed back (owned or shared) may be freed in the model.
pub(crate) fn refine_reclaim_leaf(entry: u64, acked: bool, Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>) -> (r: crate::tlb_retire::Reclaim)
    requires
        inv(s), s.pc.dom().contains(t),
        gate_abs(s, s.pc[t], entry & (crate::tlb_retire::FLAG_PRESENT | crate::tlb_retire::FLAG_PROT_NONE) != 0, acked),
    ensures
        !(r is Leak) ==> enabled(s, Step::Free(t)),
{
    crate::tlb_retire::reclaim_leaf(entry, acked)
}

/// Composition: the production gate's `true` is a model `Free` step, and the
/// trace theorem then gives FA-1/2/4 after it.
pub proof fn lemma_gate_free_preserves(s: St, t: nat)
    requires inv(s), enabled(s, Step::Free(t)),
    ensures inv(next(s, Step::Free(t))),
{
    lemma_step_inv(s, Step::Free(t));
}

} // verus!
