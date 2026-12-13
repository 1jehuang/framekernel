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
//! read-flush-store. The alloc side is tied to production below:
//! `refine_pop`/`refine_take_free`/`refine_carve` run the rustc-compiled
//! issue decisions of `mm::FrameAllocator::alloc_frame` and prove each issue
//! is an enabled `Alloc` that removes the frame from the production pool
//! (no double alloc, any source), `refine_scrub` runs `scrub_span` as the
//! model's `Scrub` (zeroed before exposure);
//! `scripts/verify-frame-alloc-sites.py` checks every mint and exposure in
//! `mm.rs` goes through them. The free side is tied to production below:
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
            lemma_clean_free(s, t);
        },
    }
}

/// Safety of the free effect, distinct from permission to start a new scan.
proof fn lemma_clean_free(s: St, t: nat)
    requires inv(s), s.pc.dom().contains(t), holds(s.pc[t], held(s.pc[t])),
        uncached(s, held(s.pc[t])),
    ensures inv(next(s, Step::Free(t))),
{
    let f = held(s.pc[t]);
    let n = next(s, Step::Free(t));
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

/// Joint reuse invariant at the allocator lock boundary. CPU reachability
/// is the shootdown model's; DMA reachability here means a live software pin,
/// not physical device quiescence. Both tables use the same byte address.
pub open spec fn reuse_inv(s: St, pins: Seq<crate::dma_pins::DmaPin>) -> bool {
    inv(s) && forall|a: u64| #[trigger] s.free.contains(a) ==> !crate::dma_pins::pinned(pins, a)
}

/// Compose paging's release decision with the allocator's actual bucketed
/// deferral operation. True means both checks allow Free, not that later CoW
/// or pool checks must return the frame. A failed shootdown must not even
/// arm a deferred free that the final unpin could complete later.
pub(crate) fn refine_joint_release(
    was_present: bool, acked: bool, addr: u64,
    pins: &mut [crate::dma_pins::DmaPin], hw: usize, buckets: &[u16],
    Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>,
) -> (r: bool)
    requires
        reuse_inv(s, old(pins)@), s.pc.dom().contains(t), addr == held(s.pc[t]),
        gate_abs(s, s.pc[t], was_present, acked),
        crate::dma_pins::wf(old(pins)@, hw as int),
        crate::dma_pins::bwf(old(pins)@, buckets@, buckets@.len() as usize),
    ensures
        r == ((!was_present || acked) && !crate::dma_pins::pinned(old(pins)@, addr)),
        (!was_present || acked) && crate::dma_pins::pinned(old(pins)@, addr) ==>
            enabled(s, Step::Free(t)) && crate::dma_pins::holds(final(pins)@, addr)
                == (crate::dma_pins::holds(old(pins)@, addr).0, true),
        was_present && !acked ==> final(pins)@ == old(pins)@,
        crate::dma_pins::wf(final(pins)@, hw as int),
        crate::dma_pins::bwf(final(pins)@, buckets@, buckets@.len() as usize),
        reuse_inv(s, final(pins)@),
        r ==> enabled(s, Step::Free(t)) && uncached(s, addr)
            && !crate::dma_pins::pinned(final(pins)@, addr)
            && reuse_inv(next(s, Step::Free(t)), final(pins)@),
{
    if !crate::tlb_retire::may_release(was_present, acked) {
        return false;
    }
    if crate::dma_pins::defer_free_b(pins, hw, buckets, addr) {
        return false;
    }
    proof {
        lemma_gate_free_preserves(s, t);
        let after = next(s, Step::Free(t));
        assert(after.free.contains(addr));
        assert forall|a: u64| #[trigger] after.free.contains(a)
            implies !crate::dma_pins::pinned(pins@, a) by {
            if a != addr { assert(s.free.contains(a)); }
        }
    }
    true
}

/// The deferred owner stays parked. Other threads may run freely. The base
/// model permits stale response writes. Only a fresh permission check
/// needs `ordered`; persistent cleanliness allows arbitrary responses.
pub open spec fn parked_interval(s: St, t: nat, h: Seq<Step>, ordered: bool) -> bool
    decreases h.len(),
{
    h.len() == 0 || ((match h[0] {
        Step::Respond(c, v) => !ordered || (c < s.ack.len() && s.ack[c as int] <= v),
        Step::Alloc(u, _) | Step::Scrub(u) | Step::Use(u)
            | Step::Unmap(u) => u != t,
        Step::Map(u, _) => u != t,
        Step::Free(u) => u != t,
    }) && parked_interval(next(s, h[0]), t, h.drop_first(), ordered))
}

/// Even a delayed old ACK cannot recache the parked frame. This proves
/// safety of completing an already authorized free, NOT a fresh scan.
pub proof fn lemma_parked_clean(s: St, t: nat, f: u64, h: Seq<Step>)
    requires inv(s), s.pc.dom().contains(t), holds(s.pc[t], f), uncached(s, f),
        valid(s, h), parked_interval(s, t, h, false),
    ensures
        run(s, h).pc[t] == s.pc[t], uncached(run(s, h), f),
        !run(s, h).free.contains(f), inv(next(run(s, h), Step::Free(t))),
    decreases h.len(),
{
    if h.len() == 0 {
        assert(held(s.pc[t]) == f);
        lemma_clean_free(s, t);
    } else {
        let x = h[0];
        let n = next(s, x);
        lemma_step_inv(s, x);
        assert(n.pc[t] == s.pc[t]);
        if let Step::Map(u, _) = x {
            assert(holds(s.pc[u], held(s.pc[u])));
            assert(held(s.pc[u]) != f);
        }
        assert forall|c: nat| !#[trigger] n.cached.contains((c, f)) by {
            assert(!s.cached.contains((c, f)));
        }
        lemma_parked_clean(n, t, f, h.drop_first());
    }
}

pub proof fn lemma_deferred_effect(s: St, t: nat, h: Seq<Step>)
    requires inv(s), enabled(s, Step::Free(t)), valid(s, h), parked_interval(s, t, h, false),
    ensures
        run(s, h).pc[t] == s.pc[t], uncached(run(s, h), held(s.pc[t])),
        !run(s, h).free.contains(held(s.pc[t])), inv(next(run(s, h), Step::Free(t))),
{
    lemma_step_inv(s, Step::Free(t));
    assert(holds(s.pc[t], held(s.pc[t])));
    lemma_parked_clean(s, t, held(s.pc[t]), h);
}

pub proof fn lemma_deferred_permission(s: St, t: nat, h: Seq<Step>)
    requires inv(s), enabled(s, Step::Free(t)), valid(s, h), parked_interval(s, t, h, true),
    ensures
        run(s, h).pc[t] == s.pc[t],
        enabled(run(s, h), Step::Free(t)),
        uncached(run(s, h), held(s.pc[t])),
        !run(s, h).free.contains(held(s.pc[t])),
    decreases h.len(),
{
    if h.len() == 0 {
        lemma_step_inv(s, Step::Free(t));
        assert(holds(s.pc[t], held(s.pc[t])));
    } else {
        let x = h[0];
        let n = next(s, x);
        lemma_step_inv(s, x);
        assert(n.pc[t] == s.pc[t]);
        if s.pc[t] is Retiring {
            let g = s.pc[t]->Retiring_1;
            assert(scanned(s, g));
            assert forall|i: int| 0 <= i < n.ack.len() implies #[trigger] n.ack[i] >= g by {
                assert(s.ack[i] >= g);
            }
        }
        lemma_deferred_permission(n, t, h.drop_first());
    }
}

/// CPU permission is needed at deferral, not at unpin. The owner must
/// stay parked until unpin, but peer acknowledgements may regress. An
/// empty trace recovers immediate retry. `h` is the hardware outcome before unpin;
/// `unmap_post` assumes a completed invalidation really removed the mapping.
pub(crate) fn refine_deferred_retry(
    revoked: bool, addr: u64, pins: &mut [crate::dma_pins::DmaPin], hw: usize,
    buckets: &mut [u16], Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>,
    Ghost(g): Ghost<crate::dma_isolation::Dma>, Ghost(h): Ghost<crate::dma_isolation::Dma>,
    Ghost(initial): Ghost<St>, Ghost(trace): Ghost<Seq<Step>>,
    Ghost(d): Ghost<u16>,
) -> (retry: bool)
    requires
        reuse_inv(s, old(pins)@),
        inv(initial), valid(initial, trace), s == run(initial, trace),
        crate::dma_isolation::iso(g),
        crate::dma_isolation::unmap_post(g, h, d, addr, revoked),
        crate::dma_pins::wf(old(pins)@, hw as int),
        crate::dma_pins::bwf(old(pins)@, old(buckets)@, old(buckets)@.len() as usize),
        forall|i: int| 0 <= i < old(pins)@.len()
            && crate::dma_pins::live_for(old(pins)@, i, addr) && old(pins)@[i].free_deferred
            ==> enabled(initial, Step::Free(t)) && held(initial.pc[t]) == addr
                && parked_interval(initial, t, trace, false),
    ensures
        !revoked ==> !retry && final(pins)@ == old(pins)@ && final(buckets)@ == old(buckets)@,
        !retry && crate::dma_pins::holds(old(pins)@, addr).1 ==>
            crate::dma_pins::holds(final(pins)@, addr).1
            && crate::dma_pins::holds(final(pins)@, addr).0 + (if revoked { 1nat } else { 0nat })
                == crate::dma_pins::holds(old(pins)@, addr).0,
        retry <==> revoked && crate::dma_pins::holds(old(pins)@, addr) == (1nat, true),
        forall|a: u64| a != addr ==> crate::dma_pins::holds(final(pins)@, a)
            == crate::dma_pins::holds(old(pins)@, a),
        retry ==> revoked && enabled(initial, Step::Free(t)) && held(s.pc[t]) == addr
            && s.pc[t] == initial.pc[t] && !s.free.contains(addr)
            && next(s, Step::Free(t)).free.contains(addr)
            && uncached(s, addr) && !crate::dma_pins::pinned(final(pins)@, addr)
            && (forall|e: u16| !h.reach.contains((e, addr)))
            && reuse_inv(next(s, Step::Free(t)), final(pins)@),
        reuse_inv(s, final(pins)@),
{
    if !crate::dma_isolation::unpin_after_unmap(revoked) {
        return false;
    }
    let outcome = crate::dma_pins::unpin_b(pins, hw, buckets, addr);
    proof {
        assert forall|a: u64| #[trigger] s.free.contains(a) implies !crate::dma_pins::pinned(pins@, a) by {
            if a == addr && outcome == crate::dma_pins::Unpin::Held {
                assert(crate::dma_pins::pinned(old(pins)@, addr));
            }
        }
    }
    match outcome {
        crate::dma_pins::Unpin::Released { deferred: true } => {
            proof {
                lemma_deferred_effect(initial, t, trace);
                let after = next(s, Step::Free(t));
                assert(after.free.contains(addr));
                assert forall|a: u64| #[trigger] after.free.contains(a)
                    implies !crate::dma_pins::pinned(pins@, a) by {
                    if a != addr { assert(s.free.contains(a)); }
                }
                assert forall|e: u16| !h.reach.contains((e, addr)) by {
                    if h.reach.contains((e, addr)) {
                        assert(g.reach.contains((e, addr)));
                        assert(crate::dma_isolation::owns(g, e, addr));
                        assert(e == d);
                    }
                }
            }
            true // retry the deferred free
        },
        _ => false,
    }
}

/// Join the CPU and bucket projections of one deferred lifetime. They need
/// not advance in lockstep. The caller supplies serialization, correspondence
/// of the initial deferral and final snapshots, and hardware unmap semantics.
pub(crate) fn refine_drain_history(
    revoked: bool, addr: u64, pins: &mut [crate::dma_pins::DmaPin], hw: usize,
    buckets: &mut [u16], Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>,
    Ghost(g): Ghost<crate::dma_isolation::Dma>, Ghost(h): Ghost<crate::dma_isolation::Dma>,
    Ghost(initial): Ghost<St>, Ghost(trace): Ghost<Seq<Step>>, Ghost(d): Ghost<u16>,
    Ghost(states): Ghost<Seq<Seq<crate::dma_pins::DmaPin>>>,
    Ghost(ops): Ghost<Seq<(u64, Option<bool>)>>,
) -> (retry: bool)
    requires
        reuse_inv(initial, states[0]), enabled(initial, Step::Free(t)), held(initial.pc[t]) == addr,
        valid(initial, trace), parked_interval(initial, t, trace, false), s == run(initial, trace),
        reuse_inv(s, old(pins)@), states.len() == ops.len() + 1, states.last() == old(pins)@,
        crate::dma_pins::holds(states[0], addr).1,
        crate::dma_pins::drops(ops, addr) < crate::dma_pins::holds(states[0], addr).0,
        forall|i: int| 0 <= i < ops.len() ==> crate::dma_pins::drain_step(
            states[i], states[i+1], addr, ops[i].0, ops[i].1),
        crate::dma_isolation::iso(g), crate::dma_isolation::unmap_post(g, h, d, addr, revoked),
        crate::dma_pins::wf(old(pins)@, hw as int),
        crate::dma_pins::bwf(old(pins)@, old(buckets)@, old(buckets)@.len() as usize),
    ensures
        forall|i: int| 0 <= i < ops.len() && ops[i].0 == addr ==> ops[i].1 != Some(true),
        retry <==> revoked && crate::dma_pins::drops(ops, addr) + 1
            == crate::dma_pins::holds(states[0], addr).0,
        reuse_inv(s, final(pins)@),
        !retry ==> crate::dma_pins::holds(final(pins)@, addr).1
            && crate::dma_pins::holds(final(pins)@, addr).0 + crate::dma_pins::drops(ops, addr)
                + (if revoked { 1nat } else { 0nat }) == crate::dma_pins::holds(states[0], addr).0,
        !revoked ==> final(pins)@ == old(pins)@ && final(buckets)@ == old(buckets)@,
        retry ==> uncached(s, addr) && !s.free.contains(addr)
            && next(s, Step::Free(t)).free.contains(addr)
            && !crate::dma_pins::pinned(final(pins)@, addr)
            && (forall|e: u16| !h.reach.contains((e, addr)))
            && reuse_inv(next(s, Step::Free(t)), final(pins)@),
{
    proof { crate::dma_pins::draining_prefix(states, ops, addr); }
    refine_deferred_retry(revoked, addr, pins, hw, buckets, Ghost(s), Ghost(t),
        Ghost(g), Ghost(h), Ghost(initial), Ghost(trace), Ghost(d))
}

/// Gate premises discharged for the single-leaf paths (`map_4k_borrowed`,
/// `map_4k_shared`, `map_4k_shm`, `unmap_4k_entry`, which run the verified
/// `tlb_retire::retire_replaced`/`retire_cleared`): the model's `Unmap`
/// happened at the clear (model generation `gen` = the leaf's
/// `cleared_at`), so the holder retires at `cleared_at + 1`; the gate's
/// `acked_after_clear` (an ack through a generation published after the
/// clear) then gives `gate_abs` and an enabled `Free` in any later state
/// whose CPU acks are at least the adapter's `acked_through`.
pub(crate) proof fn lemma_retire_premises<L: crate::tlb_retire::LeafRetire>(l: L, s: St, t: nat, s2: St)
    requires
        inv(s), enabled(s, Step::Unmap(t)),
        crate::tlb_retire::acked_after_clear(l),
        l.cleared_at()->Some_0 == s.gen,
        s2.pc.dom().contains(t),
        s2.pc[t] == next(s, Step::Unmap(t)).pc[t],
        forall|c: int| 0 <= c < s2.ack.len() ==> #[trigger] s2.ack[c] >= l.acked_through(),
    ensures
        gate_abs(s2, s2.pc[t], true, true),
        enabled(s2, Step::Free(t)),
{
    assert(s2.pc[t] == Pc::Retiring(held(s.pc[t]), (s.gen + 1) as nat));
    assert forall|c: int| 0 <= c < s2.ack.len() implies #[trigger] s2.ack[c] >= (s.gen + 1) as nat by {
        assert(s2.ack[c] >= l.acked_through());
    }
}

// ---------------------------------------------------------------------------
// Refinement, allocation side: the production issue decisions
// (`frame_stack::pop`, `frame_bitmap::take_free` + `frame_addr`,
// `frame_bump::carve`, the exact functions `mm::FrameAllocator::alloc_frame`
// calls; call-site completeness is `scripts/verify-frame-alloc-sites.py`)
// only issue a frame when the model's `Alloc` step is enabled, and leave
// the production pool equal to the model's free set after it, so the next
// issue (from any source) is again an enabled `Alloc` (no double alloc).
// `refine_scrub` runs the production `frame_scrub::scrub_span` and proves
// it is the model's `Scrub`, after which `Use`/`Map` are exposure-safe
// (FA-2: zeroed before exposure).
//
// Abstraction: one production source `src` (recycle stack, bitmap or one
// bump region) plus `rest` (every other source) is exactly the model's
// free set, sources disjoint. The allocator lock makes the issue atomic.

/// Production source `src` and the other sources `rest` partition `s.free`.
pub open spec fn pool(s: St, src: spec_fn(u64) -> bool, rest: spec_fn(u64) -> bool) -> bool {
    &&& forall|a: u64| #[trigger] s.free.contains(a) <==> (src(a) || rest(a))
    &&& forall|a: u64| src(a) ==> !#[trigger] rest(a)
}

/// `src2` is `src` without `a`.
pub open spec fn minus(src2: spec_fn(u64) -> bool, src: spec_fn(u64) -> bool, a: u64) -> bool {
    forall|x: u64| #[trigger] src2(x) == (src(x) && x != a)
}

/// Holder `t` exists and holds nothing.
pub open spec fn idle(s: St, t: nat) -> bool {
    s.pc.dom().contains(t) && s.pc[t] == Pc::Idle
}

/// Frames on the recycle stack `st[..len]`.
pub open spec fn stack_set(st: Seq<u64>, len: int) -> spec_fn(u64) -> bool {
    |a: u64| crate::frame_stack::holds(st, len, a)
}

/// Frames whose bitmap bit is set.
pub open spec fn bm_set(bm: Seq<u64>, base: u64) -> spec_fn(u64) -> bool {
    |a: u64| exists|w: int, b: u64| #[trigger] crate::frame_bitmap::is_free(bm, w, b)
        && a as int == crate::frame_bitmap::bit_frame(base, w, b)
}

pub open spec fn bump_at(start: u64, k: int) -> int {
    start + k * 4096
}

/// Never-issued frames of a bump region `[start, start + len)`.
pub open spec fn bump_set(start: u64, len: u64) -> spec_fn(u64) -> bool {
    |a: u64| exists|k: int| 0 <= k && (k + 1) * 4096 <= len
        && a as int == #[trigger] bump_at(start, k)
}

/// Post-state of a refined issue of `a` to `t`.
pub open spec fn issued(s: St, t: nat, a: u64, src2: spec_fn(u64) -> bool, rest: spec_fn(u64) -> bool) -> bool {
    &&& enabled(s, Step::Alloc(t, a))
    &&& uncached(s, a)
    &&& inv(next(s, Step::Alloc(t, a)))
    &&& pool(next(s, Step::Alloc(t, a)), src2, rest)
}

proof fn lemma_issue(s: St, t: nat, a: u64, src: spec_fn(u64) -> bool, src2: spec_fn(u64) -> bool,
    rest: spec_fn(u64) -> bool)
    requires inv(s), idle(s, t), pool(s, src, rest), src(a), minus(src2, src, a),
    ensures issued(s, t, a, src2, rest),
{
    assert(s.free.contains(a));
    lemma_step_inv(s, Step::Alloc(t, a));
}

/// Another source's view survives an issue from `src`: the other source is
/// unchanged and its `rest` loses exactly the issued frame.
pub proof fn lemma_other_source(s: St, t: nat, a: u64, src: spec_fn(u64) -> bool,
    rest: spec_fn(u64) -> bool, other: spec_fn(u64) -> bool, orest: spec_fn(u64) -> bool,
    orest2: spec_fn(u64) -> bool)
    requires pool(s, src, rest), src(a), pool(s, other, orest), !other(a), minus(orest2, orest, a),
    ensures pool(next(s, Step::Alloc(t, a)), other, orest2),
{
    assert(s.free.contains(a));
}

/// `frame_stack::pop` (recycled frames).
pub(crate) fn refine_pop(stack: &[u64], len: &mut usize, Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>,
    Ghost(rest): Ghost<spec_fn(u64) -> bool>) -> (r: Option<u64>)
    requires
        *old(len) <= stack@.len(), crate::frame_stack::distinct(stack@, *old(len) as int),
        inv(s), idle(s, t), pool(s, stack_set(stack@, *old(len) as int), rest),
    ensures
        match r {
            None => forall|x: u64| !#[trigger] stack_set(stack@, *final(len) as int)(x),
            Some(a) => issued(s, t, a, stack_set(stack@, *final(len) as int), rest),
        },
{
    let ghost l0 = *len as int;
    let r = crate::frame_stack::pop(stack, len);
    proof {
        match r {
            None => {}
            Some(a) => {
                assert(stack_set(stack@, l0)(a));
                lemma_issue(s, t, a, stack_set(stack@, l0), stack_set(stack@, *len as int), rest);
            }
        }
    }
    r
}

proof fn lemma_bit_frame_inj(base: u64, w: int, b: u64, v: int, c: u64)
    requires b < 64, c < 64, 0 <= w, 0 <= v,
        crate::frame_bitmap::bit_frame(base, w, b) == crate::frame_bitmap::bit_frame(base, v, c),
    ensures w == v, b == c,
{
    assert(w * 64 + b == v * 64 + c);
    assert(w == v && b == c) by (nonlinear_arith)
        requires w * 64 + b == v * 64 + c, b < 64, c < 64, 0 <= w, 0 <= v;
}

/// `frame_bitmap::take_free` then `frame_bitmap::frame_addr` (recycling
/// bitmap): the address issued for the taken bit.
pub(crate) fn refine_take_free(bm: &mut [u64], from: usize, base: u64, Ghost(s): Ghost<St>,
    Ghost(t): Ghost<nat>, Ghost(rest): Ghost<spec_fn(u64) -> bool>) -> (r: Option<u64>)
    requires
        base + (old(bm)@.len() * 64) * 4096 <= u64::MAX,
        inv(s), idle(s, t), pool(s, bm_set(old(bm)@, base), rest),
    ensures
        match r {
            None => final(bm)@ == old(bm)@,
            Some(a) => issued(s, t, a, bm_set(final(bm)@, base), rest),
        },
{
    let ghost b0 = bm@;
    match crate::frame_bitmap::take_free(bm, from) {
        None => None,
        Some((w, b)) => {
            proof {
                assert((w * 64 + 64) * 4096 <= (b0.len() * 64) * 4096) by (nonlinear_arith)
                    requires w < b0.len();
            }
            let a = crate::frame_bitmap::frame_addr(base, w, b);
            proof {
                let old_set = bm_set(b0, base);
                let new_set = bm_set(bm@, base);
                assert(old_set(a));
                assert forall|x: u64| #[trigger] new_set(x) == (old_set(x) && x != a) by {
                    if new_set(x) {
                        let (v, c) = choose|v: int, c: u64| #[trigger] crate::frame_bitmap::is_free(bm@, v, c)
                            && x as int == crate::frame_bitmap::bit_frame(base, v, c);
                        assert(crate::frame_bitmap::is_free(b0, v, c));
                        if x == a { lemma_bit_frame_inj(base, w as int, b, v, c); }
                    }
                    if old_set(x) && x != a {
                        let (v, c) = choose|v: int, c: u64| #[trigger] crate::frame_bitmap::is_free(b0, v, c)
                            && x as int == crate::frame_bitmap::bit_frame(base, v, c);
                        assert(crate::frame_bitmap::is_free(bm@, v, c));
                    }
                }
                lemma_issue(s, t, a, old_set, new_set, rest);
            }
            Some(a)
        }
    }
}

/// `frame_bump::carve` of one page (a never-issued frame of one region).
pub(crate) fn refine_carve(start: &mut u64, len: &mut u64, Ghost(s): Ghost<St>, Ghost(t): Ghost<nat>,
    Ghost(rest): Ghost<spec_fn(u64) -> bool>) -> (r: Option<u64>)
    requires
        *old(start) + *old(len) <= u64::MAX,
        inv(s), idle(s, t), pool(s, bump_set(*old(start), *old(len)), rest),
    ensures
        match r {
            None => *final(start) == *old(start) && *final(len) == *old(len),
            Some(a) => issued(s, t, a, bump_set(*final(start), *final(len)), rest),
        },
{
    let ghost (s0, l0) = (*start, *len);
    let r = crate::frame_bump::carve(start, len, 4096);
    proof {
        match r {
            None => {}
            Some(a) => {
                let old_set = bump_set(s0, l0);
                let new_set = bump_set(*start, *len);
                assert(old_set(a)) by { assert(a as int == bump_at(s0, 0)); }
                assert forall|x: u64| #[trigger] new_set(x) == (old_set(x) && x != a) by {
                    if new_set(x) {
                        let k = choose|k: int| 0 <= k && (k + 1) * 4096 <= *len
                            && x as int == #[trigger] bump_at(*start, k);
                        assert(x as int == bump_at(s0, k + 1));
                    }
                    if old_set(x) && x != a {
                        let k = choose|k: int| 0 <= k && (k + 1) * 4096 <= l0
                            && x as int == #[trigger] bump_at(s0, k);
                        assert(k != 0);
                        assert(x as int == bump_at(*start, k - 1));
                    }
                }
                lemma_issue(s, t, a, old_set, new_set, rest);
            }
        }
    }
    r
}

/// `frame_scrub::scrub_span` on the issued frame, before the owner token is
/// returned (`mm::scrub_before_exposure`): it is the model's `Scrub`, the
/// frame is zeroed, and every later use or user mapping is exposure-safe.
pub(crate) fn refine_scrub<S: crate::frame_scrub::Scrubber>(sc: &mut S, head: u64, Ghost(s): Ghost<St>,
    Ghost(t): Ghost<nat>)
    requires inv(s), s.pc.dom().contains(t), s.pc[t] == Pc::Got(head), head + 4096 <= u64::MAX,
    ensures
        enabled(s, Step::Scrub(t)),
        final(sc).zeroed(head),
        inv(next(s, Step::Scrub(t))),
        exposure_safe(next(s, Step::Scrub(t)), Step::Use(t)),
        forall|c: nat| #[trigger] exposure_safe(next(s, Step::Scrub(t)), Step::Map(t, c)),
{
    crate::frame_scrub::scrub_span(sc, head, 1);
    proof {
        assert(sc.zeroed((head + 0 * 4096) as u64));
        lemma_step_inv(s, Step::Scrub(t));
    }
}

} // verus!
