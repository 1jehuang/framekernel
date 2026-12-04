//! Verus: concurrent use of the frame allocator under its lock, for any
//! number of CPUs/threads and any number of frames (FA-1, FA-2; row
//! "Frame allocator: arbitrary histories, concurrency").
//!
//! The production pattern (`mm::alloc_frame*`, `scrub_before_exposure`,
//! `try_dealloc_frame`): a thread takes `FRAME_ALLOC` (a `SpinLock`), pops a
//! free frame and drops the lock holding the unique `PhysFrame` token; it
//! scrubs and uses the frame with the lock dropped; it frees the frame by
//! taking the lock again. Each thread's local program is
//! `Idle -> Got(f) -> Scrubbed(f) -> (use)* -> Idle`; the allocator steps
//! are atomic because they run under the lock (mutual exclusion: Loom
//! `loom_spinlock` on the production `SpinLock`), and the sequential
//! allocator ops pop only free frames and push only the freed frame (Verus
//! `frame_stack` / `frame_bump` / `frame_bitmap` in place).
//!
//! Proved here for unbounded thread and frame sets and arbitrary
//! interleavings (`lemma_trace_inv`): no frame is ever held by two threads
//! or both held and free (FA-1), and every frame a thread uses was scrubbed
//! by that thread after it got it (FA-2). Loom
//! (`crates/modelcheck/tests/loom_frame_alloc.rs`) checks the production
//! code refines these steps under the C11 memory model at small bounds.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub enum Pc {
    Idle,
    Got(u64),
    Scrubbed(u64),
}

pub struct St {
    /// Free pool (the allocator's stack/bitmap, abstractly).
    pub free: Set<u64>,
    /// Program counter of every thread (`tid -> pc`), any number of threads.
    pub pc: Map<nat, Pc>,
}

pub open spec fn holds(p: Pc, f: u64) -> bool {
    match p {
        Pc::Idle => false,
        Pc::Got(g) => g == f,
        Pc::Scrubbed(g) => g == f,
    }
}

pub open spec fn inv(s: St) -> bool {
    // FA-1: a held frame is not free ...
    &&& forall|t: nat, f: u64| s.pc.dom().contains(t) && #[trigger] holds(s.pc[t], f)
            ==> !s.free.contains(f)
    // ... and no two threads hold the same frame.
    &&& forall|t: nat, u: nat, f: u64|
            s.pc.dom().contains(t) && s.pc.dom().contains(u) && t != u
            && #[trigger] holds(s.pc[t], f) && #[trigger] holds(s.pc[u], f) ==> false
}

/// One step by thread `t` (the interleaving chooses `t` freely).
pub enum Step {
    /// Under the lock: pop free frame `f`.
    Alloc(nat, u64),
    /// Lock dropped: zero the held frame.
    Scrub(nat),
    /// Lock dropped: read/write the held frame (FA-2 obligation).
    Use(nat),
    /// Under the lock: push the held frame back.
    Free(nat),
}

pub open spec fn enabled(s: St, x: Step) -> bool {
    match x {
        Step::Alloc(t, f) => s.pc.dom().contains(t) && s.pc[t] == Pc::Idle && s.free.contains(f),
        Step::Scrub(t) => s.pc.dom().contains(t) && s.pc[t] is Got,
        Step::Use(t) => s.pc.dom().contains(t) && !(s.pc[t] is Idle),
        Step::Free(t) => s.pc.dom().contains(t) && !(s.pc[t] is Idle),
    }
}

pub open spec fn held(p: Pc) -> u64 {
    match p {
        Pc::Idle => 0,
        Pc::Got(g) => g,
        Pc::Scrubbed(g) => g,
    }
}

pub open spec fn next(s: St, x: Step) -> St {
    match x {
        Step::Alloc(t, f) => St { free: s.free.remove(f), pc: s.pc.insert(t, Pc::Got(f)) },
        Step::Scrub(t) => St { free: s.free, pc: s.pc.insert(t, Pc::Scrubbed(held(s.pc[t]))) },
        Step::Use(t) => s,
        Step::Free(t) => St { free: s.free.insert(held(s.pc[t])), pc: s.pc.insert(t, Pc::Idle) },
    }
}

/// FA-2 at each use: the thread scrubbed the frame since it got it.
pub open spec fn use_safe(s: St, x: Step) -> bool {
    match x {
        Step::Use(t) => s.pc[t] is Scrubbed,
        _ => true,
    }
}

/// The production thread program uses only after scrubbing; a `Use` from
/// `Got` is the "exposed unzeroed" bug (Loom mutant `skipped scrub`).
pub open spec fn program_order(s: St, x: Step) -> bool {
    match x {
        Step::Use(t) => !(s.pc[t] is Got),
        _ => true,
    }
}

pub proof fn lemma_step_inv(s: St, x: Step)
    requires
        inv(s),
        enabled(s, x),
        program_order(s, x),
    ensures
        inv(next(s, x)),
        use_safe(s, x),
{
    let n = next(s, x);
    match x {
        Step::Alloc(t, f) => {
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by {
                if a != t {
                    assert(holds(s.pc[a], g));
                }
            }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                if a == t {
                    assert(holds(s.pc[b], g));
                } else if b == t {
                    assert(holds(s.pc[a], g));
                } else {
                    assert(holds(s.pc[a], g) && holds(s.pc[b], g));
                }
            }
        },
        Step::Scrub(t) => {
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by {
                assert(holds(s.pc[a], g));
            }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                assert(holds(s.pc[a], g) && holds(s.pc[b], g));
            }
        },
        Step::Use(t) => {},
        Step::Free(t) => {
            let f = held(s.pc[t]);
            assert(holds(s.pc[t], f));
            assert forall|a: nat, g: u64| n.pc.dom().contains(a) && #[trigger] holds(n.pc[a], g)
                implies !n.free.contains(g) by {
                assert(a != t);
                assert(holds(s.pc[a], g));
                if g == f {
                    assert(holds(s.pc[t], g));
                }
            }
            assert forall|a: nat, b: nat, g: u64|
                n.pc.dom().contains(a) && n.pc.dom().contains(b) && a != b
                && #[trigger] holds(n.pc[a], g) && #[trigger] holds(n.pc[b], g) implies false by {
                assert(holds(s.pc[a], g) && holds(s.pc[b], g));
            }
        },
    }
}

pub open spec fn run(s: St, h: Seq<Step>) -> St
    decreases h.len(),
{
    if h.len() == 0 { s } else { run(next(s, h[0]), h.drop_first()) }
}

/// Every step of `h` is enabled and in program order from `s`.
pub open spec fn valid(s: St, h: Seq<Step>) -> bool
    decreases h.len(),
{
    h.len() == 0 || (enabled(s, h[0]) && program_order(s, h[0]) && valid(next(s, h[0]), h.drop_first()))
}

/// Every use along `h` is of a scrubbed frame.
pub open spec fn uses_safe(s: St, h: Seq<Step>) -> bool
    decreases h.len(),
{
    h.len() == 0 || (use_safe(s, h[0]) && uses_safe(next(s, h[0]), h.drop_first()))
}

/// Start: every thread idle, any free pool.
pub open spec fn init(s: St) -> bool {
    forall|t: nat| #[trigger] s.pc.dom().contains(t) ==> s.pc[t] == Pc::Idle
}

pub proof fn lemma_init_inv(s: St)
    requires init(s),
    ensures inv(s),
{
    assert forall|t: nat, f: u64| s.pc.dom().contains(t) && #[trigger] holds(s.pc[t], f)
        implies !s.free.contains(f) by {}
    assert forall|t: nat, u: nat, f: u64|
        s.pc.dom().contains(t) && s.pc.dom().contains(u) && t != u
        && #[trigger] holds(s.pc[t], f) && #[trigger] holds(s.pc[u], f) implies false by {}
}

/// Any number of threads and frames, any interleaving: FA-1 holds in every
/// reachable state and every use is of a frame its holder scrubbed (FA-2).
pub proof fn lemma_trace_inv(s: St, h: Seq<Step>)
    requires
        inv(s),
        valid(s, h),
    ensures
        inv(run(s, h)),
        uses_safe(s, h),
    decreases h.len(),
{
    if h.len() > 0 {
        lemma_step_inv(s, h[0]);
        lemma_trace_inv(next(s, h[0]), h.drop_first());
    }
}

} // verus!
