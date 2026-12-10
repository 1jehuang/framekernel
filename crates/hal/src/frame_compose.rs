//! Verus composition proof for `mm::FrameAllocator`'s dispatch across all of
//! its frame pools: the never-issued bump ranges (`frame_bump`), the
//! recycled stack (`frame_stack`), the recycling bitmap (`frame_bitmap`), the
//! stack-to-bitmap migration (`enable_bitmap`) and bump coalescing.
//!
//! Each pool's exec code is verified separately against its own local
//! contract. This file proves that the *dispatch* in `alloc_frame`,
//! `alloc_contiguous(1)`, `try_dealloc_frame_inner`, `coalesce_into_bump`
//! and `enable_bitmap` composes those contracts into the global FA-1/FA-2
//! properties, for every frame count and every operation sequence
//! (unbounded, by induction over the trace):
//! - every frame of the managed span is in exactly one of `fresh` (above a
//!   bump pointer), `stack`, `bits` or `live`;
//! - at most one recycling representation is active (`bitmap_on` ==> empty
//!   stack, otherwise no set bits), including across the migration;
//! - alloc issues only a frame that no owner holds, and exposes it only
//!   after scrubbing (`exposed ⊆ live ∩ zeroed`);
//! - a free of a frame that is not live (double free, never-issued, outside
//!   the span) changes nothing; a successful free removes exactly that frame
//!   from `live` and drops its zeroed status;
//! - therefore two allocations with no free of that frame in between never
//!   return the same frame.
//!
//! Not covered here: DMA-pin deferral, CoW/shared refcounts and TLB
//! quiescence (`frame_spec.rs` FA-3/FA-4 refuse the free before this
//! dispatch runs, modeled as `Deferred`), lock/SMP atomicity (`mm` holds one
//! spinlock across each call) and the link between these abstract sets and
//! the concrete arrays, which is each pool's own exec proof.
//! Compiled only under `cfg(verus_keep_ghost)` (Verus).
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub struct Alloc {
    /// Every frame managed by the allocator (union of usable regions).
    pub span: Set<u64>,
    /// Never issued: at or above a region's bump pointer.
    pub fresh: Set<u64>,
    /// Recycled stack contents (stack-only mode).
    pub stack: Set<u64>,
    /// Set bitmap bits (bitmap mode).
    pub bits: Set<u64>,
    /// Issued to an owner.
    pub live: Set<u64>,
    pub bitmap_on: bool,
    /// Scrubbed since last freed.
    pub zeroed: Set<u64>,
    /// Handed to an owner.
    pub exposed: Set<u64>,
}

pub open spec fn inv(s: Alloc) -> bool {
    &&& forall|f: u64| #[trigger] s.span.contains(f) <==>
            (s.fresh.contains(f) || s.stack.contains(f) || s.bits.contains(f) || s.live.contains(f))
    &&& forall|f: u64| #[trigger] s.fresh.contains(f) ==>
            !s.stack.contains(f) && !s.bits.contains(f) && !s.live.contains(f)
    &&& forall|f: u64| #[trigger] s.stack.contains(f) ==> !s.bits.contains(f) && !s.live.contains(f)
    &&& forall|f: u64| #[trigger] s.bits.contains(f) ==> !s.live.contains(f)
    &&& s.bitmap_on ==> s.stack.is_empty()
    &&& !s.bitmap_on ==> s.bits.is_empty()
    &&& forall|f: u64| #[trigger] s.exposed.contains(f) ==> s.live.contains(f) && s.zeroed.contains(f)
}

/// Fresh boot state: nothing issued, everything above the bump pointers.
pub open spec fn init(span: Set<u64>) -> Alloc {
    Alloc {
        span, fresh: span, stack: Set::empty(), bits: Set::empty(), live: Set::empty(),
        bitmap_on: false, zeroed: Set::empty(), exposed: Set::empty(),
    }
}

/// Which pool `alloc_frame` takes from: bitmap first, then the stack, then
/// `alloc_contiguous(1)` (bump). `None` when all are empty.
pub open spec fn pick(s: Alloc) -> Option<u64> {
    if s.bitmap_on && exists|f: u64| s.bits.contains(f) {
        Some(choose|f: u64| s.bits.contains(f))
    } else if exists|f: u64| s.stack.contains(f) {
        Some(choose|f: u64| s.stack.contains(f))
    } else if exists|f: u64| s.fresh.contains(f) {
        Some(choose|f: u64| s.fresh.contains(f))
    } else {
        None
    }
}

/// Issue `f`, then `scrub_before_exposure` zeroes it before the token leaves.
pub open spec fn alloc(s: Alloc) -> Alloc {
    match pick(s) {
        None => s,
        Some(f) => Alloc {
            fresh: s.fresh.remove(f),
            stack: s.stack.remove(f),
            bits: s.bits.remove(f),
            live: s.live.insert(f),
            zeroed: s.zeroed.insert(f),
            exposed: s.exposed.insert(f),
            ..s
        },
    }
}

/// Outcome of the stack-full branch in stack-only mode.
pub enum Full { ExtendDown, Unreclaimed }

/// `try_dealloc_frame_inner` after the pin/CoW checks passed.
/// `stack_full`/`full` model `recycled_count == MAX` and whether
/// `frame_bump::extend_down` accepted the frame.
pub open spec fn free(s: Alloc, f: u64, stack_full: bool, full: Full) -> Alloc {
    // `issued`: inside a region, below its bump pointer.
    let issued = s.span.contains(f) && !s.fresh.contains(f);
    let gone = Alloc {
        live: s.live.remove(f), zeroed: s.zeroed.remove(f), exposed: s.exposed.remove(f), ..s
    };
    if s.bitmap_on {
        // frame_bitmap::release refuses a set bit (double free).
        if !issued || s.bits.contains(f) { s } else { Alloc { bits: s.bits.insert(f), ..gone } }
    } else {
        if s.stack.contains(f) || !issued {
            s
        } else if stack_full {
            match full {
                Full::ExtendDown => Alloc { fresh: s.fresh.insert(f), ..gone },
                // Counted leak: stays live, never reissued.
                Full::Unreclaimed => s,
            }
        } else {
            Alloc { stack: s.stack.insert(f), ..gone }
        }
    }
}

/// `coalesce_into_bump` moving recycled frame `f` back above the pointer.
pub open spec fn coalesce(s: Alloc, f: u64) -> Alloc {
    if s.stack.contains(f) {
        Alloc { stack: s.stack.remove(f), fresh: s.fresh.insert(f), ..s }
    } else {
        s
    }
}

/// `enable_bitmap`: every recycled frame becomes a set bit, stack emptied.
pub open spec fn enable_bitmap(s: Alloc) -> Alloc {
    if s.bitmap_on {
        s
    } else {
        Alloc { bitmap_on: true, bits: s.stack, stack: Set::empty(), ..s }
    }
}

pub enum Op {
    Alloc,
    Free { f: u64, stack_full: bool, extend: bool },
    /// Free refused upstream (DMA pin deferral, shared CoW ref).
    Deferred { f: u64 },
    Coalesce { f: u64 },
    EnableBitmap,
}

pub open spec fn step(s: Alloc, op: Op) -> Alloc {
    match op {
        Op::Alloc => alloc(s),
        Op::Free { f, stack_full, extend } =>
            free(s, f, stack_full, if extend { Full::ExtendDown } else { Full::Unreclaimed }),
        Op::Deferred { f } => s,
        Op::Coalesce { f } => coalesce(s, f),
        Op::EnableBitmap => enable_bitmap(s),
    }
}

pub open spec fn run(s: Alloc, ops: Seq<Op>) -> Alloc
    decreases ops.len(),
{
    if ops.len() == 0 { s } else { step(run(s, ops.drop_last()), ops.last()) }
}

pub proof fn lemma_init(span: Set<u64>)
    ensures inv(init(span)),
{
}

proof fn lemma_pick(s: Alloc)
    requires inv(s),
    ensures match pick(s) {
        None => true,
        Some(f) => s.span.contains(f) && !s.live.contains(f)
            && (s.bits.contains(f) || s.stack.contains(f) || s.fresh.contains(f)),
    },
{
    if s.bitmap_on && exists|f: u64| s.bits.contains(f) {
        let f = choose|f: u64| s.bits.contains(f);
        assert(s.span.contains(f));
    } else if exists|f: u64| s.stack.contains(f) {
        let f = choose|f: u64| s.stack.contains(f);
        assert(s.span.contains(f));
    } else if exists|f: u64| s.fresh.contains(f) {
        let f = choose|f: u64| s.fresh.contains(f);
        assert(s.span.contains(f));
    }
}

/// FA-1 + FA-2 for alloc: the issued frame was held by nobody, and it is
/// zeroed when exposed.
pub proof fn lemma_alloc(s: Alloc)
    requires inv(s),
    ensures
        inv(alloc(s)),
        match pick(s) {
            None => alloc(s) == s,
            Some(f) => !s.live.contains(f) && alloc(s).live.contains(f)
                && alloc(s).exposed.contains(f) && alloc(s).zeroed.contains(f)
                && alloc(s).live == s.live.insert(f),
        },
{
    lemma_pick(s);
    if let Some(f) = pick(s) {
        let t = alloc(s);
        assert forall|g: u64| #[trigger] t.span.contains(g) <==>
            (t.fresh.contains(g) || t.stack.contains(g) || t.bits.contains(g) || t.live.contains(g)) by {
            if g == f {} else { assert(s.span.contains(g) == t.span.contains(g)); }
        }
        if s.bitmap_on { assert(t.stack =~= s.stack); }
        if !s.bitmap_on { assert(t.bits =~= s.bits); }
    }
}

/// No double free: freeing a frame that is not live changes nothing, and a
/// successful free returns exactly that frame.
pub proof fn lemma_free(s: Alloc, f: u64, stack_full: bool, full: Full)
    requires inv(s),
    ensures
        inv(free(s, f, stack_full, full)),
        !s.live.contains(f) ==> free(s, f, stack_full, full) == s,
        free(s, f, stack_full, full).live.subset_of(s.live),
        forall|g: u64| g != f ==> (#[trigger] free(s, f, stack_full, full).live.contains(g)
            == s.live.contains(g)),
{
    let t = free(s, f, stack_full, full);
    if !s.live.contains(f) {
        // Not live: either outside the span (not issued), fresh (not issued),
        // on the stack or a set bit. Every branch refuses.
        if s.span.contains(f) && !s.fresh.contains(f) {
            assert(s.stack.contains(f) || s.bits.contains(f));
            if !s.bitmap_on { assert(!s.bits.contains(f)); }
        }
        assert(t == s);
    } else {
        assert forall|g: u64| #[trigger] t.span.contains(g) <==>
            (t.fresh.contains(g) || t.stack.contains(g) || t.bits.contains(g) || t.live.contains(g)) by {
            if g == f {} else { assert(s.span.contains(g) == t.span.contains(g)); }
        }
        if s.bitmap_on { assert(!s.stack.contains(f)); }
        if !s.bitmap_on { assert(!s.bits.contains(f)); assert(t.bits =~= s.bits); }
        if s.bitmap_on && !s.bits.contains(f) {
            assert(t.stack =~= s.stack);
        }
    }
}

pub proof fn lemma_coalesce(s: Alloc, f: u64)
    requires inv(s),
    ensures inv(coalesce(s, f)), coalesce(s, f).live == s.live,
{
    let t = coalesce(s, f);
    if s.stack.contains(f) {
        assert forall|g: u64| #[trigger] t.span.contains(g) <==>
            (t.fresh.contains(g) || t.stack.contains(g) || t.bits.contains(g) || t.live.contains(g)) by {
            if g == f {} else {}
        }
    }
}

pub proof fn lemma_enable_bitmap(s: Alloc)
    requires inv(s),
    ensures
        inv(enable_bitmap(s)),
        enable_bitmap(s).live == s.live,
        // Migration loses no free frame and adds none.
        forall|f: u64| (#[trigger] enable_bitmap(s).bits.contains(f) || enable_bitmap(s).stack.contains(f))
            <==> (s.bits.contains(f) || s.stack.contains(f)),
{
    let t = enable_bitmap(s);
    if !s.bitmap_on {
        assert(s.bits =~= Set::<u64>::empty());
        assert(t.stack.is_empty()) by { assert(t.stack =~= Set::<u64>::empty()); }
    }
}

pub proof fn lemma_step(s: Alloc, op: Op)
    requires inv(s),
    ensures inv(step(s, op)),
{
    match op {
        Op::Alloc => lemma_alloc(s),
        Op::Free { f, stack_full, extend } =>
            lemma_free(s, f, stack_full, if extend { Full::ExtendDown } else { Full::Unreclaimed }),
        Op::Deferred { f } => {}
        Op::Coalesce { f } => lemma_coalesce(s, f),
        Op::EnableBitmap => lemma_enable_bitmap(s),
    }
}

/// Unbounded: every reachable allocator state satisfies `inv`.
pub proof fn lemma_run(span: Set<u64>, ops: Seq<Op>)
    ensures inv(run(init(span), ops)),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_run(span, ops.drop_last());
        lemma_step(run(init(span), ops.drop_last()), ops.last());
    }
}

/// No double allocation over any trace: if `f` is live in a reachable state,
/// the next alloc issues a different frame.
pub proof fn lemma_no_double_issue(span: Set<u64>, ops: Seq<Op>, f: u64)
    requires run(init(span), ops).live.contains(f),
    ensures pick(run(init(span), ops)) != Some(f),
{
    lemma_run(span, ops);
    lemma_pick(run(init(span), ops));
}

} // verus!
