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
//! Frame lifetime layer ([`Life`]): the gates in front of that dispatch,
//! `dma_pin`/`dma_unpin` (pin table, deferred free), `cowref::share`/`put`
//! (CoW sharer count) and the `dmaguard` user/DMA exclusion, composed with
//! the dispatch over every trace (`lemma_life_run`):
//! - every DMA-pinned or CoW-shared frame is live, so alloc never reissues
//!   it while a device mapping or another address space still holds it;
//! - pinned and shared are disjoint (a shared frame is user-mapped, which
//!   `claim_dma` refuses, and a pinned frame cannot be user-mapped);
//! - a frame leaves `live` only through the dispatch free of an unpinned,
//!   unshared frame: by an owner free, or by the final unpin of a frame
//!   whose owner free was deferred (`lemma_life_release`);
//! - the final unpin of a deferred frame runs exactly that dispatch free.
//!
//! Not covered here: TLB quiescence (`frame_spec.rs` FA-4), lock/SMP
//! atomicity (`mm` holds one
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
    /// Free refused upstream (modeled concretely by [`Life`]).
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

/// Allocator plus the lifetime gates in front of its free dispatch.
pub struct Life {
    pub a: Alloc,
    /// Outstanding device mappings per DMA-pinned frame (`dma_pins`).
    pub pins: Map<u64, nat>,
    /// Pinned frames whose owner already freed them (`free_deferred`).
    pub deferred: Set<u64>,
    /// Extra CoW mappings per shared frame (`cowref`, nonzero only).
    pub extra: Map<u64, nat>,
}

pub open spec fn life_inv(l: Life) -> bool {
    &&& inv(l.a)
    &&& forall|f: u64| #[trigger] l.pins.contains_key(f) ==>
            l.a.live.contains(f) && l.pins[f] > 0 && !l.extra.contains_key(f)
    &&& forall|f: u64| #[trigger] l.extra.contains_key(f) ==> l.a.live.contains(f) && l.extra[f] > 0
    &&& forall|f: u64| #[trigger] l.deferred.contains(f) ==> l.pins.contains_key(f)
}

pub open spec fn life_init(span: Set<u64>) -> Life {
    Life { a: init(span), pins: Map::empty(), deferred: Set::empty(), extra: Map::empty() }
}

/// `try_dealloc_frame_inner`: a pinned frame is only marked deferred, a
/// shared frame only loses one CoW mapping (`cowref::put` == `Shared`);
/// otherwise the dispatch [`free`] runs.
pub open spec fn gated_free(l: Life, f: u64, stack_full: bool, full: Full) -> Life {
    if l.pins.contains_key(f) {
        Life { deferred: l.deferred.insert(f), ..l }
    } else if l.extra.contains_key(f) {
        if l.extra[f] > 1 {
            Life { extra: l.extra.insert(f, (l.extra[f] - 1) as nat), ..l }
        } else {
            Life { extra: l.extra.remove(f), ..l }
        }
    } else {
        Life { a: free(l.a, f, stack_full, full), ..l }
    }
}

/// `dma_pin`: refused (`ok == false` models a full table or count
/// overflow) unless issued-live; `claim_dma` refuses a user-mapped frame.
pub open spec fn pin(l: Life, f: u64, ok: bool) -> Life {
    if !ok || !l.a.live.contains(f) || l.extra.contains_key(f) {
        l
    } else if l.pins.contains_key(f) {
        Life { pins: l.pins.insert(f, l.pins[f] + 1), ..l }
    } else {
        Life { pins: l.pins.insert(f, 1), ..l }
    }
}

/// `dma_unpin`: the last unpin frees the slot and runs a deferred free.
pub open spec fn unpin(l: Life, f: u64, stack_full: bool, full: Full) -> Life {
    if !l.pins.contains_key(f) {
        l
    } else if l.pins[f] > 1 {
        Life { pins: l.pins.insert(f, (l.pins[f] - 1) as nat), ..l }
    } else {
        let cleared = Life { pins: l.pins.remove(f), deferred: l.deferred.remove(f), ..l };
        if l.deferred.contains(f) { gated_free(cleared, f, stack_full, full) } else { cleared }
    }
}

/// `cowref::share` at fork (`ok == false`: saturated, caller copies);
/// `claim_user` refuses a DMA-pinned frame.
pub open spec fn share(l: Life, f: u64, ok: bool) -> Life {
    if !ok || !l.a.live.contains(f) || l.pins.contains_key(f) {
        l
    } else if l.extra.contains_key(f) {
        Life { extra: l.extra.insert(f, l.extra[f] + 1), ..l }
    } else {
        Life { extra: l.extra.insert(f, 1), ..l }
    }
}

pub enum LOp {
    Alloc,
    Free { f: u64, stack_full: bool, extend: bool },
    Pin { f: u64, ok: bool },
    Unpin { f: u64, stack_full: bool, extend: bool },
    Share { f: u64, ok: bool },
    Coalesce { f: u64 },
    EnableBitmap,
}

pub open spec fn full_of(extend: bool) -> Full {
    if extend { Full::ExtendDown } else { Full::Unreclaimed }
}

pub open spec fn life_step(l: Life, op: LOp) -> Life {
    match op {
        LOp::Alloc => Life { a: alloc(l.a), ..l },
        LOp::Free { f, stack_full, extend } => gated_free(l, f, stack_full, full_of(extend)),
        LOp::Pin { f, ok } => pin(l, f, ok),
        LOp::Unpin { f, stack_full, extend } => unpin(l, f, stack_full, full_of(extend)),
        LOp::Share { f, ok } => share(l, f, ok),
        LOp::Coalesce { f } => Life { a: coalesce(l.a, f), ..l },
        LOp::EnableBitmap => Life { a: enable_bitmap(l.a), ..l },
    }
}

pub open spec fn life_run(l: Life, ops: Seq<LOp>) -> Life
    decreases ops.len(),
{
    if ops.len() == 0 { l } else { life_step(life_run(l, ops.drop_last()), ops.last()) }
}

/// `g` may leave `live` in this step: it is neither pinned nor shared, and
/// either this is an owner free of it or the final unpin after a deferred
/// owner free.
pub open spec fn may_release(l: Life, op: LOp, g: u64) -> bool {
    &&& !l.extra.contains_key(g)
    &&& match op {
        LOp::Free { f, .. } => f == g && !l.pins.contains_key(g),
        LOp::Unpin { f, .. } => f == g && l.pins.contains_key(g) && l.pins[g] == 1
            && l.deferred.contains(g),
        _ => false,
    }
}

proof fn lemma_gated_free(l: Life, f: u64, stack_full: bool, full: Full)
    requires life_inv(l), !l.deferred.contains(f) || l.pins.contains_key(f),
    ensures
        life_inv(gated_free(l, f, stack_full, full)),
        gated_free(l, f, stack_full, full).a.live.subset_of(l.a.live),
        forall|g: u64| #[trigger] l.a.live.contains(g) && !gated_free(l, f, stack_full, full).a.live.contains(g)
            ==> g == f && !l.pins.contains_key(f) && !l.extra.contains_key(f),
{
    lemma_free(l.a, f, stack_full, full);
    let t = gated_free(l, f, stack_full, full);
    if !l.pins.contains_key(f) && l.extra.contains_key(f) && l.extra[f] <= 1 {
        assert forall|g: u64| #[trigger] t.extra.contains_key(g) ==> t.a.live.contains(g) && t.extra[g] > 0 by {
            if t.extra.contains_key(g) { assert(g != f); }
        }
    }
    if !l.pins.contains_key(f) && !l.extra.contains_key(f) {
        assert forall|g: u64| #[trigger] t.pins.contains_key(g) ==>
            t.a.live.contains(g) && t.pins[g] > 0 && !t.extra.contains_key(g) by {
            if t.pins.contains_key(g) { assert(g != f); }
        }
        assert forall|g: u64| #[trigger] t.extra.contains_key(g) ==> t.a.live.contains(g) && t.extra[g] > 0 by {
            if t.extra.contains_key(g) { assert(g != f); }
        }
    }
}

/// A CoW put drops exactly one mapping: the frame stays shared while other
/// mappings remain, so the next put cannot free it early.
pub proof fn lemma_cow_put(l: Life, f: u64, stack_full: bool, full: Full)
    requires life_inv(l), !l.pins.contains_key(f), l.extra.contains_key(f),
    ensures
        l.extra[f] > 1 ==> gated_free(l, f, stack_full, full).extra.contains_key(f)
            && gated_free(l, f, stack_full, full).extra[f] == l.extra[f] - 1,
        l.extra[f] == 1 ==> !gated_free(l, f, stack_full, full).extra.contains_key(f),
        gated_free(l, f, stack_full, full).a == l.a,
{
}

/// The final unpin of a deferred frame runs exactly the dispatch free.
pub proof fn lemma_unpin_runs_deferred(l: Life, f: u64, stack_full: bool, full: Full)
    requires life_inv(l), l.pins.contains_key(f), l.pins[f] == 1, l.deferred.contains(f),
    ensures
        unpin(l, f, stack_full, full).a == free(l.a, f, stack_full, full),
        !unpin(l, f, stack_full, full).pins.contains_key(f),
{
}

pub proof fn lemma_life_step(l: Life, op: LOp)
    requires life_inv(l),
    ensures
        life_inv(life_step(l, op)),
        forall|g: u64| #[trigger] l.a.live.contains(g) && !life_step(l, op).a.live.contains(g)
            ==> may_release(l, op, g),
{
    let t = life_step(l, op);
    match op {
        LOp::Alloc => {
            lemma_alloc(l.a);
            lemma_pick(l.a);
        }
        LOp::Free { f, stack_full, extend } => {
            lemma_gated_free(l, f, stack_full, full_of(extend));
        }
        LOp::Pin { f, ok } => {
            assert forall|g: u64| #[trigger] l.deferred.contains(g) ==> t.pins.contains_key(g) by {}
        }
        LOp::Unpin { f, stack_full, extend } => {
            if l.pins.contains_key(f) && l.pins[f] <= 1 {
                let c = Life { pins: l.pins.remove(f), deferred: l.deferred.remove(f), ..l };
                assert(life_inv(c)) by {
                    assert forall|g: u64| #[trigger] c.deferred.contains(g) ==> c.pins.contains_key(g) by {
                        if c.deferred.contains(g) { assert(g != f); }
                    }
                }
                if l.deferred.contains(f) {
                    lemma_gated_free(c, f, stack_full, full_of(extend));
                }
            }
        }
        LOp::Share { f, ok } => {}
        LOp::Coalesce { f } => { lemma_coalesce(l.a, f); }
        LOp::EnableBitmap => { lemma_enable_bitmap(l.a); }
    }
}

/// Unbounded: every reachable lifetime state satisfies `life_inv`.
pub proof fn lemma_life_run(span: Set<u64>, ops: Seq<LOp>)
    ensures life_inv(life_run(life_init(span), ops)),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_life_run(span, ops.drop_last());
        lemma_life_step(life_run(life_init(span), ops.drop_last()), ops.last());
    }
}

/// DMA-1 + CoW over any trace: a frame a device or another address space
/// still holds is never reissued by the next alloc.
pub proof fn lemma_no_reissue_while_held(span: Set<u64>, ops: Seq<LOp>, f: u64)
    requires ({
        let l = life_run(life_init(span), ops);
        l.pins.contains_key(f) || l.extra.contains_key(f)
    }),
    ensures pick(life_run(life_init(span), ops).a) != Some(f),
{
    lemma_life_run(span, ops);
    lemma_pick(life_run(life_init(span), ops).a);
}

pub open spec fn pin_count(l: Life, f: u64) -> nat {
    if l.pins.contains_key(f) { l.pins[f] } else { 0 }
}

pub open spec fn releases_pin(op: LOp, f: u64) -> bool {
    match op {
        LOp::Unpin { f: target, .. } => target == f,
        _ => false,
    }
}

/// Count requests, not successes: even counting spurious unpins gives a
/// conservative lower bound independent of the intermediate allocator states.
pub open spec fn unpins(ops: Seq<LOp>, f: u64) -> nat
    decreases ops.len(),
{
    if ops.len() == 0 { 0 } else {
        unpins(ops.drop_last(), f) + if releases_pin(ops.last(), f) { 1nat } else { 0nat }
    }
}

pub proof fn lemma_pin_delta(l: Life, op: LOp, f: u64)
    requires life_inv(l),
    ensures ({
        let t = life_step(l, op);
        let added = match op {
            LOp::Pin { f: target, ok } => target == f && ok && l.a.live.contains(f)
                && !l.extra.contains_key(f),
            _ => false,
        };
        let removed = releases_pin(op, f) && l.pins.contains_key(f);
        &&& pin_count(t, f) + (if removed { 1nat } else { 0nat })
            == pin_count(l, f) + (if added { 1nat } else { 0nat })
        &&& t.deferred.contains(f) <==> pin_count(t, f) > 0 && (l.deferred.contains(f)
            || match op {
                LOp::Free { f: target, .. } => target == f,
                _ => false,
            })
    }),
{
    match op {
        LOp::Unpin { f: target, .. } => {
            if target == f && l.pins.contains_key(f) { assert(l.pins[f] > 0); }
        }
        _ => {}
    }
}

/// Every prefix with fewer matching unpins than the initial hold count
/// still protects the original frame, even across unrelated frees or migration.
pub proof fn lemma_pin_interval(l: Life, ops: Seq<LOp>, f: u64)
    requires life_inv(l), unpins(ops, f) < pin_count(l, f),
    ensures ({
        let t = life_run(l, ops);
        &&& life_inv(t)
        &&& pin_count(t, f) + unpins(ops, f) >= pin_count(l, f)
        &&& t.a.live.contains(f) && pick(t.a) != Some(f)
        &&& l.deferred.contains(f) ==> t.deferred.contains(f)
    }),
    decreases ops.len(),
{
    if ops.len() > 0 {
        let pre = life_run(l, ops.drop_last());
        lemma_pin_interval(l, ops.drop_last(), f);
        lemma_life_step(pre, ops.last());
        lemma_pin_delta(pre, ops.last(), f);
    }
    let t = life_run(l, ops);
    assert(pin_count(t, f) + unpins(ops, f) >= pin_count(l, f));
    assert(t.pins.contains_key(f));
    lemma_pick(t.a);
}

} // verus!
