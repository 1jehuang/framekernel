//! Verus composition proof: a usercopy's validated span stays this address
//! space's memory under a concurrent remap, by composing the usercopy pin
//! (`tlb::pinned_usercopy`), the shootdown handshake (`tlb::handle_ipi`,
//! `X86Waiter::pinned`) and the release gate (`tlb_retire::may_release`).
//!
//! Event model, any interleaving of one copier CPU with any number of
//! remote unmap / remap / release / reissue steps, any trace length
//! (unbounded, by induction):
//! - `PinBegin(w)`: `pinned_usercopy` disables IRQs, bumps `PINNED`, and the
//!   permission walk (`uaccess_walk`, Verus) validates span `w`: every frame
//!   it reached (data pages and the table pages walked) is mapped now;
//! - `Access(f)`: the copy instruction touches `f` through a translation
//!   loaded during the walk/copy, so `f ∈ walked` (a translation absent
//!   from the walk faults and is recovered to `-EFAULT`, `usercopy_ac`);
//! - `Unmap(f)`: another CPU clears or replaces a leaf/table link: the frame
//!   leaves `mapped` and becomes `pending` (cached TLBs may still reach it);
//! - `Ack`: the shootdown completes. `handle_ipi` answers only when
//!   `PINNED == 0`, and IRQs are off while pinned, so this needs the copier
//!   unpinned; it moves every pending frame to `acked`;
//! - `Release(f)`: `may_release(true, acked)`: only an acked frame returns
//!   to the allocator. A timed-out shootdown never acks: its frames leak;
//! - `Map(g)` / `Reissue(g)`: the allocator hands a free frame to this
//!   address space or to another owner (`frame_compose`: only free frames);
//! - `PinEnd`.
//!
//! Proved: every frame the copy touches is owned by this address space
//! (mapped, or unmapped but not yet released), never free and never another
//! tenant's (`lemma_access_safe`), and the validated span stays owned for
//! the whole pin (`lemma_span_owned`). The copy may observe a page that was
//! unmapped mid-copy (as on Linux), never a reissued one.
//!
//! Trusted: `PINNED`/`GEN` atomics are sequentially consistent, x86 holds a
//! translation no longer than until the next flush on that CPU, and the IPI
//! handshake reports `acked` truthfully (`tlb_retire` "not covered").
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub struct St {
    /// Mapped in this address space (leaves and walked tables).
    pub mapped: Set<u64>,
    /// Unmapped, shootdown not yet acknowledged.
    pub pending: Set<u64>,
    /// Unmapped and acknowledged by every CPU: releasable.
    pub acked: Set<u64>,
    pub free: Set<u64>,
    /// Owned by another address space or tenant.
    pub other: Set<u64>,
    pub pinned: bool,
    /// Span validated by the walk of the current pin.
    pub walked: Set<u64>,
}

pub open spec fn owned(s: St, f: u64) -> bool {
    s.mapped.contains(f) || s.pending.contains(f) || s.acked.contains(f)
}

pub open spec fn inv(s: St) -> bool {
    &&& forall|f: u64| #[trigger] s.mapped.contains(f) ==>
            !s.pending.contains(f) && !s.acked.contains(f) && !s.free.contains(f) && !s.other.contains(f)
    &&& forall|f: u64| #[trigger] s.pending.contains(f) ==>
            !s.acked.contains(f) && !s.free.contains(f) && !s.other.contains(f)
    &&& forall|f: u64| #[trigger] s.acked.contains(f) ==> !s.free.contains(f) && !s.other.contains(f)
    &&& forall|f: u64| #[trigger] s.free.contains(f) ==> !s.other.contains(f)
    &&& s.pinned ==> forall|f: u64| #[trigger] s.walked.contains(f) ==>
            s.mapped.contains(f) || s.pending.contains(f)
}

pub enum Ev {
    PinBegin(Set<u64>),
    Access(u64),
    Unmap(u64),
    Ack,
    Release(u64),
    Map(u64),
    Reissue(u64),
    PinEnd,
}

pub open spec fn enabled(s: St, e: Ev) -> bool {
    match e {
        Ev::PinBegin(w) => !s.pinned && w.subset_of(s.mapped),
        Ev::Access(f) => s.pinned && s.walked.contains(f),
        Ev::Unmap(f) => s.mapped.contains(f),
        Ev::Ack => !s.pinned,
        Ev::Release(f) => s.acked.contains(f),
        Ev::Map(g) => s.free.contains(g),
        Ev::Reissue(g) => s.free.contains(g),
        Ev::PinEnd => s.pinned,
    }
}

pub open spec fn step(s: St, e: Ev) -> St {
    match e {
        Ev::PinBegin(w) => St { pinned: true, walked: w, ..s },
        Ev::Access(f) => s,
        Ev::Unmap(f) => St { mapped: s.mapped.remove(f), pending: s.pending.insert(f), ..s },
        Ev::Ack => St { acked: s.acked.union(s.pending), pending: Set::empty(), ..s },
        Ev::Release(f) => St { acked: s.acked.remove(f), free: s.free.insert(f), ..s },
        Ev::Map(g) => St { free: s.free.remove(g), mapped: s.mapped.insert(g), ..s },
        Ev::Reissue(g) => St { free: s.free.remove(g), other: s.other.insert(g), ..s },
        Ev::PinEnd => St { pinned: false, walked: Set::empty(), ..s },
    }
}

pub proof fn lemma_step(s: St, e: Ev)
    requires inv(s), enabled(s, e),
    ensures inv(step(s, e)),
{
    let t = step(s, e);
    match e {
        Ev::Unmap(f) => {
            assert forall|g: u64| #[trigger] t.mapped.contains(g) ==>
                !t.pending.contains(g) && !t.acked.contains(g) && !t.free.contains(g)
                && !t.other.contains(g) by { if g == f {} }
        }
        Ev::Release(f) => {
            assert forall|g: u64| #[trigger] t.free.contains(g) ==> !t.other.contains(g) by {
                if g == f {}
            }
        }
        Ev::Map(g) => {
            assert forall|h: u64| #[trigger] t.mapped.contains(h) ==>
                !t.pending.contains(h) && !t.acked.contains(h) && !t.free.contains(h)
                && !t.other.contains(h) by { if h == g {} }
        }
        Ev::Reissue(g) => {
            assert forall|h: u64| #[trigger] t.mapped.contains(h) ==>
                !t.pending.contains(h) && !t.acked.contains(h) && !t.free.contains(h)
                && !t.other.contains(h) by { if h == g {} }
            assert forall|h: u64| #[trigger] t.pending.contains(h) ==>
                !t.acked.contains(h) && !t.free.contains(h) && !t.other.contains(h) by { if h == g {} }
            assert forall|h: u64| #[trigger] t.acked.contains(h) ==>
                !t.free.contains(h) && !t.other.contains(h) by { if h == g {} }
        }
        _ => {}
    }
}

pub open spec fn init(mapped: Set<u64>, free: Set<u64>, other: Set<u64>) -> St {
    St { mapped, pending: Set::empty(), acked: Set::empty(), free, other, pinned: false,
         walked: Set::empty() }
}

pub open spec fn init_ok(s: St) -> bool {
    &&& s.mapped.disjoint(s.free) &&& s.mapped.disjoint(s.other) &&& s.free.disjoint(s.other)
}

pub open spec fn run(s: St, evs: Seq<Ev>) -> St
    decreases evs.len(),
{
    if evs.len() == 0 { s } else { step(run(s, evs.drop_last()), evs.last()) }
}

pub open spec fn valid(s: St, evs: Seq<Ev>) -> bool
    decreases evs.len(),
{
    evs.len() == 0 || (valid(s, evs.drop_last()) && enabled(run(s, evs.drop_last()), evs.last()))
}

pub proof fn lemma_run(m: Set<u64>, fr: Set<u64>, o: Set<u64>, evs: Seq<Ev>)
    requires init_ok(init(m, fr, o)), valid(init(m, fr, o), evs),
    ensures inv(run(init(m, fr, o), evs)),
    decreases evs.len(),
{
    if evs.len() == 0 {
        let s = init(m, fr, o);
        assert forall|f: u64| #[trigger] s.mapped.contains(f) ==> !s.free.contains(f)
            && !s.other.contains(f) by {
            if s.mapped.contains(f) { assert(!s.free.contains(f)); assert(!s.other.contains(f)); }
        }
        assert forall|f: u64| #[trigger] s.free.contains(f) ==> !s.other.contains(f) by {}
    } else {
        lemma_run(m, fr, o, evs.drop_last());
        lemma_step(run(init(m, fr, o), evs.drop_last()), evs.last());
    }
}

/// Every frame a pinned copy touches is this address space's, never free
/// and never another tenant's, on every trace.
pub proof fn lemma_access_safe(m: Set<u64>, fr: Set<u64>, o: Set<u64>, evs: Seq<Ev>, f: u64)
    requires
        init_ok(init(m, fr, o)), valid(init(m, fr, o), evs),
        enabled(run(init(m, fr, o), evs), Ev::Access(f)),
    ensures ({
        let s = run(init(m, fr, o), evs);
        owned(s, f) && !s.free.contains(f) && !s.other.contains(f)
    }),
{
    lemma_run(m, fr, o, evs);
}

/// The validated span stays owned (mapped or awaiting its shootdown) for
/// the whole pin: no frame of it is released or reissued mid-copy.
pub proof fn lemma_span_owned(m: Set<u64>, fr: Set<u64>, o: Set<u64>, evs: Seq<Ev>)
    requires init_ok(init(m, fr, o)), valid(init(m, fr, o), evs), run(init(m, fr, o), evs).pinned,
    ensures ({
        let s = run(init(m, fr, o), evs);
        forall|f: u64| #[trigger] s.walked.contains(f) ==>
            (s.mapped.contains(f) || s.pending.contains(f)) && !s.acked.contains(f)
            && !s.free.contains(f) && !s.other.contains(f)
    }),
{
    lemma_run(m, fr, o, evs);
}


/// Preserve the original walk across any valid continuation of this pin.
/// A state invariant alone would allow Unmap to silently shrink `walked`
/// and thus forget a translation the copier may still have cached.
pub proof fn lemma_pin_continuation(s: St, evs: Seq<Ev>)
    requires
        inv(s), s.pinned, valid(s, evs),
        !evs.contains(Ev::PinEnd),
    ensures ({
        let t = run(s, evs);
        inv(t) && t.pinned && t.walked == s.walked &&
        forall|f: u64| #[trigger] s.walked.contains(f) ==>
            !enabled(t, Ev::Release(f)) && !enabled(t, Ev::Reissue(f))
            && !t.free.contains(f) && !t.other.contains(f)
    }),
    decreases evs.len(),
{
    if evs.len() > 0 {
        let pre = evs.drop_last();
        assert(evs.last() != Ev::PinEnd) by {
            assert(evs[evs.len() - 1] == evs.last());
        }
        assert(!pre.contains(Ev::PinEnd)) by {
            assert forall|i: int| 0 <= i < pre.len() implies pre[i] != Ev::PinEnd by {
                assert(pre[i] == evs[i]);
            }
        }
        lemma_pin_continuation(s, pre);
        let before = run(s, pre);
        lemma_step(before, evs.last());
        assert(run(s, evs).walked == before.walked);
    }
}

/// Production refinement of `Ev::Ack`'s enabling condition. The copier CPU
/// `me` (a real CPU, `me < max`) answers a shootdown only through
/// `tlb_pin::may_answer` on its slot counter `pins[me]`, and its open pins
/// are exactly the nonzero value of `pins[tlb_pin::pin_slot(me)]`. So a
/// production answer implies the model's `!s.pinned`, whatever the nesting
/// depth: `Ev::Ack` is never taken while the copy runs.
pub proof fn lemma_production_ack_unpinned(s: St, pins: Seq<u32>, me: usize, max: usize)
    requires
        max > 0, me < max, pins.len() == max,
        s.pinned <==> pins[me as int] != 0,
        crate::tlb_pin::may_answer_spec(me, max, pins[me as int]),
    ensures
        enabled(s, Ev::Ack),
        !crate::tlb_pin::pinned_spec(me, max, pins[me as int]),
{
}

} // verus!
