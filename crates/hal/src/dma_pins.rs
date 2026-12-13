//! The frame allocator's DMA pin table ([`crate::mm::FrameAllocator`]): one
//! slot per frame a device may currently reach, with its outstanding device
//! mapping count and whether the owner already asked to free it.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/dma_pins.rs`).
//!
//! Proved for any table size and any history, from the well-formedness
//! invariant [`wf`] (every live slot below the high-water mark, at most one
//! live slot per frame), which every operation preserves:
//! - [`find`] returns exactly the live slot of a frame, or none exists;
//! - [`pin`] adds exactly one mapping to exactly that frame (a new slot only
//!   when the frame had none, never over a live slot; refused without change
//!   when the table is full or the count would wrap);
//! - [`unpin`] removes exactly one mapping, frees the slot exactly when the
//!   count reaches 0 and reports the deferred free then, and changes nothing
//!   for an unpinned frame;
//! - [`defer_free`] only marks the frame's own slot.
//!
//! So a pinned frame is never reported unpinned (and so never freed or
//! reissued) while a device mapping is outstanding (DMA-1).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// One DMA-pinned frame (a slot with `count == 0` is free).
#[derive(Clone, Copy)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DmaPin {
    pub addr: u64,
    pub count: u32,
    pub free_deferred: bool,
}

impl DmaPin {
    /// A free slot.
    pub const EMPTY: Self = Self {
        addr: 0,
        count: 0,
        free_deferred: false,
    };
}

#[cfg(verus_keep_ghost)]
verus! {

/// Slot `i` pins frame `a`.
pub open spec fn live_for(s: Seq<DmaPin>, i: int, a: u64) -> bool {
    s[i].count != 0 && s[i].addr == a
}

/// Table invariant: live slots lie below `hw`, one live slot per frame.
pub open spec fn wf(s: Seq<DmaPin>, hw: int) -> bool {
    &&& 0 <= hw <= s.len()
    &&& forall|i: int| hw <= i < s.len() ==> s[i].count == 0
    &&& forall|i: int, j: int| 0 <= i < s.len() && 0 <= j < s.len() && i != j
            && s[i].count != 0 && s[j].count != 0 ==> s[i].addr != s[j].addr
}

/// Frame `a` has a live slot.
pub open spec fn pinned(s: Seq<DmaPin>, a: u64) -> bool {
    exists|i: int| 0 <= i < s.len() && live_for(s, i, a)
}

/// Logical multiplicity and deferred bit, independent of slot placement.
pub open spec fn holds(s: Seq<DmaPin>, a: u64) -> (nat, bool) {
    if pinned(s, a) {
        let i = choose|i: int| 0 <= i < s.len() && live_for(s, i, a);
        (s[i].count as nat, s[i].free_deferred)
    } else { (0, false) }
}

pub open spec fn drop_event(r: Unpin) -> Option<bool> { Some(r == (Unpin::Released { deferred: true })) }
/// One serialized bucket call, projected onto an already deferred frame.
/// None denotes pin or defer; Some records an unpin and its retry bit.
pub open spec fn drain_step(s: Seq<DmaPin>, n: Seq<DmaPin>, a: u64,
    addr: u64, drop: Option<bool>) -> bool {
    let old = holds(s, a);
    let new = holds(n, a);
    old.1 ==> (if addr != a || drop is None {
        new == old
    } else {
        new.0 + 1 == old.0 && new.1 == (old.0 > 1) && drop == Some(old.0 == 1)
    })
}

/// Count all matching unpin calls, not just ones reported successful.
pub open spec fn drops(ops: Seq<(u64, Option<bool>)>, a: u64) -> nat
    decreases ops.len(),
{
    if ops.len() == 0 { 0 } else {
        drops(ops.drop_first(), a) + if ops[0].0 == a && ops[0].1 is Some { 1nat } else { 0nat }
    }
}

/// Any prefix short of the last unpin retains the original deferred owner.
/// This concerns the pin table only; callers must serialize bucket operations.
pub proof fn draining_prefix(states: Seq<Seq<DmaPin>>, ops: Seq<(u64, Option<bool>)>, a: u64)
    requires
        states.len() == ops.len() + 1,
        holds(states[0], a).1, drops(ops, a) < holds(states[0], a).0,
        forall|i: int| 0 <= i < ops.len() ==> drain_step(states[i], states[i+1], a, ops[i].0, ops[i].1),
    ensures
        holds(states.last(), a).1, pinned(states.last(), a),
        holds(states.last(), a).0 + drops(ops, a) == holds(states[0], a).0,
        forall|i: int| 0 <= i < ops.len() && ops[i].0 == a ==> ops[i].1 != Some(true),
    decreases ops.len(),
{
    if ops.len() > 0 {
        assert(drain_step(states[0], states[1], a, ops[0].0, ops[0].1));
        let tail = ops.drop_first();
        let rest = states.drop_first();
        assert forall|i: int| 0 <= i < tail.len() implies
            drain_step(rest[i], rest[i+1], a, tail[i].0, tail[i].1) by {
            assert(drain_step(states[i+1], states[i+2], a, ops[i+1].0, ops[i+1].1));
        }
        draining_prefix(rest, tail, a);
        assert(rest.last() == states.last());
        assert forall|i: int| 0 <= i < ops.len() && ops[i].0 == a implies ops[i].1 != Some(true) by {
            if i > 0 { assert(tail[i-1] == ops[i]); }
        }
    } else { assert(states.last() == states[0]); }
}

/// Stop at the matching last unpin. Beyond that point a fresh frame
/// lifetime may start, so no assertion is made about later operations.
pub proof fn draining_final(states: Seq<Seq<DmaPin>>, ops: Seq<(u64, Option<bool>)>,
    a: u64, end: Seq<DmaPin>, result: Unpin)
    requires
        states.len() == ops.len() + 1,
        holds(states[0], a).1, drops(ops, a) + 1 == holds(states[0], a).0,
        forall|i: int| 0 <= i < ops.len() ==> drain_step(states[i], states[i+1], a, ops[i].0, ops[i].1),
        drain_step(states.last(), end, a, a, drop_event(result)),
    ensures
        forall|i: int| 0 <= i < ops.len() && ops[i].0 == a ==> ops[i].1 != Some(true),
        result == (Unpin::Released { deferred: true }), !pinned(end, a),
{
    draining_prefix(states, ops, a);
    if pinned(end, a) {
        let i = choose|i: int| 0 <= i < end.len() && live_for(end, i, a);
        assert(holds(end, a).0 == end[i].count as nat);
    }
}

proof fn holds_at(s: Seq<DmaPin>, hw: int, i: int, a: u64)
    requires wf(s, hw), 0 <= i < s.len(), live_for(s, i, a),
    ensures holds(s, a) == (s[i].count as nat, s[i].free_deferred),
{
    assert(pinned(s, a));
    let j = choose|j: int| 0 <= j < s.len() && live_for(s, j, a);
    assert(i == j);
}

/// A single-slot update can't change any peer's count or pending free,
/// even when both addresses hash to the same bucket.
proof fn holds_other(s: Seq<DmaPin>, t: Seq<DmaPin>, h: int, g: int, i: int, addr: u64)
    requires
        wf(s, h), wf(t, g), 0 <= i < s.len(), t.len() == s.len(),
        s[i].count == 0 || s[i].addr == addr,
        t[i].count == 0 || t[i].addr == addr,
        forall|j: int| 0 <= j < s.len() && j != i ==> t[j] == s[j],
    ensures
        forall|a: u64| a != addr ==> holds(t, a) == holds(s, a),
        forall|a: u64| a != addr ==> (pinned(t, a) <==> pinned(s, a)),
{
    assert forall|a: u64| a != addr implies
        holds(t, a) == holds(s, a) && (pinned(t, a) <==> pinned(s, a)) by {
        if pinned(s, a) {
            let j = choose|j: int| 0 <= j < s.len() && live_for(s, j, a);
            assert(j != i);
            holds_at(s, h, j, a);
            holds_at(t, g, j, a);
            assert(live_for(t, j, a));
        } else if pinned(t, a) {
            let j = choose|j: int| 0 <= j < t.len() && live_for(t, j, a);
            assert(j != i);
            assert(live_for(s, j, a));
        }
    }
}

} // verus!

/// Outcome of [`pin`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Pin {
    /// Deferred free, table full or count would wrap: nothing changed, do not map.
    Refused,
    /// One more mapping of an already pinned frame.
    Incremented,
    /// New slot `i` holds the frame with one mapping.
    Inserted(usize),
}

/// Outcome of [`unpin`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Unpin {
    /// The frame was not pinned: nothing changed.
    NotPinned,
    /// One mapping dropped, others remain.
    Held,
    /// Last mapping dropped and the slot freed; `deferred`: the owner already
    /// freed the frame, so the caller completes that free now.
    Released { deferred: bool },
}

/// The live slot of `addr` in `pins[..hw]`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(pins@, hw as int),
    ensures
        match r {
            Some(i) => i < hw && live_for(pins@, i as int, addr),
            None => !pinned(pins@, addr),
        },
))]
pub fn find(pins: &[DmaPin], hw: usize, addr: u64) -> Option<usize> {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= hw, wf(pins@, hw as int),
            forall|k: int| 0 <= k < i ==> !live_for(pins@, k, addr),
        decreases hw - i,
    ))]
    while i < hw {
        if pins[i].count != 0 && pins[i].addr == addr {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Record one more device mapping of `addr`. `hw` grows to cover a new slot.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(old(pins)@, *old(hw) as int),
    ensures
        wf(final(pins)@, *final(hw) as int),
        final(pins)@.len() == old(pins)@.len(),
        match r {
            Pin::Refused => final(pins)@ == old(pins)@ && *final(hw) == *old(hw),
            Pin::Incremented => exists|i: int| 0 <= i < old(pins)@.len()
                && live_for(old(pins)@, i, addr) && !old(pins)@[i].free_deferred && old(pins)@[i].count < u32::MAX
                && final(pins)@ == old(pins)@.update(i, DmaPin {
                    count: (old(pins)@[i].count + 1) as u32, ..old(pins)@[i] })
                && *final(hw) == *old(hw),
            Pin::Inserted(i) => i < old(pins)@.len() && !pinned(old(pins)@, addr)
                && old(pins)@[i as int].count == 0
                && final(pins)@ == old(pins)@.update(i as int,
                    DmaPin { addr, count: 1, free_deferred: false })
                && *final(hw) == if *old(hw) > i + 1 { *old(hw) } else { (i + 1) as usize },
        },
))]
pub fn pin(pins: &mut [DmaPin], hw: &mut usize, addr: u64) -> Pin {
    if let Some(i) = find(pins, *hw, addr) {
        // Once the owner relinquishes the frame, only drain existing mappings.
        if pins[i].free_deferred {
            return Pin::Refused;
        }
        if pins[i].count == u32::MAX {
            return Pin::Refused;
        }
        let p = pins[i];
        pins[i] = DmaPin {
            count: p.count + 1,
            ..p
        };
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(pins@ =~= old(pins)@.update(i as int, DmaPin { count: (p.count + 1) as u32, ..p }));
            assert(live_for(old(pins)@, i as int, addr));
        }
        return Pin::Incremented;
    }
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= pins.len(), pins@ == old(pins)@, *hw == *old(hw),
            wf(pins@, *hw as int), !pinned(pins@, addr),
            forall|k: int| 0 <= k < i ==> pins@[k].count != 0,
        decreases pins.len() - i,
    ))]
    while i < pins.len() {
        if pins[i].count == 0 {
            pins[i] = DmaPin {
                addr,
                count: 1,
                free_deferred: false,
            };
            if *hw < i + 1 {
                *hw = i + 1;
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(pins@ =~= old(pins)@.update(i as int, DmaPin { addr, count: 1, free_deferred: false }));
                assert forall|a: int, b: int| 0 <= a < pins@.len() && 0 <= b < pins@.len() && a != b
                    && pins@[a].count != 0 && pins@[b].count != 0 implies pins@[a].addr != pins@[b].addr by {
                    if a == i as int { assert(!live_for(old(pins)@, b, addr)); }
                    else if b == i as int { assert(!live_for(old(pins)@, a, addr)); }
                }
            }
            return Pin::Inserted(i);
        }
        i += 1;
    }
    Pin::Refused
}

/// Drop one device mapping of `addr`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(old(pins)@, hw as int),
    ensures
        wf(final(pins)@, hw as int),
        match r {
            Unpin::NotPinned => final(pins)@ == old(pins)@ && !pinned(old(pins)@, addr),
            Unpin::Held => exists|i: int| 0 <= i < old(pins)@.len()
                && live_for(old(pins)@, i, addr) && old(pins)@[i].count > 1
                && final(pins)@ == old(pins)@.update(i, DmaPin {
                    count: (old(pins)@[i].count - 1) as u32, ..old(pins)@[i] }),
            Unpin::Released { deferred } => exists|i: int| 0 <= i < old(pins)@.len()
                && live_for(old(pins)@, i, addr) && old(pins)@[i].count == 1
                && deferred == old(pins)@[i].free_deferred
                && final(pins)@ == old(pins)@.update(i, DmaPin {
                    addr: 0, count: 0, free_deferred: false }),
        },
        !pinned(final(pins)@, addr) <==> (r != Unpin::Held),
))]
pub fn unpin(pins: &mut [DmaPin], hw: usize, addr: u64) -> Unpin {
    let Some(i) = find(pins, hw, addr) else {
        return Unpin::NotPinned;
    };
    let p = pins[i];
    if p.count > 1 {
        pins[i] = DmaPin {
            count: p.count - 1,
            ..p
        };
        #[cfg(verus_keep_ghost)]
        proof! { assert(live_for(pins@, i as int, addr)); }
        return Unpin::Held;
    }
    pins[i] = DmaPin {
        addr: 0,
        count: 0,
        free_deferred: false,
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|k: int| 0 <= k < pins@.len() implies !live_for(pins@, k, addr) by {
            if k != i as int { assert(!live_for(old(pins)@, k, addr) || k == i as int); }
        }
    }
    Unpin::Released {
        deferred: p.free_deferred,
    }
}

/// The owner freed `addr` while a device may still reach it: mark its slot so
/// the free completes on the last [`unpin`]. `false`: not pinned (free now).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(old(pins)@, hw as int),
    ensures
        wf(final(pins)@, hw as int),
        r == pinned(old(pins)@, addr),
        !r ==> final(pins)@ == old(pins)@,
        r ==> exists|i: int| 0 <= i < old(pins)@.len() && live_for(old(pins)@, i, addr)
            && final(pins)@ == old(pins)@.update(i, DmaPin { free_deferred: true, ..old(pins)@[i] }),
))]
pub fn defer_free(pins: &mut [DmaPin], hw: usize, addr: u64) -> bool {
    let Some(i) = find(pins, hw, addr) else {
        return false;
    };
    let p = pins[i];
    pins[i] = DmaPin {
        free_deferred: true,
        ..p
    };
    true
}

// ---------------------------------------------------------------------------
// Bucket-filtered table: the exact operations `mm::FrameAllocator` runs.
//
// `buckets[b]` counts the live slots whose frame hashes to `b`, so a zero
// bucket answers "not pinned" without scanning (every free, munmap, exit and
// CoW break asks). Proved for any table, bucket count and history: the
// counting invariant [`bwf`] is preserved by [`pin_b`], [`unpin_b`] and
// [`defer_free_b`], and [`find_b`] is exactly [`find`] (a zero bucket is
// never consulted for a pinned frame). So the filter can never report a
// device-reachable frame as unpinned (DMA cutoff: such a frame is never
// freed, reissued or admitted by `iommu::granted` after its last unpin
// only).
// ---------------------------------------------------------------------------

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn bucket_spec(addr: u64, nb: usize) -> int {
    ((addr / 4096u64) % (nb as u64)) as int
}

/// Live slots among `s[..n]` whose frame hashes to bucket `b`.
pub open spec fn bcount(s: Seq<DmaPin>, nb: usize, b: int, n: int) -> nat
    decreases n,
{
    if n <= 0 { 0 } else {
        bcount(s, nb, b, n - 1)
            + if s[n - 1].count != 0 && bucket_spec(s[n - 1].addr, nb) == b { 1nat } else { 0nat }
    }
}

/// Bucket invariant: one counter per bucket, each the exact live count.
pub open spec fn bwf(s: Seq<DmaPin>, bk: Seq<u16>, nb: usize) -> bool {
    &&& nb > 0 &&& bk.len() == nb &&& s.len() <= u16::MAX
    &&& forall|b: int| 0 <= b < nb ==> #[trigger] bk[b] as nat == bcount(s, nb, b, s.len() as int)
}

pub proof fn lemma_bcount_le(s: Seq<DmaPin>, nb: usize, b: int, n: int)
    requires 0 <= n <= s.len(),
    ensures bcount(s, nb, b, n) <= n,
    decreases n,
{
    if n > 0 { lemma_bcount_le(s, nb, b, n - 1); }
}

/// A live slot of `a` below `n` makes its bucket's count positive.
pub proof fn lemma_live_counted(s: Seq<DmaPin>, nb: usize, n: int, i: int, a: u64)
    requires 0 <= i < n <= s.len(), live_for(s, i, a),
    ensures bcount(s, nb, bucket_spec(a, nb), n) >= 1,
    decreases n,
{
    if i < n - 1 { lemma_live_counted(s, nb, n - 1, i, a); }
}

/// Count after replacing slot `i` by `v`.
pub proof fn lemma_bcount_update(s: Seq<DmaPin>, nb: usize, b: int, n: int, i: int, v: DmaPin)
    requires 0 <= i < s.len(), 0 <= n <= s.len(),
    ensures
        bcount(s.update(i, v), nb, b, n) + (if i < n && s[i].count != 0 && bucket_spec(s[i].addr, nb) == b { 1int } else { 0int })
            == bcount(s, nb, b, n) as int + (if i < n && v.count != 0 && bucket_spec(v.addr, nb) == b { 1int } else { 0int }),
    decreases n,
{
    if n > 0 { lemma_bcount_update(s, nb, b, n - 1, i, v); }
}

} // verus!

/// Bucket of frame `addr` among `nb` buckets.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires nb > 0,
    ensures r as int == bucket_spec(addr, nb), r < nb,
))]
pub fn bucket(addr: u64, nb: usize) -> usize {
    ((addr / 4096) % (nb as u64)) as usize
}

/// [`find`] behind the bucket filter.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(pins@, hw as int), bwf(pins@, buckets@, buckets@.len() as usize),
    ensures
        match r {
            Some(i) => i < hw && live_for(pins@, i as int, addr),
            None => !pinned(pins@, addr),
        },
))]
pub fn find_b(pins: &[DmaPin], hw: usize, buckets: &[u16], addr: u64) -> Option<usize> {
    let b = bucket(addr, buckets.len());
    if buckets[b] == 0 {
        #[cfg(verus_keep_ghost)]
        proof! {
        let nb = buckets@.len() as usize;
            assert forall|i: int| 0 <= i < pins@.len() implies !live_for(pins@, i, addr) by {
                if live_for(pins@, i, addr) {
                    lemma_live_counted(pins@, nb, pins@.len() as int, i, addr);
                }
            }
        }
        return None;
    }
    find(pins, hw, addr)
}

/// [`pin`], keeping the bucket counts exact.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        wf(old(pins)@, *old(hw) as int),
        bwf(old(pins)@, old(buckets)@, old(buckets)@.len() as usize),
    ensures
        wf(final(pins)@, *final(hw) as int),
        bwf(final(pins)@, final(buckets)@, final(buckets)@.len() as usize),
        final(buckets)@.len() == old(buckets)@.len(),
        holds(old(pins)@, addr).1 ==> r == Pin::Refused && *final(hw) == *old(hw)
            && final(buckets)@ == old(buckets)@ && final(pins)@ == old(pins)@,
        r != Pin::Refused ==> pinned(final(pins)@, addr),
        r == Pin::Refused ==> final(pins)@ == old(pins)@,
        forall|a: u64| a != addr ==> (pinned(final(pins)@, a) <==> pinned(old(pins)@, a)),
        forall|a: u64| a != addr ==> holds(final(pins)@, a) == holds(old(pins)@, a),
        holds(final(pins)@, addr).0 == holds(old(pins)@, addr).0 + (if r == Pin::Refused { 0nat } else { 1nat }),
        holds(final(pins)@, addr).1 == holds(old(pins)@, addr).1,
        forall|a: u64| #[trigger] drain_step(old(pins)@, final(pins)@, a, addr, None),
))]
pub fn pin_b(pins: &mut [DmaPin], hw: &mut usize, buckets: &mut [u16], addr: u64) -> Pin {
    let r = pin(pins, hw, addr);
    #[cfg(verus_keep_ghost)]
    proof! {
        let s0 = old(pins)@; let nb = old(buckets)@.len() as usize;
        match r {
            Pin::Incremented => {
                let i = choose|i: int| 0 <= i < s0.len() && live_for(s0, i, addr) && !s0[i].free_deferred && s0[i].count < u32::MAX
                    && pins@ == s0.update(i, DmaPin { count: (s0[i].count + 1) as u32, ..s0[i] });
                holds_at(s0, *old(hw) as int, i, addr);
                holds_at(pins@, *hw as int, i, addr);
                assert(live_for(pins@, i, addr));
                assert forall|b: int| 0 <= b < nb implies #[trigger] buckets@[b] as nat
                    == bcount(pins@, nb, b, pins@.len() as int) by {
                    lemma_bcount_update(s0, nb, b, s0.len() as int, i,
                        DmaPin { count: (s0[i].count + 1) as u32, ..s0[i] });
                }
                holds_other(s0, pins@, *old(hw) as int, *hw as int, i as int, addr);
            }
            _ => {}
        }
    }
    if let Pin::Inserted(i) = r {
        let _ = i; // read only by the ghost proof
        let b = bucket(addr, buckets.len());
        #[cfg(verus_keep_ghost)]
        proof! {
        let s0 = old(pins)@; let nb = old(buckets)@.len() as usize;
            lemma_bcount_update(s0, nb, b as int, s0.len() as int, i as int,
                DmaPin { addr, count: 1, free_deferred: false });
            lemma_bcount_le(pins@, nb, b as int, pins@.len() as int);
            assert(s0[i as int].count == 0);
            // The new slot is live, so its bucket now counts at least it.
            lemma_live_counted(pins@, nb, pins@.len() as int, i as int, addr);
        }
        buckets[b] += 1;
        #[cfg(verus_keep_ghost)]
        proof! {
        let s0 = old(pins)@; let nb = old(buckets)@.len() as usize;
            assert forall|c: int| 0 <= c < nb implies #[trigger] buckets@[c] as nat
                == bcount(pins@, nb, c, pins@.len() as int) by {
                lemma_bcount_update(s0, nb, c, s0.len() as int, i as int,
                    DmaPin { addr, count: 1, free_deferred: false });
            }
            holds_at(pins@, *hw as int, i as int, addr);
            assert(live_for(pins@, i as int, addr));
            holds_other(s0, pins@, *old(hw) as int, *hw as int, i as int, addr);
        }
    }
    r
}

/// [`unpin`], keeping the bucket counts exact.
/// Report a deferred free exactly when dropping its last mapping.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        wf(old(pins)@, hw as int),
        bwf(old(pins)@, old(buckets)@, old(buckets)@.len() as usize),
    ensures
        wf(final(pins)@, hw as int),
        bwf(final(pins)@, final(buckets)@, final(buckets)@.len() as usize),
        final(buckets)@.len() == old(buckets)@.len(),
        !pinned(final(pins)@, addr) <==> (r != Unpin::Held),
        r == Unpin::Held ==> pinned(old(pins)@, addr),
        r == (Unpin::Released { deferred: true }) <==> holds(old(pins)@, addr) == (1nat, true),
        r == (Unpin::Released { deferred: true }) <==> exists|i: int| 0 <= i < old(pins)@.len()
            && live_for(old(pins)@, i, addr) && old(pins)@[i].count == 1 && old(pins)@[i].free_deferred,
        r == Unpin::NotPinned ==> !pinned(old(pins)@, addr) && final(pins)@ == old(pins)@,
        forall|a: u64| a != addr ==> (pinned(final(pins)@, a) <==> pinned(old(pins)@, a)),
        forall|a: u64| a != addr ==> holds(final(pins)@, a) == holds(old(pins)@, a),
        holds(final(pins)@, addr).0 + (if r == Unpin::NotPinned { 0nat } else { 1nat }) == holds(old(pins)@, addr).0,
        holds(final(pins)@, addr).1 == (r == Unpin::Held && holds(old(pins)@, addr).1),
        forall|a: u64| #[trigger] drain_step(old(pins)@, final(pins)@, a, addr, drop_event(r)),
))]
pub fn unpin_b(pins: &mut [DmaPin], hw: usize, buckets: &mut [u16], addr: u64) -> Unpin {
    let r = unpin(pins, hw, addr);
    match r {
        Unpin::NotPinned => {}
        Unpin::Held => {
            #[cfg(verus_keep_ghost)]
            proof! {
            let s0 = old(pins)@; let nb = old(buckets)@.len() as usize;
                    let i = choose|i: int| 0 <= i < s0.len() && live_for(s0, i, addr) && s0[i].count > 1
                        && pins@ == s0.update(i, DmaPin { count: (s0[i].count - 1) as u32, ..s0[i] });
                    holds_at(s0, hw as int, i, addr);
                    holds_at(pins@, hw as int, i, addr);
                    assert forall|b: int| 0 <= b < nb implies #[trigger] buckets@[b] as nat
                        == bcount(pins@, nb, b, pins@.len() as int) by {
                        lemma_bcount_update(s0, nb, b, s0.len() as int, i,
                            DmaPin { count: (s0[i].count - 1) as u32, ..s0[i] });
                    }
                    holds_other(s0, pins@, hw as int, hw as int, i as int, addr);
                }
        }
        Unpin::Released { .. } => {
            let b = bucket(addr, buckets.len());
            #[cfg(verus_keep_ghost)]
            proof! {
            let s0 = old(pins)@; let nb = old(buckets)@.len() as usize;
                    let i = choose|i: int| 0 <= i < s0.len() && live_for(s0, i, addr) && s0[i].count == 1
                        && pins@ == s0.update(i, DmaPin { addr: 0, count: 0, free_deferred: false });
                    holds_at(s0, hw as int, i, addr);
                    lemma_live_counted(s0, nb, s0.len() as int, i, addr);
                    lemma_bcount_update(s0, nb, b as int, s0.len() as int, i,
                        DmaPin { addr: 0, count: 0, free_deferred: false });
                }
            buckets[b] -= 1;
            #[cfg(verus_keep_ghost)]
            proof! {
            let s0 = old(pins)@; let nb = old(buckets)@.len() as usize;
                    let i = choose|i: int| 0 <= i < s0.len() && live_for(s0, i, addr) && s0[i].count == 1
                        && pins@ == s0.update(i, DmaPin { addr: 0, count: 0, free_deferred: false });
                    assert forall|c: int| 0 <= c < nb implies #[trigger] buckets@[c] as nat
                        == bcount(pins@, nb, c, pins@.len() as int) by {
                        lemma_bcount_update(s0, nb, c, s0.len() as int, i,
                            DmaPin { addr: 0, count: 0, free_deferred: false });
                    }
                    holds_other(s0, pins@, hw as int, hw as int, i as int, addr);
                }
        }
    }
    r
}

/// [`defer_free`] (bucket counts unchanged: liveness and frames are kept).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        wf(old(pins)@, hw as int),
        bwf(old(pins)@, buckets@, buckets@.len() as usize),
    ensures
        wf(final(pins)@, hw as int),
        bwf(final(pins)@, buckets@, buckets@.len() as usize),
        r == pinned(old(pins)@, addr),
        forall|a: u64| pinned(final(pins)@, a) <==> pinned(old(pins)@, a),
        forall|a: u64| a != addr ==> holds(final(pins)@, a) == holds(old(pins)@, a),
        holds(final(pins)@, addr) == (holds(old(pins)@, addr).0, r),
        forall|a: u64| #[trigger] drain_step(old(pins)@, final(pins)@, a, addr, None),
))]
pub fn defer_free_b(pins: &mut [DmaPin], hw: usize, buckets: &[u16], addr: u64) -> bool {
    let _ = buckets; // the invariant's witness: unchanged by a deferral
    let r = defer_free(pins, hw, addr);
    #[cfg(verus_keep_ghost)]
    proof! {
        let s0 = old(pins)@; let nb = buckets@.len() as usize;
        if r {
            let i = choose|i: int| 0 <= i < s0.len() && live_for(s0, i, addr)
                && pins@ == s0.update(i, DmaPin { free_deferred: true, ..s0[i] });
            holds_other(s0, pins@, hw as int, hw as int, i, addr);
            holds_at(s0, hw as int, i, addr);
            holds_at(pins@, hw as int, i, addr);
            assert forall|b: int| 0 <= b < nb implies #[trigger] buckets@[b] as nat
                == bcount(pins@, nb, b, pins@.len() as int) by {
                lemma_bcount_update(s0, nb, b, s0.len() as int, i, DmaPin { free_deferred: true, ..s0[i] });
            }
            assert forall|a: u64| pinned(pins@, a) <==> pinned(s0, a) by {
                if pinned(s0, a) { let k = choose|k: int| 0 <= k < s0.len() && live_for(s0, k, a); assert(live_for(pins@, k, a)); }
                if pinned(pins@, a) { let k = choose|k: int| 0 <= k < pins@.len() && live_for(pins@, k, a); assert(live_for(s0, k, a)); }
            }
        }
    }
    r
}

#[cfg(test)]
#[test]
fn deferred_frame_only_drains() {
    let mut pins = [DmaPin::EMPTY; 2];
    let mut buckets = [0u16; 1];
    let mut hw = 0;
    let addr = 0x1000;
    assert_eq!(pin_b(&mut pins, &mut hw, &mut buckets, addr), Pin::Inserted(0));
    assert_eq!(pin_b(&mut pins, &mut hw, &mut buckets, addr), Pin::Incremented);
    assert!(defer_free_b(&mut pins, hw, &buckets, addr));
    for left in [2, 1] {
        assert_eq!(pin_b(&mut pins, &mut hw, &mut buckets, addr), Pin::Refused);
        assert_eq!((hw, buckets, pins[0].count, pins[0].free_deferred), (1, [1], left, true));
        let expected = if left == 2 { Unpin::Held } else { Unpin::Released { deferred: true } };
        assert_eq!(unpin_b(&mut pins, hw, &mut buckets, addr), expected);
    }
    assert_eq!(buckets, [0]);
    assert_eq!(pin_b(&mut pins, &mut hw, &mut buckets, 0x2000), Pin::Inserted(0));
    assert!(!pins[0].free_deferred);
}

#[cfg(test)]
#[test]
fn colliding_deferred_owners_retry_independently() {
    // All 20 interleavings of three revocations each, in one bucket.
    for schedule in (0u32..64).filter(|s| s.count_ones() == 3) {
        let mut pins = [DmaPin::EMPTY; 2];
        let mut buckets = [0u16; 1];
        let mut hw = 0;
        let addrs = [0x1000, 0x2000];
        let mut left = [3u32; 2];
        for addr in addrs {
            for _ in 0..3 {
                assert_ne!(pin_b(&mut pins, &mut hw, &mut buckets, addr), Pin::Refused);
            }
            assert!(defer_free_b(&mut pins, hw, &buckets, addr));
        }
        for step in 0..6 {
            let i = ((schedule >> step) & 1) as usize;
            let addr = addrs[i];
            left[i] -= 1;
            let expected = if left[i] == 0 {
                Unpin::Released { deferred: true }
            } else {
                Unpin::Held
            };
            assert_eq!(unpin_b(&mut pins, hw, &mut buckets, addr), expected);
            assert_eq!(buckets[0], left.iter().filter(|&&n| n != 0).count() as u16);
            for (j, frame) in addrs.into_iter().enumerate() {
                let slot = find_b(&pins, hw, &buckets, frame);
                assert_eq!(slot.is_some(), left[j] > 0);
                if let Some(k) = slot {
                    assert_eq!((pins[k].count, pins[k].free_deferred), (left[j], true));
                    assert_eq!(pin_b(&mut pins, &mut hw, &mut buckets, frame), Pin::Refused);
                } else {
                    assert_eq!(unpin_b(&mut pins, hw, &mut buckets, frame), Unpin::NotPinned);
                }
            }
        }
    }
}
