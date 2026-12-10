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

} // verus!

/// Outcome of [`pin`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Pin {
    /// Table full or count would wrap: nothing changed, do not map.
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
                && live_for(old(pins)@, i, addr)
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
