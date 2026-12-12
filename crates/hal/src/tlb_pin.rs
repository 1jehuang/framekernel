//! Usercopy pin slot and shootdown-answer decisions of `tlb` (P0.4 item 3,
//! "pin mappings ... from validation through copy").
//!
//! `tlb::pinned_usercopy` bumps `PINNED[pin_slot(me)]` with interrupts off;
//! `tlb::handle_ipi`, `tlb::service_pending` and `X86Waiter::pinned` read
//! `PINNED[me]` through [`may_answer`] / [`pinned_at`]. This exact file is
//! compiled into `hal` and verified by Verus (crate root
//! `crates/hal/verus/usercopy_remap.rs`, which also composes it with the
//! `usercopy_remap` event model):
//! - [`pin_slot`] is always in range and is the CPU's own slot for every
//!   real CPU index, so the counter the pin raises is the one the IPI
//!   handler reads (`lemma_pin_blocks_answer`);
//! - [`may_answer`] holds only for a real CPU whose slot counter is zero,
//!   and [`pinned_at`] is its exact complement on real CPUs: while any pin of
//!   CPU `me` is open (counter >= 1) no path answers a shootdown for `me`,
//!   which is the `!pinned` enabling condition of `Ev::Ack` in
//!   `usercopy_remap` (`usercopy_remap::lemma_production_ack_unpinned`).
//!
//! Trusted (not in Verus): the `PINNED` atomics are sequentially consistent
//! (AcqRel RMW, Acquire load, x86 locked RMW), `self_index` is stable while
//! interrupts are off, and the pin counter never wraps (nesting depth is
//! bounded by kernel stack depth, far below `u32::MAX`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Counter slot a usercopy pin on CPU `me` raises (`max` = slot count).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires max > 0,
    ensures
        r < max,
        me < max ==> r == me,
))]
pub const fn pin_slot(me: usize, max: usize) -> usize {
    if me < max { me } else { max - 1 }
}

/// CPU `me` may answer (and so complete) a shootdown: a real CPU whose pin
/// counter `pins` (the value of its own slot) is zero.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == may_answer_spec(me, max, pins),
))]
pub const fn may_answer(me: usize, max: usize, pins: u32) -> bool {
    pins == 0 && me < max
}

/// CPU `me` is inside a usercopy pin (`X86Waiter::pinned`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == pinned_spec(me, max, pins),
        me < max ==> (r == !may_answer_spec(me, max, pins)),
))]
pub const fn pinned_at(me: usize, max: usize, pins: u32) -> bool {
    pins != 0 && me < max
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn may_answer_spec(me: usize, max: usize, pins: u32) -> bool {
    me < max && pins == 0
}

pub open spec fn pinned_spec(me: usize, max: usize, pins: u32) -> bool {
    me < max && pins != 0
}

/// Slot counters: `pins[i]` is `PINNED[i]`. If CPU `me` has an open pin
/// (it raised `pins[pin_slot(me)]` to at least one), the value the IPI
/// handler and the waiter read for `me` forbids answering.
pub proof fn lemma_pin_blocks_answer(pins: Seq<u32>, me: usize, max: usize)
    requires
        max > 0, pins.len() == max,
        pins[(if me < max { me } else { (max - 1) as usize }) as int] >= 1,
    ensures
        !may_answer_spec(me, max, if me < max { pins[me as int] } else { 0 }),
{
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_and_answer_edges() {
        assert_eq!(pin_slot(0, 4), 0);
        assert_eq!(pin_slot(3, 4), 3);
        assert_eq!(pin_slot(9, 4), 3);
        assert!(may_answer(1, 4, 0));
        assert!(!may_answer(1, 4, 1));
        assert!(!may_answer(4, 4, 0));
        assert!(pinned_at(1, 4, 2));
        assert!(!pinned_at(4, 4, 2));
    }
}
