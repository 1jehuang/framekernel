//! The round/commit decisions of the two-phase shared-memory zap
//! (`linux_abi::tasks::shm_zap`), used in place by production code.
//!
//! `shm_zap` removes the mappings of a page range of a shared object from
//! every mapper before the object changes (truncate, coherent copy). Phase A
//! (`try_prepare_unmap`) makes the page tables private and may fail with
//! ENOMEM without any user-visible change; phase B (`try_unmap_owned_range`)
//! unmaps and allocates no frame after a successful A (Kani cost harnesses
//! `cost_try_unmap_*` in `hal::fork_cost_proofs`), so B can fail only if a
//! concurrent fork re-shared a table between A and B. Every pass visits
//! every mapper (`shm_cover::sweep`, Kani-proved coverage).
//!
//! Verus (`crates/kernel/verus/shm_zap_plan.rs`) proves, for all inputs:
//! - commit (the caller may change the object) happens only right after a
//!   phase B pass that succeeded for every mapper, which itself followed a
//!   phase A pass that succeeded for every mapper in the same round;
//! - a failed phase A aborts at once: no phase B runs after it, so nothing
//!   is unmapped by that round and the object is left unchanged (ENOMEM);
//! - a failed phase B (re-share by a fork) re-runs phase A, at most
//!   `ZAP_ROUNDS` rounds, then aborts (ENOMEM): the object never changes
//!   after a partial unmap (an unmapped shared page just faults back in to
//!   the same, unchanged frame);
//! - only a retry advances the round. Both terminal outcomes report the
//!   exact zero-based round that produced them;
//! - every step strictly decreases a bounded measure: at most
//!   `2 * ZAP_ROUNDS` passes, always ending in commit or abort.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Rounds of phase A + B before giving up.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ZAP_ROUNDS: u8 = 4;

/// Next pass: phase A over every mapper.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PREPARE: u8 = 0;
/// Next pass: phase B over every mapper.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const UNMAP: u8 = 1;
/// Done: unmapped everywhere, the caller may change the object.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COMMIT: u8 = 2;
/// Done: ENOMEM, the caller must leave the object unchanged.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ABORT: u8 = 3;

#[cfg(verus_keep_ghost)]
verus! {

/// Passes left at most from `(phase, round)`.
pub open spec fn measure(phase: u8, round: u8) -> int {
    if phase == PREPARE {
        2 * (ZAP_ROUNDS - round) as int
    } else if phase == UNMAP {
        2 * (ZAP_ROUNDS - round) as int - 1
    } else {
        0
    }
}

pub open spec fn live(phase: u8, round: u8) -> bool {
    (phase == PREPARE || phase == UNMAP) && round < ZAP_ROUNDS
}

} // verus!

/// The state after a pass of `phase` in `round` that succeeded for every
/// mapper iff `ok`: `(next phase, next round)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires live(phase, round),
    ensures
        r.0 == COMMIT <==> (phase == UNMAP && ok),
        phase == PREPARE && ok ==> r.0 == UNMAP && r.1 == round,
        phase == PREPARE && !ok ==> r.0 == ABORT,
        phase == UNMAP && !ok && round + 1 < ZAP_ROUNDS ==> r.0 == PREPARE && r.1 == round + 1,
        phase == UNMAP && !ok && round + 1 >= ZAP_ROUNDS ==> r.0 == ABORT,
        r.0 == UNMAP ==> phase == PREPARE && ok,
        r.0 == PREPARE || r.0 == UNMAP ==> live(r.0, r.1),
        r.0 <= ABORT,
        r.1 < ZAP_ROUNDS,
        r.1 == round + (if r.0 == PREPARE { 1int } else { 0int }),
        live(r.0, r.1) ==> measure(r.0, r.1) == measure(phase, round) - 1,
        0 <= measure(r.0, r.1) < measure(phase, round),
))]
#[inline]
pub const fn next(phase: u8, round: u8, ok: bool) -> (u8, u8) {
    if phase == PREPARE {
        if ok { (UNMAP, round) } else { (ABORT, round) }
    } else if ok {
        (COMMIT, round)
    } else if round + 1 < ZAP_ROUNDS {
        (PREPARE, round + 1)
    } else {
        (ABORT, round)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(results: &[bool]) -> (u8, usize) {
        let (mut p, mut r, mut n) = (PREPARE, 0, 0);
        while p == PREPARE || p == UNMAP {
            (p, r) = next(p, r, results[n]);
            n += 1;
        }
        (p, n)
    }

    #[test]
    fn decisions() {
        for round in 0..ZAP_ROUNDS {
            assert_eq!(next(UNMAP, round, true), (COMMIT, round));
            assert_eq!(next(PREPARE, round, false), (ABORT, round));
        }
        let last = ZAP_ROUNDS - 1;
        assert_eq!(next(UNMAP, last, false), (ABORT, last));
        assert_eq!(run(&[true, true]), (COMMIT, 2));
        assert_eq!(run(&[false]), (ABORT, 1));
        assert_eq!(run(&[true, false, true, true]), (COMMIT, 4));
        assert_eq!(
            run(&[true, false, true, false, true, false, true, false]),
            (ABORT, 8)
        );
    }
}
