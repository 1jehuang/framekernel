//! Tickless idle (K-d): what LAPIC timer an idle CPU arms.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/idle_timer.rs`).
//! `trap::idle_until_deadline` asks [`idle_timer_plan`] before every idle
//! `hlt` and programs exactly the returned LAPIC timer state; once the CPU
//! wakes it restores the periodic preempt tick so a running task stays
//! preemptible.
//!
//! Verus proves the following for every input:
//! * no pending deadline (`left_ns == None`) with a calibrated timer gives
//!   [`IdleTimer::Off`]. An idle CPU with no timers arms no timer, so it takes
//!   zero periodic interrupts and only device IRQs or IPIs wake it;
//! * a pending deadline gives `OneShot(c)` with `c >= 1` that fires no later
//!   than the deadline: `c == 1` or `c * 1e6 <= left_ns * counts_per_ms`.
//!   Firing early is harmless because the idle loop re-checks and halts again;
//! * only an uncalibrated timer (`counts_per_ms == 0`) keeps the periodic
//!   tick ([`IdleTimer::Keep`]), which was the pre-tickless behaviour.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// LAPIC timer state for one idle `hlt`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdleTimer {
    /// Uncalibrated: keep the periodic tick running through the halt.
    Keep,
    /// Mask the timer: nothing is due, so no timer interrupt at all.
    Off,
    /// One-shot LAPIC count (divide 16) that expires at or before the deadline.
    OneShot(u32),
}

/// Timer to arm for an idle halt, given the nanoseconds left until the
/// earliest pending deadline (`None`: no timer pending) and the calibrated
/// LAPIC counts per millisecond (0: not calibrated).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        counts_per_ms == 0 ==> r == IdleTimer::Keep,
        counts_per_ms != 0 && left_ns.is_none() ==> r == IdleTimer::Off,
        counts_per_ms != 0 && left_ns.is_some() ==> (match r {
            IdleTimer::OneShot(c) => c >= 1 && (c == 1
                || (c as int) * 1_000_000 <= (left_ns.unwrap() as int) * (counts_per_ms as int)),
            _ => false,
        }),
))]
pub fn idle_timer_plan(left_ns: Option<u64>, counts_per_ms: u32) -> IdleTimer {
    if counts_per_ms == 0 {
        return IdleTimer::Keep;
    }
    match left_ns {
        None => IdleTimer::Off,
        Some(ns) => {
            #[cfg(verus_keep_ghost)]
            proof! {
                let (a, b) = (ns as int, counts_per_ms as int);
                assert(a * b <= 0xffff_ffff_ffff_ffff * 0xffff_ffff) by (nonlinear_arith)
                    requires 0 <= a <= 0xffff_ffff_ffff_ffff, 0 <= b <= 0xffff_ffff;
            }
            let x = ns as u128 * counts_per_ms as u128;
            let q = x / 1_000_000;
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(q * 1_000_000 <= x) by (nonlinear_arith) requires q == x / 1_000_000;
            }
            if q == 0 {
                IdleTimer::OneShot(1)
            } else if q > u32::MAX as u128 {
                IdleTimer::OneShot(u32::MAX)
            } else {
                IdleTimer::OneShot(q as u32)
            }
        }
    }
}

/// The LAPIC `(register, value)` writes that arm `plan` before the halt
/// (`None`: [`IdleTimer::Keep`], nothing written and nothing to restore).
/// `trap::idle_until_deadline` performs exactly these, then two restore
/// writes iff this is `Some`.
pub fn idle_lapic_arm(plan: IdleTimer, vector: u32) -> Option<[(usize, u32); 2]> {
    match plan {
        IdleTimer::Keep => None,
        IdleTimer::Off => Some([(0x320, 1 << 16), (0x380, 0)]),
        IdleTimer::OneShot(c) => Some([(0x320, vector), (0x380, c)]),
    }
}

/// Ghost cost of one `trap::idle_until_deadline` halt: LAPIC MMIO writes.
pub fn idle_lapic_writes(left_ns: Option<u64>, counts_per_ms: u32) -> u32 {
    match idle_lapic_arm(idle_timer_plan(left_ns, counts_per_ms), 0) {
        None => 0,
        Some(w) => w.len() as u32 + 2,
    }
}

#[cfg(kani)]
mod cost_proofs {
    use super::*;

    /// One idle halt costs O(1): at most 4 LAPIC writes (arm 2, restore 2),
    /// 0 when uncalibrated, no allocation or IPI; a masked or one-shot timer
    /// never leaves the periodic mode bit (17) set while halted.
    #[kani::proof]
    fn cost_idle_until_deadline_bounded_lapic_writes() {
        let left: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
        let cpm: u32 = kani::any();
        let w = idle_lapic_writes(left, cpm);
        assert!(w <= 4);
        assert_eq!(w == 0, cpm == 0);
        let vector: u32 = kani::any();
        kani::assume(vector < 256);
        if let Some(arm) = idle_lapic_arm(idle_timer_plan(left, cpm), vector) {
            assert_eq!(arm[0].0, 0x320);
            assert_eq!(arm[0].1 & (1 << 17), 0);
            assert_eq!(arm[1].0, 0x380);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_with_no_timer_arms_nothing() {
        assert_eq!(idle_timer_plan(None, 62_500), IdleTimer::Off);
        assert_eq!(idle_timer_plan(None, 0), IdleTimer::Keep);
    }

    #[test]
    fn one_shot_fires_by_deadline() {
        // QEMU: 1 GHz bus / 16 = 62_500 counts per ms.
        assert_eq!(
            idle_timer_plan(Some(4_000_000), 62_500),
            IdleTimer::OneShot(250_000)
        );
        assert_eq!(idle_timer_plan(Some(1), 62_500), IdleTimer::OneShot(1));
        assert_eq!(
            idle_timer_plan(Some(u64::MAX), 62_500),
            IdleTimer::OneShot(u32::MAX)
        );
    }

    #[test]
    fn idle_halt_lapic_cost() {
        assert_eq!(idle_lapic_writes(None, 0), 0);
        assert_eq!(idle_lapic_writes(None, 62_500), 4);
        assert_eq!(idle_lapic_writes(Some(5), 62_500), 4);
    }
}
