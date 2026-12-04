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
        assert_eq!(idle_timer_plan(Some(4_000_000), 62_500), IdleTimer::OneShot(250_000));
        assert_eq!(idle_timer_plan(Some(1), 62_500), IdleTimer::OneShot(1));
        assert_eq!(idle_timer_plan(Some(u64::MAX), 62_500), IdleTimer::OneShot(u32::MAX));
    }
}
