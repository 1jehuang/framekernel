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
            // floor(ns * cpm / 1e6) in u64 only (no 128-bit divide, which
            // also keeps the Kani harnesses tractable): ns = hi * 1e6 + lo,
            // so the quotient is hi * cpm + floor(lo * cpm / 1e6).
            let cpm = counts_per_ms as u64;
            let hi = ns / 1_000_000;
            let lo = ns % 1_000_000;
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(lo * cpm <= 999_999 * 0xffff_ffff) by (nonlinear_arith)
                    requires lo < 1_000_000, cpm <= 0xffff_ffff;
            }
            let frac = lo * cpm / 1_000_000;
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(frac * 1_000_000 <= lo * cpm) by (nonlinear_arith)
                    requires frac == lo * cpm / 1_000_000;
                assert(frac < 0x1_0000_0000) by (nonlinear_arith)
                    requires frac * 1_000_000 <= lo * cpm, lo < 1_000_000, cpm <= 0xffff_ffff;
                assert((ns as int) * (cpm as int)
                    == (hi as int) * (cpm as int) * 1_000_000 + (lo as int) * (cpm as int))
                    by (nonlinear_arith)
                    requires ns == hi * 1_000_000 + lo;
            }
            if hi >= 0x1_0000_0000 {
                // hi * cpm >= 2^32 > u32::MAX: clamp.
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert((hi as int) * (cpm as int) * 1_000_000 >= 0xffff_ffff * 1_000_000)
                        by (nonlinear_arith) requires hi >= 0x1_0000_0000, cpm >= 1;
                }
                return IdleTimer::OneShot(u32::MAX);
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(hi * cpm <= 0xffff_ffff * 0xffff_ffff) by (nonlinear_arith)
                    requires hi <= 0xffff_ffff, cpm <= 0xffff_ffff;
            }
            let q = hi * cpm + frac;
            #[cfg(verus_keep_ghost)]
            proof! {
                assert((q as int) * 1_000_000 <= (ns as int) * (cpm as int)) by (nonlinear_arith)
                    requires q == hi * cpm + frac, frac * 1_000_000 <= lo * cpm,
                        (ns as int) * (cpm as int)
                            == (hi as int) * (cpm as int) * 1_000_000 + (lo as int) * (cpm as int);
            }
            if q == 0 {
                IdleTimer::OneShot(1)
            } else if q > u32::MAX as u64 {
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

    /// QEMU calibration: each LAPIC count is 16 ns. Check register writes,
    /// including a second arm for the sub-count remainder of a sleep.
    #[kani::proof]
    fn bsp_idle_qemu_deadline_registers() {
        let ns = u64::from(kani::any::<u32>());
        kani::assume(ns > 0);
        let arm = |left| idle_lapic_arm(idle_timer_plan(left, 62_500), 0x20).unwrap();
        assert_eq!(arm(None), [(0x320, 1 << 16), (0x380, 0)]);
        let first = arm(Some(ns));
        assert_eq!(first, [(0x320, 0x20), (0x380, ((ns >> 4) as u32).max(1))]);
        let elapsed = u64::from(first[1].1) * 16;
        let end = if elapsed < ns {
            let last = arm(Some(ns - elapsed));
            assert_eq!(last, [(0x320, 0x20), (0x380, 1)]);
            elapsed + u64::from(last[1].1) * 16
        } else {
            elapsed
        };
        assert!(end >= ns && end - ns < 16);
    }

    /// K-d BSP idle across a whole sleep, on the production plan and the
    /// exact LAPIC writes `trap::idle_until_deadline` performs. Time is kept
    /// in `ns * counts_per_ms` units so a one-shot of `c` counts elapses
    /// exactly `c * 1e6`. For any calibrated timer and any pending deadline
    /// within the 32-bit count range:
    /// * no halt ever leaves the periodic bit (17) set or arms a masked
    ///   timer while a deadline is pending: zero periodic idle ticks;
    /// * every halt but the last wakes strictly before the deadline, and
    ///   the loop ends with the deadline met (overshoot < one LAPIC count)
    ///   after at most 3 timer interrupts (deadline re-read in whole ns);
    /// * with no deadline pending the timer is masked (bit 16): no timer
    ///   interrupt at all.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn cost_bsp_idle_zero_ticks_deadline_met() {
        // Concrete calibrations (symbolic cpm makes the u128 products
        // intractable): edge 1, Nitro ~6_250, QEMU 62_500, 16 GHz bus.
        let cpm: u32 = match kani::any::<u8>() % 4 {
            0 => 1,
            1 => 6_250,
            2 => 62_500,
            _ => 1_000_000,
        };
        let left: u64 = kani::any();
        let mut x = left as u128 * cpm as u128;
        kani::assume(x <= u32::MAX as u128 * 1_000_000);
        let mut irqs = 0u32;
        loop {
            // ns left as the kernel computes it from the deadline.
            // (floor(x / cpm), stated without a symbolic division).
            let ns: u64 = kani::any();
            kani::assume(ns as u128 * cpm as u128 <= x && x < (ns as u128 + 1) * cpm as u128);
            let plan = idle_timer_plan(Some(ns), cpm);
            let arm = idle_lapic_arm(plan, 0x20).unwrap();
            assert_eq!(arm[0].1 & (1 << 17), 0, "periodic tick while idle");
            assert_eq!(arm[0].1 & (1 << 16), 0, "deadline pending but masked");
            let IdleTimer::OneShot(c) = plan else {
                panic!()
            };
            irqs += 1;
            let used = c as u128 * 1_000_000;
            if used >= x {
                // Fired at or past the deadline: by less than one count.
                assert!(used - x < 1_000_000);
                break;
            }
            x -= used;
            assert!(irqs < 3);
        }
        assert!(irqs <= 3);
        let off = idle_lapic_arm(idle_timer_plan(None, cpm), 0x20).unwrap();
        assert_eq!(off[0].1 & (1 << 16), 1 << 16);
    }

    /// One-step deadline arithmetic for symbolic calibration over the full
    /// supported range (1..=1_000_000 counts/ms, any ns): the one-shot fires
    /// by the deadline (or is the minimum 1 count) and wastes less than one
    /// count of sleep (no extra wake), unless clamped at `u32::MAX`.
    #[kani::proof]
    #[kani::solver(kissat)]
    fn prove_idle_one_shot_conversion_symbolic_cpm() {
        let cpm: u32 = kani::any();
        kani::assume(cpm >= 1 && cpm <= 1_000_000);
        let ns: u64 = kani::any();
        let IdleTimer::OneShot(c) = idle_timer_plan(Some(ns), cpm) else {
            panic!("pending deadline must arm a one-shot")
        };
        let x = ns as u128 * cpm as u128;
        let c = c as u128;
        assert!(c >= 1);
        assert!(c == 1 || c * 1_000_000 <= x);
        assert!(c == u32::MAX as u128 || x < (c + 1) * 1_000_000);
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
