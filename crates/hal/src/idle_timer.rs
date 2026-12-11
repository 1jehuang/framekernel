//! Tickless idle (K-d): what LAPIC timer an idle CPU arms.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/idle_timer.rs`).
//! `trap::idle_until_deadline` asks [`idle_halt`] (plan + register values)
//! before every idle `hlt` and writes exactly the returned LAPIC values; once the CPU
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

/// LAPIC LVT timer register (MMIO offset).
pub const LVT_TIMER: usize = 0x320;
/// LAPIC initial-count register (MMIO offset).
pub const TIMER_INIT: usize = 0x380;
/// LVT mask bit: timer delivers no interrupt.
pub const LVT_MASKED: u32 = 1 << 16;
/// LVT periodic-mode bit.
pub const LVT_PERIODIC: u32 = 1 << 17;

/// The two LAPIC values one idle halt arms (`lvt` -> [`LVT_TIMER`], then
/// `count` -> [`TIMER_INIT`]) and the two it writes back on wake.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LapicArm {
    pub lvt: u32,
    pub count: u32,
    pub restore_lvt: u32,
    pub restore_count: u32,
}

/// Everything `trap::idle_until_deadline` does to the LAPIC timer for one
/// idle halt: `plan` (for statistics only) and the register values. The
/// production arm writes only `arm`'s fields (lint:
/// `scripts/verify-idle-arm.py`), so this spec is the production timer.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IdleHalt {
    pub plan: IdleTimer,
    pub arm: Option<LapicArm>,
}

/// Register values that arm `plan` with timer `vector` and restore the
/// periodic preempt tick of `period` counts (`None`: [`IdleTimer::Keep`],
/// nothing written).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires vector < 0x100,
    ensures
        (r is None) <==> (plan == IdleTimer::Keep),
        plan == IdleTimer::Off ==> r == Some(LapicArm {
            lvt: 0x1_0000, count: 0, restore_lvt: (0x2_0000 + vector) as u32, restore_count: period }),
        (match plan {
            IdleTimer::OneShot(c) => r == Some(LapicArm {
                lvt: vector, count: c, restore_lvt: (0x2_0000 + vector) as u32, restore_count: period }),
            _ => true,
        }),
))]
pub fn lapic_arm(plan: IdleTimer, vector: u32, period: u32) -> Option<LapicArm> {
    let restore_lvt = 0x2_0000 | vector; // LVT_PERIODIC | vector
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((0x2_0000u32 | vector) == 0x2_0000 + vector) by (bit_vector)
            requires vector < 0x100u32;
    }
    match plan {
        IdleTimer::Keep => None,
        IdleTimer::Off => Some(LapicArm {
            lvt: 0x1_0000, // LVT_MASKED
            count: 0,
            restore_lvt,
            restore_count: period,
        }),
        IdleTimer::OneShot(c) => {
            let lvt = vector;
            let count = c;
            Some(LapicArm {
                lvt,
                count,
                restore_lvt,
                restore_count: period,
            })
        }
    }
}

/// The production BSP idle decision: [`idle_timer_plan`] for `left_ns` at
/// `counts_per_ms`, armed by [`lapic_arm`]. For every input (symbolic
/// calibration): uncalibrated writes nothing; no deadline masks the timer
/// (count 0, never periodic); a deadline arms a non-periodic, unmasked
/// one-shot of `c >= 1` counts firing by the deadline; every armed halt
/// restores exactly the periodic `vector` tick of `period` counts.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires vector < 0x100,
    ensures
        counts_per_ms == 0 <==> r.arm is None,
        counts_per_ms != 0 ==> (match r.arm {
            Some(a) => a.restore_lvt == 0x2_0000 + vector && a.restore_count == period
                && (left_ns.is_none() ==> a.lvt == 0x1_0000 && a.count == 0)
                && (left_ns.is_some() ==> a.lvt == vector && a.count >= 1 && (a.count == 1
                    || (a.count as int) * 1_000_000
                        <= (left_ns.unwrap() as int) * (counts_per_ms as int))),
            None => false,
        }),
))]
pub fn idle_halt(left_ns: Option<u64>, counts_per_ms: u32, vector: u32, period: u32) -> IdleHalt {
    let plan = idle_timer_plan(left_ns, counts_per_ms);
    IdleHalt {
        plan,
        arm: lapic_arm(plan, vector, period),
    }
}

/// The LAPIC `(register, value)` arm writes of [`lapic_arm`] (`None`:
/// [`IdleTimer::Keep`]), as checked by the Kani harnesses below.
pub fn idle_lapic_arm(plan: IdleTimer, vector: u32) -> Option<[(usize, u32); 2]> {
    match lapic_arm(plan, vector, 0) {
        None => None,
        Some(a) => Some([(LVT_TIMER, a.lvt), (TIMER_INIT, a.count)]),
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
    /// exactly `c * 1e6`; the kernel re-reads the deadline in whole ns
    /// (`ns = floor(x / cpm)`, stated without a symbolic divide). For the
    /// calibration below and any sleep up to 2^22 ns (~4 ms, one QEMU tick period):
    /// * no halt leaves the periodic bit (17) set, and no halt masks the
    ///   timer while a deadline is pending: zero periodic idle ticks;
    /// * every timer IRQ but the last is strictly before the deadline, the
    ///   last is at most one LAPIC count after it (exactly one only for an
    ///   already-due deadline, the minimum one-shot), and there are <= 3;
    /// * with no deadline pending the timer is masked (bit 16).
    /// Symbolic calibration (any `counts_per_ms`) for the one-step
    /// conversion is the Verus spec of `idle_timer_plan`; symbolic-cpm Kani
    /// variants timed out (> 40 min, nonlinear 64x32 products).
    #[kani::proof]
    #[kani::unwind(5)]
    fn cost_bsp_idle_zero_ticks_deadline_met() {
        // 100 MHz Nitro-class bus / 16 (QEMU's 62_500 is covered by
        // `bsp_idle_qemu_deadline_registers`); sleeps up to 2^22 ns keep
        // the 64-bit divides tractable (2^32 and 2^28 timed out at 25 min).
        let cpm: u64 = 6_250;
        let left: u64 = kani::any();
        kani::assume(left < 1 << 22);
        let mut x = left * cpm;
        let mut irqs = 0u32;
        loop {
            let ns: u64 = kani::any();
            kani::assume(ns <= left && ns * cpm <= x && x < (ns + 1) * cpm);
            let plan = idle_timer_plan(Some(ns), cpm as u32);
            let arm = idle_lapic_arm(plan, 0x20).unwrap();
            assert_eq!(arm[0].1 & (1 << 17), 0, "periodic tick while idle");
            assert_eq!(arm[0].1 & (1 << 16), 0, "deadline pending but masked");
            let IdleTimer::OneShot(c) = plan else {
                panic!("pending deadline must arm a one-shot")
            };
            irqs += 1;
            let used = c as u64 * 1_000_000;
            if used >= x {
                assert!(used - x <= 1_000_000, "woke over a count late");
                break;
            }
            x -= used;
            assert!(irqs < 3);
        }
        let off = idle_lapic_arm(idle_timer_plan(None, cpm as u32), 0x20).unwrap();
        assert_eq!(off[0].1 & (1 << 16), 1 << 16);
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
