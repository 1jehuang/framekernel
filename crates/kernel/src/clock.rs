//! Linux clock ids over the invariant TSC.
//!
//! One TSC-derived monotonic timeline (`mono_ns`, kernel scheduler time plus a
//! fixed offset so it never reads 0) and a wall-clock offset seeded from the
//! RTC at boot and resynced on snapshot thaw. `ClockParams` is the exact data a
//! vDSO `vvar` page publishes, so the in-kernel and user-space readers share
//! one conversion (`mult`/`shift`, like Linux `vdso_data`).

use core::sync::atomic::{AtomicU64, Ordering};

pub const CLOCK_REALTIME: u64 = 0;
pub const CLOCK_MONOTONIC: u64 = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: u64 = 2;
pub const CLOCK_THREAD_CPUTIME_ID: u64 = 3;
pub const CLOCK_MONOTONIC_RAW: u64 = 4;
pub const CLOCK_REALTIME_COARSE: u64 = 5;
pub const CLOCK_MONOTONIC_COARSE: u64 = 6;
pub const CLOCK_BOOTTIME: u64 = 7;
pub const CLOCK_REALTIME_ALARM: u64 = 8;
pub const CLOCK_BOOTTIME_ALARM: u64 = 9;
pub const CLOCK_TAI: u64 = 11;

/// Which timeline a Linux clock id reads, or `None` for `-EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    Mono,
    Real,
    /// CPU-time clocks; callers fall back to the monotonic timeline until
    /// per-task CPU accounting is exposed here.
    Cpu,
}

pub fn base_of(id: u64) -> Option<Base> {
    match id {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE | CLOCK_REALTIME_ALARM | CLOCK_TAI => {
            Some(Base::Real)
        }
        CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME
        | CLOCK_BOOTTIME_ALARM => Some(Base::Mono),
        CLOCK_PROCESS_CPUTIME_ID | CLOCK_THREAD_CPUTIME_ID => Some(Base::Cpu),
        _ => None,
    }
}

/// `clock_getres` value: 1 ns for the TSC clocks, a 4 ms tick for coarse ones.
pub fn resolution_ns(id: u64) -> Option<u64> {
    base_of(id)?;
    Some(match id {
        CLOCK_REALTIME_COARSE | CLOCK_MONOTONIC_COARSE => 4_000_000,
        _ => 1,
    })
}

/// TSC -> ns conversion, `ns = base_ns + ((tsc - base_tsc) * mult) >> shift`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ClockParams {
    pub base_tsc: u64,
    pub base_ns: u64,
    pub mult: u32,
    pub shift: u32,
    /// Wall clock minus monotonic, in ns (`CLOCK_REALTIME = mono + offset`).
    pub realtime_offset_ns: u64,
}

impl ClockParams {
    /// Largest `shift` such that `mult` fits in 32 bits, as Linux
    /// `clocks_calc_mult_shift` does. Rebased often enough (`delta` stays below
    /// 2^32 cycles between rebases by `rebase`) that the product never overflows
    /// 128 bits; the user-space reader uses the same formula on 128-bit math.
    pub fn new(tsc_hz: u64, base_tsc: u64, base_ns: u64, realtime_offset_ns: u64) -> Self {
        let hz = tsc_hz.max(1);
        let mut shift = 32u32;
        let mut mult;
        loop {
            mult = ((1_000_000_000u128 << shift) / hz as u128) as u64;
            if mult <= u32::MAX as u64 || shift == 0 {
                break;
            }
            shift -= 1;
        }
        Self {
            base_tsc,
            base_ns,
            mult: mult.min(u32::MAX as u64) as u32,
            shift,
            realtime_offset_ns,
        }
    }

    pub fn mono_ns(&self, tsc: u64) -> u64 {
        let delta = tsc.saturating_sub(self.base_tsc) as u128;
        self.base_ns + ((delta * self.mult as u128) >> self.shift) as u64
    }

    pub fn real_ns(&self, tsc: u64) -> u64 {
        self.mono_ns(tsc).wrapping_add(self.realtime_offset_ns)
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix seconds for a validated UTC calendar time, or `None` if out of range.
pub fn unix_seconds(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<u64> {
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || s > 60
    {
        return None;
    }
    let days = days_from_civil(y, mo, d);
    u64::try_from(days * 86_400 + (h * 3600 + mi * 60 + s) as i64).ok()
}

/// Wall-clock offset (ns) from boot, set from the RTC and on thaw.
static REALTIME_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Boot TSC conversion `mult | shift << 32` (0 until first use).
static TSC_MULT_SHIFT: AtomicU64 = AtomicU64::new(0);

/// The single TSC to ns conversion shared by the kernel clock and the vDSO
/// (`ns = tsc * mult >> shift`), so syscall and vDSO reads never disagree.
pub fn tsc_mult_shift() -> (u32, u32) {
    let mut v = TSC_MULT_SHIFT.load(Ordering::Relaxed);
    if v == 0 {
        let p = ClockParams::new(hal::rng::tsc_hz().0.max(1_000_000), 0, 0, 0);
        v = p.mult as u64 | (p.shift as u64) << 32;
        TSC_MULT_SHIFT.store(v, Ordering::Relaxed);
    }
    (v as u32, (v >> 32) as u32)
}

/// Nanoseconds since TSC zero for `tsc`, exactly as the vDSO computes it.
pub fn tsc_to_ns(tsc: u64) -> u64 {
    let (mult, shift) = tsc_mult_shift();
    ((tsc as u128 * mult as u128) >> shift) as u64
}

/// Set `CLOCK_REALTIME` so that `now_mono_ns` corresponds to `unix_ns`.
/// Called at boot from the RTC and after snapshot thaw/fork resync.
pub fn set_realtime(unix_ns: u64, now_mono_ns: u64) {
    REALTIME_OFFSET.store(unix_ns.wrapping_sub(now_mono_ns), Ordering::Release);
}

pub fn realtime_offset_ns() -> u64 {
    REALTIME_OFFSET.load(Ordering::Acquire)
}

// Verus-proved drift-free freeze/thaw resync (any chain length).
pub use crate::clock_resync::{guest_mono, import_mono_lag, thaw_mono_lag};

/// Move an absolute wait deadline between host clock origins. Expired waits
/// are immediately due; a wait without a deadline remains unbounded.
pub(crate) fn rebase_wait_deadline(deadline: Option<u64>, frozen: u64, now: u64) -> Option<u64> {
    deadline.map(|d| now.saturating_add(d.saturating_sub(frozen)))
}

/// Split ns into a Linux `struct timespec` (`tv_sec`, `tv_nsec`).
pub fn timespec(ns: u64) -> [u8; 16] {
    let mut ts = [0u8; 16];
    ts[0..8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_le_bytes());
    ts[8..16].copy_from_slice(&((ns % 1_000_000_000) as i64).to_le_bytes());
    ts
}

/// Split ns into a Linux `struct timeval` (`tv_sec`, `tv_usec`).
pub fn timeval(ns: u64) -> [u8; 16] {
    let mut tv = [0u8; 16];
    tv[0..8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_le_bytes());
    tv[8..16].copy_from_slice(&((ns % 1_000_000_000 / 1000) as i64).to_le_bytes());
    tv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates_match_known_epochs() {
        assert_eq!(unix_seconds(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(unix_seconds(2000, 3, 1, 0, 0, 0), Some(951_868_800));
        assert_eq!(unix_seconds(2026, 12, 3, 8, 22, 0), Some(1_796_286_120));
        assert_eq!(unix_seconds(2038, 1, 19, 3, 14, 8), Some(1 << 31));
        assert_eq!(unix_seconds(1969, 12, 31, 0, 0, 0), None);
        assert_eq!(unix_seconds(2026, 13, 1, 0, 0, 0), None);
    }

    #[test]
    fn clock_ids_match_linux() {
        assert_eq!(base_of(0), Some(Base::Real));
        assert_eq!(base_of(1), Some(Base::Mono));
        assert_eq!(base_of(7), Some(Base::Mono));
        assert_eq!(base_of(2), Some(Base::Cpu));
        assert_eq!(base_of(10), None);
        assert_eq!(base_of(12), None);
        assert_eq!(base_of(u64::MAX), None);
        assert_eq!(resolution_ns(6), Some(4_000_000));
        assert_eq!(resolution_ns(1), Some(1));
        assert_eq!(resolution_ns(10), None);
    }

    #[test]
    fn mult_shift_tracks_exact_division_and_is_monotonic() {
        for hz in [
            1_000_000u64,
            2_100_000_000,
            2_999_999_999,
            3_700_000_000,
            5_000_000_000,
        ] {
            let p = ClockParams::new(hz, 1_000, 7, 0);
            assert!(p.mult > 0);
            let mut last = 0;
            for dt in [0u64, 1, 999, hz / 1000, hz, 10 * hz, 3600 * hz] {
                let ns = p.mono_ns(1_000 + dt);
                let exact = 7 + (dt as u128 * 1_000_000_000 / hz as u128) as u64;
                // Linux-style mult/shift error: < 1 ppm plus 1 ns rounding.
                assert!(
                    ns.abs_diff(exact) <= exact / 1_000_000 + 1,
                    "hz={hz} dt={dt}"
                );
                assert!(ns >= last);
                last = ns;
            }
            // TSC values before the base never go backwards past base_ns.
            assert_eq!(p.mono_ns(0), 7);
        }
    }

    #[test]
    fn realtime_offset_and_struct_layouts() {
        let p = ClockParams::new(1_000_000_000, 0, 0, 1_700_000_000_000_000_000);
        assert_eq!(p.real_ns(5), 1_700_000_000_000_000_005);
        assert_eq!(&timespec(1_500_000_123)[..8], &1i64.to_le_bytes());
        assert_eq!(&timespec(1_500_000_123)[8..], &500_000_123i64.to_le_bytes());
        assert_eq!(&timeval(1_500_000_123)[8..], &500_000i64.to_le_bytes());
        set_realtime(10_000, 4_000);
        assert_eq!(realtime_offset_ns(), 6_000);
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::{guest_mono, thaw_mono_lag};

    #[kani::proof]
    fn prove_thaw_preserves_remaining_wait() {
        let d: Option<u64> = kani::any();
        let frozen: u64 = kani::any();
        let now: u64 = kani::any();
        let result = super::rebase_wait_deadline(d, frozen, now);
        let expected = d.map(|end| {
            let remaining = u128::from(end).saturating_sub(u128::from(frozen));
            (u128::from(now) + remaining).min(u128::from(u64::MAX)) as u64
        });
        assert_eq!(result, expected);
    }

    /// P2.4: for every lag, freeze time and thaw time (any order, any wrap),
    /// a thawed clone's `CLOCK_MONOTONIC` equals its value at freeze, so a
    /// thaw never moves it backward; afterwards it advances exactly with the
    /// host clock (no drift) until 2^64 ns (~584 years) elapse.
    #[kani::proof]
    fn prove_thaw_clock_resumes_exactly_and_never_goes_back() {
        let (lag, frozen, now): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        let at_freeze = guest_mono(frozen, lag);
        let new_lag = thaw_mono_lag(lag, frozen, now);
        assert_eq!(guest_mono(now, new_lag), at_freeze);
        let dt: u64 = kani::any();
        kani::assume(at_freeze.checked_add(dt).is_some());
        assert_eq!(guest_mono(now.wrapping_add(dt), new_lag), at_freeze + dt);
        assert!(guest_mono(now.wrapping_add(dt), new_lag) >= at_freeze);
    }

    /// Repeated freeze/thaw chains compose: thawing a thawed clone still
    /// resumes at its own frozen value.
    #[kani::proof]
    fn prove_thaw_clock_chain_composes() {
        let (lag, f1, n1, f2, n2): (u64, u64, u64, u64, u64) = (
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        let l1 = thaw_mono_lag(lag, f1, n1);
        let l2 = thaw_mono_lag(l1, f2, n2);
        assert_eq!(guest_mono(n2, l2), guest_mono(f2, l1));
    }
}
