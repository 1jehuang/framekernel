//! Runtime of the per-tenant IPI rate quota (K-e). The arithmetic is the
//! Verus-proved [`crate::ipi_charge`]; this file only keeps its state in
//! atomics so the charge is safe from any context (syscall, fault, timer
//! tick reentering the scheduler) without a lock:
//!
//! * a take is a CAS of `TOKENS` from `t` to the proved `take(t, 1)`;
//! * a refill claims periods with a CAS of `LAST` from `l` to the proved
//!   `mint(l, now)`, so each elapsed period is minted by exactly one CPU,
//!   then adds them with a CAS of `TOKENS` to the proved `credit`.
//!
//! The IPI is never dropped: [`charge`] waits (answering TLB shootdown
//! requests meanwhile) until a token exists. Default: unlimited.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::ipi_charge::{credit, mint, take};

static TOKENS: AtomicU64 = AtomicU64::new(u64::MAX);
static BURST: AtomicU64 = AtomicU64::new(u64::MAX);
static PERIOD: AtomicU64 = AtomicU64::new(1);
static LAST: AtomicU64 = AtomicU64::new(0);
static CHARGED: AtomicU64 = AtomicU64::new(0);
static THROTTLED: AtomicU64 = AtomicU64::new(0);

/// Set the tenant's IPI quota: at most `burst` IPIs at once plus one per
/// `period_cycles` TSC cycles. `burst == u64::MAX` means unlimited.
pub fn set_ipi_rate(burst: u64, period_cycles: u64) {
    PERIOD.store(period_cycles.max(1), Ordering::SeqCst);
    BURST.store(burst, Ordering::SeqCst);
    LAST.store(crate::rng::rdtsc(), Ordering::SeqCst);
    TOKENS.store(burst, Ordering::SeqCst);
}

/// (IPIs charged, sends that had to wait for a token).
pub fn ipi_stats() -> (u64, u64) {
    (CHARGED.load(Ordering::Relaxed), THROTTLED.load(Ordering::Relaxed))
}

fn refill_at(now: u64) {
    let period = PERIOD.load(Ordering::Acquire);
    let burst = BURST.load(Ordering::Acquire);
    let l = LAST.load(Ordering::Acquire);
    let mut nl = l;
    let k = mint(&mut nl, now, period);
    if k == 0 || LAST.compare_exchange(l, nl, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let _ = TOKENS.fetch_update(Ordering::AcqRel, Ordering::Acquire, |t| {
        let mut t = t.min(burst);
        credit(&mut t, k, burst);
        Some(t)
    });
}

fn try_take() -> bool {
    TOKENS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |t| {
            let mut t = t;
            take(&mut t, 1).then_some(t)
        })
        .is_ok()
}

/// Charge one tenant-caused IPI before it is sent, waiting for a token.
pub(crate) fn charge() {
    charge_with(crate::rng::rdtsc, crate::tlb::service_pending);
}

fn charge_with(now: impl Fn() -> u64, mut wait: impl FnMut()) {
    CHARGED.fetch_add(1, Ordering::Relaxed);
    if try_take() {
        return;
    }
    THROTTLED.fetch_add(1, Ordering::Relaxed);
    loop {
        refill_at(now());
        if try_take() {
            return;
        }
        wait();
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn quota_delays_sender_until_a_period_elapses() {
        // Single test owns the globals (the other tests do not touch them).
        PERIOD.store(100, Ordering::SeqCst);
        BURST.store(2, Ordering::SeqCst);
        LAST.store(0, Ordering::SeqCst);
        TOKENS.store(2, Ordering::SeqCst);
        let clock = Cell::new(0u64);
        let waits = Cell::new(0u64);
        let tick = || {
            waits.set(waits.get() + 1);
            clock.set(clock.get() + 10);
        };
        // Burst: two sends free.
        charge_with(|| clock.get(), tick);
        charge_with(|| clock.get(), tick);
        assert_eq!(waits.get(), 0);
        // Third send waits a full period.
        charge_with(|| clock.get(), tick);
        assert!(clock.get() >= 100);
        assert_eq!(TOKENS.load(Ordering::SeqCst), 0);
        // Rate bound: n sends after the burst need n periods.
        for _ in 0..5 {
            charge_with(|| clock.get(), tick);
        }
        assert!(clock.get() >= 600, "6 sends past the burst took {}", clock.get());
        set_ipi_rate(u64::MAX, 1);
    }
}
