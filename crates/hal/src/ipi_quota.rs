//! Runtime of the IPI rate quota (K-e): the Loom-checked lock-free
//! [`crate::ipi_bucket::Bucket`] over the Verus-proved
//! [`crate::ipi_charge`], refilled purely from the TSC.
//!
//! Sending never waits: [`charge`] runs at the send site (possibly with
//! IRQs off, holding the TLB initiator lock or the scheduler lock) and only
//! takes a token or, if none is left, books one unit of debt on the calling
//! CPU. The IPI goes out immediately, so no other CPU (another tenant's
//! shootdown, a kernel flush) is ever delayed by the quota. The debt is
//! paid by [`pay_debt`] on that same CPU at a point where it holds no lock:
//! the end of every syscall and the Ring 3 timer tick. Only the charging
//! CPU waits there, answering TLB shootdown requests while it does.
//!
//! Bound: IPIs sent = tokens granted (Verus: at most burst + elapsed
//! periods) + debt still outstanding, and a CPU's outstanding debt is only
//! what it charged since it last left the kernel.
//!
//! Scope: one bucket per kernel instance, the same scope as the memcg
//! `memory.max` charge (`mm::FrameAllocator::charge_limit`). Default:
//! unlimited until the control plane calls [`set_ipi_rate`].

use core::sync::atomic::{AtomicU64, Ordering};

use crate::ipi_bucket::Bucket;
use crate::tlb::MAX_CPUS;

static BUCKET: Bucket = Bucket::unlimited();
static DEBT: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static CHARGED: AtomicU64 = AtomicU64::new(0);
static THROTTLED: AtomicU64 = AtomicU64::new(0);

/// Set the IPI quota: at most `burst` IPIs at once plus one per
/// `period_cycles` TSC cycles. `burst == u64::MAX` means unlimited.
pub fn set_ipi_rate(burst: u64, period_cycles: u64) {
    BUCKET.set(burst, burst, period_cycles, crate::rng::rdtsc());
}

/// (IPIs charged, IPIs sent on debt).
pub fn ipi_stats() -> (u64, u64) {
    (
        CHARGED.load(Ordering::Relaxed),
        THROTTLED.load(Ordering::Relaxed),
    )
}

/// Charge one tenant-caused IPI at its send site. Never waits.
pub(crate) fn charge() {
    charge_on(crate::tlb::cpu_slot());
}

fn charge_on(cpu: usize) {
    CHARGED.fetch_add(1, Ordering::Relaxed);
    if !BUCKET.try_take() {
        THROTTLED.fetch_add(1, Ordering::Relaxed);
        DEBT[cpu.min(MAX_CPUS - 1)].fetch_add(1, Ordering::AcqRel);
    }
}

/// Pay this CPU's IPI debt, waiting for tokens. Call only where the CPU
/// holds no lock (syscall exit, Ring 3 tick): it delays this CPU alone.
pub fn pay_debt() {
    pay_on(
        crate::tlb::cpu_slot(),
        crate::rng::rdtsc,
        crate::tlb::service_pending,
    );
}

fn pay_on(cpu: usize, now: impl Fn() -> u64, mut wait: impl FnMut()) {
    let d = &DEBT[cpu.min(MAX_CPUS - 1)];
    while d.load(Ordering::Acquire) != 0 {
        BUCKET.refill_at(now());
        if BUCKET.try_take() {
            d.fetch_sub(1, Ordering::AcqRel);
        } else {
            wait();
            core::hint::spin_loop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    /// The only test touching the globals.
    #[test]
    fn quota_never_delays_sends_and_only_the_charging_cpu_pays() {
        // Empty bucket, burst 1, one token per 100 cycles.
        BUCKET.set(0, 1, 100, 0);
        // Tenant CPU 1 sends 3 IPIs on an empty bucket: none waits.
        for _ in 0..3 {
            charge_on(1);
        }
        assert_eq!(DEBT[1].load(Ordering::SeqCst), 3);
        // Any other CPU (another tenant's or the kernel's shootdown) is
        // never delayed: it has no debt and its sends do not wait either.
        let waited = Cell::new(false);
        pay_on(2, || 0, || waited.set(true));
        assert!(!waited.get(), "CPU 2 delayed by CPU 1's quota");
        // CPU 1 pays at its next lock-free point: 3 periods of clock.
        let clock = Cell::new(0u64);
        pay_on(1, || clock.get(), || clock.set(clock.get() + 10));
        assert_eq!(DEBT[1].load(Ordering::SeqCst), 0);
        assert!(clock.get() >= 300, "paid 3 IPIs in {} cycles", clock.get());
        BUCKET.set(u64::MAX, u64::MAX, 1, 0);
    }
}

/// Cost contracts (hal-cost-manifest): `charge` never waits and touches
/// O(1) atomics; `pay_debt` with no debt is one load, and with debt `d` on
/// a full bucket reads the clock exactly `d` times and never waits.
#[cfg(kani)]
mod cost_proofs {
    use super::*;
    use core::cell::Cell;

    #[kani::proof]
    #[kani::unwind(3)]
    fn ipi_charge_never_waits() {
        let tokens: u64 = kani::any();
        kani::assume(tokens <= 1);
        BUCKET.set(tokens, 1, 100, 0);
        let cpu: usize = kani::any();
        kani::assume(cpu < MAX_CPUS);
        charge_on(cpu);
        let d = DEBT[cpu].load(Ordering::SeqCst);
        // Took a token, or booked exactly one IPI of debt: no wait, no loop.
        assert!(d == if tokens == 1 { 0 } else { 1 });
        assert_eq!(CHARGED.load(Ordering::SeqCst), 1);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn ipi_pay_debt_cost_bounded() {
        let debt: u64 = kani::any();
        kani::assume(debt <= 3);
        let cpu: usize = kani::any();
        kani::assume(cpu < MAX_CPUS);
        BUCKET.set(3, 3, 100, 0);
        DEBT[cpu].store(debt, Ordering::SeqCst);
        let reads = Cell::new(0u64);
        let waits = Cell::new(0u64);
        pay_on(
            cpu,
            || {
                reads.set(reads.get() + 1);
                0
            },
            || waits.set(waits.get() + 1),
        );
        assert_eq!(DEBT[cpu].load(Ordering::SeqCst), 0);
        // Exactly one clock read per IPI owed (0 on the no-debt fast path).
        assert_eq!(reads.get(), debt);
        assert_eq!(waits.get(), 0);
    }
}
