//! Cold-boot timeline: TSC stamps from the firmware handoff (`efi_main`) to
//! named boot phases, the first user instruction and the final verdict.
//!
//! The TSC also counts firmware time before the handoff (it resets at power
//! on), so the handoff stamp itself is reported as "firmware" time.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const MAX_MARKS: usize = 24;

static HANDOFF: AtomicU64 = AtomicU64::new(0);
static FIRST_USER: AtomicU64 = AtomicU64::new(0);
static MARK_TSC: [AtomicU64; MAX_MARKS] = [const { AtomicU64::new(0) }; MAX_MARKS];
static MARK_PHASE: [AtomicUsize; MAX_MARKS] = [const { AtomicUsize::new(0) }; MAX_MARKS];
static NMARKS: AtomicUsize = AtomicUsize::new(0);
static HZ: AtomicU64 = AtomicU64::new(0);

/// Record the firmware handoff. First call wins.
pub fn handoff() {
    let _ = HANDOFF.compare_exchange(0, crate::rng::rdtsc(), Ordering::AcqRel, Ordering::Acquire);
}

/// Boot phases, recorded when they end.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Phase {
    HalInit = 0,
    ExitBootServices,
    Paging,
    Acpi,
    Smp,
    TimerSelftest,
    PciScan,
}

const NAMES: [&str; 7] = [
    "hal init",
    "ExitBootServices",
    "paging+direct map",
    "acpi",
    "smp (INIT-SIPI)",
    "lapic timer selftest",
    "pci scan",
];

/// Record the end of a boot phase.
pub fn mark(phase: Phase) {
    let i = NMARKS.fetch_add(1, Ordering::AcqRel);
    if i >= MAX_MARKS {
        return;
    }
    MARK_PHASE[i].store(phase as usize, Ordering::Relaxed);
    MARK_TSC[i].store(crate::rng::rdtsc(), Ordering::Release);
}

/// Called on every user entry; records only the first.
#[inline]
pub fn first_user() {
    if FIRST_USER.load(Ordering::Relaxed) == 0 {
        let _ = FIRST_USER.compare_exchange(
            0,
            crate::rng::rdtsc(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}

/// Cached TSC frequency (calibrated once).
pub fn hz() -> u64 {
    let h = HZ.load(Ordering::Relaxed);
    if h != 0 {
        return h;
    }
    let h = crate::rng::tsc_hz().0.max(1);
    HZ.store(h, Ordering::Relaxed);
    h
}

/// Busy-wait at least `micros` microseconds on the (invariant) TSC.
pub fn delay_us(micros: u64) {
    let t0 = crate::rng::rdtsc();
    let cycles = (micros as u128 * hz() as u128 / 1_000_000) as u64;
    while crate::rng::rdtsc().wrapping_sub(t0) < cycles {
        core::hint::spin_loop();
    }
}

fn us(cycles: u64) -> u64 {
    (cycles as u128 * 1_000_000 / hz() as u128) as u64
}

/// Print the timeline (`[boot] ...` lines). Idempotent.
pub fn report() {
    let h0 = HANDOFF.load(Ordering::Acquire);
    if h0 == 0 {
        return;
    }
    let now = crate::rng::rdtsc();
    crate::kprintln!("[boot] firmware (reset->efi_main) {} us", us(h0));
    let mut prev = h0;
    let n = NMARKS.load(Ordering::Acquire).min(MAX_MARKS);
    for i in 0..n {
        let t = MARK_TSC[i].load(Ordering::Acquire);
        if t == 0 {
            continue;
        }
        let name = NAMES[MARK_PHASE[i].load(Ordering::Relaxed)];
        crate::kprintln!(
            "[boot] {name:<24} +{:>8} us (at {} us)",
            us(t.wrapping_sub(prev)),
            us(t.wrapping_sub(h0))
        );
        prev = t;
    }
    let fu = FIRST_USER.load(Ordering::Acquire);
    if fu != 0 {
        crate::kprintln!("[boot] handoff->first user instruction {} us", us(fu - h0));
    }
    crate::kprintln!("[boot] handoff->verdict {} us", us(now.wrapping_sub(h0)));
}
