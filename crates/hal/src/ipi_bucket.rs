//! Lock-free token bucket of the IPI rate quota (K-e). Shared verbatim with
//! `crates/modelcheck` (Loom, `tests/loom_ipi_bucket.rs`), so its atomics
//! come from `super::sync`. The arithmetic is the Verus-proved
//! [`crate::ipi_charge`]; this file only keeps the state in atomics:
//!
//! * a take is a CAS of `tokens` from `t` to the proved `take(t, 1)`;
//! * a refill claims periods with a CAS of `last` from `l` to the proved
//!   `mint(l, now)` (each elapsed period is claimed by exactly one caller),
//!   then adds them with a CAS of `tokens` to the proved `credit`.
//!
//! Loom checks that concurrent refills and takes never grant more tokens
//! than the periods elapsed since the start plus the starting tokens.

use super::sync::{AtomicU64, Ordering, shim_const_fn};
use crate::ipi_charge::{credit, mint, take};

pub struct Bucket {
    tokens: AtomicU64,
    burst: AtomicU64,
    period: AtomicU64,
    last: AtomicU64,
}

impl Bucket {
    shim_const_fn! {
    /// No limit: `burst` and `tokens` at `u64::MAX`.
    pub fn unlimited() -> Self {
        Self {
            tokens: AtomicU64::new(u64::MAX),
            burst: AtomicU64::new(u64::MAX),
            period: AtomicU64::new(1),
            last: AtomicU64::new(0),
        }
    }
    }

    /// Reset to `tokens` (clamped to `burst`), refilling one per `period`
    /// cycles from `now`.
    pub fn set(&self, tokens: u64, burst: u64, period: u64, now: u64) {
        self.period.store(period.max(1), Ordering::SeqCst);
        self.burst.store(burst, Ordering::SeqCst);
        self.last.store(now, Ordering::SeqCst);
        self.tokens.store(tokens.min(burst), Ordering::SeqCst);
    }

    /// Tokens left.
    pub fn tokens(&self) -> u64 {
        self.tokens.load(Ordering::Acquire)
    }

    /// Mint the whole periods elapsed by `now` (claimed by CAS on `last`).
    pub fn refill_at(&self, now: u64) {
        let period = self.period.load(Ordering::Acquire);
        let burst = self.burst.load(Ordering::Acquire);
        // Retry on a lost race: the winner may have claimed fewer periods
        // (an older `now`), and giving up would drop ours (found by Loom).
        let mut l = self.last.load(Ordering::Acquire);
        let k = loop {
            let mut nl = l;
            let k = mint(&mut nl, now, period);
            if k == 0 {
                return;
            }
            match self
                .last
                .compare_exchange(l, nl, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => break k,
                Err(v) => l = v,
            }
        };
        let mut cur = self.tokens.load(Ordering::Acquire);
        loop {
            let mut t = cur.min(burst);
            credit(&mut t, k, burst);
            match self
                .tokens
                .compare_exchange_weak(cur, t, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(v) => cur = v,
            }
        }
    }

    /// Take one token: `true` iff one was present.
    pub fn try_take(&self) -> bool {
        let mut cur = self.tokens.load(Ordering::Acquire);
        loop {
            let mut t = cur;
            if !take(&mut t, 1) {
                return false;
            }
            match self
                .tokens
                .compare_exchange_weak(cur, t, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }
}
