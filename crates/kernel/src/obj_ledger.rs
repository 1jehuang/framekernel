//! Lock-free core of `quota::ObjLedger`: the only code that writes its
//! `used` counter. Atomics are named through `super::ledger_sync`, so the
//! modelcheck crate path-includes this exact file under Loom
//! (`crates/modelcheck/src/kernel_objledger.rs`): every interleaving of
//! concurrent limited charges, forced charges and releases keeps
//! `used == accepted - released`, and limited charges never push `used`
//! past `max` (each CAS commits `quota_step::charge_step(cur)`, Verus-proved,
//! against the exact value it replaces).

use super::ledger_sync::{AtomicU64, Ordering};

/// Limited charge: commit `charge_step(cur, n, max)` by CAS, or fail with
/// nothing charged.
#[inline]
pub fn try_add_at(used: &AtomicU64, max: u64, n: u64) -> bool {
    let mut cur = used.load(Ordering::Acquire);
    loop {
        let next = match crate::quota_step::charge_step(cur, n, max) {
            Some(v) => v,
            None => return false,
        };
        match used.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}

/// Forced charge (objects already charged when first made).
#[inline]
pub fn add_forced_at(used: &AtomicU64, n: u64) {
    used.fetch_add(n, Ordering::AcqRel);
}

/// Release `n` previously charged.
#[inline]
pub fn sub_at(used: &AtomicU64, n: u64) {
    used.fetch_sub(n, Ordering::AcqRel);
}
