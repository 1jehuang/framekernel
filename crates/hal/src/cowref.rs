//! Lock-free per-frame CoW sharer count (P2.4 fork CoW, docs/FORK-COW-DESIGN.md).
//!
//! Each frame has an `AtomicU32` holding the number of *extra* mappings
//! (0 = exclusively mapped, n = mapped by n + 1 leaves). Fork aliases a
//! private leaf with `share` (refusing at saturation, so the caller copies
//! eagerly instead); unmap / CoW break / destroy calls `put`, and exactly one
//! caller, the one that drops the last mapping, sees `Put::Last` and frees.
//! The fault path takes no lock: one atomic RMW. Frames outside the table
//! (before `install`) cannot be shared (`share` refuses), so behaviour before
//! install is exactly today's eager copy.

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Extra-sharer ceiling; `share` refuses beyond it.
pub const MAX_EXTRA: u32 = crate::cowref_step::MAX_EXTRA;

/// Result of dropping one mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Put {
    /// Other mappings remain: do not free.
    Shared,
    /// That was the last mapping: the caller frees the frame.
    Last,
}

#[inline]
fn share_in(c: &AtomicU32) -> bool {
    let mut cur = c.load(Ordering::Acquire);
    loop {
        // Step value: Verus `cowref_step::share_step` (never wraps).
        let Some(next) = crate::cowref_step::share_step(cur) else {
            return false;
        };
        match c.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => cur = now,
        }
    }
}

#[inline]
fn put_in(c: &AtomicU32) -> Put {
    let mut cur = c.load(Ordering::Acquire);
    loop {
        // Step value: Verus `cowref_step::put_step` (Last exactly at 0).
        let Some(next) = crate::cowref_step::put_step(cur) else {
            return Put::Last;
        };
        match c.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Put::Shared,
            Err(now) => cur = now,
        }
    }
}

static TABLE: AtomicPtr<AtomicU32> = AtomicPtr::new(core::ptr::null_mut());
static LEN: AtomicUsize = AtomicUsize::new(0);
static BASE: AtomicU64 = AtomicU64::new(0);

/// Install the zeroed count table covering frames from `base` (once, at
/// boot, before any user mapping). False if one is already installed.
pub fn install(table: &'static [AtomicU32], base: u64) -> bool {
    if LEN.load(Ordering::Acquire) != 0 {
        return false;
    }
    BASE.store(base, Ordering::Relaxed);
    if TABLE
        .compare_exchange(
            core::ptr::null_mut(),
            table.as_ptr() as *mut AtomicU32,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return false;
    }
    LEN.store(table.len(), Ordering::Release);
    true
}

fn slot(addr: u64) -> Option<&'static AtomicU32> {
    let n = LEN.load(Ordering::Acquire);
    if n == 0 {
        return None;
    }
    let p = TABLE.load(Ordering::Acquire);
    // SAFETY: `p`/`n` were published by `install` from a `&'static [AtomicU32]`
    // (LEN stored with Release after TABLE, read here with Acquire), so the
    // slice is valid, only accessed atomically, and lives forever.
    let t = unsafe { core::slice::from_raw_parts(p, n) };
    // In bounds by construction: Verus `cowref_step::slot_index`.
    let idx = crate::cowref_step::slot_index(addr, BASE.load(Ordering::Relaxed), n)?;
    t.get(idx)
}

/// Add a mapping of `addr` (fork alias). False: not shareable, copy instead.
#[inline]
pub fn share(addr: u64) -> bool {
    slot(addr).is_some_and(share_in)
}

/// Drop a mapping of `addr`. Untracked frames are always exclusive.
#[inline]
pub fn put(addr: u64) -> Put {
    slot(addr).map_or(Put::Last, put_in)
}

/// More than one mapping exists (a write must copy, not reuse).
#[inline]
pub fn is_shared(addr: u64) -> bool {
    slot(addr).is_some_and(|c| c.load(Ordering::Acquire) != 0)
}

/// @proves_module:cowref (count protocol; the one `unsafe` is the
/// install-once publication of a `&'static` slice, argued in its SAFETY note).
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Conservation: over any sequence of share / put steps (each one atomic
    /// RMW, so CPU interleavings are sequences), the count always equals
    /// mappings - 1, `Last` is returned exactly when the final mapping goes,
    /// and so the frame is freed exactly once and never while mapped.
    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_cow_refcount_conserved() {
        let c = AtomicU32::new(0);
        let mut mappings: u32 = 1;
        let mut freed = false;
        for _ in 0..6 {
            if freed {
                break;
            }
            if kani::any() {
                assert!(share_in(&c));
                mappings += 1;
            } else {
                let r = put_in(&c);
                mappings -= 1;
                assert_eq!(r == Put::Last, mappings == 0);
                freed = r == Put::Last;
            }
            if !freed {
                assert_eq!(c.load(Ordering::Relaxed), mappings - 1);
            }
        }
    }

    /// Saturation never wraps: at the ceiling `share` refuses and leaves the
    /// count unchanged; `put` from any value never underflows.
    #[kani::proof]
    #[kani::unwind(3)]
    fn prove_cow_refcount_no_wrap() {
        let v: u32 = kani::any();
        let c = AtomicU32::new(v);
        if kani::any() {
            let ok = share_in(&c);
            assert_eq!(ok, v < MAX_EXTRA);
            assert_eq!(c.load(Ordering::Relaxed), if ok { v + 1 } else { v });
        } else {
            let r = put_in(&c);
            assert_eq!(r == Put::Last, v == 0);
            assert_eq!(c.load(Ordering::Relaxed), v.saturating_sub(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_put_cycle() {
        let c = AtomicU32::new(0);
        assert!(share_in(&c));
        assert!(share_in(&c));
        assert_eq!(put_in(&c), Put::Shared);
        assert_eq!(put_in(&c), Put::Shared);
        assert_eq!(put_in(&c), Put::Last);
        let s = AtomicU32::new(MAX_EXTRA);
        assert!(!share_in(&s));
    }

    #[test]
    fn untracked_frames_are_exclusive() {
        assert!(!share(0x1234_5000));
        assert_eq!(put(0x1234_5000), Put::Last);
        assert!(!is_shared(0x1234_5000));
    }
}
