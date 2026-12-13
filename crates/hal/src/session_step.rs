//! Non-wrapping successor for a nonzero 48-bit session ID.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures match result {
        Some(id) => 1 <= current < 0xffff_ffff_ffff && id == current + 1,
        None => current == 0 || current >= 0xffff_ffff_ffff,
    },
))]
pub(crate) fn next(current: u64) -> Option<u64> {
    if current == 0 || current >= 0xffff_ffff_ffff {
        None
    } else {
        Some(current + 1)
    }
}

#[test]
fn session_step_boundaries() {
    let max = 0xffff_ffff_ffff;
    assert_eq!(next(0), None);
    assert_eq!(next(1), Some(2));
    assert_eq!(next(max - 1), Some(max));
    assert_eq!(next(max), None);
    assert_eq!(next(max + 1), None);
    assert_eq!(next(u64::MAX), None);
}

/// A task override is a nonzero core-owner ID. None denotes the boot/session
/// fallback, never a claim for the idle sentinel itself.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(id) => id == raw && 1 <= id <= 0xffff_ffff_ffff,
        None => raw == 0 || raw > 0xffff_ffff_ffff,
    },
))]
pub(crate) fn dispatched(raw: u64) -> Option<u64> {
    if raw == 0 || raw > 0xffff_ffff_ffff {
        None
    } else {
        Some(raw)
    }
}

#[test]
fn dispatch_never_aliases_a_high_id() {
    let max = 0xffff_ffff_ffff;
    for raw in [0, max + 1, max + 2, u64::MAX] {
        assert_eq!(dispatched(raw), None);
    }
    for raw in [1, 2, max - 1, max] {
        assert_eq!(dispatched(raw), Some(raw));
    }
}
