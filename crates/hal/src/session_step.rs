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
