//! Transition passed to PIPE_SERIAL.fetch_update. Exhaustion is permanent.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(next) => next == n + 1,
        None => n == u64::MAX,
    },
))]
#[inline]
pub(super) fn advance(n: u64) -> Option<u64> {
    n.checked_add(1)
}
