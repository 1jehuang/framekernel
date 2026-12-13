//! Retain a suffix without ever computing old + incoming in machine arithmetic.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Prefix lengths to discard from the old buffer and the incoming write.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 <= used, r.1 <= incoming,
        r.1 > 0 ==> r.0 == used,
        used - r.0 + (incoming - r.1) ==
            if used as int + incoming as int <= limit as int {
                used as int + incoming as int
            } else { limit as int },
))]
pub(super) fn discard(used: usize, incoming: usize, limit: usize) -> (usize, usize) {
    if incoming >= limit {
        (used, incoming - limit)
    } else {
        let room = limit - incoming;
        (if used > room { used - room } else { 0 }, 0)
    }
}
