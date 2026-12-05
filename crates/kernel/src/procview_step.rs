//! Arithmetic of the tenant procfs view (`procview`), Verus-verified in
//! place (crate root `crates/kernel/verus/procview_step.rs`): exact specs
//! for all inputs, every input tenant-owned or fixed per host.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Linux `USER_HZ`: `/proc/stat` ticks per second.
pub const USER_HZ: u64 = 100;

/// A tenant's memory as it sees it, in frames: `(total, free)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 == if host < limit { host } else { limit },
        r.1 == if cur < r.0 { (r.0 - cur) as u64 } else { 0u64 },
        r.1 <= r.0,
        r.0 <= limit,
        r.0 <= host,
))]
pub fn mem_view(cur: u64, limit: u64, host: u64) -> (u64, u64) {
    let total = if host < limit { host } else { limit };
    let free = if cur < total { total - cur } else { 0 };
    (total, free)
}

/// `/proc/stat` ticks (USER_HZ) of `us` microseconds of the tenant's time.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == us / 10_000, r as int * 10_000 <= us,
))]
pub fn stat_ticks(us: u64) -> u64 {
    us / 10_000 // 1_000_000 / USER_HZ
}
