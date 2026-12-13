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

// Once both hosts can back the quota, migration cannot reveal excess host
// capacity. Across a charge increase, reported free frames fall by exactly
// the part of the increase below quota, even if either charge exceeds it.
#[cfg(verus_keep_ghost)]
verus! {
fn quota_view_across_hosts(before: u64, after: u64, limit: u64, src: u64, dst: u64)
    -> (views: ((u64, u64), (u64, u64)))
    requires
        limit <= src,
        limit <= dst,
        before <= after,
    ensures
        views.0.0 == views.1.0,
        before == after ==> views.0 == views.1,
        views.1.1 <= views.0.1,
        views.0.1 - views.1.1 == if before >= limit { 0 }
            else if after >= limit { limit - before } else { after - before },
{
    (mem_view(before, limit, src), mem_view(after, limit, dst))
}
}
