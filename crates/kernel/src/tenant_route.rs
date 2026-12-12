//! IPv4 route policy for tenant sockets, on network-order address values.
//! This decision does not authenticate a remote service or constrain proxies.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum Route {
    Local,
    External,
    Denied,
    Unreachable,
}

/// Classify before any socket allocation, local rewrite, or NIC selection.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r == Route::Local) == (dst == 0 || dst == 0x7f000001),
    (r == Route::Denied) == (dst == 0xa9fea9fe ||
        (dst != 0 && !(0x7f000000 <= dst <= 0x7fffffff) && host == Some(dst))),
    (r == Route::External) == (host.is_some() && host != Some(dst) && broadcast != Some(dst) &&
        dst != 0 && dst != 0xa9fea9fe && dst != u32::MAX &&
        !(0x7f000000 <= dst <= 0x7fffffff) && !(0xe0000000 <= dst <= 0xefffffff)),
))]
pub(crate) fn classify(dst: u32, host: Option<u32>, broadcast: Option<u32>) -> Route {
    if dst == 0xa9fea9fe {
        return Route::Denied;
    }
    if dst == 0 || dst == 0x7f000001 {
        return Route::Local;
    }
    if dst >= 0x7f000000 && dst <= 0x7fffffff {
        return Route::Unreachable;
    }
    match host {
        Some(addr) if addr == dst => Route::Denied,
        Some(_) if broadcast == Some(dst) => Route::Unreachable,
        Some(_) if dst != u32::MAX && (dst < 0xe0000000 || dst > 0xefffffff) => Route::External,
        _ => Route::Unreachable,
    }
}

/// Final egress admission for one destination, given its [`Route`] and whether
/// the namespace holds the exact (protocol, address, port) grant. `Ok(true)`
/// selects the external NIC; `Ok(false)` rewrites to loopback. The only way to
/// reach the external NIC is an `External` route with a held grant, and the
/// grant cannot widen any other route. Errors are negated Linux errno.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r == Ok::<bool, i64>(true)) == (route == Route::External && granted),
    (r == Ok::<bool, i64>(false)) == (route == Route::Local),
    (r == Err::<bool, i64>(-101i64)) == (route == Route::Unreachable),
    (r == Err::<bool, i64>(-13i64)) == (route == Route::Denied ||
        (route == Route::External && !granted)),
))]
pub(crate) fn admit(route: Route, granted: bool) -> Result<bool, i64> {
    match route {
        Route::Local => Ok(false),
        Route::External if granted => Ok(true),
        Route::External => Err(-13),
        Route::Denied => Err(-13),
        Route::Unreachable => Err(-101),
    }
}

// Compose both production decisions for arbitrary raw addresses. Compare the
// two grant states: toggling permission must change exactly eligible unicast
// destinations, and only from EACCES to NIC selection. This does not verify
// the caller's address conversion or lookup of the grant itself.
#[cfg(verus_keep_ghost)]
verus! {
fn check_grant_effect(dst: u32, host: Option<u32>, broadcast: Option<u32>) {
    let route = classify(dst, host, broadcast);
    let without = admit(route, false);
    let with_grant = admit(route, true);
    let eligible = host.is_some() && host != Some(dst) && broadcast != Some(dst)
        && dst != 0 && dst != 0xa9fea9fe && dst != u32::MAX
        && (dst < 0x7f000000 || dst >= 0x80000000)
        && (dst < 0xe0000000 || dst >= 0xf0000000);
    assert((without != with_grant) == eligible);
    assert(eligible ==> without == Err::<bool, i64>(-13i64)
        && with_grant == Ok::<bool, i64>(true));
    assert(!eligible ==> with_grant != Ok::<bool, i64>(true));
}
}
