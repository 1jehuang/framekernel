//! Bind drain completion to a single scheduler lifetime, not a reusable PID.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(super) struct Ticket {
    pid: i64,
    epoch: u64,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub(super) closed spec fn identity(t: Ticket) -> (i64, u64) { (t.pid, t.epoch) }
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(t) => root == Some(pid) && !draining && epoch != 0 && identity(t) == (pid, epoch),
        None => root != Some(pid) || draining || epoch == 0,
    },
))]
pub(super) fn issue(root: Option<i64>, epoch: u64, draining: bool, pid: i64) -> Option<Ticket> {
    if draining || epoch == 0 {
        return None;
    }
    match root {
        Some(owner) if owner == pid => Some(Ticket { pid, epoch }),
        _ => None,
    }
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (draining && epoch != 0 && identity(ticket) == (root.unwrap(), epoch) && root is Some),
))]
pub(super) fn accepts(root: Option<i64>, epoch: u64, draining: bool, ticket: Ticket) -> bool {
    match root {
        Some(owner) => draining && epoch != 0 && epoch == ticket.epoch && owner == ticket.pid,
        None => false,
    }
}
