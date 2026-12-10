//! Cross-tenant pid reachability (P1.3), re-exported by `ownership`. Verus
//! (`crates/kernel/verus/reach.rs`) proves for all inputs: a tenant
//! (`ns != 0`) reaches a live process or zombie only in its own namespace
//! or among its own children, never namespace 0 or a sibling tenant, and an
//! orphaned zombie only if it is the parent. `scripts/verify-pid-reach.py`
//! checks every pid-taking syscall reaches other processes only through
//! these predicates.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// The reach policy: namespace 0 is every namespace's ancestor; otherwise
/// the same namespace or a direct child.
pub open spec fn reach_spec(cns: u64, cpid: i64, tns: u64, tparent: i64) -> bool {
    cns == 0 || tns == cns || tparent == cpid
}

/// Tenant isolation: a tenant never reaches another tenant's process or a
/// namespace-0 process unless it is that process's parent.
pub proof fn lemma_tenant_isolated(cns: u64, cpid: i64, tns: u64, tparent: i64)
    requires cns != 0, tns != cns, tparent != cpid,
    ensures !reach_spec(cns, cpid, tns, tparent),
{
}

} // verus!

/// The pid-visible identity of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Owner {
    pub pid: i64,
    pub ns: u64,
    pub parent: i64,
}

/// May `caller` reach `target` with `kill`-like operations?
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == reach_spec(caller.ns, caller.pid, target.ns, target.parent),
))]
pub fn may_reach(caller: Owner, target: Owner) -> bool {
    caller.ns == 0 || target.ns == caller.ns || target.parent == caller.pid
}

/// Proof that a caller passed [`may_reach`] for the process `pid`. The field
/// is private to this module, so [`reach`] is the only constructor: any code
/// holding a `Reached` (e.g. `linux_abi::tasks::signal_reached`, the only
/// cross-process signal side effect) acts on a pid the policy admitted.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Reached {
    pid: i64,
}

#[cfg(verus_keep_ghost)]
verus! {

/// The pid a `Reached` token admits (spec view of the private field).
pub closed spec fn reached_pid(r: Reached) -> i64 {
    r.pid
}

} // verus!

impl Reached {
    /// The admitted pid; the only way to read it.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == reached_pid(*self),
    ))]
    pub fn pid(&self) -> i64 {
        self.pid
    }
}

/// The only constructor of [`Reached`]: a token for `target.pid` iff the
/// policy admits it. A tenant never obtains a token for another tenant's
/// non-child process (`lemma_tenant_isolated`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == reach_spec(caller.ns, caller.pid, target.ns, target.parent),
        r.is_some() ==> reached_pid(r.unwrap()) == target.pid,
        caller.ns != 0 && target.ns != caller.ns && target.parent != caller.pid ==> r.is_none(),
))]
pub fn reach(caller: Owner, target: Owner) -> Option<Reached> {
    if may_reach(caller, target) {
        Some(Reached { pid: target.pid })
    } else {
        None
    }
}

/// May `caller` reach zombie `pid` whose parent is `parent`? A zombie's
/// namespace is taken from its live parent (`parent_ns`); an orphan's is
/// unknown, so only namespace 0 or the parent itself reaches it (fail
/// closed). Production: `kill`'s zombie path in `linux_abi::tasks`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == match parent_ns {
            Some(ns) => reach_spec(caller.ns, caller.pid, ns, parent),
            None => caller.ns == 0 || parent == caller.pid,
        },
        // Fail closed: an orphan is never reached by a tenant that did not parent it.
        caller.ns != 0 && parent != caller.pid && parent_ns.is_none() ==> !r,
))]
pub fn may_reach_zombie(caller: Owner, pid: i64, parent: i64, parent_ns: Option<u64>) -> bool {
    match parent_ns {
        Some(ns) => may_reach(caller, Owner { pid, ns, parent }),
        None => caller.ns == 0 || caller.pid == parent,
    }
}
