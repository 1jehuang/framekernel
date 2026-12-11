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

/// Proof that a pid argument names the caller itself (`0`, its global pid or
/// its namespace-visible pid). The unit field is private, so [`own_target`]
/// is the only constructor: every self-only handler (`getpgid`, `getsid`,
/// `setpgid`, `setsid`, `prlimit64`, `capget`/`capset`) computes its answer
/// in a function that takes this token, so a missing self check does not
/// compile.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct OwnTarget {
    _own: (),
}

/// The only constructor of [`OwnTarget`]: `Some` iff `arg` is `0`, `pid` or
/// `vpid`. Handlers whose Linux contract accepts only the visible pid pass
/// `vpid` twice.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_some() == (arg == 0 || arg == pid || arg == vpid),
))]
pub fn own_target(arg: i64, pid: i64, vpid: i64) -> Option<OwnTarget> {
    if arg == 0 || arg == pid || arg == vpid {
        Some(OwnTarget { _own: () })
    } else {
        None
    }
}

/// Proof that process `pid` is a child of the caller. Private fields:
/// [`child`] is the only constructor, so `wait4`/`waitid` (which reap and
/// report only through a `Child`) never touch another process's child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Child {
    parent: i64,
    pid: i64,
}

#[cfg(verus_keep_ghost)]
verus! {

/// Spec view of a `Child` token's private fields.
pub closed spec fn child_view(c: Child) -> (i64, i64) {
    (c.parent, c.pid)
}

} // verus!

impl Child {
    /// The caller (parent) the token was minted for.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == child_view(*self).0,
    ))]
    pub fn parent(&self) -> i64 {
        self.parent
    }

    /// The admitted child pid.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == child_view(*self).1,
    ))]
    pub fn pid(&self) -> i64 {
        self.pid
    }
}

/// The only constructor of [`Child`]: a token for `pid` iff its `parent` is
/// the caller `me`, carrying exactly `(me, pid)`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (parent == me),
        r.is_some() ==> child_view(r.unwrap()) == (me, pid),
))]
pub fn child(me: i64, parent: i64, pid: i64) -> Option<Child> {
    if parent == me {
        Some(Child { parent: me, pid })
    } else {
        None
    }
}

/// The only `Reached` constructor for process-group delivery: a token for
/// `target.pid` iff it is in the caller's namespace and process group
/// `group` (a peer namespace may reuse the visible PGID after thaw). Every
/// such token also satisfies the reach policy.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (target.ns == caller.ns && target_pgid == group),
        r.is_some() ==> reach_spec(caller.ns, caller.pid, target.ns, target.parent),
        r.is_some() ==> reached_pid(r.unwrap()) == target.pid,
))]
pub fn reach_group_member(
    caller: Owner,
    target: Owner,
    target_pgid: i64,
    group: i64,
) -> Option<Reached> {
    if target.ns == caller.ns && target_pgid == group {
        reach(caller, target)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_admit_only_policy_targets() {
        assert!(own_target(0, 7, 3).is_some());
        assert!(own_target(7, 7, 3).is_some());
        assert!(own_target(3, 7, 3).is_some());
        assert!(own_target(4, 7, 3).is_none());
        let c = child(7, 7, 9).expect("own child");
        assert_eq!((c.parent(), c.pid()), (7, 9));
        assert!(child(7, 8, 9).is_none());
        let me = Owner {
            pid: 7,
            ns: 2,
            parent: 1,
        };
        let peer = Owner {
            pid: 9,
            ns: 3,
            parent: 1,
        };
        let mate = Owner {
            pid: 9,
            ns: 2,
            parent: 1,
        };
        assert!(reach_group_member(me, peer, 5, 5).is_none());
        assert!(reach_group_member(me, mate, 6, 5).is_none());
        assert_eq!(reach_group_member(me, mate, 5, 5).map(|t| t.pid()), Some(9));
    }
}
