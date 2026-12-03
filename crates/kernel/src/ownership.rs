//! P1.3 object ownership: which processes a caller may reach by pid.
//!
//! A thawed snapshot runs in its own namespace (`task.ns`, a tenant
//! workspace). As with Linux PID namespaces, namespace 0 (the session that
//! thaws) is the ancestor of every namespace, while a process in namespace
//! `n != 0` reaches only processes in `n` plus its own direct children (the
//! clones it thawed, which it must be able to signal and reap). Anything
//! else is `ESRCH`, so a tenant can neither signal nor probe (`kill(pid, 0)`)
//! another tenant's processes.

/// The pid-visible identity of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub pid: i64,
    pub ns: u64,
    pub parent: i64,
}

/// May `caller` reach `target` with `kill`-like operations?
#[inline]
pub fn may_reach(caller: Owner, target: Owner) -> bool {
    caller.ns == 0 || target.ns == caller.ns || target.parent == caller.pid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenants_cannot_reach_each_other() {
        let root = Owner {
            pid: 1,
            ns: 0,
            parent: 0,
        };
        let a = Owner {
            pid: 10,
            ns: 5,
            parent: 1,
        };
        let b = Owner {
            pid: 11,
            ns: 6,
            parent: 1,
        };
        let a_child = Owner {
            pid: 12,
            ns: 7,
            parent: 10,
        };
        assert!(may_reach(root, a) && may_reach(root, b));
        assert!(!may_reach(a, b) && !may_reach(b, a));
        assert!(!may_reach(a, root));
        assert!(may_reach(a, a_child));
        assert!(!may_reach(b, a_child));
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proof: a process in a tenant namespace (`ns != 0`) reaches a process
    /// in a different namespace only if that process is its own child; in
    /// particular it never reaches the session (ns 0) or a sibling tenant.
    #[kani::proof]
    fn prove_kill_reach_same_tenant_or_child() {
        let c = Owner {
            pid: kani::any(),
            ns: kani::any(),
            parent: kani::any(),
        };
        let t = Owner {
            pid: kani::any(),
            ns: kani::any(),
            parent: kani::any(),
        };
        kani::assume(c.ns != 0 && t.ns != c.ns);
        assert_eq!(may_reach(c, t), t.parent == c.pid);
        if t.ns == 0 && t.parent != c.pid {
            assert!(!may_reach(c, t));
        }
    }
}
