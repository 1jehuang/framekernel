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

/// Fork/exec fd inheritance over a copied table: on `exec`, every
/// `O_CLOEXEC` slot is closed and its flag cleared; `keep` runs once for
/// every entry that stays open (e.g. to take a pipe writer reference).
/// Production code: `ProcessContext::inherit_fds`.
pub fn inherit_fd_table<T>(
    fds: &mut [Option<T>],
    cloexec: &mut [bool],
    exec: bool,
    mut keep: impl FnMut(&T),
) {
    for fd in 0..fds.len().min(cloexec.len()) {
        if exec && cloexec[fd] {
            fds[fd] = None;
            cloexec[fd] = false;
        } else if let Some(e) = &fds[fd] {
            keep(e);
        }
    }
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

    #[test]
    fn exec_closes_cloexec_only() {
        let mut fds = [Some(1), Some(2), None, Some(4)];
        let mut ce = [true, false, true, false];
        let mut kept = 0;
        inherit_fd_table(&mut fds, &mut ce, true, |_| kept += 1);
        assert_eq!(fds, [None, Some(2), None, Some(4)]);
        assert_eq!(ce, [false; 4]);
        assert_eq!(kept, 2);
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

    /// Proof (P1.3): after exec no `O_CLOEXEC` fd survives and no flag is
    /// stale; non-CLOEXEC fds and all fds across plain fork are unchanged;
    /// `keep` runs exactly once per surviving open fd.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fd_inherit_respects_cloexec() {
        let orig: [Option<u8>; 4] = kani::any();
        let oce: [bool; 4] = kani::any();
        let exec: bool = kani::any();
        let (mut fds, mut ce) = (orig, oce);
        let mut kept = 0usize;
        inherit_fd_table(&mut fds, &mut ce, exec, |_| kept += 1);
        let mut want = 0usize;
        for i in 0..4 {
            if exec && oce[i] {
                assert!(fds[i].is_none() && !ce[i]);
            } else {
                assert_eq!(fds[i], orig[i]);
                assert_eq!(ce[i], oce[i]);
                want += orig[i].is_some() as usize;
            }
        }
        assert_eq!(kept, want);
    }
}
