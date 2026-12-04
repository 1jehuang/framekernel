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

/// May `caller` reach zombie `pid` whose parent is `parent`? A zombie's
/// namespace is taken from its live parent (`parent_ns`); an orphan's is
/// unknown, so only namespace 0 or the parent itself reaches it (fail
/// closed). Production: `kill`'s zombie path in `linux_abi::tasks`.
#[inline]
pub fn may_reach_zombie(caller: Owner, pid: i64, parent: i64, parent_ns: Option<u64>) -> bool {
    match parent_ns {
        Some(ns) => may_reach(caller, Owner { pid, ns, parent }),
        None => caller.ns == 0 || parent == caller.pid,
    }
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

use crate::quota::{ObjLedger, QuotaErr};
use alloc::vec::Vec;

/// A process fd table whose every occupied slot is charged to a tenant
/// ledger (`linux_abi::FDS`). Occupancy changes only through the methods
/// below, so `charged == number of occupied slots` holds after every call
/// (`prove_fdtable_charge_matches_slots`) and `Drop` releases exactly the
/// charge: fd quota is conserved by construction at every call site.
/// Reads go through `Deref<Target = [Option<T>]>`; in-place edits of an
/// open entry use [`Self::entry_mut`] / [`Self::entries_mut`].
pub struct FdTable<T: 'static> {
    slots: Vec<Option<T>>,
    charged: u64,
    ledger: &'static ObjLedger,
}

impl<T> FdTable<T> {
    /// An empty table of `n` slots.
    pub fn new(n: usize, ledger: &'static ObjLedger) -> Self {
        let mut slots = Vec::with_capacity(n);
        slots.resize_with(n, || None);
        Self {
            slots,
            charged: 0,
            ledger,
        }
    }

    /// Adopt fully built slots (boot init, snapshot thaw of entries that
    /// were charged when first opened): charged without the limit check.
    pub fn from_slots_forced(slots: Vec<Option<T>>, ledger: &'static ObjLedger) -> Self {
        let n = slots.iter().filter(|s| s.is_some()).count() as u64;
        ledger.add_forced(n);
        Self {
            slots,
            charged: n,
            ledger,
        }
    }

    /// Put `e` in slot `fd`, charging it if the slot was empty. Returns the
    /// entry it replaced. `Err` (ledger full, or `fd` out of range) changes
    /// nothing and hands `e` back.
    pub fn install(&mut self, fd: usize, e: T) -> Result<Option<T>, T> {
        let Some(slot) = self.slots.get_mut(fd) else {
            return Err(e);
        };
        if slot.is_none() {
            if self.ledger.try_add(1).is_err() {
                return Err(e);
            }
            self.charged += 1;
        }
        Ok(slot.replace(e))
    }

    /// Lowest free slot gets `e`. `Err(true)`: table full (`EMFILE`);
    /// `Err(false)`: tenant ledger full (`ENFILE`).
    pub fn alloc(&mut self, e: T) -> Result<usize, (T, bool)> {
        let Some(fd) = self.slots.iter().position(|s| s.is_none()) else {
            return Err((e, true));
        };
        match self.install(fd, e) {
            Ok(_) => Ok(fd),
            Err(e) => Err((e, false)),
        }
    }

    /// Empty slot `fd`, releasing its charge.
    pub fn take(&mut self, fd: usize) -> Option<T> {
        let e = self.slots.get_mut(fd)?.take()?;
        self.charged -= 1;
        self.ledger.sub(1);
        Some(e)
    }

    /// The open entry at `fd`, for in-place edits (occupancy unchanged).
    pub fn entry_mut(&mut self, fd: usize) -> Option<&mut T> {
        self.slots.get_mut(fd)?.as_mut()
    }

    /// Every open entry, for in-place edits (occupancy unchanged).
    pub fn entries_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.slots.iter_mut().flatten()
    }

    /// Charged slot count (== occupied slots).
    pub fn charged(&self) -> u64 {
        self.charged
    }

    /// fork/exec copy: the child's table charges its own slots, all or
    /// nothing; then `inherit_fd_table` closes CLOEXEC slots on exec
    /// (releasing them) and runs `keep` on every survivor. An exec copy
    /// replaces the caller's table, which `exec_replace` closes right after,
    /// so it is charged without the limit check (net usage never grows);
    /// `force` does the same for kernel-held snapshot templates.
    pub fn try_inherit(
        &self,
        cloexec: &mut [bool],
        exec: bool,
        force: bool,
        keep: impl FnMut(&T),
    ) -> Result<Self, QuotaErr>
    where
        T: Clone,
    {
        // Charge the survivors before `keep` has any side effect, so a
        // refused fork leaves nothing behind.
        let n = (0..self.slots.len())
            .filter(|&i| {
                self.slots[i].is_some() && !(exec && cloexec.get(i).copied().unwrap_or(false))
            })
            .count() as u64;
        if exec || force {
            self.ledger.add_forced(n);
        } else {
            self.ledger.try_add(n)?;
        }
        let mut slots = self.slots.clone();
        inherit_fd_table(&mut slots, cloexec, exec, keep);
        Ok(Self {
            slots,
            charged: n,
            ledger: self.ledger,
        })
    }
}

impl<T> core::ops::Deref for FdTable<T> {
    type Target = [Option<T>];
    fn deref(&self) -> &[Option<T>] {
        &self.slots
    }
}

impl<T> Drop for FdTable<T> {
    fn drop(&mut self) {
        self.ledger.sub(self.charged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fdtable_charges_each_slot_once() {
        static L: ObjLedger = ObjLedger::new(3);
        {
            let mut t: FdTable<u8> = FdTable::new(4, &L);
            assert_eq!(t.alloc(1), Ok(0));
            assert_eq!(t.install(0, 2), Ok(Some(1)));
            assert_eq!(L.used(), 1);
            assert_eq!(t.alloc(3), Ok(1));
            let mut ce = [true, false, false, false];
            let c = t.try_inherit(&mut ce, true, false, |_| ()).unwrap();
            assert_eq!((c.charged(), L.used()), (1, 3));
            assert_eq!(t.alloc(4), Err((4, false)));
            assert_eq!(t.take(0), Some(2));
            assert_eq!(t.take(0), None);
            assert_eq!(L.used(), 2);
        }
        assert_eq!(L.used(), 0);
    }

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
        // Zombies: another tenant's are invisible, orphans only to ns 0.
        assert!(!may_reach_zombie(b, 13, 10, Some(5)));
        assert!(may_reach_zombie(a, 13, 10, Some(5)));
        assert!(!may_reach_zombie(b, 13, 99, None));
        assert!(may_reach_zombie(root, 13, 99, None));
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

    /// Proof: a tenant never reaches another tenant's zombie or an orphan
    /// it did not parent (`kill(pid, 0)` cannot probe across tenants).
    #[kani::proof]
    fn prove_zombie_reach_same_tenant_or_child() {
        let c = Owner {
            pid: kani::any(),
            ns: kani::any(),
            parent: kani::any(),
        };
        let (pid, parent): (i64, i64) = (kani::any(), kani::any());
        let pns: Option<u64> = kani::any();
        kani::assume(c.ns != 0 && parent != c.pid);
        assert_eq!(may_reach_zombie(c, pid, parent, pns), pns == Some(c.ns));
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

/// FdTable fd-quota conservation, proved inductively: from ANY table state
/// satisfying the invariant (`charged` == occupied slots, ledger holds at
/// least that charge) every operation preserves it and moves the ledger by
/// exactly the change in occupancy, so it holds after any sequence of
/// operations of any length; drop then returns the ledger to its baseline.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_fdtable {
    use super::*;

    const N: usize = 4;

    fn occupied(t: &FdTable<u8>) -> u64 {
        t.iter().filter(|s| s.is_some()).count() as u64
    }

    fn any_slots() -> Vec<Option<u8>> {
        let mut v = Vec::with_capacity(N);
        for _ in 0..N {
            v.push(if kani::any() { Some(kani::any()) } else { None });
        }
        v
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdtable_charge_matches_slots() {
        static L: ObjLedger = ObjLedger::new(6);
        let base: u64 = kani::any();
        kani::assume(base <= 6);
        L.add_forced(base);
        let mut t = FdTable::from_slots_forced(any_slots(), &L);
        assert_eq!(t.charged(), occupied(&t));
        let before = L.used();
        let occ0 = occupied(&t);
        let fd: usize = kani::any();
        kani::assume(fd <= N);
        let v: u8 = kani::any();
        match kani::any::<u8>() % 4 {
            0 => {
                let r = t.install(fd, v);
                if r.is_err() {
                    assert_eq!(occupied(&t), occ0);
                }
            }
            1 => {
                let r = t.alloc(v);
                if let Err((_, full)) = r {
                    assert_eq!(occupied(&t), occ0);
                    assert_eq!(full, occ0 == N as u64);
                }
            }
            2 => {
                let _ = t.take(fd);
            }
            _ => {
                if let Some(e) = t.entry_mut(fd) {
                    *e = v;
                }
            }
        }
        assert_eq!(t.charged(), occupied(&t));
        assert_eq!(L.used() + occ0, before + occupied(&t));
        drop(t);
        assert_eq!(L.used(), base);
    }

    /// fork/exec copy: the child is charged exactly its occupied slots,
    /// CLOEXEC slots are closed on exec only, and a refused fork changes
    /// neither the ledger nor `keep` side effects.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdtable_inherit_charges_survivors() {
        static L: ObjLedger = ObjLedger::new(6);
        let base: u64 = kani::any();
        kani::assume(base <= 6);
        L.add_forced(base);
        let t = FdTable::from_slots_forced(any_slots(), &L);
        let mut ce: [bool; N] = kani::any();
        let ce0 = ce;
        let exec: bool = kani::any();
        let force: bool = kani::any();
        let before = L.used();
        let mut kept = 0u64;
        match t.try_inherit(&mut ce, exec, force, |_| kept += 1) {
            Ok(c) => {
                assert_eq!(c.charged(), occupied(&c));
                assert_eq!(L.used(), before + c.charged());
                assert_eq!(kept, c.charged());
                for i in 0..N {
                    let closed = exec && ce0[i];
                    assert_eq!(c[i].is_some(), t[i].is_some() && !closed);
                    if exec {
                        assert!(!ce[i]);
                    }
                }
            }
            Err(_) => {
                assert!(!exec && !force);
                assert_eq!(L.used(), before);
                assert_eq!(kept, 0);
            }
        }
    }
}
