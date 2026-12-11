//! P1.3 object ownership: which processes a caller may reach by pid.
//!
//! A thawed snapshot runs in its own namespace (`task.ns`, a tenant
//! workspace). As with Linux PID namespaces, namespace 0 (the session that
//! thaws) is the ancestor of every namespace, while a process in namespace
//! `n != 0` reaches only processes in `n` plus its own direct children (the
//! clones it thawed, which it must be able to signal and reap). Anything
//! else is `ESRCH`, so a tenant can neither signal nor probe (`kill(pid, 0)`)
//! another tenant's processes.

// Verus-proved reach predicates (crates/kernel/verus/reach.rs).
pub use crate::reach::{
    Child, OwnTarget, Owner, Reached, child, may_reach, may_reach_zombie, own_target, reach,
    reach_group_member,
};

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
        if crate::quota_step::fd_drop_on_exec(exec, cloexec[fd]) {
            fds[fd] = None;
            cloexec[fd] = false;
        } else if let Some(e) = &fds[fd] {
            keep(e);
        }
    }
}

/// Syscall numbers of the kill family (Linux x86_64).
pub const SYS_KILL: u64 = 62;
pub const SYS_TKILL: u64 = 200;
pub const SYS_TGKILL: u64 = 234;

/// Core of `linux_abi::signal_target`: whether a `kill`/`tkill`/`tgkill`
/// (args `a1..a3`) is delivered by the caller's own self-signal path, and to
/// which thread. `own_thread(tid)` is "tid is a thread of the calling
/// process". `None` means the call does not target the caller: delivery to
/// any other process goes only through `tasks::kill_other`, which is gated
/// by [`may_reach`] (`prove_self_signal_only_reaches_own_threads`).
pub fn self_signal_target(
    nr: u64,
    (a1, a2, a3): (u64, u64, u64),
    (pid, vpid, active_tid): (i64, i64, u64),
    own_thread: impl FnOnce(u64) -> bool,
) -> Option<(u64, Option<u64>)> {
    let (sig, tid) = match nr {
        SYS_KILL => {
            let target = a1 as i64 as i32;
            if !(target == 0 || target as i64 == pid || target as i64 == vpid) {
                return None;
            }
            (a2, None)
        }
        SYS_TKILL => (a2, Some(a1)),
        _ => {
            let tgid = a1 as i64 as i32 as i64;
            if tgid != pid && tgid != vpid {
                return None;
            }
            (a3, Some(a2))
        }
    };
    if !(1..=64).contains(&sig) {
        return None;
    }
    if !own_thread(tid.unwrap_or(active_tid)) {
        return None;
    }
    Some((sig, tid))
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
    /// Every slot below `free_lo` is occupied: `alloc` (open, dup, socket)
    /// scans from here, not from 0, so opening the next fd costs O(1) in
    /// the number already open (K-a, `prove_fd_alloc_lowest_free_from_hint`).
    free_lo: usize,
}

#[path = "fd_scan.rs"]
mod fd_scan;
use fd_scan::first_free_from;

impl<T> FdTable<T> {
    /// An empty table of `n` slots.
    pub fn new(n: usize, ledger: &'static ObjLedger) -> Self {
        let mut slots = Vec::with_capacity(n);
        slots.resize_with(n, || None);
        Self {
            slots,
            charged: 0,
            ledger,
            free_lo: 0,
        }
    }

    /// Adopt fully built slots (boot init, snapshot thaw of entries that
    /// were charged when first opened): charged without the limit check.
    pub fn from_slots_forced(slots: Vec<Option<T>>, ledger: &'static ObjLedger) -> Self {
        let n = crate::quota_step::inherit_count(&slots, &[], false);
        ledger.add_forced(n);
        Self {
            slots,
            charged: n,
            ledger,
            free_lo: 0,
        }
    }

    /// Put `e` in slot `fd`, charging it if the slot was empty. Returns the
    /// entry it replaced. `Err` (ledger full, or `fd` out of range) changes
    /// nothing and hands `e` back.
    pub fn install(&mut self, fd: usize, e: T) -> Result<Option<T>, T> {
        let Some(slot) = self.slots.get_mut(fd) else {
            return Err(e);
        };
        // Verus `quota_step::fd_occupy_step` / `lemma_fd_history`:
        // charged == occupied slots, ledger moves by the occupancy change.
        // `charged` counts slots of a Vec, so it is far below u64::MAX.
        let (charged, add) = crate::quota_step::fd_occupy_step(self.charged, slot.is_some());
        if add > 0 && self.ledger.try_add(add).is_err() {
            return Err(e);
        }
        self.charged = charged;
        Ok(slot.replace(e))
    }

    /// Lowest free slot gets `e`. `Err(true)`: table full (`EMFILE`);
    /// `Err(false)`: tenant ledger full (`ENFILE`).
    pub fn alloc(&mut self, e: T) -> Result<usize, (T, bool)> {
        let Some(fd) = first_free_from(&self.slots, self.free_lo).0 else {
            self.free_lo = self.slots.len();
            return Err((e, true));
        };
        match self.install(fd, e) {
            Ok(_) => {
                self.free_lo = fd + 1;
                Ok(fd)
            }
            Err(e) => Err((e, false)),
        }
    }

    /// Two descriptors at once (pipe, socketpair), all or nothing: if the
    /// second slot is refused the first is taken back (and its charge
    /// refunded) before returning, so a failed pair leaves the table and
    /// ledger unchanged (`prove_fdpath_pair`). `Err(full)` as in `alloc`.
    pub fn alloc_pair(&mut self, a: T, b: T) -> Result<(usize, usize), bool> {
        let fa = self.alloc(a).map_err(|(_, full)| full)?;
        match self.alloc(b) {
            Ok(fb) => Ok((fa, fb)),
            Err((_, full)) => {
                self.take(fa);
                Err(full)
            }
        }
    }

    /// `F_DUPFD`: `e` goes into the lowest free slot `>= min`.
    /// `Err(true)`: none free (`EMFILE`); `Err(false)`: ledger full
    /// (`ENFILE`). An error changes nothing (`prove_fdpath_dupfd`).
    pub fn alloc_from(&mut self, min: usize, e: T) -> Result<usize, (T, bool)> {
        let Some(fd) = (min..self.slots.len()).find(|&i| self.slots[i].is_none()) else {
            return Err((e, true));
        };
        self.install(fd, e).map(|_| fd).map_err(|e| (e, false))
    }

    /// Empty slot `fd`, releasing its charge.
    pub fn take(&mut self, fd: usize) -> Option<T> {
        let e = self.slots.get_mut(fd)?.take()?;
        self.free_lo = self.free_lo.min(fd);
        let (charged, sub) = crate::quota_step::fd_release_step(self.charged);
        self.charged = charged;
        self.ledger.sub(sub);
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
        let n = crate::quota_step::inherit_count(&self.slots, cloexec, exec);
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
            free_lo: 0,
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

    /// Proof (P1.3, kill/tkill/tgkill/rt_sigqueueinfo-to-self routing): for
    /// every syscall argument triple, caller identity and thread set, the
    /// production self-delivery decision only ever names the caller's own
    /// process (pid 0, its global pid or its namespace pid) and one of its
    /// own threads, with a real signal 1..=64. Every other target falls to
    /// `kill_other`, whose only admission is `may_reach`
    /// (`prove_kill_reach_same_tenant_or_child`).
    #[kani::proof]
    fn prove_self_signal_only_reaches_own_threads() {
        let nr: u64 = kani::any();
        let args: (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        let (pid, vpid, active): (i64, i64, u64) = (kani::any(), kani::any(), kani::any());
        let other_thread: u64 = kani::any();
        let own = |t: u64| t == active || t == other_thread;
        if let Some((sig, tid)) = self_signal_target(nr, args, (pid, vpid, active), own) {
            assert!((1..=64).contains(&sig));
            assert!(own(tid.unwrap_or(active)));
            let tgt = args.0 as i64 as i32 as i64;
            match nr {
                SYS_KILL => assert!(tid.is_none() && (tgt == 0 || tgt == pid || tgt == vpid)),
                SYS_TKILL => assert!(tid == Some(args.0) && sig == args.1),
                _ => assert!(tid == Some(args.1) && sig == args.2 && (tgt == pid || tgt == vpid)),
            }
        }
    }

    /// Proof (rt_sigqueueinfo-to-self): `sys_rt_sigqueueinfo` only queues
    /// when `me` (tgid is the caller's pid or vpid) and then re-enters
    /// `queue_self_signal` as `kill(tgid, sig)`, i.e. this core with
    /// `SYS_KILL`. The composed decision delivers only to the caller's own
    /// process, never thread-directed, with the requested signal; tgid 0 or
    /// any other tgid is never self-delivered (those go to `kill_other`).
    /// rt_tgsigqueueinfo and pidfd_send_signal have no dispatch (ENOSYS).
    #[kani::proof]
    fn prove_sigqueueinfo_self_only_reaches_caller() {
        let (tgid, sig): (u64, u64) = (kani::any(), kani::any());
        let (pid, vpid, active): (i64, i64, u64) = (kani::any(), kani::any(), kani::any());
        let other_thread: u64 = kani::any();
        let own = |t: u64| t == active || t == other_thread;
        let t = tgid as i64 as i32 as i64;
        let me = t == pid || t == vpid;
        let r = if me {
            self_signal_target(SYS_KILL, (t as u64, sig, 0), (pid, vpid, active), own)
        } else {
            None
        };
        if let Some((s, tid)) = r {
            assert!(t == pid || t == vpid);
            assert!(s == sig && (1..=64).contains(&s) && tid.is_none());
        }
        // A real signal to a self tgid is always queued (no silent drop).
        if me && (1..=64).contains(&sig) {
            assert!(r == Some((sig, None)));
        }
    }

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

    /// K-a proof (production `first_free_from`, `FdTable::alloc`'s scan):
    /// for any slots and any hint `lo` below which every slot is occupied,
    /// the scan returns exactly the lowest free fd (POSIX lowest-fd rule)
    /// and examines only `fd - lo + 1` slots, so with the maintained hint an
    /// open costs O(1) in the number of fds already open below it.
    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_fd_alloc_lowest_free_from_hint() {
        let slots: [Option<u8>; 5] = kani::any();
        let lo: usize = kani::any();
        kani::assume(lo <= 5);
        for i in 0..lo {
            kani::assume(slots[i].is_some());
        }
        let (got, steps) = first_free_from(&slots, lo);
        let want = slots.iter().position(|s| s.is_none());
        assert_eq!(got, want);
        match got {
            Some(fd) => assert_eq!(steps, fd - lo + 1),
            None => assert_eq!(steps, 5 - lo),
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
        // Inductive step: the constructor starts at zero, but a later call
        // may start after any fully occupied prefix, even a full table.
        let hint: usize = kani::any();
        kani::assume(hint <= N);
        for i in 0..hint {
            kani::assume(t[i].is_some());
        }
        t.free_lo = hint;
        let lowest = t.iter().position(Option::is_none);
        assert_eq!(t.charged(), occupied(&t));
        let before = L.used();
        let occ0 = occupied(&t);
        let fd: usize = kani::any();
        kani::assume(fd <= N);
        let v: u8 = kani::any();
        match kani::any::<u8>() % 4 {
            0 => {
                let r = t.install(fd, v);
                assert_eq!(t.free_lo, hint);
                if r.is_err() {
                    assert_eq!(occupied(&t), occ0);
                }
            }
            1 => {
                let r = t.alloc(v);
                if let Ok(fd) = r {
                    assert_eq!(Some(fd), lowest);
                    assert_eq!(t.free_lo, fd + 1);
                }
                if let Err((_, full)) = r {
                    assert_eq!(occupied(&t), occ0);
                    assert_eq!(full, occ0 == N as u64);
                    assert_eq!(t.free_lo, if full { N } else { hint });
                }
            }
            2 => {
                let removed = t.take(fd).is_some();
                assert_eq!(t.free_lo, if removed { hint.min(fd) } else { hint });
            }
            _ => {
                if let Some(e) = t.entry_mut(fd) {
                    *e = v;
                }
            }
        }
        assert_eq!(t.charged(), occupied(&t));
        assert!(t.free_lo <= N);
        for i in 0..t.free_lo {
            assert!(t[i].is_some());
        }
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
        let mut t = FdTable::from_slots_forced(any_slots(), &L);
        t.free_lo = t.iter().position(Option::is_none).unwrap_or(N);
        let mut ce: [bool; N] = kani::any();
        let ce0 = ce;
        let exec: bool = kani::any();
        let force: bool = kani::any();
        let before = L.used();
        let mut kept = 0u64;
        match t.try_inherit(&mut ce, exec, force, |_| kept += 1) {
            Ok(c) => {
                // CLOEXEC can create a hole below the parent's scan hint.
                assert_eq!(c.free_lo, 0);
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

/// Per-path fd quota: every fd-creating syscall path, including its error
/// unwinds, moves the tenant ledger by exactly the descriptors it leaves
/// open, from ANY invariant-satisfying table and ANY ledger limit. The
/// path → harness map is `FD_PATHS` (checked against the source by
/// `fd_paths_are_registered`).
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_fd_paths {
    use super::*;

    const N: usize = 4;

    fn occupied(t: &FdTable<u8>) -> u64 {
        t.iter().filter(|s| s.is_some()).count() as u64
    }

    /// Arbitrary table charged to `l`, ledger at an arbitrary base under an
    /// arbitrary (possibly already exceeded) limit.
    fn setup(l: &'static ObjLedger) -> FdTable<u8> {
        let base: u64 = kani::any();
        kani::assume(base <= 8);
        l.add_forced(base);
        let max: u64 = kani::any();
        kani::assume(max <= 16);
        l.set_max(max);
        let mut v = Vec::with_capacity(N);
        for _ in 0..N {
            v.push(if kani::any() { Some(kani::any()) } else { None });
        }
        let mut t = FdTable::from_slots_forced(v, l);
        t.free_lo = t.iter().position(Option::is_none).unwrap_or(N);
        t
    }

    fn check(t: &FdTable<u8>, l: &ObjLedger, before: u64, occ0: u64) {
        assert_eq!(t.charged(), occupied(t));
        assert_eq!(l.used() + occ0, before + occupied(t));
    }

    /// open/openat/O_PATH/eventfd/signalfd/epoll/socket/accept/procself:
    /// one `alloc`; a later failure (e.g. copy_out) closes it again.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdpath_single() {
        static L: ObjLedger = ObjLedger::new(0);
        let mut t = setup(&L);
        let (before, occ0) = (L.used(), occupied(&t));
        match t.alloc(kani::any()) {
            Ok(fd) => {
                assert_eq!(L.used(), before + 1);
                assert!(t[fd].is_some());
                if kani::any() {
                    t.take(fd);
                    assert_eq!(L.used(), before);
                }
            }
            Err(_) => assert_eq!((L.used(), occupied(&t)), (before, occ0)),
        }
        check(&t, &L, before, occ0);
    }

    /// pipe/pipe2/socketpair: both or neither, then the copy_out unwind.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdpath_pair() {
        static L: ObjLedger = ObjLedger::new(0);
        let mut t = setup(&L);
        let (before, occ0) = (L.used(), occupied(&t));
        match t.alloc_pair(kani::any(), kani::any()) {
            Ok((a, b)) => {
                assert!(a != b && t[a].is_some() && t[b].is_some());
                assert_eq!(L.used(), before + 2);
                if kani::any() {
                    t.take(a);
                    t.take(b);
                    assert_eq!(L.used(), before);
                }
            }
            Err(full) => {
                assert_eq!((L.used(), occupied(&t)), (before, occ0));
                // EMFILE only when fewer than 2 slots are free; ENFILE only
                // when the ledger cannot take both.
                if full {
                    assert!(occ0 + 2 > N as u64);
                } else {
                    assert!(before + 2 > L.max());
                }
            }
        }
        check(&t, &L, before, occ0);
    }

    /// fcntl F_DUPFD / F_DUPFD_CLOEXEC.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdpath_dupfd() {
        static L: ObjLedger = ObjLedger::new(0);
        let mut t = setup(&L);
        let (before, occ0) = (L.used(), occupied(&t));
        let min: usize = kani::any();
        kani::assume(min < N);
        match t.alloc_from(min, kani::any()) {
            Ok(fd) => {
                assert!(fd >= min);
                assert!((min..fd).all(|i| t[i].is_some()));
                assert_eq!(L.used(), before + 1);
            }
            Err((_, full)) => {
                assert_eq!((L.used(), occupied(&t)), (before, occ0));
                assert_eq!(full, (min..N).all(|i| t[i].is_some()));
            }
        }
        check(&t, &L, before, occ0);
    }

    /// dup2/dup3: close `newfd` if open, then `install`; a refused install
    /// leaves `newfd` closed (Linux) and its charge refunded.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdpath_dup2() {
        static L: ObjLedger = ObjLedger::new(0);
        let mut t = setup(&L);
        let (before, occ0) = (L.used(), occupied(&t));
        let newfd: usize = kani::any();
        kani::assume(newfd < N);
        let was = t[newfd].is_some() as u64;
        t.take(newfd);
        assert_eq!(L.used(), before - was);
        match t.install(newfd, kani::any()) {
            Ok(old) => {
                assert!(old.is_none());
                assert_eq!(L.used(), before - was + 1);
            }
            Err(_) => assert!(t[newfd].is_none() && L.used() == before - was),
        }
        check(&t, &L, before, occ0);
    }

    /// recvmsg SCM_RIGHTS: up to `fit` allocs, each failure truncates; a
    /// failed control-buffer copy closes every one installed.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_fdpath_scm_rights() {
        static L: ObjLedger = ObjLedger::new(0);
        let mut t = setup(&L);
        let (before, occ0) = (L.used(), occupied(&t));
        let k: usize = kani::any();
        kani::assume(k <= 3);
        let mut got: Vec<usize> = Vec::new();
        for _ in 0..k {
            if let Ok(fd) = t.alloc(kani::any()) {
                got.push(fd);
            }
        }
        assert_eq!(L.used(), before + got.len() as u64);
        if kani::any() {
            for fd in got {
                t.take(fd);
            }
            assert_eq!(L.used(), before);
        }
        check(&t, &L, before, occ0);
    }
}

/// Every fd-creating call site in `linux_abi` (path, file, count) and the
/// Kani harness covering its charge and error unwind. A new site fails
/// `fd_paths_are_registered` until it is routed through a proved
/// `FdTable` entry point and listed here.
#[cfg(test)]
const FD_PATHS: &[(&str, &str, usize, &str)] = &[
    (
        "alloc_fd(",
        "linux_abi.rs",
        10,
        "prove_fdpath_single / prove_fdpath_scm_rights",
    ),
    (
        "alloc_fd(",
        "linux_abi/unix_sys.rs",
        2,
        "prove_fdpath_single",
    ),
    (
        "alloc_fd(",
        "linux_abi/mount_sys.rs",
        2,
        "prove_fdpath_single",
    ),
    (
        "alloc_fd(",
        "linux_abi/inet_sys.rs",
        2,
        "prove_fdpath_single",
    ),
    (
        "alloc_fd(",
        "linux_abi/procself.rs",
        2,
        "prove_fdpath_single",
    ),
    ("fds.alloc_pair(", "linux_abi.rs", 1, "prove_fdpath_pair"),
    ("fds.alloc_from(", "linux_abi.rs", 1, "prove_fdpath_dupfd"),
    ("fds.install(", "linux_abi.rs", 1, "prove_fdpath_dup2"),
    ("fds.alloc(", "linux_abi.rs", 1, "prove_fdpath_single"),
];

#[cfg(test)]
mod fd_path_registry {
    extern crate std;
    use super::FD_PATHS;
    use std::string::String;
    use std::vec::Vec;

    #[test]
    fn fd_paths_are_registered() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = std::vec![root.join("linux_abi"), root.join("linux_abi.rs")];
        let mut found: Vec<(String, String, usize)> = Vec::new();
        while let Some(p) = stack.pop() {
            if p.is_dir() {
                stack.extend(std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().path()));
                continue;
            }
            let rel = p
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let src = std::fs::read_to_string(&p).unwrap();
            let code: String = src
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .map(|l| String::from(l) + "\n")
                .collect();
            for pat in [
                "alloc_fd(",
                "fds.alloc_pair(",
                "fds.alloc_from(",
                "fds.install(",
                "fds.alloc(",
            ] {
                let n = code.matches(pat).count();
                if n > 0 {
                    found.push((String::from(pat), rel.clone(), n));
                }
            }
        }
        found.sort();
        let mut want: Vec<(String, String, usize)> = FD_PATHS
            .iter()
            .map(|(p, f, n, _)| (String::from(*p), String::from(*f), *n))
            .collect();
        want.sort();
        assert_eq!(
            found, want,
            "unregistered fd-creating path: prove it and list it in FD_PATHS"
        );
    }
}
