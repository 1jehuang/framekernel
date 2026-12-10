//! Per-tenant quota charging (P1.4 / P3.2 in `docs/VERIFICATION-ROADMAP.md`).
//!
//! Strictly `#![forbid(unsafe_code)]` (crate-wide). One [`Counter`] per
//! resource is charged *before* the object it accounts for is created, and
//! uncharged exactly once when that object is destroyed. A multi-step
//! creation path charges through a [`Txn`]: if any step fails, dropping the
//! transaction rolls back every charge it made, so a failed allocation never
//! leaks quota. Session/tenant teardown releases everything with
//! [`Counter::reset`].
//!
//! Production users:
//! - `pids`: `linux_abi::tasks` (fork, vfork, snapshot thaw, zombie reap,
//!   session teardown). Linux `pids.max` semantics: a task stays charged until
//!   it is reaped, so unreaped zombies are bounded too.
//! - memory: `hal::mm::FrameAllocator::alloc_charged` (cgroup `memory.max`,
//!   proved by `hal::mm_proofs::charge_accounting_matches_model`).
//! - fds: `ownership::FdTable` charges every occupied slot of every process
//!   to the tenant ledger `linux_abi::FDS` (`ENFILE`/`EMFILE`), on open, dup,
//!   pipe, socket, accept, fork copy and thaw; a slot is released exactly once
//!   when closed or when its table drops (`prove_fdtable_charge_matches_slots`).
//!   Each table is also capped at `MAX_FDS` (`EMFILE`).
//! - kernel objects: [`ObjLedger`] (`linux_abi::KOBJS`, `fs.file-max`,
//!   `ENFILE`): pipes, eventfds, AF_UNIX and AF_INET sockets each hold a
//!   [`KObj`] released when the object drops.
//! - disk delta: `vfs::CowVfs` delta quota (`ENOSPC`).

/// Tenant-triggerable resource kinds charged at creation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resource {
    Pids = 0,
    Fds = 1,
    MemFrames = 2,
    DiskBytes = 3,
}

pub const NRES: usize = 4;

/// Why a charge was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaErr {
    /// `used + n` would exceed `max` (or overflow).
    OverLimit,
}

/// One resource's usage against its limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    used: u64,
    max: u64,
}

impl Counter {
    pub const fn new(max: u64) -> Self {
        Self { used: 0, max }
    }

    pub const fn used(&self) -> u64 {
        self.used
    }

    pub const fn max(&self) -> u64 {
        self.max
    }

    /// Charge `n` units, or change nothing and fail if it would exceed `max`.
    #[inline]
    pub fn try_charge(&mut self, n: u64) -> Result<(), QuotaErr> {
        match crate::quota_step::charge_step(self.used, n, self.max) {
            Some(v) => {
                self.used = v;
                Ok(())
            }
            _ => Err(QuotaErr::OverLimit),
        }
    }

    /// Refund `n` units previously charged. Refunding more than is charged
    /// is a kernel accounting bug: it is refused (returns `false`) rather
    /// than wrapping, so usage can never go negative.
    #[inline]
    pub fn uncharge(&mut self, n: u64) -> bool {
        match crate::quota_step::uncharge_step(self.used, n) {
            Some(v) => {
                self.used = v;
                true
            }
            None => false,
        }
    }

    /// Set the limit. Lowering it below current usage is allowed (Linux
    /// cgroup semantics): further charges fail until usage drops.
    pub fn set_max(&mut self, max: u64) {
        self.max = max;
    }

    /// Tenant teardown: every charged object is gone; release all of it.
    /// Returns how much was released.
    pub fn reset(&mut self) -> u64 {
        core::mem::replace(&mut self.used, 0)
    }
}

/// A session's `pids` ledger: the only interface `linux_abi::tasks` uses to
/// account tasks (processes and `CLONE_THREAD` threads). Linux `pids.max`
/// semantics: a process stays charged as a zombie until reaped; a thread is
/// released when it exits, when `execve` kills it (de_thread) or when its
/// process exits. Invariant (Verus `quota_step::lemma_pids_history` for any number of
/// processes and any event history; Kani `prove_pid_ledger_matches_tasks`):
/// `used() == live processes + their extra threads + zombies`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskLedger {
    c: Counter,
}

impl TaskLedger {
    pub const fn new(max: u64) -> Self {
        Self {
            c: Counter::new(max),
        }
    }

    pub const fn used(&self) -> u64 {
        self.c.used()
    }

    pub const fn max(&self) -> u64 {
        self.c.max()
    }

    pub fn set_max(&mut self, max: u64) {
        self.c.set_max(max);
    }

    /// Charge `n` tasks about to be created (fork, vfork, clone thread, thaw
    /// of an `n`-task tree), before anything is created.
    #[inline]
    pub fn spawn(&mut self, n: u64) -> Result<(), QuotaErr> {
        match crate::quota_step::pids_spawn_step(self.c.used, n, self.c.max) {
            Some(v) => {
                self.c.used = v;
                Ok(())
            }
            None => Err(QuotaErr::OverLimit),
        }
    }

    /// Charge `n` tasks, run `build`, and refund exactly `n` iff `build`
    /// fails: the single charge/refund point for task creation, so every
    /// error unwind inside `build` (id exhaustion, page-table clone ENOMEM,
    /// CHILD_SETTID EFAULT, fd-table EMFILE, ...) is conserving by
    /// construction instead of needing a hand-written `abort_spawn` per
    /// `return` (Kani `prove_spawn_attempt_conserves_every_path`).
    /// `ledger` projects the ledger out of the caller's state so `build` can
    /// keep using the rest of it. Over-limit returns `Err(EAGAIN)`.
    #[inline]
    pub fn attempt<S, T>(
        st: &mut S,
        ledger: fn(&mut S) -> &mut TaskLedger,
        n: u64,
        build: impl FnOnce(&mut S) -> Result<T, i64>,
    ) -> Result<T, i64> {
        const EAGAIN: i64 = 11;
        if ledger(st).spawn(n).is_err() {
            return Err(-EAGAIN);
        }
        let r = build(st);
        if r.is_err() {
            ledger(st).abort_spawn(n);
        }
        r
    }

    /// Creation failed after [`Self::spawn`]: refund exactly that charge.
    #[inline]
    pub fn abort_spawn(&mut self, n: u64) {
        self.gone(n);
    }

    /// `n` threads are gone (thread exit, exec de_thread, or a process
    /// exiting with `n` extra threads; its main task becomes a zombie).
    #[inline]
    pub fn threads_gone(&mut self, n: u64) {
        self.gone(n);
    }

    #[inline]
    fn gone(&mut self, n: u64) {
        if let Some(v) = crate::quota_step::pids_gone_step(self.c.used, n) {
            self.c.used = v;
        }
    }

    /// A zombie was reaped: its task's charge is released exactly once.
    #[inline]
    pub fn reap(&mut self) {
        if let Some(v) = crate::quota_step::pids_reap_step(self.c.used) {
            self.c.used = v;
        }
    }

    /// Session end with `expected` tasks still alive: release everything,
    /// restore `max`, and report whether the charge matched (leak audit).
    pub fn teardown(&mut self, expected: u64, max: u64) -> bool {
        let ok = self.c.reset() == expected;
        self.c.set_max(max);
        ok
    }
}

/// Atomics for the path-included lock-free core (Loom swaps these).
mod ledger_sync {
    pub use core::sync::atomic::{AtomicU64, Ordering};
    pub use hal::mm::SpinLock;

    /// `const fn` in production (see `hal::sync`).
    macro_rules! shim_const_fn {
        ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v const fn $($rest)* };
    }
    pub(crate) use shim_const_fn;

    /// The real atomic with the stated orderings; the ghost block is for
    /// the Verus world (`hal/src/sync_verus.rs`).
    macro_rules! atomic_op {
        ($a:expr => $op:ident($($arg:expr),*) @ $($ord:ident),+ ; $($ghost:tt)*) => {
            $a.$op($($arg,)* $(::core::sync::atomic::Ordering::$ord),+)
        };
    }
    pub(crate) use atomic_op;
}
#[path = "obj_ledger.rs"]
mod obj_ledger;

#[path = "obj_admission.rs"]
mod obj_admission;

/// A tenant's open kernel objects (Linux `file-nr` / `fs.file-max`): pipes,
/// eventfds, sockets. Admissions serialize with limit changes. Every object holds a
/// [`KObj`] token for its lifetime, so the charge is released exactly once
/// when the last reference (fd, in-flight SCM_RIGHTS packet, snapshot) drops:
/// conservation is by construction (`prove_obj_ledger_conserves`).
pub struct ObjLedger {
    used: obj_ledger::Used,
    max: obj_admission::Limit,
}

impl ObjLedger {
    pub const fn new(max: u64) -> Self {
        Self {
            used: obj_ledger::Used::new(),
            max: obj_admission::Limit::new(max),
        }
    }

    pub fn used(&self) -> u64 {
        self.used.load()
    }

    pub fn max(&self) -> u64 {
        self.max.get()
    }

    /// Lowering below usage only blocks new objects (cgroup semantics).
    pub fn set_max(&self, max: u64) {
        self.max.set(max);
    }

    /// Charge `n` objects about to be created, or fail with nothing charged
    /// (`ENFILE`). Never exceeds `max`, even with concurrent chargers.
    pub fn charge(&'static self, n: u64) -> Result<KObj, QuotaErr> {
        self.try_add(n)?;
        Ok(KObj { l: self, n })
    }

    /// Raw limited charge for holders that track their own count (the fd
    /// table): pair every `Ok` with exactly one [`Self::sub`].
    pub(crate) fn try_add(&self, n: u64) -> Result<(), QuotaErr> {
        if self.max.admit(&self.used, n) {
            Ok(())
        } else {
            Err(QuotaErr::OverLimit)
        }
    }

    /// Raw forced charge (thaw of already-charged objects).
    pub(crate) fn add_forced(&self, n: u64) {
        self.used.add_forced(n);
    }

    /// Release a raw charge.
    pub(crate) fn sub(&self, n: u64) {
        self.used.sub(n);
    }

    /// Charge without the limit check: re-creating objects that were already
    /// charged when first made (snapshot thaw copies), so they stay counted.
    pub fn charge_forced(&'static self, n: u64) -> KObj {
        self.used.add_forced(n);
        KObj { l: self, n }
    }
}

/// `n` charged kernel objects; dropping it releases them. Not `Clone`.
pub struct KObj {
    l: &'static ObjLedger,
    n: u64,
}

impl Drop for KObj {
    fn drop(&mut self) {
        self.l.used.sub(self.n);
    }
}

impl core::fmt::Debug for KObj {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KObj({})", self.n)
    }
}

/// A tenant's counters for every [`Resource`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantQuota {
    c: [Counter; NRES],
}

impl TenantQuota {
    pub const fn new(max: [u64; NRES]) -> Self {
        Self {
            c: [
                Counter::new(max[0]),
                Counter::new(max[1]),
                Counter::new(max[2]),
                Counter::new(max[3]),
            ],
        }
    }

    pub fn get(&self, r: Resource) -> &Counter {
        &self.c[r as usize]
    }

    pub fn get_mut(&mut self, r: Resource) -> &mut Counter {
        &mut self.c[r as usize]
    }

    /// Begin a multi-resource charge that rolls back unless committed.
    pub fn begin(&mut self) -> Txn<'_> {
        Txn {
            q: self,
            charged: [0; NRES],
            committed: false,
        }
    }

    /// Release a committed charge exactly once (consumes the receipt).
    pub fn release(&mut self, r: Receipt) {
        for (i, n) in r.0.iter().enumerate() {
            self.c[i].uncharge(*n);
        }
    }

    /// Tenant teardown: release every counter.
    pub fn reset(&mut self) {
        for c in self.c.iter_mut() {
            c.reset();
        }
    }
}

/// What a committed [`Txn`] charged; hand it back to
/// [`TenantQuota::release`] when the objects are destroyed. Not `Clone`, so
/// a charge cannot be refunded twice.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a dropped receipt leaks quota until tenant teardown"]
pub struct Receipt(pub [u64; NRES]);

/// An all-or-nothing charge across resources. Dropping it uncommitted
/// (including on an early `?` return) refunds every charge it made.
pub struct Txn<'a> {
    q: &'a mut TenantQuota,
    charged: [u64; NRES],
    committed: bool,
}

impl Txn<'_> {
    /// Charge `n` units of `r`; on failure nothing changes for this step,
    /// and earlier steps are refunded when the transaction is dropped.
    pub fn charge(&mut self, r: Resource, n: u64) -> Result<(), QuotaErr> {
        let i = r as usize;
        // Verus `quota_step::txn_charge_step`: used - charged[i] is fixed.
        let c = &mut self.q.c[i];
        match crate::quota_step::txn_charge_step(c.used, self.charged[i], n, c.max) {
            Some((u, ch)) => {
                c.used = u;
                self.charged[i] = ch;
                Ok(())
            }
            None => Err(QuotaErr::OverLimit),
        }
    }

    pub fn commit(mut self) -> Receipt {
        self.committed = true;
        Receipt(self.charged)
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !self.committed {
            for (i, n) in self.charged.iter().enumerate() {
                let c = &mut self.q.c[i];
                c.used = crate::quota_step::txn_rollback_step(c.used, *n);
            }
        }
    }
}

/// Every place outside the HAL that takes a frame *without* a memcg
/// charge, with why it may (P3.2 call-site conservation). Everything else
/// must use `hal::mm::alloc_frame_charged`; `frame_sites_are_registered`
/// fails on any new uncharged site or a changed count.
#[cfg(test)]
const UNCHARGED_FRAME_SITES: &[(&str, usize, &str)] = &[
    (
        "vdso.rs",
        3,
        "one global read-only vDSO image, allocated once at boot",
    ),
    ("arena.rs", 1, "TenantArena enforces its own max_frames cap"),
    (
        "lib.rs",
        7,
        "five boot diagnostics plus two pcid_recycle_probe mappings owned and reclaimed by their temporary user roots",
    ),
];

#[cfg(test)]
mod frame_sites {
    extern crate std;
    use super::UNCHARGED_FRAME_SITES;
    use std::string::String;
    use std::vec::Vec;

    fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }

    /// Uncharged frame sources: the global allocator's plain entry points,
    /// by path or by import.
    fn uncharged_sites(src: &str) -> usize {
        let code: String = src
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .map(|l| String::from(l) + "\n")
            .collect();
        let path_uses = ["mm::alloc_frame", "mm::alloc_contiguous"]
            .iter()
            .map(|pat| {
                code.match_indices(pat)
                    .filter(|(i, m)| !code[i + m.len()..].starts_with("_charged"))
                    .count()
            })
            .sum::<usize>();
        let imports = code
            .lines()
            .filter(|l| l.trim_start().starts_with("use hal::mm::"))
            .filter(|l| {
                l.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|w| w == "alloc_frame" || w == "alloc_contiguous")
            })
            .count();
        path_uses + imports
    }

    #[test]
    fn frame_sites_are_registered() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rs_files(&root, &mut files);
        let mut found = Vec::new();
        // quota.rs holds the detector's own sample strings.
        for f in files.iter().filter(|f| !f.ends_with("quota.rs")) {
            let n = uncharged_sites(&std::fs::read_to_string(f).unwrap());
            if n > 0 {
                let rel = f
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                found.push((rel, n));
            }
        }
        found.sort();
        let mut want: Vec<(String, usize)> = UNCHARGED_FRAME_SITES
            .iter()
            .map(|(f, n, _)| (String::from(*f), *n))
            .collect();
        want.sort();
        assert_eq!(
            found, want,
            "uncharged frame allocation outside the registry: charge it \
             (alloc_frame_charged) or register it with a reason"
        );
    }

    #[test]
    fn detector_sees_paths_and_imports() {
        assert_eq!(uncharged_sites("let f = mm::alloc_frame();"), 1);
        assert_eq!(uncharged_sites("let f = mm::alloc_frame_charged();"), 0);
        assert_eq!(uncharged_sites("// mm::alloc_frame()"), 0);
        assert_eq!(uncharged_sites("use hal::mm::{alloc_frame, PhysFrame};"), 1);
        assert_eq!(uncharged_sites("x(hal::mm::alloc_contiguous(2))"), 1);
    }
}

/// Every direct `pids` charge/refund outside [`TaskLedger::attempt`]
/// (fork, vfork, `CLONE_VM`, `CLONE_THREAD` and thaw all go through
/// `attempt`, whose single refund point is Kani-proved). Counts are
/// `pids.spawn(` plus `abort_spawn(` occurrences per file;
/// `pid_charge_sites_are_registered` fails on any new hand-written site.
#[cfg(test)]
const DIRECT_PID_CHARGE_SITES: &[(&str, usize, &str)] = &[
    (
        "linux_abi/tasks.rs",
        2,
        "unit tests seeding a ledger (pid-space reset, leak audit)",
    ),
    (
        "linux_abi/tasks/live_snapshot.rs",
        1,
        "unit test seeding the restorer's own task",
    ),
];

#[cfg(test)]
mod pid_sites {
    extern crate std;
    use super::DIRECT_PID_CHARGE_SITES;
    use std::string::String;
    use std::vec::Vec;

    fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, usize)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, root, out);
            } else if p.extension().is_some_and(|x| x == "rs")
                && !p.ends_with("quota.rs")
                && !p.ends_with("quota_step.rs")
            {
                let src = std::fs::read_to_string(&p).unwrap();
                let n: usize = src
                    .lines()
                    .filter(|l| !l.trim_start().starts_with("//"))
                    .map(|l| l.matches("pids.spawn(").count() + l.matches("abort_spawn(").count())
                    .sum();
                if n > 0 {
                    let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                    out.push((rel, n));
                }
            }
        }
    }

    #[test]
    fn pid_charge_sites_are_registered() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        walk(&root, &root, &mut found);
        found.sort();
        let mut want: Vec<(String, usize)> = DIRECT_PID_CHARGE_SITES
            .iter()
            .map(|(f, n, _)| (String::from(*f), *n))
            .collect();
        want.sort();
        assert_eq!(
            found, want,
            "hand-written pids charge/refund: use TaskLedger::attempt or register it"
        );
    }
}

/// Disk-delta conservation on every path of the private VFS write/remove
/// API, including quota refusals: a reference model of file sizes predicts
/// `delta_bytes` exactly after each operation, a refused operation changes
/// neither the bytes nor the charge, and rollback restores the captured
/// charge. Hard links are excluded (their charge moves are Verus-proved in
/// `link_charge`).
#[cfg(test)]
mod disk_delta_paths {
    extern crate std;
    use crate::vfs::CowVfs;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    fn model_sum(m: &BTreeMap<&str, Vec<u8>>) -> usize {
        m.values().map(Vec::len).sum()
    }

    #[test]
    /// Open-but-unlinked files stay charged, a fork from a snapshot
    /// re-charges the orphans it adopts (`with_orphans_of`), and the
    /// last close refunds them (settled on the next would-be denial).
    #[test]
    fn orphans_stay_charged_and_refund_on_last_close() {
        let mut vfs = CowVfs::new(1000);
        let base = vfs.delta_bytes();
        vfs.write_file("/workspace", "a", &[1u8; 300]).unwrap();
        vfs.write_file("/workspace", "b", &[2u8; 200]).unwrap();
        let (_ka, ta) = vfs.open_handle("/workspace/a").unwrap();
        let (_kb, tb) = vfs.open_handle("/workspace/b").unwrap();
        vfs.unlink("/workspace", "a").unwrap();
        vfs.unlink("/workspace", "b").unwrap();
        assert_eq!(vfs.delta_bytes(), base + 500, "orphans keep their charge");
        assert!(vfs.write_file("/workspace", "c", &[0u8; 600]).is_err());
        let snap = vfs.snapshot();
        // Rollback re-charges the orphans still held (`rollback_counted`).
        vfs.write_file("/workspace", "z", &[3u8; 50]).unwrap();
        vfs.rollback(&snap);
        assert_eq!(vfs.delta_bytes(), base + 500, "rollback keeps held orphans");
        let child = vfs.fork_from(&snap);
        assert_eq!(child.delta_bytes(), 500, "fork re-charges adopted orphans");
        drop(child);
        drop((ta, tb));
        vfs.write_file("/workspace", "c", &[0u8; 600]).unwrap();
        assert_eq!(vfs.delta_bytes(), base + 600, "last close refunded");
        vfs.unlink("/workspace", "c").unwrap();
        assert_eq!(vfs.delta_bytes(), base);
    }

    fn delta_matches_model_on_every_path() {
        const QUOTA: usize = 600;
        const NAMES: [&str; 4] = ["a", "b", "c", "d"];
        for seed in 1..=40u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut vfs = CowVfs::new(QUOTA);
            let base = vfs.delta_bytes();
            let mut m: BTreeMap<&str, Vec<u8>> = BTreeMap::new();
            let mut saved: Option<(crate::vfs::VfsSnapshot, BTreeMap<&str, Vec<u8>>)> = None;
            let (mut refused, mut accepted) = (0u32, 0u32);
            let mut log: Vec<std::string::String> = Vec::new();
            for _ in 0..300 {
                let n = NAMES[(rng.next() % 4) as usize];
                let len = (rng.next() % 260) as usize;
                let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let before = vfs.delta_bytes();
                let op = rng.next() % 6;
                let ok = match op {
                    0 => vfs.write_file("/workspace", n, &data).is_ok().then(|| {
                        m.insert(n, data.clone());
                    }),
                    1 => {
                        let off = (rng.next() % 200) as usize;
                        let exists = m.contains_key(n);
                        let r = vfs.write_range("/workspace", n, off, &data).is_ok();
                        (r && (exists || vfs.read_file("/workspace", n).is_ok())).then(|| {
                            let f = m.entry(n).or_default();
                            // A zero-length pwrite does not extend (Linux).
                            if len > 0 && f.len() < off + len {
                                f.resize(off + len, 0);
                            }
                            if len > 0 {
                                f[off..off + len].copy_from_slice(&data);
                            }
                        })
                    }
                    // An empty append publishes nothing (no file is created).
                    2 => vfs.append_range("/workspace", n, &data).is_ok().then(|| {
                        if len > 0 || m.contains_key(n) {
                            m.entry(n).or_default().extend_from_slice(&data);
                        }
                    }),
                    3 => vfs.unlink("/workspace", n).is_ok().then(|| {
                        m.remove(n);
                    }),
                    4 => {
                        let to = NAMES[(rng.next() % 4) as usize];
                        vfs.rename("/workspace", n, to, false).is_ok().then(|| {
                            if n != to {
                                let v = m.remove(n).unwrap();
                                m.insert(to, v);
                            }
                        })
                    }
                    _ => {
                        if rng.next() % 2 == 0 {
                            saved = Some((vfs.snapshot(), m.clone()));
                            Some(())
                        } else if let Some((snap, sm)) = &saved {
                            vfs.rollback(snap);
                            m = sm.clone();
                            Some(())
                        } else {
                            None
                        }
                    }
                };
                if ok.is_some() {
                    accepted += 1;
                } else {
                    refused += 1;
                    assert_eq!(vfs.delta_bytes(), before, "refused op moved the charge");
                }
                log.push(std::format!(
                    "op{op} {n} len{len} ok={} delta={} model={:?}",
                    ok.is_some(),
                    vfs.delta_bytes(),
                    m.iter().map(|(k, v)| (*k, v.len())).collect::<Vec<_>>()
                ));
                assert_eq!(
                    vfs.delta_bytes(),
                    base + model_sum(&m),
                    "seed {seed}: {:#?}",
                    &log[log.len().saturating_sub(6)..]
                );
                assert!(vfs.delta_bytes() <= QUOTA);
                for (k, v) in &m {
                    let got = vfs.read_file("/workspace", k).unwrap_or_else(|e| {
                        panic!("{k}: {e:?} {:#?}", &log[log.len().saturating_sub(4)..])
                    });
                    assert_eq!(&*got, &v[..]);
                }
            }
            assert!(refused > 0 && accepted > 0);
            for n in NAMES {
                let _ = vfs.unlink("/workspace", n);
            }
            assert_eq!(vfs.delta_bytes(), base, "teardown left a charge");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_step_rolls_back_every_charge() {
        let mut q = TenantQuota::new([2, 10, 10, 10]);
        {
            let mut t = q.begin();
            t.charge(Resource::Fds, 3).unwrap();
            t.charge(Resource::Pids, 2).unwrap();
            assert_eq!(t.charge(Resource::Pids, 1), Err(QuotaErr::OverLimit));
        }
        assert_eq!(q, TenantQuota::new([2, 10, 10, 10]));
        let mut t = q.begin();
        t.charge(Resource::Pids, 2).unwrap();
        let r = t.commit();
        assert_eq!(q.get(Resource::Pids).used(), 2);
        q.release(r);
        assert_eq!(q, TenantQuota::new([2, 10, 10, 10]));
    }

    #[test]
    fn counter_refuses_overflow_and_underflow() {
        let mut c = Counter::new(u64::MAX);
        c.try_charge(u64::MAX).unwrap();
        assert!(c.try_charge(1).is_err());
        assert_eq!(c.used(), u64::MAX);
        c.set_max(1);
        assert!(c.try_charge(0).is_err());
        assert_eq!(c.reset(), u64::MAX);
        assert_eq!(c.used(), 0);
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn res(k: u8) -> Resource {
        match k % 4 {
            0 => Resource::Pids,
            1 => Resource::Fds,
            2 => Resource::MemFrames,
            _ => Resource::DiskBytes,
        }
    }

    /// Any charge either succeeds within the limit (used' = used + n <= max)
    /// or changes nothing; uncharge never goes negative; a successful
    /// charge followed by its uncharge restores the counter exactly.
    #[kani::proof]
    fn prove_counter_bounded_and_conserving() {
        let mut c = Counter {
            used: kani::any(),
            max: kani::any(),
        };
        let before = c;
        let n: u64 = kani::any();
        match c.try_charge(n) {
            Ok(()) => {
                assert!(c.used <= c.max);
                assert_eq!(c.used, before.used + n);
                assert!(c.uncharge(n));
                assert_eq!(c, before);
            }
            Err(_) => assert_eq!(c, before),
        }
        let m: u64 = kani::any();
        let u = c.used;
        if c.uncharge(m) {
            assert!(m <= u && c.used == u - m);
        } else {
            assert!(m > u && c.used == u);
        }
    }

    /// Rollback/conservation: a transaction of up to 4 symbolic charges
    /// across resources leaves the quota exactly as it found it when dropped
    /// uncommitted (success or failure partway), and when committed, releasing
    /// the receipt restores it exactly. A committed charge never exceeds any
    /// limit that held when it was made.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_txn_rolls_back_or_releases_exactly() {
        let mut q = TenantQuota::new([kani::any(), kani::any(), kani::any(), kani::any()]);
        for i in 0..NRES {
            q.c[i].used = kani::any();
            kani::assume(q.c[i].used <= q.c[i].max);
        }
        let start = q;
        let commit: bool = kani::any();
        let receipt = {
            let mut t = q.begin();
            let mut ok = true;
            for _ in 0..4 {
                if t.charge(res(kani::any()), kani::any()).is_err() {
                    ok = false;
                    break;
                }
            }
            if ok && commit { Some(t.commit()) } else { None }
        };
        match receipt {
            None => assert_eq!(q, start),
            Some(r) => {
                for i in 0..NRES {
                    assert!(q.c[i].used <= q.c[i].max);
                    assert_eq!(q.c[i].used, start.c[i].used + r.0[i]);
                }
                q.release(r);
                assert_eq!(q, start);
            }
        }
    }

    /// Two committed receipts on the same tenant may overlap on a resource.
    /// Releasing the older one first must preserve the younger charge, even
    /// after every limit is lowered below the outstanding usage.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_outstanding_receipts_release_independently() {
        let mut q = TenantQuota::new([u64::MAX; NRES]);
        for c in &mut q.c {
            c.used = kani::any();
        }
        let baseline = q;
        let mut issue = |r, n| {
            let mut t = q.begin();
            let ok = t.charge(r, n).is_ok();
            kani::assume(ok);
            t.commit()
        };
        let a = issue(res(kani::any()), kani::any());
        let keep_r = res(kani::any());
        let keep_n: u64 = kani::any();
        let b = issue(keep_r, keep_n);
        for c in &mut q.c {
            c.set_max(0);
        }
        q.release(a);
        for i in 0..NRES {
            let retained = if i == keep_r as usize { keep_n } else { 0 };
            assert_eq!(q.c[i].used(), baseline.c[i].used() + retained);
            assert_eq!(q.c[i].max(), 0);
        }
        q.release(b);
        for i in 0..NRES {
            assert_eq!(q.c[i].used(), baseline.c[i].used());
            assert_eq!(q.c[i].max(), 0);
        }
    }

    /// Ghost-counter proof of the `pids` state machine. A symbolic sequence
    /// of fork / clone-thread / thread-exit / exec / exit / reap events on up
    /// to 3 process slots, driven only through the production
    /// [`TaskLedger`] API with the counts `linux_abi::tasks` passes, keeps
    /// `used == live + extra threads + zombies`, never exceeds `max` on a
    /// successful spawn, and teardown audits exactly that count and leaves 0.
    /// Every path through a task-creation attempt conserves `pids`: for a
    /// symbolic ledger, a builder that fails at any of four points (the
    /// fork unwinds: id exhaustion, page-table ENOMEM, SETTID EFAULT,
    /// fd-table EMFILE) or succeeds, and arbitrary side effects on the rest
    /// of the caller's state, success charges exactly `n` within `max`,
    /// and over-limit or any build failure leaves the ledger unchanged.
    #[kani::proof]
    fn prove_spawn_attempt_conserves_every_path() {
        struct St {
            l: TaskLedger,
            other: u64,
        }
        let mut st = St {
            l: TaskLedger::new(kani::any()),
            other: kani::any(),
        };
        st.l.c.used = kani::any();
        let before = st.l;
        let n: u64 = kani::any();
        let fail_at: u8 = kani::any();
        let errs = [-11i64, -12, -14, -24];
        let r = TaskLedger::attempt(
            &mut st,
            |s| &mut s.l,
            n,
            |s| {
                s.other = kani::any();
                if (fail_at as usize) < errs.len() {
                    return Err(errs[fail_at as usize]);
                }
                Ok(s.other)
            },
        );
        match r {
            Ok(_) => {
                assert!(before.used() as u128 + n as u128 <= before.max() as u128);
                assert_eq!(st.l.used(), before.used() + n);
                assert!(st.l.used() <= st.l.max());
            }
            Err(e) => {
                assert!(errs.contains(&e));
                assert_eq!(st.l, before);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_pid_ledger_matches_tasks() {
        const N: usize = 3;
        // Ghost state per slot: 0 empty, 1 live, 2 zombie; extra threads.
        let mut st = [0u8; N];
        let mut thr = [0u64; N];
        let max: u64 = kani::any();
        kani::assume(max <= 8);
        let mut l = TaskLedger::new(max);
        let ghost = |st: &[u8; N], thr: &[u64; N]| -> u64 {
            let mut g = 0;
            for i in 0..N {
                if st[i] != 0 {
                    g += 1 + thr[i];
                }
            }
            g
        };
        for _ in 0..8 {
            let i = (kani::any::<u8>() as usize) % N;
            match kani::any::<u8>() % 7 {
                // fork/vfork into an empty slot; creation may still fail.
                0 if st[i] == 0 => {
                    if l.spawn(1).is_ok() {
                        assert!(l.used() <= l.max());
                        if kani::any() {
                            st[i] = 1;
                        } else {
                            l.abort_spawn(1);
                        }
                    }
                }
                // clone(CLONE_THREAD) in a live process.
                1 if st[i] == 1 => {
                    if l.spawn(1).is_ok() {
                        assert!(l.used() <= l.max());
                        thr[i] += 1;
                    }
                }
                // A non-last thread calls exit.
                2 if st[i] == 1 && thr[i] > 0 => {
                    l.threads_gone(1);
                    thr[i] -= 1;
                }
                // execve kills every other thread.
                3 if st[i] == 1 => {
                    l.threads_gone(thr[i]);
                    thr[i] = 0;
                }
                // exit_group / kill: process becomes a zombie.
                4 if st[i] == 1 => {
                    l.threads_gone(thr[i]);
                    thr[i] = 0;
                    st[i] = 2;
                }
                // wait4 reaps a zombie.
                5 if st[i] == 2 => {
                    l.reap();
                    st[i] = 0;
                }
                // pids.max write (tenant may lower it below usage).
                6 => l.set_max(kani::any::<u64>() % 9),
                _ => {}
            }
            assert_eq!(l.used(), ghost(&st, &thr));
        }
        let g = ghost(&st, &thr);
        assert!(l.teardown(g, max));
        assert_eq!(l.used(), 0);
        assert_eq!(l.max(), max);
    }

    /// Kernel-object conservation: any interleaving of up to 4 charges
    /// (limited or forced) and drops keeps `used == sum of live tokens`; a
    /// limited charge never succeeds past `max`; dropping every token
    /// returns usage to its start.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_obj_ledger_conserves() {
        static L: ObjLedger = ObjLedger::new(0);
        L.set_max(kani::any::<u64>() % 16);
        let mut live: [Option<KObj>; 4] = [None, None, None, None];
        let mut sum = 0u64;
        for i in 0..4 {
            let n = kani::any::<u64>() % 4;
            if kani::any() {
                let before = L.used();
                match L.charge(n) {
                    Ok(t) => {
                        assert!(L.used() <= L.max());
                        sum += n;
                        live[i] = Some(t);
                    }
                    Err(_) => assert_eq!(L.used(), before),
                }
            } else if kani::any() {
                live[i] = Some(L.charge_forced(n));
                sum += n;
            }
            if kani::any() {
                let j = (kani::any::<u8>() % 4) as usize;
                if let Some(t) = live[j].take() {
                    sum -= t.n;
                }
            }
            assert_eq!(L.used(), sum);
        }
        for t in live.iter_mut() {
            t.take();
        }
        assert_eq!(L.used(), 0);
    }

    /// Moving object references between holders must not move their charges.
    /// With distinct tenant ledgers, admission and eventual drop use only
    /// the originating ledger, even after both limits have been lowered.
    #[kani::proof]
    #[kani::unwind(3)]
    fn prove_object_tokens_refund_only_their_origin() {
        static A: ObjLedger = ObjLedger::new(0);
        static B: ObjLedger = ObjLedger::new(0);
        let admit = |ledger: &'static ObjLedger| {
            let (base, max, n): (u64, u64, u64) = kani::any();
            ledger.add_forced(base);
            ledger.set_max(max);
            let token = ledger.charge(n).ok();
            let expected = base.checked_add(n).filter(|&v| v <= max);
            assert_eq!(token.is_some(), expected.is_some());
            let used = expected.unwrap_or(base);
            assert_eq!(ledger.used(), used);
            (base, used, token)
        };
        let (a, charged_a, ta) = admit(&A);
        let (b, charged_b, tb) = admit(&B);
        assert_eq!(A.used(), charged_a);
        A.set_max(0);
        B.set_max(0);
        if kani::any() {
            drop(ta);
            assert_eq!((A.used(), B.used()), (a, charged_b));
            drop(tb);
        } else {
            drop(tb);
            assert_eq!((A.used(), B.used()), (charged_a, b));
            drop(ta);
        }
        assert_eq!((A.used(), B.used()), (a, b));
    }

    /// Duplicating a holder shares one charge; reconstructing an independent
    /// object on thaw adds another, even over a lowered limit. Neither
    /// refund can consume the baseline or the other object's live charge.
    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_shared_and_thawed_object_refunds() {
        use alloc::sync::Arc;

        static L: ObjLedger = ObjLedger::new(u64::MAX);
        let (base, n): (u64, u64) = kani::any();
        // The forced-add API requires the restored objects to be representable.
        let Some(one) = base.checked_add(n) else {
            return;
        };
        let Some(two) = one.checked_add(n) else {
            return;
        };
        L.add_forced(base);
        let original = Arc::new(L.charge(n).unwrap());
        let alias = Arc::clone(&original);
        L.set_max(0);
        let restored = L.charge_forced(n);
        assert_eq!(L.used(), two);
        drop(original);
        assert_eq!(L.used(), two);
        if kani::any() {
            drop(alias);
            assert_eq!(L.used(), one);
            drop(restored);
        } else {
            drop(restored);
            assert_eq!(L.used(), one);
            drop(alias);
        }
        assert_eq!(L.used(), base);
        assert_eq!(L.max(), 0);
    }

    /// Teardown releases everything, whatever was charged.
    #[kani::proof]
    fn prove_reset_releases_all() {
        let mut q = TenantQuota::new([kani::any(), kani::any(), kani::any(), kani::any()]);
        for i in 0..NRES {
            q.c[i].used = kani::any();
        }
        q.reset();
        for i in 0..NRES {
            assert_eq!(q.c[i].used, 0);
        }
    }
}
