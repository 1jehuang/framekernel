//! Live freeze/thaw/fork of a running process (ARCHITECTURE §5.4, phase 1).
//!
//! `freeze` captures the calling process (all its threads) at its syscall
//! boundary: register image (including the XSAVE area in `UserRegs`), a CoW
//! clone of its user PML4 (PTE copy only, frames shared read-only), the VMA
//! list, brk/mmap cursors, rlimits, signal state, cwd/exe and FD table, plus
//! an O(1) `VfsSnapshot` of the session namespace. `thaw` spawns a new child
//! of the caller from a snapshot: a second CoW clone of the frozen PML4 (the
//! snapshot stays reusable), a fresh pid, and a re-seeded CSPRNG before its
//! first return to Ring 3. The clone resumes at the frozen syscall with
//! `rax = 0`, exactly like a fork child.
//!
//! Each clone gets its own filesystem namespace (`TaskMeta::ns`), an O(1)
//! CoW fork of the frozen files shared by its fork/exec descendants and
//! dropped with its last task. `ROLLBACK` resets the caller's namespace.

use super::*;

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const EBUSY: i64 = 16;

/// One frozen process.
struct LiveSnapshot {
    /// Template context (fds, signals, cwd, rlimits, cursors, VMAs). Never runs.
    proc: ProcessContext,
    regs: UserRegs,
    /// Owned CoW clone of the frozen user address space.
    pml4: u64,
    vfs: crate::vfs::VfsSnapshot,
    frozen_mono_ns: u64,
    /// Pid that took the snapshot: only it (or its descendants' thaws) may use it.
    owner: i64,
}

static SNAPSHOTS: SpinLock<BTreeMap<u64, LiveSnapshot>> = SpinLock::new(BTreeMap::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);
/// Thawed filesystem namespace ids (0 is the session's own).
static NEXT_NS: AtomicU64 = AtomicU64::new(1);
/// `[acct]` timings: last freeze / thaw cost in ns.
static LAST_FREEZE_NS: AtomicU64 = AtomicU64::new(0);
static LAST_THAW_NS: AtomicU64 = AtomicU64::new(0);
/// Of `LAST_THAW_NS`: the CoW PML4 clone (+ lagged vvar remap).
static LAST_THAW_PML4_NS: AtomicU64 = AtomicU64::new(0);

/// Upper bound on live snapshots per kernel (each pins a PML4 and frames).
const MAX_SNAPSHOTS: usize = 64;

/// Freeze the caller. Returns the snapshot id; a thawed clone sees 0.
pub(in crate::linux_abi) fn freeze() -> SyscallAction {
    let t0 = now_ns();
    let mut regs = hal::syscall::current_user_regs();
    let mut g = CURRENT_PROC.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    if cur.task.vfork_parent.is_some() {
        // A vfork child borrows its parent's address space.
        return SyscallAction::Return(-EINVAL);
    }
    let mut snaps = SNAPSHOTS.lock();
    if snaps.len() >= MAX_SNAPSHOTS {
        return SyscallAction::Return(-ENOSPC);
    }
    let Some(pml4) = paging::clone_user_pml4(paging::active_pml4()) else {
        return SyscallAction::Return(-ENOMEM);
    };
    cur.flush_wbuf();
    let mut tmpl = spawn_child_context(cur, 0);
    tmpl.vmas = cur.vmas.clone();
    // Every thread: the caller resumes from `regs`; its siblings keep their
    // saved state (runnable, or parked in FUTEX_WAIT) and their tids, which
    // live in the frozen memory (pthread structs, robust/PI futex words).
    tmpl.threads = cur.threads.clone();
    tmpl.active_tid = cur.active_tid;
    tmpl.vpid = cur.vpid;
    tmpl.active_clear_tid = cur.active_clear_tid;
    tmpl.runnable = cur.runnable.clone();
    tmpl.futex_parked = cur.futex_parked.clone();
    regs.rax = 0;
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    snaps.insert(
        id,
        LiveSnapshot {
            proc: tmpl,
            regs,
            pml4,
            vfs: cur.vfs.snapshot(),
            frozen_mono_ns: t0,
            owner: cur.pid,
        },
    );
    LAST_FREEZE_NS.store(now_ns().saturating_sub(t0), Ordering::Relaxed);
    SyscallAction::Return(id as i64)
}

/// Spawn a runnable child of the caller from snapshot `id`; returns its pid.
pub(in crate::linux_abi) fn thaw(id: u64) -> SyscallAction {
    let t0 = now_ns();
    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(cur, &mut s);
    let snaps = SNAPSHOTS.lock();
    let Some(snap) = snaps.get(&id) else {
        return SyscallAction::Return(-ENOENT);
    };
    if snap.owner != cur.pid {
        return SyscallAction::Return(-EPERM);
    }
    // Clone the frozen tree: clone_user_pml4 only reads the active root.
    let tp = now_ns();
    let active = paging::active_pml4();
    paging::switch_pml4(snap.pml4);
    let child_pml4 = paging::clone_user_pml4(snap.pml4);
    if let Some(c) = child_pml4 {
        // The clone's MONOTONIC lags: its vDSO must take the syscall.
        paging::switch_pml4(c);
        crate::vdso::use_lagged_vvar_current();
    }
    paging::switch_pml4(active);
    LAST_THAW_PML4_NS.store(now_ns().saturating_sub(tp), Ordering::Relaxed);
    let Some(child_pml4) = child_pml4 else {
        return SyscallAction::Return(-ENOMEM);
    };
    let pid = alloc_pid();
    // Re-seeds the CSPRNG (spawn_child_context) before any Ring 3 return.
    let mut child = spawn_child_context(&snap.proc, pid);
    child.vmas = snap.proc.vmas.clone();
    let frozen_for = now_ns().saturating_sub(snap.frozen_mono_ns);
    child.threads = snap.proc.threads.clone();
    child.active_tid = snap.proc.active_tid;
    // Per-clone pid namespace: it keeps seeing the frozen pid and tids.
    child.vpid = snap.proc.vpid;
    child.active_clear_tid = snap.proc.active_clear_tid;
    child.runnable = snap.proc.runnable.clone();
    child.futex_parked = snap.proc.futex_parked.clone();
    // Sibling timeouts exclude the frozen interval, like CLOCK_MONOTONIC.
    let shift = |d: &mut Option<u64>| *d = d.map(|t| t.saturating_add(frozen_for));
    for t in child.runnable.iter_mut() {
        shift(&mut t.wait_deadline);
    }
    for (_, d, t) in child.futex_parked.iter_mut() {
        shift(d);
        shift(&mut t.wait_deadline);
    }
    // Pipes/sockets reaching live processes outside the clone are cut.
    child.sever_external_fds();
    child.task.parent = cur.pid;
    child.task.pml4 = child_pml4;
    child.task.owns_pml4 = true;
    // Clocks (Linux suspend semantics, timens style): the frozen interval
    // is excluded from the clone's CLOCK_MONOTONIC, so it resumes at the
    // value it had at freeze and never goes backward; BOOTTIME and REALTIME
    // include it. A live (same-boot) thaw keeps REALTIME: it is the same
    // TSC-anchored wall clock, and a CMOS read cost ~0.57 ms per thaw. Only
    // a cross-boot restore (phase 3) calls `resync_realtime`.
    child.mono_lag = snap
        .proc
        .mono_lag
        .saturating_add(now_ns().saturating_sub(snap.frozen_mono_ns));
    // Its own filesystem namespace, starting at the frozen files (O(1)).
    let ns = NEXT_NS.fetch_add(1, Ordering::Relaxed);
    child.task.ns = ns;
    let vfs = cur.vfs.fork_from(&snap.vfs);
    s.namespaces.insert(ns, vfs);
    ns_get(&mut s, ns);
    let regs = snap.regs;
    drop(snaps);
    s.parked.insert(pid, Parked { proc: child, regs });
    s.rq.enqueue((pid, 0));
    LAST_THAW_NS.store(now_ns().saturating_sub(t0), Ordering::Relaxed);
    SyscallAction::Return(pid)
}

/// `[acct]` stats: `[last_freeze_ns, last_thaw_ns, live_snapshots, thaw_pml4_ns]`.
pub(in crate::linux_abi) fn stats() -> [u64; 4] {
    [
        LAST_FREEZE_NS.load(Ordering::Relaxed),
        LAST_THAW_NS.load(Ordering::Relaxed),
        SNAPSHOTS.lock().len() as u64,
        LAST_THAW_PML4_NS.load(Ordering::Relaxed),
    ]
}

/// Roll the session namespace back to snapshot `id`'s files.
pub(in crate::linux_abi) fn rollback_files(id: u64) -> i64 {
    let mut g = CURRENT_PROC.lock();
    let Some(cur) = g.as_mut() else {
        return -ENOSYS;
    };
    let snaps = SNAPSHOTS.lock();
    match snaps.get(&id) {
        Some(snap) if snap.owner == cur.pid => {
            cur.wbuf = None;
            cur.vfs.rollback(&snap.vfs);
            0
        }
        Some(_) => -EPERM,
        None => -ENOENT,
    }
}

/// Free snapshot `id` (its PML4 and every frame no clone still shares).
pub(in crate::linux_abi) fn drop_snapshot(id: u64, caller: i64) -> i64 {
    let mut snaps = SNAPSHOTS.lock();
    match snaps.get(&id) {
        Some(snap) if snap.owner != caller => return -EPERM,
        None => return -ENOENT,
        Some(_) => {}
    }
    let mut snap = snaps.remove(&id).expect("checked above");
    drop(snaps);
    snap.proc.close_all_fds();
    if paging::destroy_user_pml4(snap.pml4).is_err() {
        return -EBUSY;
    }
    0
}
