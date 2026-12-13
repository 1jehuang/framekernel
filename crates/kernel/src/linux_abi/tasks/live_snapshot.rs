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

mod image_io;
mod pipe_generation;
pub(in crate::linux_abi) use image_io::{export, import, MAX_IMAGE};

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const EIO: i64 = 5;
const EBUSY: i64 = 16;
const ESRCH: i64 = 3;

/// One frozen process.
struct LiveSnapshot {
    /// Template context (fds, signals, cwd, rlimits, cursors, VMAs). Never runs.
    proc: ProcessContext,
    regs: UserRegs,
    /// Owned CoW clone of the frozen user address space.
    pml4: u64,
    vfs: crate::vfs::VfsSnapshot,
    frozen_mono_ns: u64,
    fresh_pipe_floor: Option<u64>,
    /// Pid that took the snapshot: only it (or its descendants' thaws) may use it.
    owner: i64,
    /// Session epoch it was taken in (`snap_scope::may_resolve`).
    epoch: u64,
    /// Frozen descendants, parents first (empty unless `FREEZE_TREE`).
    members: Vec<Member>,
    /// Unreaped zombies of the tree: `(parent index, vpid, status)`.
    zombies: Vec<(usize, i64, i32)>,
    /// File `MAP_SHARED` VMAs (their `shm` is `None` in the templates):
    /// `(proc index in [root, members..], vma index, handle key)`. A thaw
    /// maps each to the clone namespace's object of that inode.
    /// (process, VMA start, handle key) of each shared file mapping.
    file_shm: Vec<(usize, u64, alloc::string::String)>,
}

type ShmArc = alloc::sync::Arc<super::super::shm_anon::ShmObject>;

/// Replace each anonymous `MAP_SHARED` object in `procs` with a snapshot
/// of it (one per distinct object, so sharing within the set is kept).
/// `None` if a snapshot could not take its frame references.
fn snapshot_shm<'a>(procs: impl Iterator<Item = &'a mut ProcessContext>) -> Option<()> {
    let mut map: Vec<(ShmArc, ShmArc)> = Vec::new();
    for p in procs {
        for v in p.mm().vmas.iter_mut() {
            let Some(o) = v.shm.as_ref().filter(|o| o.file.is_none()) else {
                continue;
            };
            let new = match map.iter().find(|(a, _)| alloc::sync::Arc::ptr_eq(a, o)) {
                Some((_, n)) => n.clone(),
                None => {
                    let n = alloc::sync::Arc::new(o.snapshot()?);
                    map.push((o.clone(), n.clone()));
                    n
                }
            };
            v.shm = Some(new);
        }
    }
    Some(())
}

/// Write-protect every mapping of the anonymous shared objects of `procs`
/// in every address space that maps them (`all`), so a later write copies
/// rather than changing frames a snapshot holds. Done (and flushed) before
/// `snapshot_shm` takes references. `false`: out of memory unsharing a
/// lazily shared page table, so some mapping may still be writable.
#[must_use]
fn protect_shm(cur: &ProcessContext, all: &[&ProcessContext]) -> bool {
    let mut ok = true;
    let mut objs: Vec<ShmArc> = Vec::new();
    for p in core::iter::once(cur).chain(all.iter().copied()) {
        for o in p.mm().vmas.iter().filter_map(|v| v.shm.as_ref()) {
            if o.file.is_none() && !objs.iter().any(|x| alloc::sync::Arc::ptr_eq(x, o)) {
                objs.push(o.clone());
            }
        }
    }
    for o in &objs {
        let procs = core::iter::once(cur).chain(all.iter().copied());
        in_each_mapper(procs, o, |v| {
            let ro = PageFlags(v.flags.0 & !paging::FLAG_WRITABLE);
            let n = (v.end - v.start) / PAGE_SIZE;
            if paging::try_protect_range(v.start, n, ro, |_, _| {}).is_err() {
                ok = false;
            }
        });
    }
    ok
}

/// Drop every `MAP_SHARED` leaf from the address space `pml4` (a frozen
/// clone): thawed clones fault shared pages through their own objects.
/// `false`: out of memory unsharing a page table of the clone.
#[must_use]
fn strip_shm(p: &ProcessContext, pml4: u64) -> bool {
    if !p.has_shm() {
        return true;
    }
    let mut ok = true;
    let active = paging::active_pml4();
    paging::switch_pml4(pml4);
    for v in p.mm().vmas.iter().filter(|v| v.shm.is_some()) {
        let n = (v.end - v.start) / PAGE_SIZE;
        if paging::try_unmap_owned_range(v.start, n, mm::dealloc_frame).is_err() {
            ok = false;
            break;
        }
    }
    paging::switch_pml4(active);
    ok
}

/// Take file `MAP_SHARED` objects out of a template (`proc` index `pi`).
fn take_file_shm(
    p: &mut ProcessContext,
    pi: usize,
    out: &mut Vec<(usize, u64, alloc::string::String)>,
) -> Option<()> {
    for v in p.mm().vmas.iter_mut() {
        if let Some(o) = v.shm.take_if(|o| o.file.is_some()) {
            // The frozen bytes (images name the file by this payload).
            o.writeback_snapshot().then_some(())?;
            v.file_data = Some(o.file_data()?);
            let f = o.file.as_ref().expect("file object");
            out.push((pi, v.start, f.key.clone()));
        }
    }
    Some(())
}

/// Runtime handles belong to the scheduler root, not to a portable principal.
/// Keeping the store alive lets freeze/import release SCHED while building a template.
pub(super) struct Store {
    snapshots: SpinLock<Table>,
    namespace_ids: namespace::NamespaceIds,
    freeze_ns: AtomicU64,
    thaw_ns: AtomicU64,
    thaw_pml4_ns: AtomicU64,
}
struct Table {
    retired: bool,
    /// Boxed: by-value snapshots made B-tree inserts ~30 KiB of debug
    /// frames on the syscall slice (scripts/check-stack-frames.py).
    entries: BTreeMap<u64, Box<LiveSnapshot>>,
    scope: crate::snap_scope::SnapScope,
}
mod namespace;
impl Store {
    pub(super) fn new() -> Self {
        Self {
            snapshots: SpinLock::new(Table {
                retired: false,
                entries: BTreeMap::new(),
                scope: crate::snap_scope::SnapScope::new(),
            }),
            namespace_ids: namespace::NamespaceIds::new(),
            freeze_ns: AtomicU64::new(0),
            thaw_ns: AtomicU64::new(0),
            thaw_pml4_ns: AtomicU64::new(0),
        }
    }
    /// Drain only the retiring root after its CPUs have quiesced.
    pub(super) fn end_session(&self) {
        let snaps = {
            let mut table = self.snapshots.lock();
            table.retired = true;
            table.scope.end_session();
            core::mem::take(&mut table.entries)
        };
        for (_, mut snap) in snaps {
            snap.proc.close_all_fds();
            for m in snap.members.iter_mut() {
                m.proc.close_all_fds();
                let _ = paging::destroy_user_pml4(m.pml4);
            }
            let _ = paging::destroy_user_pml4(snap.pml4);
        }
        self.namespace_ids.reset();
    }
}

impl Table {
    // An importer may retain the Arc while it validates a template. A
    // detached store must never acquire new PML4s after its final drain.
    fn allocate(&mut self) -> Option<(u64, u64)> {
        self.scope
            .alloc(self.retired, self.entries.len(), MAX_SNAPSHOTS)
    }
    /// Always check the owner and epoch from the same root's table.
    fn resolve(&self, id: u64, caller: i64) -> Result<&LiveSnapshot, i64> {
        let snap = self.entries.get(&id).ok_or(-ENOENT)?;
        if !crate::snap_scope::may_resolve(snap.owner, snap.epoch, caller, self.scope.epoch) {
            return Err(-EPERM);
        }
        Ok(snap)
    }
}

fn current_store() -> Option<Arc<Store>> {
    SCHED.lock().life.snapshots.clone()
}
/// Upper bound on live snapshots per kernel (each pins a PML4 and frames).
const MAX_SNAPSHOTS: usize = 64;

/// A frozen descendant of the snapshot's root process (`FREEZE_TREE`).
struct Member {
    proc: ProcessContext,
    /// Its parked register image: a preempted point, or a blocking syscall
    /// rewound for re-issue (continuation-style, see `tasks`).
    regs: UserRegs,
    pml4: u64,
    /// Index of its parent in `[root, members..]`.
    parent: usize,
}

/// Template of `p` for a snapshot or clone `pid`: everything but the address
/// space, including every thread (the caller resumes from its own regs; its
/// siblings keep their saved state, runnable or parked in `FUTEX_WAIT`, and
/// their tids, which live in the frozen memory).
fn capture(p: &ProcessContext, pid: i64, inet_ns: inet_sys::InetNamespace) -> ProcessContext {
    // Re-seeds the CSPRNG (spawn_child_context) before any Ring 3 return.
    // Kernel-held template: its fd copy is charged but never refused.
    let Ok(mut c) = spawn_child_context_with(p, pid, true, inet_ns) else {
        unreachable!("forced fd charge cannot fail")
    };
    c.set_mm(p.mm().clone());
    c.threads = p.threads.clone();
    c.active_tid = p.active_tid;
    // Per-clone pid namespace: it keeps seeing the frozen pid and tids.
    c.vpid = p.vpid;
    c.active_clear_tid = p.active_clear_tid;
    c.runnable = p.runnable.clone();
    c.futex_parked = p.futex_parked.clone();
    c.mono_lag = p.mono_lag;
    c
}

/// A snapshot handle is not a delegation of the capabilities held at freeze.
/// Apply both ceilings to every member before it can enter the run queue.
fn capture_for_thaw(
    src: &ProcessContext,
    pid: i64,
    ns: inet_sys::InetNamespace,
    caller: &ProcessContext,
) -> ProcessContext {
    let mut child = capture(src, pid, ns);
    child.caps.limit_on_thaw(caller.caps);
    if child.snapshot_principal != caller.snapshot_principal {
        child.snapshot_principal = None;
    }
    child
}

/// CoW clone of the user address space rooted at `pml4` (read while active).
fn clone_space(pml4: u64, lagged_vvar: bool) -> Option<u64> {
    let active = paging::active_pml4();
    paging::switch_pml4(pml4);
    let c = paging::clone_user_pml4(pml4);
    if let (Some(c), true) = (c, lagged_vvar) {
        // The clone's MONOTONIC lags: its vDSO must take the syscall.
        paging::switch_pml4(c);
        crate::vdso::use_lagged_vvar_current();
    }
    paging::switch_pml4(active);
    c
}

/// `FREEZE` flag: also freeze every live descendant process (a process tree).
pub(in crate::linux_abi) const FREEZE_TREE: u64 = 1;

/// Whether a descendant of `root` is on some CPU right now (not parked).
fn running_in_tree(s: &Sched, root: i64) -> bool {
    crate::freeze_gate::running_in_tree(
        s.parked.values().map(|p| (p.proc.pid, p.proc.task.parent)),
        s.running.iter().flatten().map(|e| (e.0, e.1)),
        root,
    )
}

/// Freeze the caller (with `FREEZE_TREE`, also its live descendants).
/// Returns the snapshot id; a thawed clone sees 0.
pub(in crate::linux_abi) fn freeze(flags: u64) -> SyscallAction {
    let t0 = now_ns();
    if flags & !FREEZE_TREE != 0 {
        return SyscallAction::Return(-EINVAL);
    }
    let mut regs = hal::syscall::current_user_regs();
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(cur, &mut s);
    if cur.task.vfork_parent.is_some() || cur.mm_shared() {
        // A vfork child or CLONE_VM sharer shares its address space with a
        // process the snapshot would not own.
        return SyscallAction::Return(-EINVAL);
    }
    // Descendants in tree order (a parent before its children).
    let mut order: Vec<i64> = Vec::new();
    let mut tree_zombies: Vec<(usize, i64, i32)> = Vec::new();
    if flags & FREEZE_TREE != 0 {
        // A descendant still on another CPU is not parked yet and would be
        // silently left out: wait for it to park (syscall block or tick).
        let limit = now_ns().saturating_add(1_000_000_000);
        while running_in_tree(&s, cur.pid) {
            if now_ns() > limit {
                return SyscallAction::Return(-EBUSY);
            }
            s.unlocked(|| {
                // IF=0: keep answering that CPU's shootdowns meanwhile.
                hal::tlb::service_pending();
                core::hint::spin_loop();
            });
        }
        let mut i = 0;
        let mut pids = alloc::vec![cur.pid];
        while i < pids.len() {
            let parent = pids[i];
            for p in s.parked.values() {
                if p.proc.task.parent == parent {
                    // vfork pairs share one address space; other namespaces
                    // are not part of this snapshot's files.
                    if p.proc.task.vfork_parent.is_some()
                        || p.proc.mm_shared()
                        || p.proc.task.ns != cur.task.ns
                    {
                        return SyscallAction::Return(-EINVAL);
                    }
                    pids.push(p.proc.pid);
                }
            }
            for z in s.zombies.iter().filter(|z| z.0 == parent) {
                tree_zombies.push((i, z.3, z.2));
            }
            i += 1;
        }
        order = pids.split_off(1);
    }
    // Leased threads run on other CPUs: take them back so the snapshot
    // holds every thread (THREAD-SMP step 4).
    let hs = lease::reclaim(&mut s, cur.task.pml4, cur.pid);
    lease::restore(cur, hs);
    for pid in order.iter().copied() {
        let Some(pml4) = s.parked.get(&pid).map(|p| p.proc.task.pml4) else {
            continue;
        };
        let hs = lease::reclaim(&mut s, pml4, pid);
        if let Some(p) = s.parked.get_mut(&pid) {
            lease::restore(&mut p.proc, hs);
        }
    }
    // MAP_SHARED memory: file pages are written back into the frozen files
    // (`vfs.snapshot`); anonymous objects are snapshotted copy-on-write
    // after every live mapping of them is write-protected (here, before the
    // PML4 clones, so the clones inherit read-only leaves).
    let any_shm = cur.has_shm() || order.iter().any(|p| s.parked[p].proc.has_shm());
    if any_shm {
        let others: Vec<&ProcessContext> = s.parked.values().map(|p| &*p.proc).collect();
        // Leaves already made read-only just refault writable: harmless.
        if !protect_shm(cur, &others) {
            return SyscallAction::Return(-ENOMEM);
        }
    }
    // `ensure_session` adopted one; a missing store is an errno, not a panic.
    let Some(store) = s.life.snapshots.clone() else {
        return SyscallAction::Return(-ENOSYS);
    };
    let mut snaps = store.snapshots.lock();
    let Some((id, epoch)) = snaps.allocate() else {
        return SyscallAction::Return(-ENOSPC);
    };
    let Some(pml4) = paging::clone_user_pml4(paging::active_pml4()) else {
        return SyscallAction::Return(-ENOMEM);
    };
    // A snapshot carries process state, not the launcher's network grants.
    let inet_ns = inet_sys::new_namespace();
    let mut members: Vec<Member> = Vec::with_capacity(order.len());
    let mut index = alloc::vec![cur.pid];
    for pid in &order {
        let p = &s.parked[pid];
        // Verified first match (`freeze_gate::parent_slot`): below this slot.
        // `order` is parents-first, so `None` is unreachable; fail with an
        // errno rather than panic if that invariant ever breaks.
        let Some(parent) = crate::freeze_gate::parent_slot(&index, p.proc.task.parent) else {
            for m in members {
                let _ = paging::destroy_user_pml4(m.pml4);
            }
            let _ = paging::destroy_user_pml4(pml4);
            return SyscallAction::Return(-ESRCH);
        };
        let Some(m4) = clone_space(p.proc.task.pml4, false) else {
            for m in members {
                let _ = paging::destroy_user_pml4(m.pml4);
            }
            let _ = paging::destroy_user_pml4(pml4);
            return SyscallAction::Return(-ENOMEM);
        };
        if !strip_shm(&p.proc, m4) {
            let _ = paging::destroy_user_pml4(m4);
            for m in members {
                let _ = paging::destroy_user_pml4(m.pml4);
            }
            let _ = paging::destroy_user_pml4(pml4);
            return SyscallAction::Return(-ENOMEM);
        }
        members.push(Member {
            proc: capture(&p.proc, 0, inet_ns.clone()),
            regs: p.regs,
            pml4: m4,
            parent,
        });
        index.push(*pid);
    }
    drop(s);
    if !strip_shm(cur, pml4) {
        for m in members {
            let _ = paging::destroy_user_pml4(m.pml4);
        }
        let _ = paging::destroy_user_pml4(pml4);
        return SyscallAction::Return(-ENOMEM);
    }
    cur.flush_wbuf();
    let mut tmpl = capture(cur, 0, inet_ns);
    {
        let mut templates: Vec<_> = core::iter::once(&mut tmpl)
            .chain(members.iter_mut().map(|m| &mut m.proc))
            .collect();
        ProcessContext::detach_snapshot_fds(&mut templates, true);
    }
    let mut file_shm = Vec::new();
    let frozen = (|| {
        if any_shm {
            take_file_shm(&mut tmpl, 0, &mut file_shm).ok_or(EIO)?;
            for (i, m) in members.iter_mut().enumerate() {
                take_file_shm(&mut m.proc, i + 1, &mut file_shm).ok_or(EIO)?;
            }
            let procs = core::iter::once(&mut tmpl).chain(members.iter_mut().map(|m| &mut m.proc));
            snapshot_shm(procs).ok_or(ENOMEM)?;
        }
        cur.vfs.try_snapshot().ok_or(EIO)
    })();
    let vfs = match frozen {
        Ok(vfs) => vfs,
        Err(errno) => {
            drop(snaps);
            tmpl.close_all_fds();
            for mut m in members {
                m.proc.close_all_fds();
                let _ = paging::destroy_user_pml4(m.pml4);
            }
            let _ = paging::destroy_user_pml4(pml4);
            return SyscallAction::Return(-errno);
        }
    };
    regs.rax = 0;
    snaps.entries.insert(
        id,
        Box::new(LiveSnapshot {
            proc: tmpl,
            regs,
            pml4,
            vfs,
            frozen_mono_ns: t0,
            // Place the cut in the same AcqRel RMW order as successful
            // serial issues, without consuming a serial, even at MAX.
            // This orders allocation, not subsequent FD installation.
            fresh_pipe_floor: Some(PIPE_SERIAL.fetch_add(0, Ordering::AcqRel)),
            owner: cur.pid,
            epoch,
            members,
            zombies: tree_zombies,
            file_shm,
        }),
    );
    store
        .freeze_ns
        .store(now_ns().saturating_sub(t0), Ordering::Relaxed);
    SyscallAction::Return(id as i64)
}

/// Spawn a runnable child of the caller from snapshot `id` (and, for a tree
/// snapshot, its descendants under it); returns the root clone's pid.
pub(in crate::linux_abi) fn thaw(id: u64, bind: Option<(u32, u32)>) -> SyscallAction {
    let t0 = now_ns();
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(cur, &mut s);
    // `ensure_session` adopted one; a missing store is an errno, not a panic.
    let Some(store) = s.life.snapshots.clone() else {
        return SyscallAction::Return(-ENOSYS);
    };
    let snaps = store.snapshots.lock();
    let snap = match snaps.resolve(id, cur.pid) {
        Ok(s) => s,
        Err(e) => return SyscallAction::Return(e),
    };
    // Validate both capabilities under the caller lock before reserving any
    // child resources. Imported snapshots have no live pipe generation.
    let pipes = if let Some((input, output)) = bind {
        let ([member], Some(floor)) = (snap.members.as_slice(), snap.fresh_pipe_floor) else {
            return SyscallAction::Return(-EINVAL);
        };
        if !matches!(member.proc.fds.get(0), Some(Some(FdEntry::PipeRead(_))))
            || !matches!(member.proc.fds.get(1), Some(Some(FdEntry::PipeWrite(_))))
        {
            return SyscallAction::Return(-EINVAL);
        }
        let (Some(Some(FdEntry::PipeRead(r))), Some(Some(FdEntry::PipeWrite(w)))) =
            (cur.fds.get(input as usize), cur.fds.get(output as usize))
        else {
            return SyscallAction::Return(-EBADF);
        };
        // Lock each endpoint separately, including when both fds alias one pipe.
        let input_serial = r.0.lock().serial;
        let output_serial = w.lock().serial;
        if !pipe_generation::eligible(floor, input_serial, output_serial, Arc::ptr_eq(&r.0, w)) {
            return SyscallAction::Return(-EINVAL);
        }
        Some((r.clone(), w.clone()))
    } else {
        None
    };
    let Some(ns) = store.namespace_ids.allocate() else {
        return SyscallAction::Return(-EAGAIN);
    };
    let tp = now_ns();
    // pids.max: the whole thawed tree (members and frozen zombies) is
    // charged up front, all or nothing; a failed clone refunds it.
    let ntasks = 1
        + snap.members.len() as u64
        + snap.zombies.len() as u64
        + extra_threads(&snap.proc)
        + snap
            .members
            .iter()
            .map(|m| extra_threads(&m.proc))
            .sum::<u64>();
    // pids.max: one n-task charge, refunded by `attempt` on every failure.
    let result = crate::quota::TaskLedger::attempt(
        &mut *s,
        |s| &mut s.pids,
        ntasks,
        |s| {
            // Ids for every thawed process and frozen zombie, reserved up front.
            let nids = 1 + snap.members.len() as u64 + snap.zombies.len() as u64;
            let mut next_id = s.life.ids.alloc_n(nids).ok_or(-EAGAIN)?;
            let mut take_id = || {
                let p = next_id;
                next_id += 1;
                p
            };
            let mut spaces: Vec<u64> = Vec::with_capacity(1 + snap.members.len());
            for m4 in core::iter::once(snap.pml4).chain(snap.members.iter().map(|m| m.pml4)) {
                match clone_space(m4, true) {
                    Some(c) => spaces.push(c),
                    None => {
                        for c in spaces {
                            let _ = paging::destroy_user_pml4(c);
                        }
                        return Err(-ENOMEM);
                    }
                }
            }
            store
                .thaw_pml4_ns
                .store(now_ns().saturating_sub(tp), Ordering::Relaxed);
            // Clocks (Linux suspend semantics, timens style): the frozen interval
            // is excluded from the clones' CLOCK_MONOTONIC, so they resume at the
            // value they had at freeze and never go backward; BOOTTIME and REALTIME
            // include it. A live (same-boot) thaw keeps REALTIME: it is the same
            // TSC-anchored wall clock, and a CMOS read cost ~0.57 ms per thaw. Only
            // an IMPORT (possibly cross-boot) calls `resync_realtime`. `mono_lag` is
            // wrapping: an imported clone on a younger boot leads instead of lags.
            let thaw_now = now_ns();
            // Its own filesystem namespace, starting at the frozen files (O(1)),
            // shared by the whole thawed tree.
            let vfs = cur.vfs.fork_from(&snap.vfs);
            // Slot `i` resumes from captured frame `i` (verified
            // `freeze_gate::thaw_frames`, the image `lemma_thaw_image` restores).
            let member_frames: Vec<(UserRegs, usize)> =
                snap.members.iter().map(|m| (m.regs, m.parent)).collect();
            let frames = crate::freeze_gate::thaw_frames(snap.regs, &member_frames);
            let procs = core::iter::once(&snap.proc).chain(snap.members.iter().map(|m| &m.proc));
            let srcs = procs.zip(frames).map(|(p, (r, parent))| (p, r, parent));
            let mut tree: Vec<(ProcessContext, UserRegs)> = Vec::with_capacity(spaces.len());
            // Neither the restorer's nor the captured process's grants authorize a clone.
            let inet_ns = inet_sys::new_namespace();
            for ((src, regs, parent), pml4) in srcs.zip(spaces) {
                let pid = take_id();
                let mut child = capture_for_thaw(src, pid, inet_ns.clone(), cur);
                // Proved to resume at the frozen CLOCK_MONOTONIC on every path
                // (clock::kani_proofs::prove_thaw_clock_resumes_exactly_and_never_goes_back).
                child.mono_lag =
                    crate::clock::thaw_mono_lag(src.mono_lag, snap.frozen_mono_ns, thaw_now);
                // Sibling timeouts exclude the frozen interval, like CLOCK_MONOTONIC.
                let shift = |d: &mut Option<u64>| {
                    *d = crate::clock::rebase_wait_deadline(*d, snap.frozen_mono_ns, thaw_now);
                };
                for t in child.runnable.iter_mut() {
                    shift(&mut t.wait_deadline);
                }
                for (_, d, t) in child.futex_parked.iter_mut() {
                    shift(d);
                    shift(&mut t.wait_deadline);
                }
                child.task.parent = if parent == usize::MAX {
                    cur.pid
                } else {
                    tree[parent].0.pid
                };
                child.task.pml4 = pml4;
                child.task.owns_pml4 = true;
                child.task.ns = ns;
                child.vfs = vfs.share();
                tree.push((child, regs));
            }
            finish_thaw(
                s,
                tree,
                |tree| {
                    // Object snapshots can fail after cloning some members. The tree is
                    // private until every shared mapping is ready.
                    snapshot_shm(tree.iter_mut().map(|t| &mut t.0))?;
                    for (pi, vi, key) in &snap.file_shm {
                        let o = super::super::shm_file::get_or_create(&vfs, key);
                        if let Some(v) = tree[*pi].0.mm().vmas.find_mut(*vi) {
                            v.shm = o;
                        }
                    }
                    // Pipes/sockets reaching live processes outside the tree are cut; those
                    // between its members are copied and stay connected.
                    {
                        let mut procs: Vec<&mut ProcessContext> =
                            tree.iter_mut().map(|t| &mut t.0).collect();
                        ProcessContext::sever_external_fds(&mut procs);
                        if let Some((r, w)) = pipes {
                            let worker = &mut procs[1];
                            *worker.fds.entry_mut(0)? = FdEntry::PipeRead(r);
                            let out = worker.fds.entry_mut(1)?;
                            if let FdEntry::PipeWrite(old) = out {
                                let mut p = old.lock();
                                p.writers = p.writers.saturating_sub(1);
                            }
                            w.lock().writers += 1;
                            *out = FdEntry::PipeWrite(w);
                        }
                    }
                    Some(())
                },
                |tree, s| {
                    // Frozen zombies stay waitable by their (cloned) parents.
                    for &(parent, vpid, status) in &snap.zombies {
                        let zp = tree[parent].0.pid;
                        s.zombies.push((zp, take_id(), status, vpid));
                    }
                },
                |space| {
                    let _ = paging::destroy_user_pml4(space);
                },
            )
        },
    );
    drop(snaps);
    if result.is_ok() {
        store
            .thaw_ns
            .store(now_ns().saturating_sub(t0), Ordering::Relaxed);
    }
    SyscallAction::Return(result.unwrap_or_else(|errno| errno))
}

type ThawTree = Vec<(ProcessContext, UserRegs)>;

/// Publish one namespace reference per live process, never per reserved pid
/// (which would also count threads and zombies), and only after preparation.
fn finish_thaw(
    s: &mut Sched,
    mut tree: ThawTree,
    prepare: impl FnOnce(&mut ThawTree) -> Option<()>,
    publish_zombies: impl FnOnce(&ThawTree, &mut Sched),
    mut destroy_space: impl FnMut(u64),
) -> Result<i64, i64> {
    if prepare(&mut tree).is_none() {
        for (proc, _) in tree {
            destroy_space(proc.task.pml4);
        }
        return Err(-ENOMEM);
    }
    // Fallible preparation has no access to the live scheduler.
    publish_zombies(&tree, s);
    let root = tree[0].0.pid;
    for (proc, regs) in tree {
        let pid = proc.pid;
        ns_get(s, proc.task.ns);
        s.parked.insert(pid, Parked::boxed(proc, regs));
        s.rq.enqueue((pid, 0));
    }
    Ok(root)
}

/// `[acct]` stats: `[last_freeze_ns, last_thaw_ns, live_snapshots, thaw_pml4_ns]`.
pub(in crate::linux_abi) fn stats() -> [u64; 4] {
    let Some(store) = current_store() else {
        return [0; 4];
    };
    #[cfg(feature = "retained-probe")]
    retained_probe::sample(&store);
    [
        store.freeze_ns.load(Ordering::Relaxed),
        store.thaw_ns.load(Ordering::Relaxed),
        store.snapshots.lock().entries.len() as u64,
        store.thaw_pml4_ns.load(Ordering::Relaxed),
    ]
}

/// Roll the session namespace back to snapshot `id`'s files.
pub(in crate::linux_abi) fn rollback_files(id: u64) -> i64 {
    let mut g = cur_proc().lock();
    let Some(cur) = g.as_mut() else {
        return -ENOSYS;
    };
    let Some(store) = current_store() else {
        return -ENOENT;
    };
    let snaps = store.snapshots.lock();
    match snaps.resolve(id, cur.pid) {
        Ok(snap) => {
            cur.vfs.rollback(&snap.vfs);
            0
        }
        Err(e) => e,
    }
}

/// Free snapshot `id` (its PML4 and every frame no clone still shares).
pub(in crate::linux_abi) fn drop_snapshot(id: u64, caller: i64) -> i64 {
    let Some(store) = current_store() else {
        return -ENOENT;
    };
    let mut snaps = store.snapshots.lock();
    if let Err(e) = snaps.resolve(id, caller) {
        return e;
    }
    let mut snap = snaps.entries.remove(&id).expect("checked above");
    drop(snaps);
    snap.proc.close_all_fds();
    let mut r = 0;
    for m in snap.members.iter_mut() {
        m.proc.close_all_fds();
        if paging::destroy_user_pml4(m.pml4).is_err() {
            r = -EBUSY;
        }
    }
    if paging::destroy_user_pml4(snap.pml4).is_err() {
        r = -EBUSY;
    }
    // Its frozen layer may now be the caller's alone: fold it back so files
    // deleted since the freeze are freed (else every freeze/drop cycle
    // left its layer, and the pages it pinned, behind).
    drop(snap);
    if let Some(cur) = cur_proc().lock().as_ref() {
        cur.vfs.compact();
    }
    r
}

#[cfg(test)]
mod thaw_tests {
    use super::*;

    #[test]
    fn reused_snapshot_handles_resolve_and_drain_only_in_their_root() {
        fn insert(store: &Store, owner: i64, marker: u64) -> u64 {
            let mut proc = ProcessContext::new(owner, CowVfs::new(4096));
            let vfs = proc.vfs.snapshot();
            let mut table = store.snapshots.lock();
            let (id, epoch) = table.allocate().unwrap();
            table.entries.insert(
                id,
                Box::new(LiveSnapshot {
                    proc,
                    vfs,
                    owner,
                    epoch,
                    regs: UserRegs::default(),
                    pml4: 0,
                    frozen_mono_ns: marker,
                    fresh_pipe_floor: None,
                    members: Vec::new(),
                    zombies: Vec::new(),
                    file_shm: Vec::new(),
                }),
            );
            id
        }
        let mut a = RootLifetime::new();
        let mut b = RootLifetime::new();
        assert!(a.adopt(1, 1, 4096) && b.adopt(1, 1, 4096));
        let sa = a.snapshots.clone().unwrap();
        let sb = b.snapshots.clone().unwrap();
        let id = insert(&sa, 7, 11);
        assert_eq!(sb.snapshots.lock().resolve(id, 7).err(), Some(-ENOENT));
        assert_eq!(insert(&sb, 7, 22), id);
        assert_eq!(
            sa.snapshots.lock().resolve(id, 7).unwrap().frozen_mono_ns,
            11
        );
        assert_eq!(sb.snapshots.lock().resolve(id, 8).err(), Some(-EPERM));
        let ticket = a.begin_drain(1).unwrap();
        assert!(a.finish_drain(ticket));
        assert_eq!(sa.snapshots.lock().allocate(), None);
        assert_eq!(sa.snapshots.lock().resolve(id, 7).err(), Some(-ENOENT));
        assert_eq!(
            sb.snapshots.lock().resolve(id, 7).unwrap().frozen_mono_ns,
            22
        );
        let ticket = b.begin_drain(1).unwrap();
        assert!(b.finish_drain(ticket));
    }

    #[test]
    fn thaw_intersects_frozen_and_current_authority() {
        use crate::caps::Caps;
        let mut src = ProcessContext::new(10, CowVfs::new(4096));
        src.caps = Caps {
            eff: 3,
            prm: 3,
            inh: 3,
            bset: 3,
            amb: 3,
            keep: true,
            no_new_privs: false,
        };
        let mut caller = ProcessContext::new(11, CowVfs::new(4096));
        caller.caps = Caps {
            eff: 6,
            prm: 6,
            inh: 6,
            bset: 6,
            amb: 6,
            keep: false,
            no_new_privs: true,
        };
        assert_eq!(src.snapshot_principal, None);
        let src = src.with_snapshot_principal(core::num::NonZeroU64::new(91).unwrap());
        let caller = caller.with_snapshot_principal(core::num::NonZeroU64::new(92).unwrap());
        let own = capture_for_thaw(&src, 12, inet_sys::new_namespace(), &src);
        assert_eq!(own.snapshot_principal, src.snapshot_principal);
        for (template, restorer) in [(&src, &caller), (&caller, &src)] {
            let child = capture_for_thaw(template, 12, inet_sys::new_namespace(), restorer);
            assert_eq!(child.snapshot_principal, None);
            assert_eq!(
                child.caps,
                Caps {
                    eff: 2,
                    prm: 2,
                    inh: 2,
                    bset: 2,
                    amb: 2,
                    keep: false,
                    no_new_privs: true
                }
            );
        }
    }

    #[test]
    fn inet_namespace_snapshot_and_rights_provenance() {
        let grant = crate::inet::EgressPolicy::only([(6, [192, 0, 2, 8], 443)]);
        let deny = crate::inet::EgressPolicy::default();
        let mut root = ProcessContext::new_with_egress(11, CowVfs::new(4096), grant.clone());
        let other = ProcessContext::new(12, CowVfs::new(4096));
        assert_eq!(other.inet_ns.policy(), &deny);
        assert!(!Arc::ptr_eq(&root.inet_ns, &other.inet_ns));
        let socket = usize::try_from(root.sys_socket(2, 2, 0)).unwrap();
        let (tx, rx) = root.local_pair(false).unwrap();
        let Some(FdEntry::Local(sender)) = &root.fds[tx] else {
            panic!()
        };
        sender
            .send_rights(
                b"x",
                alloc::vec![
                    root.fds[socket].clone().unwrap(),
                    root.fds[tx].clone().unwrap()
                ],
            )
            .unwrap();
        let mut fork = spawn_child_context(&root, 13).unwrap();
        assert_eq!(fork.inet_ns.policy(), &grant);
        assert!(Arc::ptr_eq(&root.inet_ns, &fork.inet_ns));
        let mut frozen = capture(&fork, 0, inet_sys::new_namespace());
        assert_eq!(frozen.inet_ns.policy(), &deny);
        ProcessContext::detach_snapshot_fds(&mut [&mut frozen], true);
        assert!(matches!(frozen.fds[socket], Some(FdEntry::Reset)));
        let Some(FdEntry::Local(receiver)) = &frozen.fds[rx] else {
            panic!()
        };
        assert!(matches!(
            &receiver.inbox.lock()[0].rights[..],
            [FdEntry::Reset, FdEntry::Reset]
        ));
        let Some(FdEntry::Local(receiver)) = &root.fds[rx] else {
            panic!()
        };
        assert!(matches!(
            &receiver.inbox.lock()[0].rights[..],
            [FdEntry::Socket(_), FdEntry::Local(_)]
        ));
        let ns = inet_sys::new_namespace();
        let mut clone = capture(&frozen, 14, ns.clone());
        let mut member = capture(&frozen, 15, ns);
        assert_eq!(clone.inet_ns.policy(), &deny);
        assert!(Arc::ptr_eq(&clone.inet_ns, &member.inet_ns));
        assert!(!Arc::ptr_eq(&clone.inet_ns, &frozen.inet_ns));
        assert!(!Arc::ptr_eq(&clone.inet_ns, &root.inet_ns));
        for p in [&mut root, &mut fork, &mut frozen, &mut clone, &mut member] {
            p.close_all_fds();
        }
    }

    #[test]
    fn snapshot_thaw_publishes_namespace_only_after_shm_succeeds() {
        let mut s = Sched {
            parked: BTreeMap::new(),
            spare: None,
            rq: RunQueue::new(),
            bsp_idle: None,
            zombies: Vec::new(),
            life: RootLifetime::new(),
            preempts: 0,
            switches: 0,
            ns_refs: BTreeMap::new(),
            mailbox: Vec::new(),
            running_pgid: [0; crate::runq::NCPU],
            running: [None; crate::runq::NCPU],
            running_mm: [const { None }; crate::runq::NCPU],
            doom: [None; crate::runq::NCPU],
            mail: crate::sigmail::SigMail::new(),
            pids: crate::quota::TaskLedger::new(5),
            mm_share: BTreeMap::new(),
        };
        ns_get(&mut s, 8);
        s.pids.spawn(1).unwrap();
        let tree = || {
            (20..22)
                .map(|pid| {
                    let mut p = ProcessContext::new(pid, crate::vfs::CowVfs::new(4096));
                    p.task.ns = 9;
                    p.task.pml4 = pid as u64 * PAGE_SIZE;
                    (p, UserRegs::default())
                })
                .collect()
        };
        s.zombies.push((1, 7, 42, 3));
        // Two live processes, but four pid charges (threads/zombies included).
        let mut destroyed = Vec::new();
        assert_eq!(
            crate::quota::TaskLedger::attempt(
                &mut s,
                |s| &mut s.pids,
                4,
                |s| finish_thaw(
                    s,
                    tree(),
                    |t| {
                        // Simulate rejection after preparing the first private member.
                        t[0].0
                            .vfs
                            .write_file("/workspace", "prepared", b"x")
                            .unwrap();
                        None
                    },
                    |_, _| panic!("published zombies for rejected tree"),
                    |p| destroyed.push(p)
                )
            ),
            Err(-ENOMEM)
        );
        assert_eq!(s.zombies, [(1, 7, 42, 3)]);
        assert_eq!(destroyed, [20 * PAGE_SIZE, 21 * PAGE_SIZE]);
        assert_eq!(s.pids.used(), 1);
        assert_eq!(s.ns_refs.get(&8), Some(&1));
        assert!(!s.ns_refs.contains_key(&9));
        assert!(s.parked.is_empty());
        assert_eq!(s.rq.runnable(), 0);

        assert_eq!(
            crate::quota::TaskLedger::attempt(
                &mut s,
                |s| &mut s.pids,
                4,
                |s| finish_thaw(
                    s,
                    tree(),
                    |t| snapshot_shm(t.iter_mut().map(|p| &mut p.0)),
                    |t, s| s.zombies.push((t[0].0.pid, 22, 0, 4)),
                    |_| panic!("destroyed published space")
                )
            ),
            Ok(20)
        );
        assert_eq!(s.zombies, [(1, 7, 42, 3), (20, 22, 0, 4)]);
        assert_eq!(s.ns_refs.get(&9), Some(&2));
        assert_eq!(s.pids.used(), 5);
        assert!(s.parked.contains_key(&20) && s.parked.contains_key(&21));
        assert_eq!(s.rq.runnable(), 2);
    }
}

#[cfg(feature = "retained-probe")]
mod retained_probe;
