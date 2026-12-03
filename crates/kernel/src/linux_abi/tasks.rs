//! Process scheduler glue (ARCHITECTURE §5.3): every process is a task with
//! its own register image and PML4. `fork`, `vfork`, `execve`, `exit` and the
//! blocking syscalls (`wait4`, empty-pipe `read`, `poll`/`epoll_wait`,
//! `nanosleep`, `sched_yield`) switch tasks with `SyscallAction::SwitchTask`;
//! the LAPIC timer hook preempts CPU-bound tasks after `runq::SLICE_NS`.
//!
//! Blocking is continuation-style: a blocked task's saved RIP is rewound over
//! its `syscall` instruction (`rcx -= 2`, `rax = nr`) so it simply re-issues
//! the call when woken. Spurious wakeups only cost a re-check.
//!
//! The running task owns the session's filesystem namespace (`vfs`); a parked
//! task holds an empty placeholder until it runs again. One namespace, many
//! processes, exactly like Linux tasks sharing a mount namespace.

use super::*;
use crate::runq::{RunQueue, WaitOn};
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use hal::syscall::UserRegs;

/// Woken whenever any task switches out: pipe/epoll/poll readiness may have
/// changed. Waiters re-check, so over-waking is correct.
pub(super) const IO: WaitOn = WaitOn::PipeReadable(0);

/// Process IDs come from one global counter so forked processes never
/// collide (thread IDs stay per-process in `ThreadTable`).
static NEXT_PID: AtomicI64 = AtomicI64::new(3000);

pub(super) fn alloc_pid() -> i64 {
    NEXT_PID.fetch_add(1, Ordering::Relaxed)
}

/// Per-process scheduling metadata embedded in `ProcessContext`.
#[derive(Default)]
pub(super) struct TaskMeta {
    pub parent: i64,
    /// `PROGRESS` value at the last idle thread rotation, and how many idle
    /// rotations happened since (see [`idle_rotation`]).
    pub rot_mark: u64,
    pub rot_count: u32,
    /// This task's PML4 (0 until the session adopts the root task).
    pub pml4: u64,
    /// Whether exit must destroy `pml4` (false for the root's caller-owned
    /// PML4 and for vfork children borrowing the parent's address space).
    pub owns_pml4: bool,
    pub loaded: Option<crate::elf::LoadedElf>,
    /// vfork child: the parent pid blocked on `VforkDone(self)` whose address
    /// space (and brk/mmap/VMA bookkeeping) this task borrows until exec/exit.
    pub vfork_parent: Option<i64>,
    /// Deadline of an in-progress timed wait (poll/epoll timeout, nanosleep).
    pub wait_deadline: Option<u64>,
}

struct Parked {
    proc: ProcessContext,
    regs: UserRegs,
}

pub(super) struct Sched {
    parked: BTreeMap<i64, Parked>,
    rq: RunQueue,
    /// `(parent, pid, status)` of exited, unreaped children.
    zombies: Vec<(i64, i64, i32)>,
    root: Option<i64>,
    /// The root's caller-owned PML4 (restored before the session returns).
    base: u64,
    preempts: u64,
    switches: u64,
}

static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
    parked: BTreeMap::new(),
    rq: RunQueue::new(),
    zombies: Vec::new(),
    root: None,
    base: 0,
    preempts: 0,
    switches: 0,
});

/// Bumped by every syscall that is not a pure wait/retry, so a process
/// whose threads only rotate between waits can be detected.
pub(super) static PROGRESS: AtomicU64 = AtomicU64::new(0);

/// Waits and clock reads that make no progress on their own.
pub(super) fn is_wait_nr(nr: u64) -> bool {
    matches!(
        nr,
        SYS_FUTEX
            | SYS_READ
            | SYS_RECVFROM
            | SYS_SCHED_YIELD
            | SYS_CLOCK_GETTIME
            | SYS_POLL
            | SYS_PPOLL
            | SYS_EPOLL_WAIT
            | SYS_EPOLL_PWAIT
    )
}

/// Record an idle thread rotation; `true` once every sibling has had a turn
/// without any progress syscall, i.e. all threads are waiting and the whole
/// process should block instead of spinning until the next timer tick.
pub(super) fn idle_rotation(proc: &mut ProcessContext) -> bool {
    let p = PROGRESS.load(Ordering::Relaxed);
    if proc.task.rot_mark != p {
        proc.task.rot_mark = p;
        proc.task.rot_count = 0;
    }
    proc.task.rot_count += 1;
    if proc.task.rot_count as usize > proc.runnable.len() + 1 {
        proc.task.rot_count = 0;
        return true;
    }
    false
}

/// Monotonic nanoseconds from the invariant TSC.
pub(crate) fn now_ns() -> u64 {
    static HZ: AtomicU64 = AtomicU64::new(0);
    let mut hz = HZ.load(Ordering::Relaxed);
    if hz == 0 {
        hz = hal::rng::tsc_hz().0.max(1_000_000);
        HZ.store(hz, Ordering::Relaxed);
    }
    (hal::rng::rdtsc() as u128 * 1_000_000_000 / hz as u128) as u64
}

/// `(preemptions, task switches)` since boot.
pub fn sched_counters() -> (u64, u64) {
    let s = SCHED.lock();
    (s.preempts, s.switches)
}

/// Adopt the running process as the session root on its first syscall.
fn ensure_session(proc: &mut ProcessContext, s: &mut Sched) {
    if s.root.is_none() {
        s.root = Some(proc.pid);
        s.base = paging::active_pml4();
        proc.task.pml4 = s.base;
        proc.task.owns_pml4 = false;
        let k = (proc.pid, 0);
        s.rq.enqueue(k);
        s.rq.pick_next(now_ns());
    }
}

pub(super) fn with_session<R>(f: impl FnOnce(&mut ProcessContext, &mut Sched) -> R) -> Option<R> {
    let mut g = CURRENT_PROC.lock();
    let proc = g.as_mut()?;
    let mut s = SCHED.lock();
    ensure_session(proc, &mut s);
    Some(f(proc, &mut s))
}

/// Pick the next runnable task, idling (spinning to the earliest deadline)
/// when only sleepers remain. A full deadlock spuriously wakes everyone, so a
/// genuinely stuck workload spins like a hung Linux one instead of panicking.
fn pick(s: &mut Sched) -> i64 {
    loop {
        let now = now_ns();
        if let Some(k) = s.rq.pick_next(now) {
            return k.0;
        }
        match s.rq.next_deadline() {
            Some(d) => {
                while now_ns() < d {
                    core::hint::spin_loop();
                }
            }
            None => {
                s.rq.wake_all();
            }
        }
    }
}

/// Park the current task with `regs` (optionally blocked) and resume the next
/// one. Returns `None` if the current task itself should keep running.
fn switch_out(
    regs: UserRegs,
    block: Option<(&[WaitOn], Option<u64>)>,
    preempt: bool,
) -> Option<(UserRegs, u64)> {
    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let cur = g.as_mut()?;
    ensure_session(cur, &mut s);
    let key = (cur.pid, 0);
    s.rq.wake(IO);
    if let Some((on, deadline)) = block {
        s.rq.block(key, on, deadline);
    }
    let next = pick(&mut s);
    if next == cur.pid {
        return None;
    }
    let mut cur = g.take().expect("current");
    cur.flush_wbuf();
    let mut n = s.parked.remove(&next).expect("runnable task is parked");
    n.proc.vfs = core::mem::replace(&mut cur.vfs, CowVfs::new(0));
    let pml4 = n.proc.task.pml4;
    s.parked.insert(cur.pid, Parked { proc: cur, regs });
    s.switches += 1;
    s.preempts += u64::from(preempt);
    *g = Some(n.proc);
    Some((n.regs, pml4))
}

/// Block the caller on `on` and re-issue syscall `nr` when woken.
pub(super) fn block_and_retry(nr: u64, on: &[WaitOn], deadline: Option<u64>) -> SyscallAction {
    block_and_retry_inner(nr, on, deadline, true)
}

/// [`block_and_retry`] that blocks the whole process even if siblings are
/// queued (they are all waiting too).
pub(super) fn block_process_and_retry(nr: u64, on: &[WaitOn]) -> SyscallAction {
    block_and_retry_inner(nr, on, None, false)
}

fn block_and_retry_inner(
    nr: u64,
    on: &[WaitOn],
    deadline: Option<u64>,
    rotate: bool,
) -> SyscallAction {
    let mut regs = hal::syscall::current_user_regs();
    regs.rcx -= 2;
    regs.rax = nr;
    // A sibling thread can run: rotate within the process instead.
    let spinning = CURRENT_PROC
        .lock()
        .as_mut()
        .is_some_and(|p| !p.runnable.is_empty() && idle_rotation(p));
    if rotate && !spinning {
        if let Some(a) = rotate_thread(regs) {
            return a;
        }
    }
    match switch_out(regs, Some((on, deadline)), false) {
        Some((r, pml4)) => SyscallAction::SwitchTask { regs: r, pml4 },
        None => SyscallAction::SwitchThread(regs),
    }
}

/// Park the active thread (`regs`) and resume the next runnable sibling.
fn rotate_thread(regs: UserRegs) -> Option<SyscallAction> {
    let mut g = CURRENT_PROC.lock();
    let proc = g.as_mut()?;
    let next = proc.runnable.pop_front()?;
    proc.runnable.push_back(SavedThread {
        tid: proc.active_tid,
        regs,
        child_tidptr: proc.active_clear_tid,
        flags: if proc.active_clear_tid != 0 {
            0x0020_0000
        } else {
            0
        },
    });
    proc.active_tid = next.tid;
    proc.active_clear_tid = if (next.flags & 0x0020_0000) != 0 {
        next.child_tidptr
    } else {
        0
    };
    Some(SyscallAction::SwitchThread(next.regs))
}

/// `sched_yield` with no sibling thread: let another process run.
pub(super) fn yield_process() -> SyscallAction {
    let mut regs = hal::syscall::current_user_regs();
    regs.rax = 0;
    match switch_out(regs, None, false) {
        Some((r, pml4)) => SyscallAction::SwitchTask { regs: r, pml4 },
        None => SyscallAction::Return(0),
    }
}

/// Timed-wait bookkeeping for a re-issued call: `Some(0)` means the deadline
/// passed (return the timeout result), else the absolute deadline to block on.
pub(super) fn timed_wait(
    proc: &mut ProcessContext,
    timeout_ns: Option<u64>,
) -> Result<Option<u64>, ()> {
    let now = now_ns();
    match (proc.task.wait_deadline, timeout_ns) {
        (Some(d), _) if now >= d => {
            proc.task.wait_deadline = None;
            Err(())
        }
        (Some(d), _) => Ok(Some(d)),
        (None, Some(t)) => {
            let d = now.saturating_add(t);
            proc.task.wait_deadline = Some(d);
            Ok(Some(d))
        }
        (None, None) => Ok(None),
    }
}

/// Timer hook: preempt the running task once its slice is used and another
/// task is runnable. Runs on the trap stack with IF off; never blocks.
pub fn preempt_hook(regs: &UserRegs) -> Option<(UserRegs, u64)> {
    {
        let mut s = SCHED.try_lock()?;
        s.root?;
        if !s.rq.should_preempt(now_ns()) {
            return None;
        }
    }
    if CURRENT_PROC.try_lock().is_none() {
        return None;
    }
    switch_out(*regs, None, true)
}

/// Fork a full copy of the caller (`fork`, `clone(SIGCHLD)`): the child gets a
/// cloned PML4 and runs concurrently; the parent gets the child's pid.
pub(super) fn fork_process(tidptr: Option<u64>) -> SyscallAction {
    let regs = hal::syscall::current_user_regs();
    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let Some(parent) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(parent, &mut s);
    let active = paging::active_pml4();
    let Some(child_pml4) = paging::clone_user_pml4(active) else {
        return SyscallAction::Return(-ENOMEM);
    };
    let pid = alloc_pid();
    if let Some(ptr) = tidptr {
        // CLONE_CHILD_SETTID writes the child's own memory only.
        paging::switch_pml4(child_pml4);
        let r = uaccess::copy_to_user(ptr, &(pid as i32).to_le_bytes());
        paging::switch_pml4(active);
        if r.is_err() {
            let _ = paging::destroy_user_pml4(child_pml4);
            return SyscallAction::Return(-EFAULT);
        }
    }
    parent.flush_wbuf();
    let mut child = spawn_child_context(parent, pid);
    child.vmas = parent.vmas.clone();
    child.task.pml4 = child_pml4;
    child.task.owns_pml4 = true;
    child.active_clear_tid = tidptr.unwrap_or(0);
    let mut child_regs = regs;
    child_regs.rax = 0;
    s.parked.insert(
        pid,
        Parked {
            proc: child,
            regs: child_regs,
        },
    );
    s.rq.enqueue((pid, 0));
    SyscallAction::Return(pid)
}

/// `vfork` / `clone(CLONE_VM|CLONE_VFORK)`: the child borrows the caller's
/// address space and runs first; the caller blocks until it execs or exits.
pub(super) fn vfork_process(child_stack: u64) -> SyscallAction {
    let mut regs = hal::syscall::current_user_regs();
    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let Some(parent) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(parent, &mut s);
    parent.flush_wbuf();
    let pid = alloc_pid();
    let mut child = spawn_child_context(parent, pid);
    child.vmas = core::mem::take(&mut parent.vmas);
    child.task.pml4 = parent.task.pml4;
    child.task.owns_pml4 = false;
    child.task.vfork_parent = Some(parent.pid);
    child.vfs = core::mem::replace(&mut parent.vfs, CowVfs::new(0));
    let mut child_regs = regs;
    child_regs.rax = 0;
    if child_stack != 0 {
        child_regs.rsp = child_stack;
    }
    // The parent resumes (not re-issues) with the child's pid once woken.
    regs.rax = pid as u64;
    let parent = g.take().expect("current");
    let ppid = parent.pid;
    s.rq.block((ppid, 0), &[WaitOn::VforkDone(pid)], None);
    s.parked.insert(ppid, Parked { proc: parent, regs });
    s.rq.enqueue((pid, 0));
    let next = pick(&mut s);
    debug_assert_eq!(next, pid);
    s.switches += 1;
    *g = Some(child);
    SyscallAction::SwitchThread(child_regs)
}

/// Common child construction for fork/vfork (fds, signals, cwd, CSPRNG).
fn spawn_child_context(parent: &ProcessContext, pid: i64) -> ProcessContext {
    let mut child = ProcessContext::new(pid, CowVfs::new(0));
    child.cwd = parent.cwd.clone();
    child.exe = parent.exe.clone();
    child.inherit_fds(parent, false);
    child.brk_cur = parent.brk_cur;
    child.mmap_next = parent.mmap_next;
    child.rlimits = parent.rlimits;
    child.sigact = parent.sigact.clone();
    child.sig_blocked = parent.sig_blocked;
    child.rng.reseed_on_fork();
    child.task.parent = parent.pid;
    child
}

/// A vfork child is done with the borrowed address space (exec or exit):
/// hand brk/mmap/VMA bookkeeping back and wake the parent.
fn release_vfork(s: &mut Sched, child: &mut ProcessContext) {
    if let Some(pp) = child.task.vfork_parent.take() {
        if let Some(p) = s.parked.get_mut(&pp) {
            p.proc.brk_cur = child.brk_cur;
            p.proc.mmap_next = child.mmap_next;
            p.proc.vmas = core::mem::take(&mut child.vmas);
        }
        s.rq.wake(WaitOn::VforkDone(child.pid));
    }
}

/// `execve` succeeded into `new` (loaded in `pml4`, already active): retire
/// the old image and start the new one.
pub(super) fn exec_replace(
    mut old: ProcessContext,
    mut new: ProcessContext,
    pml4: u64,
    loaded: crate::elf::LoadedElf,
) -> SyscallAction {
    let mut s = SCHED.lock();
    ensure_session(&mut old, &mut s);
    release_vfork(&mut s, &mut old);
    if old.task.owns_pml4 {
        paging::switch_pml4(old.task.pml4);
        if let Some(l) = old.task.loaded.take() {
            crate::elf::unload_elf(l);
        }
        paging::switch_pml4(pml4);
        let _ = paging::destroy_user_pml4(old.task.pml4);
    }
    old.close_all_fds();
    new.task.parent = old.task.parent;
    new.rlimits = old.rlimits;
    new.task.pml4 = pml4;
    new.task.owns_pml4 = true;
    new.task.loaded = Some(loaded);
    new.vfs = core::mem::replace(&mut old.vfs, CowVfs::new(0));
    let regs = UserRegs {
        rcx: new.task.loaded.as_ref().map_or(0, |l| l.entry_rip),
        rsp: new.task.loaded.as_ref().map_or(0, |l| l.user_rsp),
        r11: 0x202,
        fx_state: hal::syscall::FxState::new(),
        ..UserRegs::default()
    };
    drop(s);
    *CURRENT_PROC.lock() = Some(new);
    SyscallAction::SwitchTask { regs, pml4 }
}

/// Release a dead task's address space. `active` must be its PML4.
fn teardown_space(task: &mut TaskMeta, resume_pml4: u64) {
    if let Some(l) = task.loaded.take() {
        crate::elf::unload_elf(l);
    }
    paging::switch_pml4(resume_pml4);
    if task.owns_pml4 {
        let _ = paging::destroy_user_pml4(task.pml4);
    }
}

/// The current process exits with internal `status`.
pub(super) fn exit_process(status: i32) -> SyscallAction {
    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Exit(status);
    };
    if s.root.is_none() {
        return SyscallAction::Exit(status);
    }
    cur.flush_wbuf();
    cur.close_all_fds();
    release_vfork(&mut s, cur);
    let pid = cur.pid;
    if s.root == Some(pid) {
        // Session over: Linux would reparent survivors to init; the kernel
        // caller owns this session, so tear every remaining task down.
        let base = s.base;
        let parked = core::mem::take(&mut s.parked);
        for (_, mut p) in parked {
            p.proc.close_all_fds();
            paging::switch_pml4(p.proc.task.pml4);
            teardown_space(&mut p.proc.task, paging::active_pml4());
            paging::switch_pml4(base);
        }
        if cur.task.owns_pml4 {
            // The root exec'd into its own PML4; hand the caller its own back.
            paging::switch_pml4(cur.task.pml4);
            teardown_space(&mut cur.task, base);
            cur.task.owns_pml4 = false;
        }
        cur.task.pml4 = 0;
        *s = Sched {
            parked: BTreeMap::new(),
            rq: RunQueue::new(),
            zombies: Vec::new(),
            root: None,
            base: 0,
            preempts: s.preempts,
            switches: s.switches,
        };
        return SyscallAction::Exit(status);
    }
    let parent = cur.task.parent;
    s.zombies.push((parent, pid, status));
    let root = s.root.unwrap_or(parent);
    for p in s.parked.values_mut() {
        if p.proc.task.parent == pid {
            p.proc.task.parent = root;
        }
    }
    for z in s.zombies.iter_mut() {
        if z.0 == pid {
            z.0 = root;
        }
    }
    s.rq.wake(WaitOn::ChildOf(parent));
    s.rq.remove((pid, 0));
    s.rq.wake(IO);
    let next = pick(&mut s);
    let mut dead = g.take().expect("current");
    let mut n = s.parked.remove(&next).expect("runnable task is parked");
    n.proc.vfs = core::mem::replace(&mut dead.vfs, CowVfs::new(0));
    let pml4 = n.proc.task.pml4;
    teardown_space(&mut dead.task, pml4);
    s.switches += 1;
    *g = Some(n.proc);
    SyscallAction::SwitchTask { regs: n.regs, pml4 }
}

/// Before `wait4`/`waitid` runs: surface a matching zombie into
/// `last_child_status`, or block while a matching child is still alive.
/// `want`: -1 any child, else a pid. Returns `Some(action)` to short-circuit.
pub(super) fn prepare_wait(nr: u64, want: i64, nohang: bool) -> Option<SyscallAction> {
    let r = with_session(|proc, s| {
        if proc.last_child_status.is_some() {
            return None;
        }
        let me = proc.pid;
        let matches = |pid: i64| want == -1 || want == pid;
        if let Some(i) = s.zombies.iter().position(|z| z.0 == me && matches(z.1)) {
            let z = s.zombies.remove(i);
            proc.last_child_status = Some((z.1, z.2));
            return None;
        }
        let live = s
            .parked
            .values()
            .any(|p| p.proc.task.parent == me && matches(p.proc.pid));
        if !live {
            return None;
        }
        Some(if nohang {
            SyscallAction::Return(0)
        } else {
            SyscallAction::Return(i64::MIN) // sentinel: block below
        })
    })??;
    if matches!(r, SyscallAction::Return(i64::MIN)) {
        let me = CURRENT_PROC.lock().as_ref().map_or(0, |p| p.pid);
        return Some(block_and_retry(nr, &[WaitOn::ChildOf(me)], None));
    }
    Some(r)
}

/// `kill(pid, sig)` aimed at another process in this session. Fatal default
/// dispositions terminate it at once; others are dropped (no cross-process
/// handler delivery yet). Returns `None` if `pid` is not a parked task.
pub(super) fn kill_other(pid: i64, sig: u64) -> Option<i64> {
    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let cur = g.as_mut()?;
    ensure_session(cur, &mut s);
    let p = s.parked.get(&pid)?;
    if sig == 0 {
        return Some(0);
    }
    let h = p
        .proc
        .sigact
        .get(sig as usize - 1)
        .map_or(signal::SIG_DFL, |a| a.handler);
    if !(sig == SIGKILL || (h == signal::SIG_DFL && default_terminates(sig))) {
        return Some(0);
    }
    let mut p = s.parked.remove(&pid).expect("checked");
    p.proc.close_all_fds();
    release_vfork(&mut s, &mut p.proc);
    let active = paging::active_pml4();
    if p.proc.task.pml4 != active {
        paging::switch_pml4(p.proc.task.pml4);
        teardown_space(&mut p.proc.task, active);
    } else {
        p.proc.task.owns_pml4 = false;
        p.proc.task.loaded = None;
    }
    let parent = p.proc.task.parent;
    s.zombies.push((parent, pid, SIGNALED | sig as i32));
    s.rq.remove((pid, 0));
    s.rq.wake(WaitOn::ChildOf(parent));
    Some(0)
}
