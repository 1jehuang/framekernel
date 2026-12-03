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
use crate::timedwait::{self, ETIMEDOUT, Timeout};
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use hal::mm::SpinLockGuard;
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
    /// Filesystem namespace: 0 is the session's; each snapshot thaw starts a
    /// new one that its fork/exec descendants share.
    pub ns: u64,
}

struct Parked {
    proc: ProcessContext,
    regs: UserRegs,
}

pub(super) struct Sched {
    /// Boxed: a by-value `Parked` (~7 KiB) made every B-tree node op a
    /// multi-KiB debug frame on the syscall stack (#DF overflow).
    parked: BTreeMap<i64, Box<Parked>>,
    rq: RunQueue,
    /// `(parent, pid, status, vpid)` of exited, unreaped children (`vpid`:
    /// the pid its parent sees, see `ProcessContext::vpid`).
    zombies: Vec<(i64, i64, i32, i64)>,
    root: Option<i64>,
    /// The root's caller-owned PML4 (restored before the session returns).
    base: u64,
    preempts: u64,
    switches: u64,
    /// Live task count per thawed namespace (`ns != 0`).
    ns_refs: BTreeMap<u64, usize>,
    /// Snapshot result mailbox `(poster, its parent, bytes)`: freed when
    /// collected, when the parent reaps the poster, or when the parent exits.
    mailbox: Vec<(i64, i64, [u8; 16])>,
    /// The root is exiting: APs stop dispatching and go idle.
    draining: bool,
    /// cgroup `pids`: non-root tasks of this session (live or unreaped
    /// zombie), charged before creation (fork/vfork/thaw), uncharged when
    /// reaped, reset at session teardown.
    pids: crate::quota::TaskLedger,
}

/// Session teardowns whose `pids` charge did not match the tasks left.
pub static PIDS_AUDIT_MISMATCH: AtomicU64 = AtomicU64::new(0);

/// Session end: check the `pids` charge equals the `expected` tasks still
/// alive (leak/double-release audit), then release it all and restore the
/// default limit.
fn pids_teardown(s: &mut Sched, expected: u64) {
    let charged = s.pids.used();
    if !s.pids.teardown(expected, PIDS_MAX) {
        PIDS_AUDIT_MISMATCH.fetch_add(1, Ordering::Relaxed);
        hal::kprintln!("[pids] audit mismatch: charged={charged} tasks={expected}");
    }
}

/// Default per-session (tenant) `pids.max`.
pub(super) const PIDS_MAX: u64 = 4096;

/// `(pids.current, pids.max)` of this session.
pub(super) fn pids_stats() -> (u64, u64) {
    let s = SCHED.lock();
    (s.pids.used(), s.pids.max())
}

/// Charge `n` tasks (`CLONE_THREAD`) to this session's `pids.max`.
pub(super) fn charge_pids(n: u64) -> bool {
    SCHED.lock().pids.spawn(n).is_ok()
}

/// Release `n` tasks (an exited thread) from this session's `pids`.
pub(super) fn uncharge_pids(n: u64) {
    SCHED.lock().pids.threads_gone(n);
}

/// Threads of `p` besides its main task, each charged to `pids`.
pub(super) fn extra_threads(p: &ProcessContext) -> u64 {
    p.threads.threads.len().saturating_sub(1) as u64
}

/// Set this session's `pids.max` (lowering below usage only blocks forks).
pub(super) fn set_pids_max(max: u64) {
    SCHED.lock().pids.set_max(max);
}

/// Entries one parent may hold uncollected (`ENOSPC` beyond).
const MAILBOX_PER_PARENT: usize = 64;
/// Entries one session (tenant) may hold in total.
const MAILBOX_PER_SESSION: usize = 256;

/// Post `b` from `pid` for its parent `ppid` (replaces an earlier post).
pub(super) fn mailbox_post(pid: i64, ppid: i64, b: [u8; 16]) -> i64 {
    let mut s = SCHED.lock();
    s.mailbox.retain(|e| e.0 != pid);
    if s.mailbox.len() >= MAILBOX_PER_SESSION
        || s.mailbox.iter().filter(|e| e.1 == ppid).count() >= MAILBOX_PER_PARENT
    {
        return -28; // ENOSPC
    }
    s.mailbox.push((pid, ppid, b));
    0
}

/// `me`'s posted result from child `child`, removed when `take`.
pub(super) fn mailbox_collect(me: i64, child: i64, take: bool) -> Option<[u8; 16]> {
    let mut s = SCHED.lock();
    let i = s.mailbox.iter().position(|e| e.0 == child && e.1 == me)?;
    let b = s.mailbox[i].2;
    if take {
        s.mailbox.swap_remove(i);
    }
    Some(b)
}

/// Map a pid as seen from namespace `ns` to the global pid: a process tree
/// thawed from a snapshot keeps its frozen pids (`vpid`) inside its own
/// namespace. Pids not frozen there (and namespace 0) are already global.
fn resolve_vpid(s: &Sched, ns: u64, pid: i64) -> i64 {
    if ns == 0 || pid <= 0 {
        return pid;
    }
    s.parked
        .values()
        .map(|p| &p.proc)
        .find(|p| p.task.ns == ns && p.vpid == pid && p.pid != pid)
        .map_or(pid, |p| p.pid)
}

/// The pid a parent in namespace `pns` knows `child` by: its frozen `vpid`
/// inside one thawed namespace, its global pid across namespaces (a thaw's
/// caller sees the pid `THAW` returned).
fn seen_by_parent(pns: Option<u64>, child: &ProcessContext) -> i64 {
    if child.task.ns != 0 && pns == Some(child.task.ns) {
        child.vpid
    } else {
        child.pid
    }
}

/// `pid` as seen by the caller (its namespace's vpid), for `COLLECT`.
pub(super) fn resolve_pid_current(pid: i64) -> i64 {
    with_session(|p, s| resolve_vpid(s, p.task.ns, pid)).unwrap_or(pid)
}

/// One more task in namespace `ns`.
fn ns_get(s: &mut Sched, ns: u64) {
    if ns != 0 {
        *s.ns_refs.entry(ns).or_insert(0) += 1;
    }
}

/// A task in namespace `ns` died; drop the namespace with its last task.
fn ns_put(s: &mut Sched, ns: u64) {
    if ns == 0 {
        return;
    }
    if let Some(n) = s.ns_refs.get_mut(&ns) {
        *n -= 1;
        if *n == 0 {
            s.ns_refs.remove(&ns);
        }
    }
}

static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
    parked: BTreeMap::new(),
    rq: RunQueue::new(),
    zombies: Vec::new(),
    root: None,
    base: 0,
    preempts: 0,
    switches: 0,
    ns_refs: BTreeMap::new(),
    mailbox: Vec::new(),
    draining: false,
    pids: crate::quota::TaskLedger::new(PIDS_MAX),
});

#[cfg(feature = "jcode-workload")]
pub(super) static DUMP_TRACE: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "jcode-workload")]
pub(super) static DUMP_SKIP: AtomicU64 = AtomicU64::new(u64::MAX);

/// Diagnosis (jcode-workload): one line per parked task, to find who a
/// livelocked or deadlocked waiter is waiting on. Then traces the next
/// syscalls of every other process.
#[cfg(feature = "jcode-workload")]
pub(super) fn debug_dump(cur: &ProcessContext) {
    DUMP_SKIP.store(cur.pid as u64, Ordering::Relaxed);
    DUMP_TRACE.store(400, Ordering::Relaxed);
    let s = SCHED.lock();
    hal::kprintln!(
        "[jdump] cur pid={} parent={} tid={} runnable={} futex_parked={} rq_runnable={}",
        cur.pid,
        cur.task.parent,
        cur.active_tid,
        cur.runnable.len(),
        cur.futex_parked.len(),
        s.rq.runnable()
    );
    for (pid, p) in s.parked.iter() {
        hal::kprintln!(
            "[jdump] pid={} parent={} exe={} blocked={} tid={} runnable={} futex_parked={} vfork_parent={:?} sigpend={:#x} rax={:#x} rip={:#x} rdi={:#x} iret={}",
            pid,
            p.proc.task.parent,
            p.proc.exe,
            s.rq.is_blocked((*pid, 0)),
            p.proc.active_tid,
            p.proc.runnable.len(),
            p.proc.futex_parked.len(),
            p.proc.task.vfork_parent,
            p.proc.sig_pending,
            p.regs.rax,
            p.regs.rcx,
            p.regs.rdi,
            p.regs.iret
        );
    }
    for z in s.zombies.iter() {
        hal::kprintln!("[jdump] zombie parent={} pid={} status={}", z.0, z.1, z.2);
    }
}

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
    // Same mult/shift as the vDSO `vvar` page (crate::vdso).
    crate::clock::tsc_to_ns(hal::rng::rdtsc())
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
        // The root returns into its BSP caller (`enter_user_mode`).
        s.rq.pin_bsp(k);
        s.rq.pick_next(now_ns());
        hal::percpu::set_ap_idle_hook(ap_dispatch);
    }
}

/// Start a scheduler session for `proc` while its own (caller) PML4 is still
/// active. `execve` must call this before switching to the new image's PML4:
/// otherwise `ensure_session` would record the new PML4 as the session base,
/// the root's exit would tear down the active space as both "own" and "base",
/// and the caller's original image would be unloaded under the wrong CR3
/// (leaking its frames).
pub(super) fn begin_session(proc: &mut ProcessContext) {
    let mut s = SCHED.lock();
    ensure_session(proc, &mut s);
}

pub(super) fn with_session<R>(f: impl FnOnce(&mut ProcessContext, &mut Sched) -> R) -> Option<R> {
    let mut g = cur_proc().lock();
    let proc = g.as_mut()?;
    let mut s = SCHED.lock();
    ensure_session(proc, &mut s);
    Some(f(proc, &mut s))
}

/// Remaining sleep below which `pick` spins instead of halting (one 4 ms
/// preemption tick plus margin).
const IDLE_SPIN_NS: u64 = 5_000_000;

/// CPU 0 `hlt` wakeups in the idle loop: the idle wakeup rate the NIC-IRQ
/// acceptance bounds.
static IDLE_WAKES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// CPU 0 idle-loop busy-spin iterations (a deadline under one tick away,
/// e.g. the 1 ms NIC poll): idle CPU burned instead of halted.
static IDLE_SPINS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(crate) fn idle_spins() -> u64 {
    IDLE_SPINS.load(core::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn idle_wakes() -> u64 {
    IDLE_WAKES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Pick the next runnable task for this CPU. CPU 0 idles (with `SCHED`
/// released, so other CPUs can wake work) until one is runnable; when only
/// sleepers remain and no other CPU runs a task, a full deadlock spuriously
/// wakes everyone, so a genuinely stuck workload spins like a hung Linux one
/// instead of panicking. An AP returns `None` instead of idling here.
#[inline(never)]
fn pick(s: &mut SpinLockGuard<'static, Sched>) -> Option<i64> {
    let cpu = hal::percpu::cpu_id();
    kick_idle_aps(s);
    loop {
        let now = now_ns();
        if let Some(k) = s.rq.pick_next_on(cpu, now) {
            return Some(k.0);
        }
        if cpu != 0 {
            return None;
        }
        // A NIC completion interrupt (which woke the `hlt` below) makes the
        // I/O waiters runnable again so they re-poll the socket stack.
        if hal::trap::take_device_irq() {
            s.rq.wake(IO);
            continue;
        }
        let deadline = s.rq.next_deadline();
        // With interrupt-driven NIC completions, I/O waiters with no timed
        // deadline are not a deadlock: the next frame wakes them.
        if deadline.is_none() && !s.rq.running_elsewhere(cpu) && !hal::trap::net_irq_live() {
            s.rq.wake_all();
            continue;
        }
        // HLT through whole ticks; spin only the sub-tick remainder so
        // short sleeps stay precise.
        s.unlocked(|| {
            let left = deadline.map_or(u64::MAX, |d| d.saturating_sub(now_ns()));
            if left <= IDLE_SPIN_NS || !hal::trap::idle_until_interrupt() {
                core::hint::spin_loop();
                IDLE_SPINS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            } else {
                IDLE_WAKES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
        });
    }
}

/// Resched-IPI idle APs that have runnable work (SMP dispatch).
fn kick_idle_aps(s: &Sched) {
    if !hal::percpu::ap_entry_allowed() || s.draining {
        return;
    }
    let me = hal::percpu::cpu_id();
    let mut budget = s.rq.runnable();
    for cpu in s.rq.idle_cpus(hal::percpu::online()) {
        if budget == 0 {
            break;
        }
        if cpu != 0 && cpu != me && s.rq.has_work_for(cpu) {
            hal::percpu::send_resched_ipi(cpu);
            budget -= 1;
        }
    }
}

/// `resume_user` exit code an AP's task returns with when its CPU goes idle
/// (the task is parked or gone; the AP idle hook dispatches again).
pub(super) const AP_IDLE_EXIT: i32 = 0x4150;

/// AP idle hook: run runnable tasks on this AP until none is left for it.
pub fn ap_dispatch() {
    let cpu = hal::percpu::cpu_id();
    if cpu == 0 {
        return;
    }
    loop {
        let (regs, pml4) = {
            let mut g = cur_proc().lock();
            let mut s = SCHED.lock();
            if s.root.is_none() || s.draining || g.is_some() {
                return;
            }
            let Some(k) = s.rq.pick_next_on(cpu, now_ns()) else {
                return;
            };
            let n = s.parked.remove(&k.0).expect("runnable task is parked");
            let pml4 = n.proc.task.pml4;
            s.switches += 1;
            *g = Some(n.proc);
            (n.regs, pml4)
        };
        let mut code = hal::syscall::resume_user(&regs, pml4, super::handle_syscall);
        // A rejected image (or any non-idle return) leaves the task current:
        // kill it like a fatal signal and keep dispatching.
        while code != AP_IDLE_EXIT && cur_proc().lock().is_some() {
            code = match exit_process(128 + 11) {
                SyscallAction::SwitchTask { regs, pml4 } => {
                    hal::syscall::resume_user(&regs, pml4, super::handle_syscall)
                }
                _ => AP_IDLE_EXIT,
            };
        }
    }
}

/// What [`switch_out`] did.
enum Switch {
    /// The current task keeps running.
    Keep,
    /// Resume this task image in this address space.
    To(UserRegs, u64),
    /// Nothing runnable for this AP: the task is parked, the CPU goes idle.
    Idle,
}

impl Switch {
    /// `keep` is built only when needed: debug-build frames hold every
    /// `UserRegs` copy, and the futex/block path runs deep on the syscall stack.
    fn action(self, keep: impl FnOnce() -> SyscallAction) -> SyscallAction {
        match self {
            Switch::Keep => keep(),
            Switch::To(regs, pml4) => SyscallAction::SwitchTask { regs, pml4 },
            Switch::Idle => SyscallAction::Exit(AP_IDLE_EXIT),
        }
    }
}

/// Park the current task with `regs` (optionally blocked) and resume the next
/// one. Only an AP outside the timer path (`may_idle`) may go idle.
fn switch_out(regs: UserRegs, block: Option<(&[WaitOn], Option<u64>)>, preempt: bool) -> Switch {
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return Switch::Keep;
    };
    ensure_session(cur, &mut s);
    let key = (cur.pid, 0);
    s.rq.wake(IO);
    if let Some((on, deadline)) = block {
        s.rq.block(key, on, deadline);
    }
    // Park first: while `pick` idles with `SCHED` released, another CPU
    // may wake and run this task.
    let mut cur = g.take().expect("current");
    cur.flush_wbuf();
    let pid = cur.pid;
    s.parked.insert(pid, Box::new(Parked { proc: cur, regs }));
    let cpu = hal::percpu::cpu_id();
    let next = match pick(&mut s) {
        Some(n) => n,
        None if cpu != 0 && !preempt => return Switch::Idle,
        None => {
            // Timer path on an AP: the work it saw was taken; keep going.
            s.rq.run_on(cpu, key, now_ns());
            pid
        }
    };
    let Parked { proc, regs } = *s.parked.remove(&next).expect("runnable task is parked");
    let pml4 = proc.task.pml4;
    *g = Some(proc);
    if next == pid {
        return Switch::Keep;
    }
    s.switches += 1;
    s.preempts += u64::from(preempt);
    Switch::To(regs, pml4)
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
    // Wake siblings whose timed futex wait expired, and never sleep past
    // the earliest deadline of any sibling (parked or retrying).
    let mut deadline = deadline;
    // External NIC frames raise no wakeup: I/O waiters poll it.
    if on.contains(&IO) {
        if let Some(t) = super::inet_sys::nic_poll_deadline() {
            deadline = Some(deadline.map_or(t, |x| x.min(t)));
        }
    }
    let spinning = cur_proc().lock().as_mut().is_some_and(|p| {
        expire_parked(p, now_ns());
        let parked = p.futex_parked.iter().filter_map(|e| e.1);
        let queued = p.runnable.iter().filter_map(|t| t.wait_deadline);
        // An armed ITIMER_REAL also ends the sleep (SIGALRM interrupts it).
        let alarm = p.real_timer.deadline;
        if let Some(d) = parked.chain(queued).chain(alarm).min() {
            deadline = Some(deadline.map_or(d, |x| x.min(d)));
        }
        !p.runnable.is_empty() && idle_rotation(p)
    });
    if rotate && !spinning {
        // Rotating among this process's threads must not starve other
        // processes: a retry loop spends nearly all its time in the kernel,
        // where the timer tick cannot preempt it (a cargo build script
        // spun forever on a pipe read while its clang child never ran).
        let slice_up = SCHED
            .try_lock()
            .is_some_and(|mut s| s.root.is_some() && s.rq.should_preempt(now_ns()));
        if slice_up {
            match switch_out(regs, None, true) {
                Switch::Keep => {}
                s => return s.action(|| SyscallAction::SwitchThread(regs)),
            }
        }
        if let Some(a) = rotate_thread(regs) {
            return a;
        }
    }
    switch_out(regs, Some((on, deadline)), false).action(|| SyscallAction::SwitchThread(regs))
}

/// Park the active thread (`regs`) and resume the next runnable sibling.
fn rotate_thread(regs: UserRegs) -> Option<SyscallAction> {
    let mut g = cur_proc().lock();
    let proc = g.as_mut()?;
    let next = proc.runnable.pop_front()?;
    proc.runnable.push_back(SavedThread {
        tid: proc.active_tid,
        sig_blocked: proc.sig_blocked,
        sig_pending: core::mem::take(&mut proc.thread_pending),
        wait_deadline: proc.task.wait_deadline.take(),
        regs,
        child_tidptr: proc.active_clear_tid,
        flags: if proc.active_clear_tid != 0 {
            0x0020_0000
        } else {
            0
        },
    });
    proc.active_tid = next.tid;
    proc.sig_blocked = next.sig_blocked;
    proc.thread_pending = next.sig_pending;
    proc.task.wait_deadline = next.wait_deadline;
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
    switch_out(regs, None, false).action(|| SyscallAction::Return(0))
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

/// Outcome of a `FUTEX_WAIT`/`FUTEX_WAIT_BITSET` decided under the process lock.
pub(super) enum FutexWait {
    Act(SyscallAction),
    /// Sleep the whole process until this scheduler-clock deadline, then retry.
    Block(u64),
    /// Untimed wait with no runnable sibling: fall through (spurious 0).
    Legacy,
}

/// Offset between the user-visible monotonic clock and [`now_ns`].
pub(super) const USER_CLOCK_OFFSET: u64 = 1_000_000_000;

/// `CLOCK_MONOTONIC`/`CLOCK_REALTIME` value seen by user space.
pub(super) fn user_clock_ns() -> u64 {
    now_ns() + USER_CLOCK_OFFSET
}

/// `mono_lag` of the current process (0 if none). Must not be called with
/// `CURRENT_PROC` held.
pub(super) fn current_mono_lag() -> u64 {
    cur_proc().lock().as_ref().map_or(0, |p| p.mono_lag)
}

mod live_snapshot;
pub(super) use live_snapshot::{
    MAX_IMAGE as MAX_SNAPSHOT_IMAGE, drop_snapshot, export as export_snapshot, freeze,
    import as import_snapshot, rollback_files, stats as snapshot_stats, thaw,
};

pub(super) fn user_to_sched(t: Timeout) -> Timeout {
    match t {
        Timeout::At(d) => Timeout::At(d.saturating_sub(USER_CLOCK_OFFSET)),
        t => t,
    }
}

/// Move siblings whose timed futex wait expired to the run list (-ETIMEDOUT).
pub(super) fn expire_parked(proc: &mut ProcessContext, now: u64) {
    let mut i = 0;
    while i < proc.futex_parked.len() {
        if proc.futex_parked[i].1.is_some_and(|d| now >= d) {
            let (_, _, mut t) = proc.futex_parked.remove(i);
            t.regs.rax = timedwait::timeout_result(SYS_FUTEX) as u64;
            proc.runnable.push_back(t);
        } else {
            i += 1;
        }
    }
}

pub(super) fn futex_wait(proc: &mut ProcessContext, args: &SyscallArgs) -> FutexWait {
    let now = now_ns();
    expire_parked(proc, now);
    let ts = if args.a4 != 0 {
        let mut b = [0u8; 16];
        if let Err(e) = proc.copy_in(args.a4, &mut b) {
            return FutexWait::Act(SyscallAction::Return(e));
        }
        let sec = i64::from_le_bytes(b[..8].try_into().unwrap());
        let nsec = i64::from_le_bytes(b[8..].try_into().unwrap());
        match timedwait::timespec_ns(sec, nsec) {
            Ok(ns) => Some(ns),
            Err(e) => return FutexWait::Act(SyscallAction::Return(e)),
        }
    } else {
        None
    };
    let mut cur = [0u8; 4];
    if let Err(e) = proc.copy_in(args.a1, &mut cur) {
        proc.task.wait_deadline = None;
        return FutexWait::Act(SyscallAction::Return(e));
    }
    if u32::from_le_bytes(cur) != args.a3 as u32 {
        proc.task.wait_deadline = None;
        return FutexWait::Act(SyscallAction::Return(-EAGAIN));
    }
    let lag = proc.mono_lag;
    let fresh = || {
        // Absolute BITSET deadlines are on the caller's (lagged) MONOTONIC.
        let ts = if args.a2 & 0x7f == timedwait::FUTEX_WAIT_BITSET {
            ts.map(|t| t.wrapping_add(lag))
        } else {
            ts
        };
        let t = timedwait::futex_timeout(args.a2, user_clock_ns(), ts);
        user_to_sched(t)
    };
    if !proc.runnable.is_empty() {
        let t = fresh();
        if t.expired(now) {
            return FutexWait::Act(SyscallAction::Return(-ETIMEDOUT));
        }
        let next = proc.runnable.pop_front().expect("nonempty");
        let mut regs = hal::syscall::current_user_regs();
        regs.rax = 0;
        let saved = SavedThread {
            tid: proc.active_tid,
            sig_blocked: proc.sig_blocked,
            sig_pending: core::mem::take(&mut proc.thread_pending),
            wait_deadline: proc.task.wait_deadline.take(),
            regs,
            child_tidptr: proc.active_clear_tid,
            flags: if proc.active_clear_tid != 0 {
                0x0020_0000
            } else {
                0
            },
        };
        proc.futex_parked.push((args.a1, t.deadline(), saved));
        proc.active_tid = next.tid;
        proc.sig_blocked = next.sig_blocked;
        proc.thread_pending = next.sig_pending;
        proc.task.wait_deadline = next.wait_deadline;
        proc.active_clear_tid = if (next.flags & 0x0020_0000) != 0 {
            next.child_tidptr
        } else {
            0
        };
        return FutexWait::Act(SyscallAction::SwitchThread(next.regs));
    }
    if ts.is_none() {
        return FutexWait::Legacy;
    }
    // Single runnable thread with a timeout: keep the first deadline across
    // retries so wakeups never extend it.
    let d = match proc.task.wait_deadline {
        Some(d) => d,
        None => {
            let d = fresh().deadline().unwrap_or(u64::MAX);
            proc.task.wait_deadline = Some(d);
            d
        }
    };
    if now >= d {
        proc.task.wait_deadline = None;
        return FutexWait::Act(SyscallAction::Return(-ETIMEDOUT));
    }
    FutexWait::Block(d)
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
    if cur_proc().try_lock().is_none() {
        return None;
    }
    match switch_out(*regs, None, true) {
        Switch::To(r, pml4) => Some((r, pml4)),
        Switch::Keep | Switch::Idle => None,
    }
}

/// Fork a full copy of the caller (`fork`, `clone(SIGCHLD)`): the child gets a
/// cloned PML4 and runs concurrently; the parent gets the child's pid.
pub(super) fn fork_process(tidptr: Option<u64>) -> SyscallAction {
    let regs = hal::syscall::current_user_regs();
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(parent) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(parent, &mut s);
    // pids.max: charged before anything is created; every failure below
    // refunds it.
    if s.pids.spawn(1).is_err() {
        return SyscallAction::Return(-EAGAIN);
    }
    let active = paging::active_pml4();
    let Some(child_pml4) = paging::clone_user_pml4(active) else {
        s.pids.abort_spawn(1);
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
            s.pids.abort_spawn(1);
            return SyscallAction::Return(-EFAULT);
        }
    }
    parent.flush_wbuf();
    let mut child = spawn_child_context(parent, pid);
    child.vmas = parent.vmas.clone();
    child.task.pml4 = child_pml4;
    child.task.owns_pml4 = true;
    child.active_clear_tid = tidptr.unwrap_or(0);
    ns_get(&mut s, child.task.ns);
    let mut child_regs = regs;
    child_regs.rax = 0;
    s.parked.insert(
        pid,
        Box::new(Parked {
            proc: child,
            regs: child_regs,
        }),
    );
    s.rq.enqueue((pid, 0));
    kick_idle_aps(&s);
    SyscallAction::Return(pid)
}

/// `vfork` / `clone(CLONE_VM|CLONE_VFORK)`: the child borrows the caller's
/// address space and runs first; the caller blocks until it execs or exits.
pub(super) fn vfork_process(child_stack: u64) -> SyscallAction {
    let mut regs = hal::syscall::current_user_regs();
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(parent) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    ensure_session(parent, &mut s);
    if s.pids.spawn(1).is_err() {
        return SyscallAction::Return(-EAGAIN);
    }
    parent.flush_wbuf();
    let pid = alloc_pid();
    let mut child = spawn_child_context(parent, pid);
    child.vmas = core::mem::take(&mut parent.vmas);
    child.task.pml4 = parent.task.pml4;
    child.task.owns_pml4 = false;
    child.task.vfork_parent = Some(parent.pid);
    ns_get(&mut s, child.task.ns);
    child.vfs = parent.vfs.share();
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
    s.parked
        .insert(ppid, Box::new(Parked { proc: parent, regs }));
    // The child runs first, on this CPU.
    s.rq.run_on(hal::percpu::cpu_id(), (pid, 0), now_ns());
    s.switches += 1;
    *g = Some(child);
    SyscallAction::SwitchThread(child_regs)
}

/// Common child construction for fork/vfork (fds, signals, cwd, CSPRNG).
fn spawn_child_context(parent: &ProcessContext, pid: i64) -> ProcessContext {
    let mut child = ProcessContext::new(pid, parent.vfs.share());
    child.cwd = parent.cwd.clone();
    child.exe = parent.exe.clone();
    child.inherit_fds(parent, false);
    child.brk_cur = parent.brk_cur;
    child.mmap_next = parent.mmap_next;
    child.rlimits = parent.rlimits;
    child.sigact = parent.sigact.clone();
    child.sig_blocked = parent.sig_blocked;
    child.mono_lag = parent.mono_lag;
    child.rng.reseed_on_fork();
    child.task.parent = parent.pid;
    child.task.ns = parent.task.ns;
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
    // execve kills every other thread (Linux de_thread): release them.
    s.pids.threads_gone(extra_threads(&old));
    new.task.parent = old.task.parent;
    new.task.ns = old.task.ns;
    new.vpid = old.vpid;
    new.rlimits = old.rlimits;
    new.real_timer = old.real_timer;
    new.mono_lag = old.mono_lag;
    if new.mono_lag != 0 {
        // `pml4` is active: keep the lagged MONOTONIC across exec (timens).
        crate::vdso::use_lagged_vvar_current();
    }
    new.task.pml4 = pml4;
    new.task.owns_pml4 = true;
    new.task.loaded = Some(loaded);
    new.vfs = old.vfs.share();
    let regs = UserRegs {
        rcx: new.task.loaded.as_ref().map_or(0, |l| l.entry_rip),
        rsp: new.task.loaded.as_ref().map_or(0, |l| l.user_rsp),
        r11: 0x202,
        fx_state: hal::syscall::FxState::new(),
        ..UserRegs::default()
    };
    drop(s);
    *cur_proc().lock() = Some(new);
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
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Exit(status);
    };
    if s.root.is_none() {
        // A session that never forked: only the root's own threads can be
        // charged. Audit and release them like a full teardown.
        pids_teardown(&mut s, extra_threads(cur));
        return SyscallAction::Exit(status);
    }
    #[cfg(feature = "jcode-workload")]
    {
        static EXITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let n = EXITS.fetch_add(1, Ordering::Relaxed);
        if n % 200 == 0 {
            hal::kprintln!(
                "[memlog] exits={} frames={:?} charge={:?} shared={:?} heap={} parked={}",
                n,
                mm::frame_stats(),
                mm::charge_stats(),
                mm::shared_frame_stats(),
                mm::heap_in_use(),
                s.parked.len()
            );
        }
    }
    cur.flush_wbuf();
    cur.close_all_fds();
    release_vfork(&mut s, cur);
    let pid = cur.pid;
    if s.root == Some(pid) {
        // Let every AP park its task and go idle before tearing down.
        s.draining = true;
        while s.rq.running_elsewhere(hal::percpu::cpu_id()) {
            s.unlocked(core::hint::spin_loop);
        }
        // Session over: Linux would reparent survivors to init; the kernel
        // caller owns this session, so tear every remaining task down.
        let base = s.base;
        // Leak audit (P3.2): every pids charge must belong to a task still
        // here: a parked task and its threads, an unreaped zombie, or the
        // root's own extra threads. Teardown then releases all of it.
        let expected = s
            .parked
            .values()
            .map(|p| 1 + extra_threads(&p.proc))
            .sum::<u64>()
            + s.zombies.len() as u64
            + extra_threads(cur);
        pids_teardown(&mut s, expected);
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
        // Reset in place: a by-value `Sched` (with its per-CPU run-queue
        // table) on this syscall stack overflowed into the guard page.
        s.parked.clear();
        s.rq.reset();
        s.zombies.clear();
        s.root = None;
        s.base = 0;
        s.ns_refs.clear();
        s.mailbox.clear();
        s.draining = false;
        // Every non-root task and zombie is gone: release the session's pids.
        // (already audited and released by `pids_teardown` above)
        s.pids.teardown(0, PIDS_MAX);
        return SyscallAction::Exit(status);
    }
    let parent = cur.task.parent;
    s.mailbox.retain(|e| e.1 != pid);
    let pns = s.parked.get(&parent).map(|p| p.proc.task.ns);
    let seen = seen_by_parent(pns, cur);
    s.zombies.push((parent, pid, status, seen));
    // SIGCHLD to a parent that catches it (tokio's child reaper without
    // pidfd); default/ignored SIGCHLD is discarded like Linux.
    if let Some(p) = s.parked.get_mut(&parent) {
        let h = p.proc.sigact.get(16).map_or(signal::SIG_DFL, |a| a.handler);
        if h != signal::SIG_DFL && h != signal::SIG_IGN {
            p.proc.post_signal(17, None);
            let in_vfork = p.proc.task.vfork_parent.is_some();
            if !in_vfork && s.rq.is_blocked((parent, 0)) {
                s.rq.remove((parent, 0));
                s.rq.enqueue((parent, 0));
            }
        }
    }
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
    let mut dead = g.take().expect("current");
    // Its other threads die with it (the main task stays charged as a
    // zombie until reaped).
    s.pids.threads_gone(extra_threads(&dead));
    let ns = dead.task.ns;
    ns_put(&mut s, ns);
    let Some(next) = pick(&mut s) else {
        // AP with nothing to run: idle in the session's base space.
        let base = s.base;
        teardown_space(&mut dead.task, base);
        return SyscallAction::Exit(AP_IDLE_EXIT);
    };
    let n = s.parked.remove(&next).expect("runnable task is parked");
    let pml4 = n.proc.task.pml4;
    teardown_space(&mut dead.task, pml4);
    s.switches += 1;
    *g = Some(n.proc);
    SyscallAction::SwitchTask { regs: n.regs, pml4 }
}

/// Before `wait4`/`waitid` runs: surface a matching zombie into
/// `last_child_status`, or block while a matching child is still alive.
/// `want`: -1 any child, else a pid. Returns `Some(action)` to short-circuit.
pub(super) fn prepare_wait(args: &SyscallArgs, want: i64, nohang: bool) -> Option<SyscallAction> {
    let nr = args.nr;
    let r = with_session(|proc, s| {
        if proc.last_child_status.is_some() {
            return None;
        }
        let me = proc.pid;
        let vwant = want;
        let want = resolve_vpid(s, proc.task.ns, want);
        let matches = |pid: i64| want == -1 || want == pid;
        // A child's vpid is unique among its siblings (frozen pids, or its
        // global pid), so a dead frozen child is found by its vpid.
        if let Some(i) = s
            .zombies
            .iter()
            .position(|z| z.0 == me && (matches(z.1) || z.3 == vwant))
        {
            // `waitid(WNOWAIT)` reports a zombie but leaves it waitable.
            const WNOWAIT: u64 = 0x0100_0000;
            if nr == SYS_WAITID && args.a4 & WNOWAIT != 0 {
                let z = s.zombies[i];
                proc.last_child_status = Some((z.3, z.2));
                return None;
            }
            let z = s.zombies.remove(i);
            // Reaped: the task's pids charge is released exactly once.
            s.pids.reap();
            s.mailbox.retain(|e| e.0 != z.1);
            proc.last_child_status = Some((z.3, z.2));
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
        // A caught signal ends the wait (EINTR, or restart under SA_RESTART).
        if let Some(a) = super::signal_interrupt(args, false) {
            return Some(a);
        }
        let me = cur_proc().lock().as_ref().map_or(0, |p| p.pid);
        return Some(block_and_retry(nr, &[WaitOn::ChildOf(me)], None));
    }
    Some(r)
}

/// `kill(pid, sig)` aimed at another process in this session. Fatal default
/// dispositions terminate it at once; caught signals are queued and wake it;
/// ignored ones are dropped. Returns `None` if `pid` is not a parked task.
pub(super) fn kill_other(pid: i64, sig: u64) -> Option<i64> {
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let cur = g.as_mut()?;
    ensure_session(cur, &mut s);
    let pid = resolve_vpid(&s, cur.task.ns, pid);
    let p = s.parked.get(&pid)?;
    // P1.3: another tenant's processes do not exist for this caller.
    let owner = |q: &ProcessContext| crate::ownership::Owner {
        pid: q.pid,
        ns: q.task.ns,
        parent: q.task.parent,
    };
    if !crate::ownership::may_reach(owner(cur), owner(&p.proc)) {
        return Some(-crate::proc::ESRCH);
    }
    if sig == 0 {
        return Some(0);
    }
    let h = p
        .proc
        .sigact
        .get(sig as usize - 1)
        .map_or(signal::SIG_DFL, |a| a.handler);
    if !(sig == SIGKILL || (h == signal::SIG_DFL && default_terminates(sig))) {
        if h == signal::SIG_IGN || h == signal::SIG_DFL {
            return Some(0);
        }
        // Caught: queue it and wake the process out of an interruptible
        // wait (it re-issues the call, which sees the signal). A vfork
        // parent waits uninterruptibly for its child to exec or exit.
        let in_vfork = s
            .parked
            .values()
            .any(|c| c.proc.task.vfork_parent == Some(pid))
            || cur.task.vfork_parent == Some(pid);
        let p = s.parked.get_mut(&pid).expect("checked");
        p.proc.sig_tkill &= !signal::sigbit(sig);
        p.proc.post_signal(sig, None);
        if !in_vfork && s.rq.is_blocked((pid, 0)) {
            s.rq.remove((pid, 0));
            s.rq.enqueue((pid, 0));
        }
        return Some(0);
    }
    let mut p = s.parked.remove(&pid).expect("checked");
    s.pids.threads_gone(extra_threads(&p.proc));
    ns_put(&mut s, p.proc.task.ns);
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
    let pns = if parent == cur.pid {
        Some(cur.task.ns)
    } else {
        s.parked.get(&parent).map(|q| q.proc.task.ns)
    };
    let seen = seen_by_parent(pns, &p.proc);
    s.zombies.push((parent, pid, SIGNALED | sig as i32, seen));
    s.rq.remove((pid, 0));
    s.rq.wake(WaitOn::ChildOf(parent));
    Some(0)
}

#[cfg(test)]
mod reseed_tests {
    use super::*;

    /// Every forked / snapshot-captured context is built by
    /// `spawn_child_context`, which must reseed before any Ring 3 return.
    #[test]
    fn every_spawned_child_context_is_reseeded() {
        let mut parent = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        for g in 0..4 {
            let child = spawn_child_context(&parent, 11 + g);
            assert!(child.rng.fork_epoch() >= 1, "child not reseeded");
            let (mut a, mut b) = (parent.rng.clone(), child.rng.clone());
            assert_ne!(a.next_u64(), b.next_u64(), "child stream == parent");
            parent = child;
        }
    }
}
