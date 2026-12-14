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
use core::sync::atomic::{AtomicU64, Ordering};
use hal::mm::SpinLockGuard;
use hal::syscall::UserRegs;

/// Woken whenever any task switches out: pipe/epoll/poll readiness may have
/// changed. Waiters re-check, so over-waking is correct.
pub(super) const IO: WaitOn = WaitOn::PipeReadable(super::pipe_wake::decide::IO_KEY);
/// Wait key of the AF_INET stack: any socket call, and a NIC interrupt.
pub(super) const NET_KEY: usize = 1;
pub(super) const NET: WaitOn = WaitOn::PipeReadable(NET_KEY);
/// Wait key of process `pid`'s signalfds: a signal posted to it. Odd and
/// never 1, so disjoint from pipe addresses and [`NET_KEY`].
pub(super) fn sig_key(pid: i64) -> usize {
    ((pid as usize) << 4) | 3
}

mod root_drain;

/// Root-owned state. A drain never resets another root's return CR3,
/// charge binding, or identifier allocator, even for equal local root PIDs.
struct RootLifetime {
    root: Option<i64>,
    /// Non-reusable scheduler lifetime, including across local PID and CR3 reuse.
    lease_epoch: u64,
    root_domain: u8,
    gate_identity: u64,
    cpu_base_ns: u64,
    base: u64,
    draining: bool,
    ids: crate::pid_space::PidSpace,
    /// Owned by the trusted root, never selected by a guest PID or address.
    futexes: futex_shared::Table,
    snapshots: Option<Arc<live_snapshot::Store>>,
}

impl RootLifetime {
    const fn new() -> Self {
        Self {
            root: None,
            lease_epoch: 0,
            root_domain: mm::DEFAULT_DOMAIN,
            gate_identity: hal::percpu::NO_TENANT,
            cpu_base_ns: 0,
            base: 0,
            draining: false,
            ids: crate::pid_space::PidSpace::new(),
            futexes: futex_shared::Table::new(),
            snapshots: None,
        }
    }
    fn adopt(&mut self, pid: i64, domain: u8, base: u64) -> bool {
        if self.root.is_some() {
            return false;
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let Ok(epoch) =
            NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, root_drain::next_serial)
        else {
            return false;
        };
        self.lease_epoch = epoch;
        self.snapshots = Some(Arc::new(live_snapshot::Store::new()));
        self.root = Some(pid);
        self.root_domain = domain;
        // One trusted BSP launcher; never derive this from a guest PID.
        self.gate_identity = hal::percpu::gate_tenant(hal::percpu::cpu_id());
        self.base = base;
        true
    }
    fn ap_gate(&self) -> Option<hal::percpu::DispatchTenant> {
        hal::percpu::DispatchTenant::checked(self.gate_identity)
    }
    fn begin_drain(&mut self, pid: i64) -> Option<root_drain::Ticket> {
        let ticket = root_drain::issue(self.root, self.lease_epoch, self.draining, pid)?;
        self.draining = true;
        Some(ticket)
    }
    fn finish_drain(&mut self, ticket: root_drain::Ticket) -> bool {
        if !root_drain::accepts(self.root, self.lease_epoch, self.draining, ticket) {
            return false;
        }
        if let Some(store) = self.snapshots.take() {
            store.end_session();
        }
        self.ids.reset();
        self.futexes = futex_shared::Table::new();
        self.root = None;
        self.lease_epoch = 0;
        self.base = 0;
        self.root_domain = mm::DEFAULT_DOMAIN;
        self.gate_identity = hal::percpu::NO_TENANT;
        self.cpu_base_ns = 0;
        self.draining = false;
        true
    }
}

/// End a shared futex wait for a caught signal; true if a remote wake had
/// already counted it (the wait then returns 0, see `cancel_for_signal`).
pub(super) fn cancel_shared_wait(pid: i64, tid: u64) -> bool {
    SCHED.lock().life.futexes.cancel_for_signal(pid, tid)
}

/// Per-process scheduling metadata embedded in `ProcessContext`.
#[derive(Default)]
pub(super) struct TaskMeta {
    pub parent: i64,
    pub pgid: i64,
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
    proc: ProcSlot,
    regs: UserRegs,
}

/// A parked task's process, held in its heap box. Empty only in
/// `Sched::spare`: a switch swaps the process between the current slot and
/// a reused box in place (`core::mem::swap`, no multi-KiB by-value move, see
/// the #DF of c29ccef3), so a yield round trip allocates nothing (K-p4).
struct ProcSlot(Option<ProcessContext>);

impl core::ops::Deref for ProcSlot {
    type Target = ProcessContext;
    fn deref(&self) -> &ProcessContext {
        self.0.as_ref().expect("parked slot holds a task")
    }
}

impl core::ops::DerefMut for ProcSlot {
    fn deref_mut(&mut self) -> &mut ProcessContext {
        self.0.as_mut().expect("parked slot holds a task")
    }
}

impl Parked {
    fn boxed(proc: ProcessContext, regs: UserRegs) -> Box<Self> {
        Box::new(Self {
            proc: ProcSlot(Some(proc)),
            regs,
        })
    }
}

/// The spare park box, or a fresh empty one (first switch only). Out of
/// line: the empty `Option<ProcessContext>` temporary stays off the
/// callers' frames.
#[inline(never)]
fn take_spare(s: &mut Sched) -> Box<Parked> {
    s.spare.take().unwrap_or_else(|| {
        Box::new(Parked {
            proc: ProcSlot(None),
            regs: UserRegs::default(),
        })
    })
}

/// Make parked task `pid` current in `slot` (must be empty), keeping its
/// emptied box as the spare. Returns its saved registers.
fn unpark_into(s: &mut Sched, pid: i64, slot: &mut Option<ProcessContext>) -> UserRegs {
    let mut b = s.parked.remove(&pid).expect("runnable task is parked");
    debug_assert!(slot.is_none());
    core::mem::swap(&mut b.proc.0, slot);
    let regs = b.regs;
    s.spare = Some(b);
    regs
}

pub(super) struct Sched {
    /// Boxed: a by-value `Parked` (~7 KiB) made every B-tree node op a
    /// multi-KiB debug frame on the syscall stack (#DF overflow).
    parked: BTreeMap<i64, Box<Parked>>,
    /// Emptied park box reused by the next switch (K-p4: no alloc per yield).
    spare: Option<Box<Parked>>,
    rq: RunQueue,
    /// While the BSP halts in `pick`: the wake deadline it armed (`None`:
    /// tickless, no timer). A new earlier block deadline must re-arm it.
    bsp_idle: Option<Option<u64>>,
    /// `(parent, pid, status, vpid)` of exited, unreaped children (`vpid`:
    /// the pid its parent sees, see `ProcessContext::vpid`).
    zombies: Vec<(i64, i64, i32, i64)>,
    life: RootLifetime,
    preempts: u64,
    switches: u64,
    /// Live task count per thawed namespace (`ns != 0`).
    ns_refs: BTreeMap<u64, usize>,
    /// Snapshot result mailbox `(poster, its parent, bytes)`: freed when
    /// collected, when the parent reaps the poster, or when the parent exits.
    mailbox: Vec<(i64, i64, [u8; 16])>,
    /// `pid -> parent` of tasks current on some CPU (neither parked nor
    /// zombie). Authoritative for their parent: exit reparents here, and
    /// [`off_cpu`] writes it back when the task parks.
    /// Per CPU `(pid, parent, child_event, (ns, vpid))`; allocation-free.
    /// `child_event`: a child exited since this task's last `prepare_wait`,
    /// so a wait that then blocks must not sleep through the missed wake.
    running_pgid: [i64; crate::runq::NCPU],
    running: [Option<(i64, i64, bool, (u64, i64))>; crate::runq::NCPU],
    /// Per CPU: the address space (`pml4`, mm) of the task in `running`, so
    /// [`shm_zap`] also reaches mappers current on another CPU.
    /// Weak: it must not count as a sharer (`mm_shared`, freeze, exec).
    running_mm: [Option<(u64, alloc::sync::Weak<SpinLock<super::MmState>>)>; crate::runq::NCPU],
    /// Per CPU: pid that another CPU SIGKILLed while it ran here; the next
    /// Ring 3 tick (or its next park) retires it.
    doom: [Option<i64>; crate::runq::NCPU],
    /// Non-SIGKILL signals and cross-process `FUTEX_WAKE`s sent while the
    /// target ran on another CPU ([`crate::sigmail`]). Its own CPU takes them
    /// at its next syscall return or park ([`take_remote_signals`]).
    mail: crate::sigmail::SigMail,
    /// cgroup `pids`: non-root tasks of this session (live or unreaped
    /// zombie), charged before creation (fork/vfork/thaw), uncharged when
    /// reaped, reset at session teardown.
    pids: crate::quota::TaskLedger,
    /// Address spaces shared by `clone(CLONE_VM)` processes, by PML4. The
    /// last sharer to exit or exec tears the space down (Linux `mm_users`).
    mm_share: BTreeMap<u64, MmShare>,
}

/// One `CLONE_VM`-shared address space: `refs` live sharers; `owned`/`loaded`
/// are the creator's teardown duties, handed to whoever drops the last ref.
struct MmShare {
    refs: usize,
    owned: bool,
    loaded: Option<crate::elf::LoadedElf>,
}

/// Drop `task`'s reference to a `CLONE_VM`-shared space. Returns true while
/// other sharers remain (the space must stay mapped); on the last reference
/// the creator's teardown duties move back onto `task`.
fn mm_put(mm: &mut BTreeMap<u64, MmShare>, task: &mut TaskMeta) -> bool {
    let Some(e) = mm.get_mut(&task.pml4) else {
        return false;
    };
    if e.refs > 1 {
        e.refs -= 1;
        task.owns_pml4 = false;
        task.loaded = None;
        return true;
    }
    let Some(e) = mm.remove(&task.pml4) else {
        return false;
    };
    task.owns_pml4 = e.owned;
    task.loaded = e.loaded;
    false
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

/// cgroup v2 `cgroup.procs` / `cgroup.threads` of the tenant cgroup as
/// `cur` sees it: live processes (zombies have left the cgroup, as on
/// Linux) in `cur`'s pid namespace, by the ids that namespace uses, sorted.
pub(super) fn cgroup_members(cur: &ProcessContext) -> (Vec<i64>, Vec<i64>) {
    use crate::cgroup_members::{Rec, collect};
    let s = SCHED.lock();
    let mut recs = Vec::new();
    let others = s.parked.values().map(|p| &*p.proc);
    for p in core::iter::once(cur).chain(others) {
        let zombie = s.zombies.iter().any(|z| z.1 == p.pid);
        // The main thread is always a member while the process lives (its
        // thread-table entry may be absent before the first clone).
        recs.push(Rec {
            ns: p.task.ns,
            pid: p.pid,
            vpid: p.vpid,
            tid: p.pid,
            zombie,
        });
        for t in p.threads.threads.values() {
            let tid = t.tid as i64;
            if t.state != crate::thread::ThreadState::Exited && tid != p.pid {
                recs.push(Rec {
                    ns: p.task.ns,
                    pid: p.pid,
                    vpid: p.vpid,
                    tid,
                    zombie,
                });
            }
        }
    }
    // Tasks current on another CPU are neither `cur` nor parked. Their
    // thread tables travel with the ProcessContext, so only the main thread
    // is listed until thread state is split out (docs/THREAD-SMP.md).
    let me = hal::percpu::cpu_id();
    for (c, e) in s.running.iter().enumerate() {
        if let Some((pid, _, _, (ns, vpid))) = *e {
            if c != me && pid != cur.pid {
                recs.push(Rec {
                    ns,
                    pid,
                    vpid,
                    tid: pid,
                    zombie: false,
                });
            }
        }
    }
    drop(s);
    // Proved (crates/kernel/verus/cgroup_members.rs): only visible records
    // are listed, every visible one is, and procs holds main threads only.
    let (mut procs, mut threads) = collect(cur.task.ns, cur.pid, &recs);
    procs.sort_unstable();
    procs.dedup();
    threads.sort_unstable();
    threads.dedup();
    (procs, threads)
}

/// Default per-session (tenant) `pids.max`.
pub(super) const PIDS_MAX: u64 = 4096;

/// `(pids.current, pids.max)` of this session.
pub(super) fn pids_stats() -> (u64, u64) {
    let s = SCHED.lock();
    (s.pids.used(), s.pids.max())
}

/// Charge one `CLONE_THREAD` task to this session's `pids.max` and allocate
/// its tid under the same lock; the charge is refunded iff no id is left.
pub(super) fn charge_thread_id() -> Result<i64, i64> {
    let mut s = SCHED.lock();
    crate::quota::TaskLedger::attempt(
        &mut *s,
        |s| &mut s.pids,
        1,
        |s| s.life.ids.alloc().ok_or(-EAGAIN),
    )
}

/// Release a non-last exited thread from this session's `pids`: one
/// charge iff its thread-table entry was `removed` (`pids_flow`).
pub(super) fn thread_exited(removed: bool) {
    SCHED.lock().pids.threads_gone(crate::pids_flow::thread_exit(removed));
}

/// Threads of `p` besides its main task, each charged to `pids`.
pub(super) fn extra_threads(p: &ProcessContext) -> u64 {
    crate::pids_flow::extra(p.threads.threads.len() as u64)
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
    let b = s.mailbox.get(i)?.2;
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
    // A task current on another CPU is not parked but still resolvable.
    s.parked
        .values()
        .map(|p| (p.proc.pid, (p.proc.task.ns, p.proc.vpid)))
        .chain(s.running.iter().flatten().map(|e| (e.0, e.3)))
        .find(|&(real, v)| v == (ns, pid) && real != pid)
        .map_or(pid, |(real, _)| real)
}

/// Namespace of live task `pid`, parked or current on some CPU.
fn task_ns(s: &Sched, pid: i64) -> Option<u64> {
    s.parked.get(&pid).map(|p| p.proc.task.ns).or_else(|| {
        s.running
            .iter()
            .flatten()
            .find(|e| e.0 == pid)
            .map(|e| e.3.0)
    })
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

/// Only live direct children, addressed by the PID actually returned to the
/// parent. Used exclusively for metadata-only proc namespace directory opens.
pub(super) fn direct_child_seen(cur: &ProcessContext, want: i64) -> Option<i64> {
    let s = SCHED.lock();
    s.parked
        .values()
        .find(|p| {
            p.proc.task.parent == cur.pid && seen_by_parent(Some(cur.task.ns), &p.proc) == want
        })
        .map(|p| p.proc.pid)
        .or_else(|| {
            s.running
                .iter()
                .flatten()
                .find(|&&(pid, parent, _, (ns, vpid))| {
                    parent == cur.pid
                        && (if ns != 0 && ns == cur.task.ns {
                            vpid
                        } else {
                            pid
                        }) == want
                })
                .map(|e| e.0)
        })
}

/// `getppid()` (Linux `task_tgid_vnr(current->real_parent)`): the parent's
/// pid as the caller sees it: its vpid inside the caller's thawed
/// namespace, 0 for a parent outside that namespace, else its global pid.
pub(super) fn parent_pid_seen(cur: &ProcessContext) -> i64 {
    let par = cur.task.parent;
    let s = SCHED.lock();
    match s.parked.get(&par) {
        Some(p) if cur.task.ns != 0 && p.proc.task.ns == cur.task.ns => p.proc.vpid,
        Some(_) if cur.task.ns != 0 => 0,
        _ => par,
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

impl Sched {
    // Only after the root's APs are quiescent and its address spaces retired.
    // Reset in place: constructing a whole Sched would overflow the syscall stack.
    fn finish_root_drain(&mut self, ticket: root_drain::Ticket) {
        if !self.life.finish_drain(ticket) {
            return;
        }
        debug_assert!(self.parked.is_empty());
        self.mm_share.clear();
        self.rq.reset();
        self.zombies.clear();
        self.ns_refs.clear();
        self.mailbox.clear();
        self.bsp_idle = None;
        self.running.fill(None);
        self.running_mm.fill(None);
        self.running_pgid.fill(0);
        self.doom.fill(None);
        self.mail.clear();
        // All charges already audited and released by pids_teardown.
        debug_assert_eq!(self.pids.used(), 0);
    }
}

// Paired with SCHED, not indexed by any guest identifier.
static SIGNAL_HINT: AtomicU64 = AtomicU64::new(0);
static SCHED: SpinLock<Sched> = SpinLock::new(Sched {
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
    mail: crate::sigmail::SigMail::scheduler(&SIGNAL_HINT),
    pids: crate::quota::TaskLedger::new(PIDS_MAX),
    mm_share: BTreeMap::new(),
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
            | SYS_NANOSLEEP
            | SYS_CLOCK_NANOSLEEP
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

#[cfg(test)]
mod idle_wait_tests {
    use super::*;

    #[test]
    fn worker_wait_retries_do_not_reset_idle_rotation() {
        for nr in [SYS_READ, SYS_EPOLL_WAIT, SYS_NANOSLEEP, SYS_CLOCK_NANOSLEEP] {
            assert!(is_wait_nr(nr));
        }
        assert!(!is_wait_nr(SYS_WRITE));
    }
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

/// A child of `parent` exited or was killed. If `parent` is current on a
/// CPU it may be between `prepare_wait` and blocking: remember the event.
fn child_event(s: &mut Sched, parent: i64) {
    for e in s.running.iter_mut().flatten() {
        if e.0 == parent {
            e.2 = true;
        }
    }
}

/// Take `pid`'s pending child event.
fn take_child_event(s: &mut Sched, pid: i64) -> bool {
    let mut had = false;
    for e in s.running.iter_mut().flatten() {
        if e.0 == pid {
            had |= core::mem::replace(&mut e.2, false);
        }
    }
    had
}

/// `proc` becomes current on this CPU.
fn on_cpu(s: &mut Sched, proc: &ProcessContext) {
    mm::set_current_domain(s.life.root_domain);
    let cpu = hal::percpu::cpu_id();
    if let Some(slot) = s.running_pgid.get_mut(cpu) {
        *slot = proc.task.pgid;
    }
    let v = (proc.task.ns, proc.vpid);
    s.running[cpu] = Some((proc.pid, proc.task.parent, false, v));
    s.running_mm[hal::percpu::cpu_id()] = Some((proc.task.pml4, Arc::downgrade(proc.mm_arc())));
    let n = s.running.iter().flatten().count() as u64;
    USER_OVERLAP.fetch_max(n, Ordering::Relaxed);
}

/// Most processes ever current on distinct CPUs at once (SMP4 acceptance:
/// two runnable processes must really overlap on two CPUs).
static USER_OVERLAP: AtomicU64 = AtomicU64::new(0);

/// Read and restart the [`USER_OVERLAP`] high-water mark.
pub(crate) fn user_overlap(reset: bool) -> u64 {
    if reset {
        USER_OVERLAP.swap(0, Ordering::Relaxed)
    } else {
        USER_OVERLAP.load(Ordering::Relaxed)
    }
}

/// `proc` stops being current: adopt any reparenting done meanwhile and post
/// signals other CPUs queued for it while it ran. True if any were posted.
fn off_cpu(s: &mut Sched, proc: &mut ProcessContext) -> bool {
    for (e, m) in s.running.iter_mut().zip(s.running_mm.iter_mut()) {
        if let Some((pid, pp, _, _)) = *e {
            if pid == proc.pid {
                proc.task.parent = pp;
                *e = None;
                *m = None;
            }
        }
    }
    take_remote_signals(s, proc)
}

/// Terminal exit, unlike a temporary park, has no future tick to consume
/// a matching kill. Retire it before the CPU can publish a successor.
fn exit_cpu(s: &mut Sched, cpu: usize, dead: &mut ProcessContext) {
    if let Some(mark) = s.doom.get_mut(cpu) {
        root_drain::take_tick_kill(mark, Some(dead.pid));
    }
    off_cpu(s, dead);
}

/// Post to `proc` (current on this CPU, or being parked) the signals other
/// CPUs sent it while it ran. True if any were posted.
fn take_remote_signals(s: &mut Sched, proc: &mut ProcessContext) -> bool {
    let mail = s.mail.take(proc.pid);
    let mut any = false;
    for (tid, uaddr) in mail.unpark {
        let parked = &mut proc.futex_parked;
        if let Some(j) = parked.iter().position(|e| e.2.tid == tid && e.0 == uaddr) {
            let (_, _, t) = parked.remove(j);
            proc.runnable.push_back(t);
            any = true;
        }
    }
    if mail.sigs == 0 {
        return any;
    }
    let mut bits = mail.sigs;
    while bits != 0 {
        let sig = u64::from(bits.trailing_zeros()) + 1;
        bits &= bits - 1;
        if queue_process_signal(proc, sig) {
            any = true;
        }
    }
    any
}

/// The remote sender cannot inspect this running process's disposition.
/// Discard an unblocked, ignored signal before it can interrupt wait4.
/// A blocked signal remains observable through signalfd.
fn queue_process_signal(proc: &mut ProcessContext, sig: u64) -> bool {
    let bit = signal::sigbit(sig);
    let handler = proc.sigact.get(sig).handler;
    if (handler == signal::SIG_IGN || (handler == signal::SIG_DFL && signal::default_ignored(sig)))
        && !proc.all_threads_block(bit)
    {
        return false;
    }
    proc.sig_tkill &= !bit;
    proc.post_signal(sig, None);
    true
}

/// Syscall return on this CPU: post signals queued for the current process
/// from other CPUs so the normal delivery (handler or fatal default) runs.
pub(super) fn poll_remote_signals(proc: &mut ProcessContext) {
    if !crate::sigmail::may_have_mail(&SIGNAL_HINT) {
        return;
    }
    take_remote_signals(&mut SCHED.lock(), proc);
}

impl Sched {
    // Read and charge the same lifetime under the scheduler lock. The
    // runqueue total is already elapsed time, so use a zero origin.
    fn usage_at(&mut self, now: u64) -> Option<u64> {
        self.life.root?;
        self.rq.charge(now);
        Some(crate::cpu_acct::charge_step(
            self.life.cpu_base_ns,
            0,
            self.rq.total_cpu_ns(),
        ))
    }
}

/// Tenant `cpu.stat` usage while a session runs: the usage at its start
/// plus the CPU time every task was charged on any CPU. A global wall-minus
/// -kernel estimate breaks once APs run tasks (kernel time of several CPUs
/// can exceed one CPU's wall time). `None` without a session.
pub(crate) fn session_usage_ns() -> Option<u64> {
    let mut s = SCHED.lock();
    s.usage_at(now_ns())
}

/// Adopt the running process as the session root on its first syscall.
fn ensure_session(proc: &mut ProcessContext, s: &mut Sched) -> Result<(), i64> {
    if s.life.root.is_none() {
        crate::tenant_ledger::check_session_domain(crate::tenant_ledger::cpu_session_kind());
        if !s.life.adopt(proc.pid, mm::current_domain(), paging::active_pml4()) {
            return Err(-EAGAIN);
        }
        // Single-CPU usage so far; from here on tasks are charged per CPU.
        let (u, k) = crate::stats::cpu_usage_cycles();
        s.life.cpu_base_ns = crate::clock::tsc_to_ns(u.saturating_add(k));
        proc.task.pml4 = s.life.base;
        proc.task.owns_pml4 = false;
        let k = (proc.pid, 0);
        s.rq.set_kicker(Some(crate::runq::Kicker {
            ipi: kick_cpu,
            me: hal::percpu::cpu_id,
            online: hal::percpu::online(),
        }));
        s.rq.enqueue(k);
        // The root returns into its BSP caller (`enter_user_mode`).
        s.rq.pin_bsp(k);
        s.rq.pick_next(now_ns());
        hal::percpu::set_ap_idle_hook(ap_dispatch);
    }
    Ok(())
}

/// Start a scheduler session for `proc` while its own (caller) PML4 is still
/// active. `execve` must call this before switching to the new image's PML4:
/// otherwise `ensure_session` would record the new PML4 as the session base,
/// the root's exit would tear down the active space as both "own" and "base",
/// and the caller's original image would be unloaded under the wrong CR3
/// (leaking its frames).
pub(super) struct ExecSession(());

pub(super) fn begin_session(proc: &mut ProcessContext) -> Result<ExecSession, i64> {
    let mut s = SCHED.lock();
    ensure_session(proc, &mut s)?;
    Ok(ExecSession(()))
}

pub(super) fn with_session<R>(f: impl FnOnce(&mut ProcessContext, &mut Sched) -> R) -> Option<R> {
    let mut g = cur_proc().lock();
    let proc = g.as_mut()?;
    let mut s = SCHED.lock();
    ensure_session(proc, &mut s).ok()?;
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
    // The session root is tearing everything down: APs take nothing new.
    if cpu != 0 && s.life.draining {
        return None;
    }
    kick_idle_aps(s);
    loop {
        drain_pipe_wakes(s);
        let now = now_ns();
        if let Some(k) = s.rq.pick_next_on(cpu, now) {
            STUCK_SINCE.store(0, Ordering::Relaxed);
            return Some(k.0);
        }
        if cpu != 0 {
            return None;
        }
        // A NIC completion interrupt (which woke the `hlt` below) makes the
        // I/O waiters runnable again so they re-poll the socket stack.
        if hal::trap::take_device_irq() {
            s.rq.wake(IO);
            s.rq.wake(NET);
            continue;
        }
        let deadline = s.rq.next_deadline();
        if lost_wake_check(s, deadline, now) {
            continue;
        }
        // With interrupt-driven NIC completions, I/O waiters with no timed
        // deadline are not a deadlock: the next frame wakes them.
        if deadline.is_none() && !s.rq.running_elsewhere(cpu) && !hal::trap::net_irq_live() {
            s.rq.wake_all();
            continue;
        }
        // HLT through whole ticks; spin only the sub-tick remainder so
        // short sleeps stay precise. Idle in the base space: the task last
        // run here is parked and may exit (and free its tables) elsewhere.
        if s.life.base != 0 && paging::active_pml4() != s.life.base {
            paging::switch_pml4(s.life.base);
        }
        // Keep the original billing slot across the unlocked halt.
        let billing = crate::stats::billing_slot();
        let t0 = hal::rng::rdtsc();
        s.bsp_idle = Some(deadline);
        let halt_ns = now_ns();
        // K-p5: the halt and the SCHED re-acquire after it (spinning while
        // other CPUs run their tasks' syscalls) are idle time, not work of
        // the syscall that blocked here (a poll); charge them to `other`.
        let idle_cost = hal::cost::scope(hal::cost::OP_OTHER);
        s.unlocked(|| {
            // Backstop: never halt past IDLE_BACKSTOP_NS, so a missed
            // timer re-arm (an oversleep) is detected and recovered.
            let left = Some(deadline.map_or(IDLE_BACKSTOP_NS, |d| {
                d.saturating_sub(now_ns()).min(IDLE_BACKSTOP_NS)
            }));
            // Tickless (K-d): no deadline arms no timer, else a one-shot.
            if left.is_some_and(|l| l <= IDLE_SPIN_NS) || !hal::trap::idle_until_deadline(left) {
                // IF=0 here: answer AP shootdowns (an exiting AP task's
                // teardown) or they time out and leak the freed frames.
                hal::tlb::service_pending();
                core::hint::spin_loop();
                IDLE_SPINS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            } else {
                IDLE_WAKES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            }
        });
        drop(idle_cost);
        s.bsp_idle = None;
        note_oversleep(s, halt_ns, now_ns());
        crate::stats::idle(billing, hal::rng::rdtsc().wrapping_sub(t0));
    }
}

/// `runq::Kicker::ipi`: wake idle CPU `cpu` for newly runnable work. APs
/// only once they may enter Ring 3; the BSP always (it idles in `pick`).
fn kick_cpu(cpu: usize) {
    if cpu == 0 || hal::percpu::ap_entry_allowed() {
        hal::percpu::send_resched_ipi_charged(cpu);
    }
}

/// Resched-IPI idle APs that have runnable work (SMP dispatch).
fn kick_idle_aps(s: &Sched) {
    if !hal::percpu::ap_entry_allowed() || s.life.draining {
        return;
    }
    // The BSP idles in `pick` (HLT, possibly with no timer armed): a wake
    // from an AP must interrupt it too.
    for cpu in
        s.rq.kick_targets(hal::percpu::online(), hal::percpu::cpu_id())
    {
        hal::percpu::send_resched_ipi_charged(cpu);
    }
}

/// `resume_user` exit code an AP's task returns with when its CPU goes idle
/// (the task is parked or gone; the AP idle hook dispatches again).
pub(super) const AP_IDLE_EXIT: i32 = 0x4150;

/// AP preempt tick initial count (QEMU: ~4 ms).
const AP_TICK: u32 = 250_000;

struct RestoreIdleDomain(u8, u64);

impl RestoreIdleDomain {
    fn capture() -> Self {
        Self(mm::current_domain(), hal::percpu::dispatch_override())
    }
}

impl Drop for RestoreIdleDomain {
    fn drop(&mut self) {
        hal::percpu::set_cpu_tenant(self.1);
        mm::set_current_domain(self.0);
    }
}

// An AP gate, nesting slot or syscall stack may be unavailable before
// entry. Allow one fresh HAL admission check while the same task remains
// current. Never replay a user exit, even one numerically equal to errno.
fn resume_attempt(mut enter: impl FnMut() -> Result<i32, i32>) -> i32 {
    match enter() {
        Err(-1 | -11 | -12) => enter().unwrap_or_else(|errno| errno),
        Ok(status) | Err(status) => status,
    }
}

fn resume_current(regs: &UserRegs, pml4: u64) -> i32 {
    resume_attempt(|| hal::syscall::try_resume_user(regs, pml4, super::handle_syscall))
}

#[cfg(kani)]
#[kani::proof]
fn prove_ap_retry_never_replays_entry() {
    let first: Result<i32, i32> = kani::any();
    let second: Result<i32, i32> = kani::any();
    let mut calls = 0u8;
    let status = resume_attempt(|| {
        calls += 1;
        if calls == 1 { first } else { second }
    });
    let retry = first == Err(-1) || first == Err(-11) || first == Err(-12);
    assert!(calls == if retry { 2 } else { 1 });
    match if retry { second } else { first } {
        Ok(code) | Err(code) => assert!(status == code),
    }
}

#[test]
fn ordinary_ap_retries_only_resource_refusals_once() {
    for first in [Ok(-1), Ok(-11), Ok(-12), Ok(AP_IDLE_EXIT), Err(-22), Err(-1), Err(-11), Err(-12)] {
        for second in [Ok(AP_IDLE_EXIT), Err(-1), Ok(-11)] {
            let mut calls = 0;
            let status = resume_attempt(|| {
                calls += 1;
                if calls == 1 { first } else { second }
            });
            let retry = first.is_err() && first != Err(-22);
            assert_eq!(calls, if retry { 2 } else { 1 });
            let expected = if retry { second } else { first };
            assert_eq!(status, expected.unwrap_or_else(|errno| errno));
        }
    }
}

/// AP idle hook: run runnable tasks on this AP until none is left for it.
pub fn ap_dispatch() {
    let cpu = hal::percpu::cpu_id();
    if cpu == 0 {
        return;
    }
    loop {
        // Includes rejected images and every idle/lease return. Never reset
        // another CPU or assume the idle caller used the boot domain.
        let _restore = RestoreIdleDomain::capture();
        let (regs, pml4) = {
            let mut g = cur_proc().lock();
            let mut s = SCHED.lock();
            if s.life.root.is_none() || s.life.draining || g.is_some() {
                // Parked AP: no periodic tick (K-d); IPIs wake it.
                hal::trap::set_ap_preempt_tick(AP_TICK, false);
                return;
            }
            let Some(gate) = s.life.ap_gate() else {
                hal::trap::set_ap_preempt_tick(AP_TICK, false);
                return;
            };
            let Some(k) = s.rq.pick_next_on(cpu, now_ns()) else {
                drop(s);
                drop(g);
                // No process for this AP: run a sibling thread of one
                // running elsewhere (THREAD-SMP leases).
                if let Some((regs, pml4)) = lease::take(cpu) {
                    hal::trap::set_ap_preempt_tick(AP_TICK, true);
                    if hal::syscall::try_resume_user(&regs, pml4, super::handle_syscall).is_err() {
                        lease::refused_entry(cpu);
                    }
                    let k = hal::tlb::kernel_root();
                    if k != 0 && paging::active_pml4() != k {
                        paging::switch_pml4(k);
                    }
                    // Off the leased root: a `reclaim` may free it now.
                    lease::left(cpu);
                    continue;
                }
                hal::trap::set_ap_preempt_tick(AP_TICK, false);
                return;
            };
            gate.bind();
            let regs = unpark_into(&mut s, k.0, &mut g);
            let proc = g.as_ref().expect("unparked");
            let pml4 = proc.task.pml4;
            s.switches += 1;
            on_cpu(&mut s, proc);
            (regs, pml4)
        };
        // A Ring 3 CPU hog here must still be preempted and killable.
        hal::trap::set_ap_preempt_tick(AP_TICK, true);
        let mut code = resume_current(&regs, pml4);
        // A rejected image (or any non-idle return) leaves the task current:
        // kill it like a fatal signal and keep dispatching.
        while code != AP_IDLE_EXIT && cur_proc().lock().is_some() {
            code = match exit_process(128 + 11) {
                SyscallAction::SwitchTask { regs, pml4 } => {
                    resume_current(&regs, pml4)
                }
                _ => AP_IDLE_EXIT,
            };
        }
        // Idle in the kernel space, never a parked task's tables: that task
        // may exit elsewhere and free them while this AP keeps taking ticks.
        let k = hal::tlb::kernel_root();
        if k != 0 && paging::active_pml4() != k {
            paging::switch_pml4(k);
        }
    }
}

/// What [`switch_out`] did.
enum Switch {
    Denied(i64),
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
            Switch::Denied(e) => SyscallAction::Return(e),
            Switch::Keep => keep(),
            Switch::To(regs, pml4) => SyscallAction::SwitchTask { regs, pml4 },
            Switch::Idle => SyscallAction::Exit(AP_IDLE_EXIT),
        }
    }
}

/// A block with `deadline` on an AP: the BSP is the deadline timekeeper
/// (APs park tickless). If it halts armed later than `deadline` (or with no
/// timer at all), IPI it so `pick` re-arms. Without this a lone sleeper
/// overslept until some unrelated wake happened to kick the BSP.
fn kick_bsp_for_deadline(s: &mut Sched, deadline: Option<u64>) {
    let Some(d) = deadline else { return };
    if hal::percpu::cpu_id() == 0 {
        return;
    }
    if let Some(armed) = s.bsp_idle {
        if armed.is_none_or(|a| d < a) {
            // Once per halt: the BSP re-arms on wake and clears this.
            s.bsp_idle = Some(Some(d));
            kick_cpu(0);
        }
    }
}

/// Longest BSP halt: one wake per second on an idle machine.
const IDLE_BACKSTOP_NS: u64 = 1_000_000_000;
/// Every task blocked untimed with no CPU running one for this long is a
/// lost wakeup (or a stalled device): report it, then wake everyone.
const LOST_WAKE_NS: u64 = 5_000_000_000;

/// Since when the BSP has seen only untimed blockers and idle CPUs (0: not).
static STUCK_SINCE: AtomicU64 = AtomicU64::new(0);

/// Lost-wakeup recoveries (see [`LOST_WAKE_NS`]); acceptance fails on any.
pub static LOST_WAKES: AtomicU64 = AtomicU64::new(0);

/// Detect and recover a lost wakeup; `true` when it woke everyone.
fn lost_wake_check(s: &mut Sched, deadline: Option<u64>, now: u64) -> bool {
    if deadline.is_some() || s.rq.running_elsewhere(0) {
        STUCK_SINCE.store(0, Ordering::Relaxed);
        return false;
    }
    let since = STUCK_SINCE.load(Ordering::Relaxed);
    if since == 0 {
        STUCK_SINCE.store(now.max(1), Ordering::Relaxed);
        return false;
    }
    if now.saturating_sub(since) < LOST_WAKE_NS {
        return false;
    }
    STUCK_SINCE.store(0, Ordering::Relaxed);
    LOST_WAKES.fetch_add(1, Ordering::Relaxed);
    let n = s.rq.wake_all();
    hal::kprintln!("[lost-wake] {n} untimed blockers, no CPU running, for 5 s: woke all");
    true
}

/// A timed sleeper this late was overslept (the BSP missed a re-arm).
const OVERSLEEP_NS: u64 = 500_000_000;

/// Timed sleepers woken more than [`OVERSLEEP_NS`] late (a kernel timer
/// bug; the acceptance runner fails the workload on any).
pub static OVERSLEEPS: AtomicU64 = AtomicU64::new(0);

/// After a BSP halt from `halt` to `now`: a sleeper whose deadline fell
/// inside the halt and passed long before the wake was overslept (busy
/// CPUs running late are not counted, only a halt that missed its timer).
fn note_oversleep(s: &Sched, halt: u64, now: u64) {
    if let Some((d, t)) = s.rq.next_deadline_task() {
        if d >= halt && now > d + OVERSLEEP_NS {
            OVERSLEEPS.fetch_add(1, Ordering::Relaxed);
            hal::kprintln!(
                "[oversleep] task {:?} woke {} ms past its deadline",
                t,
                (now - d) / 1_000_000
            );
        }
    }
}

/// Turn this CPU's queued pipe readiness changes into keyed wakes.
fn drain_pipe_wakes(s: &mut Sched) {
    // Every queued key, then the global `IO` key when any was queued:
    // blocking `read`/`write` still wait on IO, which otherwise only a task
    // switch wakes, so a writer that then spins in Ring 3 (a leased
    // sibling, or any hog with no runnable rival) would leave its reader
    // blocked forever. Verus: `pipe_wake::decide`.
    for k in super::pipe_wake::drain_plan(super::pipe_wake::take()) {
        s.rq.wake(WaitOn::PipeReadable(k));
    }
}

/// Syscall exit: deliver the pipe wakes this call queued (no lock held).
pub(super) fn flush_pipe_wakes() {
    if super::pipe_wake::pending() {
        drain_pipe_wakes(&mut SCHED.lock());
    }
}

/// Per CPU: `runq::WAKE_SEQ` when its current syscall started.
static SYSCALL_WAKE_SEQ: [AtomicU64; crate::runq::NCPU] =
    [const { AtomicU64::new(0) }; crate::runq::NCPU];

/// Syscall entry: wakes up to now are seen by whatever this syscall checks.
pub(super) fn note_syscall_entry() {
    let seq = crate::runq::WAKE_SEQ.load(core::sync::atomic::Ordering::Acquire);
    SYSCALL_WAKE_SEQ[hal::percpu::cpu_id()].store(seq, core::sync::atomic::Ordering::Relaxed);
}

fn syscall_wake_seq(cpu: usize) -> u64 {
    SYSCALL_WAKE_SEQ[cpu].load(core::sync::atomic::Ordering::Relaxed)
}

/// Park the current task with `regs` (optionally blocked) and resume the next
/// one. Only an AP outside the timer path (`may_idle`) may go idle.
fn switch_out(regs: UserRegs, block: Option<(&[WaitOn], Option<u64>)>, preempt: bool) -> Switch {
    crate::stats::phase(crate::stats::Phase::SwitchOut, || {
        switch_out_body(regs, block, preempt)
    })
}

fn switch_out_body(
    regs: UserRegs,
    block: Option<(&[WaitOn], Option<u64>)>,
    preempt: bool,
) -> Switch {
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return Switch::Keep;
    };
    if let Err(e) = ensure_session(cur, &mut s) {
        return Switch::Denied(e);
    }
    let key = (cur.pid, 0);
    let cpu = hal::percpu::cpu_id();
    // A remote kill can arrive after the slice check dropped SCHED. Do
    // not park or migrate its target away from the CPU-local mark. Both
    // timer and syscall slice checks use this path, so keep the task and
    // let its next tick consume the mark instead of returning a HAL sentinel.
    if preempt && !root_drain::preemptible(&s.doom, cpu, cur.pid) {
        return Switch::Keep;
    }
    // Before this CPU's own IO wake below, which must not count as missed.
    let raced = block.is_some_and(|(on, _)| s.rq.retry_before_block(cur.pid, on, syscall_wake_seq(cpu)));
    s.rq.wake(IO);
    drain_pipe_wakes(&mut s);
    if let Some((on, deadline)) = block {
        // A wake that ran on another CPU after this syscall's check but
        // before this block found nobody blocked: re-issue instead.
        let missed =
            raced || (on.contains(&WaitOn::ChildOf(cur.pid)) && take_child_event(&mut s, cur.pid));
        if !missed {
            s.rq.block(key, on, deadline);
            kick_bsp_for_deadline(&mut s, deadline);
        }
    }
    // Park first: while `pick` idles with `SCHED` released, another CPU
    // may wake and run this task.
    let mut slot = take_spare(&mut s);
    core::mem::swap(&mut slot.proc.0, &mut *g);
    slot.regs = regs;
    let cur = &mut *slot.proc;
    if off_cpu(&mut s, cur) && block.is_some() {
        // A signal from another CPU raced this block: re-issue the call,
        // whose signal check ends the wait.
        s.rq.enqueue(key);
    }
    cur.flush_wbuf();
    drain_pipe_wakes(&mut s);
    let pid = cur.pid;
    s.parked.insert(pid, slot);
    if !preempt && s.doom[cpu] == Some(pid) {
        // SIGKILLed from another CPU before a Ring 3 tick: retire it now,
        // off its own page tables.
        s.doom[cpu] = None;
        if s.life.base != 0 {
            paging::switch_pml4(s.life.base);
        }
        kill_parked(&mut s, pid, SIGKILL, None);
    }
    let next = match pick(&mut s) {
        Some(n) => n,
        None if cpu != 0 && !preempt => {
            // Never idle on a parked task's page tables: another CPU may
            // run it, exit it, and free them under this CPU's CR3.
            if s.life.base != 0 {
                paging::switch_pml4(s.life.base);
            }
            return Switch::Idle;
        }
        None => {
            // Timer path on an AP: the work it saw was taken; keep going.
            s.rq.run_on(cpu, key, now_ns());
            pid
        }
    };
    let regs = unpark_into(&mut s, next, &mut g);
    let proc = g.as_ref().expect("unparked");
    let pml4 = proc.task.pml4;
    on_cpu(&mut s, proc);
    if next == pid && paging::active_pml4() == pml4 {
        return Switch::Keep;
    }
    if next == pid {
        // `pick` idled in the base space: resume this task in its own.
        return Switch::To(regs, pml4);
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
    crate::stats::phase(crate::stats::Phase::Block, || {
        block_and_retry_body(nr, on, deadline, rotate)
    })
}

fn block_and_retry_body(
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
    if on.contains(&IO) || on.contains(&NET) {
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
            .is_some_and(|mut s| s.life.root.is_some() && s.rq.should_preempt(now_ns()));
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
    let sleep_and_io = [WaitOn::Sleep, IO];
    let on = if spinning && on == [WaitOn::Sleep] { &sleep_and_io[..] } else { on };
    switch_out(regs, Some((on, deadline)), false).action(|| SyscallAction::SwitchThread(regs))
}

/// Park the active thread (`regs`) and resume the next runnable sibling.
fn rotate_thread(regs: UserRegs) -> Option<SyscallAction> {
    crate::stats::phase(crate::stats::Phase::Rotate, || rotate_thread_body(regs))
}

fn rotate_thread_body(regs: UserRegs) -> Option<SyscallAction> {
    let mut g = cur_proc().lock();
    let proc = g.as_mut()?;
    swap_thread(proc, 0, regs).map(SyscallAction::SwitchThread)
}

/// Owner tick with leases on: a sibling handed back at an unexecuted
/// syscall waits for this CPU, which may run a Ring 3 hog that never
/// enters the kernel. Rotate to it so the call runs (no in-process tick
/// rotation exists otherwise; leases cannot take a rewound thread).
fn rotate_to_rewound(regs: &UserRegs) -> Option<(UserRegs, u64)> {
    if !lease::ENABLED.load(Ordering::Relaxed) {
        return None;
    }
    let mut g = cur_proc().try_lock()?;
    let proc = g.as_mut()?;
    let i = lease::waiting_rewound(proc)?;
    // Preserve dock -> SCHED order. A busy scheduler defers this rotation;
    // a waiting sibling must not bypass a cross-CPU kill on every tick.
    let mut s = SCHED.try_lock()?;
    rotate_or_kill(&mut s, hal::percpu::cpu_id(), proc, i, regs)
}

fn rotate_or_kill(
    s: &mut Sched, cpu: usize, proc: &mut ProcessContext, i: usize, regs: &UserRegs,
) -> Option<(UserRegs, u64)> {
    if take_tick_kill(s, cpu)? {
        return Some((*regs, hal::syscall::PREEMPT_KILL_CURRENT));
    }
    let pml4 = proc.task.pml4;
    swap_thread(proc, i, *regs).map(|r| (r, pml4))
}

/// Park the active thread (`regs`) at the back of `runnable` and make
/// `runnable[i]` active; returns its image.
fn swap_thread(proc: &mut ProcessContext, i: usize, regs: UserRegs) -> Option<UserRegs> {
    let next = proc.runnable.remove(i)?;
    proc.runnable.push_back(SavedThread {
        owner_turn: false,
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
    Some(next.regs)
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
    /// Untimed wait registered on a shared futex: sleep until woken.
    BlockUntimed,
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

/// `boot_lag` of the current process (0 if none). Same locking rule.
pub(super) fn current_boot_lag() -> u64 {
    cur_proc().lock().as_ref().map_or(0, |p| p.boot_lag)
}

pub(super) mod lease;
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
///
/// A cross-process `FUTEX_WAKE` on another CPU may already have chosen and
/// counted one of these threads (removed it from the shared table and
/// posted an unpark to this process's mail). Under one `SCHED` hold, apply
/// that mail first, then time out and deregister the rest, so a counted
/// wake is never turned into `-ETIMEDOUT` and no later wake can pick a
/// thread that already timed out (Linux `unqueue_me`).
pub(super) fn expire_parked(proc: &mut ProcessContext, now: u64) {
    if !proc
        .futex_parked
        .iter()
        .any(|e| e.1.is_some_and(|d| now >= d))
    {
        return;
    }
    expire_parked_locked(&mut SCHED.lock(), proc, now);
}

fn expire_parked_locked(s: &mut Sched, proc: &mut ProcessContext, now: u64) {
    take_remote_signals(s, proc);
    let mut i = 0;
    while i < proc.futex_parked.len() {
        if proc.futex_parked[i].1.is_some_and(|d| now >= d) {
            let (_, _, mut t) = proc.futex_parked.remove(i);
            s.life.futexes.cancel(proc.pid, t.tid);
            t.regs.rax = timedwait::timeout_result(SYS_FUTEX) as u64;
            proc.runnable.push_back(t);
        } else {
            i += 1;
        }
    }
}

pub(super) fn futex_wait(proc: &mut ProcessContext, args: &SyscallArgs) -> FutexWait {
    // Linux futex_setup / get_futex_key: a misaligned uaddr or a zero
    // FUTEX_WAIT_BITSET mask is EINVAL before anything else is read.
    if args.a1 % 4 != 0 || (args.a2 & 0x7f == timedwait::FUTEX_WAIT_BITSET && args.a6 as u32 == 0) {
        return FutexWait::Act(SyscallAction::Return(-EINVAL));
    }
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
    // A non-PRIVATE wait already woken by another process returns 0 even if
    // the word changed since (Linux: the wakeup dequeued us).
    let me = (proc.pid, proc.active_tid);
    let nonpriv = args.a2 & futex_shared::FUTEX_PRIVATE_FLAG == 0;
    // A leased sibling is not a single-threaded process. Otherwise a
    // private untimed wait could reach Legacy and return 0 without waking.
    // The caller holds the dock. Restore before the final word check so
    // writes from the recalled sibling are observed before parking.
    if root_drain::must_recall(nonpriv, proc.runnable.len(), proc.leased.len()) {
        let mut scheduler = SCHED.lock();
        lease::recall_into(&mut scheduler, proc);
        if proc.runnable.is_empty() {
            return FutexWait::Act(SyscallAction::Return(-EAGAIN));
        }
    }
    let shared = nonpriv && proc.runnable.is_empty();
    if shared && SCHED.lock().life.futexes.take_woken(me.0, me.1) {
        proc.task.wait_deadline = None;
        return FutexWait::Act(SyscallAction::Return(0));
    }
    let mut cur = [0u8; 4];
    if let Err(e) = proc.copy_in(args.a1, &mut cur) {
        proc.task.wait_deadline = None;
        SCHED.lock().life.futexes.cancel(me.0, me.1);
        return FutexWait::Act(SyscallAction::Return(e));
    }
    if u32::from_le_bytes(cur) != args.a3 as u32 {
        proc.task.wait_deadline = None;
        SCHED.lock().life.futexes.cancel(me.0, me.1);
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
        // Linux order: enqueue before the final word check, so a remote
        // FUTEX_WAKE after the word changed always finds this waiter
        // (modelcheck kernel_futex proves the check-then-arm order loses it).
        if let Some(k) = nonpriv.then(|| proc.futex_shared_key(args.a1)).flatten() {
            SCHED.lock().life.futexes.arm_parked(me.0, me.1, k, args.a1);
            if futex_word_changed(proc, args.a1, args.a3) {
                let woken = SCHED.lock().life.futexes.cancel_or_woken(me.0, me.1);
                return FutexWait::Act(SyscallAction::Return(if woken { 0 } else { -EAGAIN }));
            }
        }
        let next = proc.runnable.pop_front().expect("nonempty");
        let mut regs = hal::syscall::current_user_regs();
        regs.rax = 0;
        let saved = SavedThread {
            owner_turn: false,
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
    let key = if shared {
        proc.futex_shared_key(args.a1)
    } else {
        None
    };
    if let Some(k) = key {
        SCHED.lock().life.futexes.arm(me.0, me.1, k);
        // Re-check after enqueueing (Linux order). A wake that ran before
        // arm() left no mark; the word change it published is seen here.
        if futex_word_changed(proc, args.a1, args.a3) {
            proc.task.wait_deadline = None;
            let woken = SCHED.lock().life.futexes.cancel_or_woken(me.0, me.1);
            return FutexWait::Act(SyscallAction::Return(if woken { 0 } else { -EAGAIN }));
        }
    }
    if ts.is_none() {
        return match key {
            Some(_) => FutexWait::BlockUntimed,
            None => FutexWait::Legacy,
        };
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
        SCHED.lock().life.futexes.cancel(me.0, me.1);
        return FutexWait::Act(SyscallAction::Return(-ETIMEDOUT));
    }
    FutexWait::Block(d)
}

/// Re-read a futex word after enqueueing; a fault counts as changed.
fn futex_word_changed(proc: &mut ProcessContext, uaddr: u64, val: u64) -> bool {
    let mut cur = [0u8; 4];
    proc.copy_in(uaddr, &mut cur).is_err() || u32::from_le_bytes(cur) != val as u32
}

/// Timer hook: preempt the running task once its slice is used and another
/// task is runnable. Runs on the trap stack with IF off; never blocks.
pub fn preempt_hook(regs: &UserRegs) -> Option<(UserRegs, u64)> {
    // K-e: Ring 3 tick, no lock held: pay IPI debt from page faults (CoW
    // shootdowns) taken since the last syscall. Delays this CPU only.
    hal::ipi_quota::pay_debt();
    if let Some(r) = lease::tick(regs) {
        return r;
    }
    if let Some(r) = rotate_to_rewound(regs) {
        return Some(r);
    }
    if lease::ENABLED.load(Ordering::Relaxed) {
        // A Ring 3 hog never enters a syscall, where `nudge` runs: kick an
        // idle AP from the tick so its runnable siblings get leased.
        lease::nudge(hal::percpu::cpu_id());
    }
    {
        let cpu = hal::percpu::cpu_id();
        let mut s = SCHED.try_lock()?;
        s.life.root?;
        if take_tick_kill(&mut s, cpu)? {
            // SIGKILL from another CPU: hal retires it via `user_fault_hook`.
            return Some((*regs, hal::syscall::PREEMPT_KILL_CURRENT));
        }
        if !s.rq.should_preempt(now_ns()) {
            return None;
        }
    }
    if cur_proc().try_lock().is_none() {
        return None;
    }
    match switch_out(*regs, None, true) {
        Switch::To(r, pml4) => Some((r, pml4)),
        Switch::Denied(_) | Switch::Keep | Switch::Idle => None,
    }
}

/// Fork a full copy of the caller (`fork`, `clone(SIGCHLD)`): the child gets a
/// cloned PML4 and runs concurrently; the parent gets the child's pid.
pub(super) fn fork_process(tidptr: Option<u64>) -> SyscallAction {
    let _cost = hal::cost::scope(hal::cost::OP_FORK);
    let regs = hal::syscall::current_user_regs();
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(parent) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    if let Err(e) = ensure_session(parent, &mut s) {
        return SyscallAction::Return(e);
    }
    // pids.max: one charge, refunded by `attempt` on every failure below.
    let built = crate::quota::TaskLedger::attempt(
        &mut *s,
        |s| &mut s.pids,
        1,
        |s| {
            let pid = s.life.ids.alloc().ok_or(-EAGAIN)?;
            let active = paging::active_pml4();
            let child_pml4 = paging::clone_user_pml4(active).ok_or(-ENOMEM)?;
            if let Some(ptr) = tidptr {
                // CLONE_CHILD_SETTID writes the child's own memory only.
                paging::switch_pml4(child_pml4);
                let r = uaccess::copy_to_user(ptr, &(pid as i32).to_le_bytes());
                paging::switch_pml4(active);
                if r.is_err() {
                    let _ = paging::destroy_user_pml4(child_pml4);
                    return Err(-EFAULT);
                }
            }
            parent.flush_wbuf();
            match spawn_child_context(parent, pid) {
                Ok(c) => Ok((pid, c, child_pml4)),
                Err(e) => {
                    let _ = paging::destroy_user_pml4(child_pml4);
                    Err(e)
                }
            }
        },
    );
    let (pid, mut child, child_pml4) = match built {
        Ok(b) => b,
        Err(e) => return SyscallAction::Return(e),
    };
    child.task.pml4 = child_pml4;
    child.task.owns_pml4 = true;
    child.active_clear_tid = tidptr.unwrap_or(0);
    ns_get(&mut s, child.task.ns);
    let mut child_regs = regs;
    child_regs.rax = 0;
    s.parked.insert(
        pid,
        Parked::boxed(child, child_regs),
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
    if let Err(e) = ensure_session(parent, &mut s) {
        return SyscallAction::Return(e);
    }
    // Keep a marked parent current until its tick consumes the CPU-local kill.
    // SCHED stays locked from this check through child publication.
    if !root_drain::preemptible(&s.doom, hal::percpu::cpu_id(), parent.pid) {
        return SyscallAction::Return(-EAGAIN);
    }
    let built = crate::quota::TaskLedger::attempt(
        &mut *s,
        |s| &mut s.pids,
        1,
        |s| {
            let pid = s.life.ids.alloc().ok_or(-EAGAIN)?;
            parent.flush_wbuf();
            Ok((pid, spawn_child_context(parent, pid)?))
        },
    );
    let (pid, mut child) = match built {
        Ok(b) => b,
        Err(e) => return SyscallAction::Return(e),
    };
    // vfork borrows the parent's mm (Linux: CLONE_VM | CLONE_VFORK).
    child.share_mm_of(parent);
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
    let mut parent = g.take().expect("current");
    off_cpu(&mut s, &mut parent);
    let ppid = parent.pid;
    s.rq.block((ppid, 0), &[WaitOn::VforkDone(pid)], None);
    s.parked
        .insert(ppid, Parked::boxed(parent, regs));
    // The child runs first, on this CPU.
    s.rq.run_on(hal::percpu::cpu_id(), (pid, 0), now_ns());
    s.switches += 1;
    on_cpu(&mut s, &child);
    *g = Some(child);
    SyscallAction::SwitchThread(child_regs)
}

/// `clone(CLONE_VM | sig)` without `CLONE_THREAD`/`CLONE_VFORK`: a new
/// process that runs concurrently in the caller's address space (Linux
/// `copy_mm` with `CLONE_VM`: `mm_users++`). Both may run on different CPUs;
/// the space is refcounted in `Sched::mm_share` and destroyed by the last
/// sharer (shootdowns there cover every CPU that ran it).
///
/// `ptid`/`ctid`: `CLONE_PARENT_SETTID`/`CLONE_CHILD_SETTID` targets (shared
/// memory, so both writes land in the one space). VMA, brk and mmap-cursor
/// bookkeeping is shared too (one `Arc`'d `MmState`, Linux `mm_struct`), so
/// an mmap or munmap by either sharer is seen by both and their mmap
/// cursors never hand out the same range twice.
pub(super) fn clone_vm_process(
    child_stack: u64,
    ptid: Option<u64>,
    ctid: Option<u64>,
    tls: Option<u64>,
) -> SyscallAction {
    let regs = hal::syscall::current_user_regs();
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(parent) = g.as_mut() else {
        return SyscallAction::Return(-ENOSYS);
    };
    if let Err(e) = ensure_session(parent, &mut s) {
        return SyscallAction::Return(e);
    }
    let built = crate::quota::TaskLedger::attempt(
        &mut *s,
        |s| &mut s.pids,
        1,
        |s| {
            let pid = s.life.ids.alloc().ok_or(-EAGAIN)?;
            for ptr in [ptid, ctid].into_iter().flatten() {
                if uaccess::copy_to_user(ptr, &(pid as i32).to_le_bytes()).is_err() {
                    return Err(-EFAULT);
                }
            }
            parent.flush_wbuf();
            Ok((pid, spawn_child_context(parent, pid)?))
        },
    );
    let (pid, mut child) = match built {
        Ok(b) => b,
        Err(e) => return SyscallAction::Return(e),
    };
    let pml4 = parent.task.pml4;
    let e = s.mm_share.entry(pml4).or_insert_with(|| MmShare {
        refs: 1,
        owned: parent.task.owns_pml4,
        loaded: parent.task.loaded.take(),
    });
    e.refs += 1;
    parent.task.owns_pml4 = false;
    child.share_mm_of(parent);
    child.task.pml4 = pml4;
    child.task.owns_pml4 = false;
    ns_get(&mut s, child.task.ns);
    let mut child_regs = regs;
    child_regs.rax = 0;
    if child_stack != 0 {
        child_regs.rsp = child_stack;
    }
    if let Some(t) = tls {
        child_regs.fs_base = t;
    }
    s.parked.insert(
        pid,
        Parked::boxed(child, child_regs),
    );
    s.rq.enqueue((pid, 0));
    kick_idle_aps(&s);
    SyscallAction::Return(pid)
}

/// Common child construction for fork/vfork (fds, signals, cwd, CSPRNG).
/// `Err(EMFILE)`: the fd-table copy would exceed the tenant fd quota.
fn spawn_child_context(parent: &ProcessContext, pid: i64) -> Result<ProcessContext, i64> {
    spawn_child_context_with(parent, pid, false, parent.inet_ns.clone())
}

/// [`spawn_child_context`]; `force` charges the fd copy without the limit
/// check, so it cannot fail (snapshot templates).
fn spawn_child_context_with(
    parent: &ProcessContext,
    pid: i64,
    force: bool,
    inet_ns: inet_sys::InetNamespace,
) -> Result<ProcessContext, i64> {
    let mut child = ProcessContext::with_inet_ns(pid, parent.vfs.share(), inet_ns);
    child.snapshot_principal = parent.snapshot_principal;
    child.cwd = parent.cwd.clone();
    child.exe = parent.exe.clone();
    child.prctl = parent.prctl.for_child();
    child.inherit_fds_with(parent, false, force)?;
    // Private copy (fork); vfork and CLONE_VM replace it with the parent's.
    child.set_mm(parent.mm().clone());
    child.rlimits = parent.rlimits;
    child.caps = parent.caps;
    child.sigact = parent.sigact.clone();
    child.sig_blocked = parent.sig_blocked;
    child.mono_lag = parent.mono_lag;
    child.rng.reseed_on_fork();
    child.task.pgid = parent.task.pgid;
    child.task.parent = parent.pid;
    child.task.ns = parent.task.ns;
    child.boot_lag = parent.boot_lag;
    Ok(child)
}

/// A vfork child is done with the borrowed address space (exec or exit):
/// the shared mm needs no handback; wake the parent.
fn release_vfork(s: &mut Sched, child: &mut ProcessContext) {
    if let Some(pp) = child.task.vfork_parent.take() {
        s.rq.wake(WaitOn::VforkDone(child.pid));
    }
}

/// `execve` succeeded into `new` (loaded in `pml4`, already active): retire
/// the old image and start the new one.
pub(super) fn exec_replace(
    _session: ExecSession,
    mut old: ProcessContext,
    mut new: ProcessContext,
    pml4: u64,
    loaded: crate::elf::LoadedElf,
) -> SyscallAction {
    let mut s = SCHED.lock();
    // Admission was required before switching away from the caller’s PML4.
    release_vfork(&mut s, &mut old);
    s.life.futexes.purge(old.pid);
    // A CLONE_VM sharer gets a fresh mm on exec; the old one stays for the rest.
    mm_put(&mut s.mm_share, &mut old.task);
    // execve kills the other threads (de_thread): leased ones leave the
    // old root before it is freed (THREAD-SMP step 4).
    lease::discard_owner(&mut s, &mut old);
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
    new.task.pgid = old.task.pgid;
    new.task.parent = old.task.parent;
    new.task.ns = old.task.ns;
    new.vpid = old.vpid;
    new.rlimits = old.rlimits;
    new.caps = old.caps;
    new.caps.on_exec(new.vfs.ids().0 == 0);
    new.real_timer = old.real_timer;
    new.mono_lag = old.mono_lag;
    new.boot_lag = old.boot_lag;
    if new.mono_lag != 0 || new.boot_lag != 0 {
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
fn teardown_space(s: &mut Sched, pid: i64, task: &mut TaskMeta, resume_pml4: u64) {
    if mm_put(&mut s.mm_share, task) {
        paging::switch_pml4(resume_pml4);
        return;
    }
    // THREAD-SMP step 4: no CPU may still run a leased thread on the root
    // freed below. Its threads die with the process.
    lease::discard(s, task.pml4, pid);
    if let Some(l) = task.loaded.take() {
        // A private PML4 is destroyed below, which frees every leaf (owned
        // frames and shared-cache references) in one table walk with one
        // flush. Unmapping the ELF pages one at a time first cost a TLB
        // invalidation per page (~10 Mcyc per rustc exit).
        if !task.owns_pml4 {
            crate::elf::unload_elf(l);
        }
    }
    paging::switch_pml4(resume_pml4);
    if task.owns_pml4 {
        let _ = paging::destroy_user_pml4(task.pml4);
    }
}

/// Cross-process `FUTEX_WAKE` of up to `max` waiters on shared word `key`
/// (see `futex_shared`). Parked threads of other processes move to their
/// run list (rax = 0) and their process is made runnable; blocked
/// single-threaded waiters are marked woken and I/O waiters are kicked so
/// they re-check now instead of at the next task switch.
pub(super) fn futex_wake_shared(key: u64, max: usize, waker: i64) -> usize {
    wake_in_root(&mut SCHED.lock(), key, max, waker)
}

fn wake_in_root(s: &mut Sched, key: u64, max: usize, waker: i64) -> usize {
    let n = s.life.futexes.wake(key, max, waker, |pid, tid, uaddr| {
        let Some(p) = s.parked.get_mut(&pid) else {
            // Current on another CPU: its own CPU unparks the thread
            // at its next syscall return or park.
            if !s.running.iter().flatten().any(|e| e.0 == pid) {
                return false;
            }
            s.mail.post_unpark(pid, tid, uaddr);
            return true;
        };
        let parked = &mut p.proc.futex_parked;
        let Some(i) = parked.iter().position(|e| e.2.tid == tid && e.0 == uaddr) else {
            return false;
        };
        let (_, _, t) = parked.remove(i);
        p.proc.runnable.push_back(t);
        if s.rq.is_blocked((pid, 0)) {
            // `enqueue` unblocks; `remove` would drop the root's BSP pin.
            s.rq.enqueue((pid, 0));
        }
        true
    });
    if n > 0 {
        s.rq.wake(IO);
        // A woken waiter may only run on a CPU halted in tickless idle (no
        // timer armed): IPI it now, not at this CPU's next `pick`.
        kick_idle_aps(s);
    }
    n
}

/// The current process exits with internal `status`.
/// Take every leased thread of `proc` back into its `runnable` list (a
/// thread exit with no runnable sibling must not end the process while
/// siblings run on other CPUs). Caller holds `proc`'s dock.
pub(super) fn recall_leases(proc: &mut ProcessContext) {
    if proc.leased.is_empty() {
        return;
    }
    let mut s = SCHED.lock();
    lease::recall_into(&mut s, proc);
}

pub(super) fn exit_process(status: i32) -> SyscallAction {
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let Some(cur) = g.as_mut() else {
        return SyscallAction::Exit(status);
    };
    // Its leased threads stop before anything is torn down (THREAD-SMP
    // step 4); they die with the process.
    lease::discard_owner(&mut s, cur);
    // Stores through shared file mappings reach the file at exit (Linux
    // writes back the page cache; here the frames die with the last VMA).
    // A dirty page visits every mapper under SCHED. Keep the current
    // process dock locked, but let the mapper walk acquire SCHED itself.
    // Leases have already been recalled; no scheduler state borrowed here
    // is used after unlocking without re-reading it.
    s.unlocked(|| cur.writeback_shared_files(0, u64::MAX));
    if s.life.root.is_none() {
        // A session that never forked: only the root's own threads can be
        // charged. Audit and release them like a full teardown.
        s.life.futexes.purge(cur.pid);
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
    s.life.futexes.purge(pid);
    if let Some(ticket) = s.life.begin_drain(pid) {
        // Let every AP retire its task and go idle before tearing down.
        // Linux SIGKILLs every survivor when a pid namespace's init exits
        // (zap_pid_ns_processes): a task that never blocks (a retry loop,
        // a CPU hog) would otherwise keep its AP busy forever.
        let me = hal::percpu::cpu_id();
        while s.rq.running_elsewhere(me) {
            let running = s.running;
            for (c, e) in running.iter().enumerate() {
                if let Some((p, ..)) = *e {
                    if c != me && s.doom[c] != Some(p) {
                        s.doom[c] = Some(p);
                        hal::percpu::send_resched_ipi(c);
                    }
                }
            }
            s.unlocked(|| {
                hal::tlb::service_pending();
                core::hint::spin_loop();
            });
        }
        // Session over: Linux would reparent survivors to init; the kernel
        // caller owns this session, so tear every remaining task down.
        let base = s.life.base;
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
            s.life.futexes.purge(p.proc.pid);
            p.proc.close_all_fds();
            paging::switch_pml4(p.proc.task.pml4);
            // Resume on `base`: `destroy_user_pml4` refuses the active root,
            // so resuming on the task's own PML4 leaked every survivor's
            // address space (and its shared-frame references).
            teardown_space(&mut s, p.proc.pid, &mut p.proc.task, base);
        }
        if cur.task.owns_pml4 {
            // The root exec'd into its own PML4; hand the caller its own back.
            paging::switch_pml4(cur.task.pml4);
            teardown_space(&mut s, cur.pid, &mut cur.task, base);
            cur.task.owns_pml4 = false;
        }
        cur.task.pml4 = 0;
        s.finish_root_drain(ticket);
        return SyscallAction::Exit(status);
    }
    if let Some(&(_, pp, _, _)) = s.running.iter().flatten().find(|e| e.0 == pid) {
        cur.task.parent = pp;
    }
    let parent = cur.task.parent;
    s.mailbox.retain(|e| e.1 != pid);
    let pns = task_ns(&s, parent);
    let seen = seen_by_parent(pns, cur);
    let autoreap = s
        .parked
        .get(&parent)
        .is_some_and(|p| no_child_wait(&p.proc));
    push_zombie(&mut s, autoreap, (parent, pid, status, seen));
    notify_child_exit(&mut s, parent);
    adopt_children(&mut s, pid);
    s.rq.wake(WaitOn::ChildOf(parent));
    child_event(&mut s, parent);
    s.rq.retire((pid, 0), now_ns());
    s.rq.wake(IO);
    let mut dead = g.take().expect("current");
    exit_cpu(&mut s, hal::percpu::cpu_id(), &mut dead);
    // Its other threads die with it (the main task stays charged as a
    // zombie until reaped).
    s.pids.threads_gone(extra_threads(&dead));
    let ns = dead.task.ns;
    ns_put(&mut s, ns);
    let Some(next) = pick(&mut s) else {
        // AP with nothing to run: idle in the session's base space.
        let base = s.life.base;
        teardown_space(&mut s, dead.pid, &mut dead.task, base);
        return SyscallAction::Exit(AP_IDLE_EXIT);
    };
    let regs = unpark_into(&mut s, next, &mut g);
    let pml4 = g.as_ref().expect("unparked").task.pml4;
    teardown_space(&mut s, dead.pid, &mut dead.task, pml4);
    s.switches += 1;
    on_cpu(&mut s, g.as_ref().expect("unparked"));
    SyscallAction::SwitchTask { regs, pml4 }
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
        take_child_event(s, me);
        let vwant = want;
        let want = resolve_vpid(s, proc.task.ns, want);
        let matches = |pid: i64| want == -1 || want == pid;
        // A child's vpid is unique among its siblings (frozen pids, or its
        // global pid), so a dead frozen child is found by its vpid.
        // Ownership is typed: only an `ownership::Child` token (minted iff
        // the zombie's parent is the caller) can be reaped or reported.
        if let Some(c) = s
            .zombies
            .iter()
            .filter(|z| matches(z.1) || z.3 == vwant)
            .find_map(|z| crate::ownership::child(me, z.0, z.1))
        {
            // `waitid(WNOWAIT)` reports a zombie but leaves it waitable.
            const WNOWAIT: u64 = 0x0100_0000;
            reap_child(s, proc, c, nr == SYS_WAITID && args.a4 & WNOWAIT != 0);
            return None;
        }
        // A child current on another CPU is alive too (not parked).
        let live = s
            .parked
            .values()
            .filter(|p| matches(p.proc.pid))
            .find_map(|p| crate::ownership::child(me, p.proc.task.parent, p.proc.pid))
            .or_else(|| {
                s.running
                    .iter()
                    .flatten()
                    .filter(|e| matches(e.0))
                    .find_map(|e| crate::ownership::child(me, e.1, e.0))
            });
        if live.is_none() {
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

/// Report (and unless `keep`, reap) the caller's zombie child `c`. The
/// zombie is located by the token's `(parent, pid)`, so only a child of the
/// caller is ever removed or reported.
fn reap_child(s: &mut Sched, proc: &mut ProcessContext, c: crate::ownership::Child, keep: bool) {
    let Some(i) = s
        .zombies
        .iter()
        .position(|z| z.0 == c.parent() && z.1 == c.pid())
    else {
        return;
    };
    let z = if keep {
        let Some(&z) = s.zombies.get(i) else {
            return;
        };
        z
    } else {
        let z = s.zombies.remove(i);
        // Reaped: the task's pids charge is released exactly once.
        s.pids.reap();
        s.mailbox.retain(|e| e.0 != z.1);
        z
    };
    proc.last_child_status = Some((z.3, z.2));
}

/// Linux `do_notify_parent`: a parent whose SIGCHLD disposition is SIG_IGN
/// or carries SA_NOCLDWAIT never sees a zombie (wait gets ECHILD).
fn no_child_wait(parent: &ProcessContext) -> bool {
    const SA_NOCLDWAIT: u64 = 2;
    parent
        .sigact
        .try_get(17)
        .is_some_and(|a| a.handler == signal::SIG_IGN || a.flags & SA_NOCLDWAIT != 0)
}

/// Record an exited child, or release it at once when auto-reaped.
fn push_zombie(s: &mut Sched, autoreap: bool, z: (i64, i64, i32, i64)) {
    crate::reclock::release_pid(z.1);
    if autoreap {
        s.pids.reap();
        s.mailbox.retain(|e| e.0 != z.1);
    } else {
        s.zombies.push(z);
    }
}

/// `kill(pid, sig)` aimed at another process in this session. Fatal default
/// dispositions terminate it at once; caught signals are queued and wake it;
/// ignored ones are dropped. An unreaped zombie accepts and drops it; any
/// other pid is `ESRCH` (Linux `kill_pid_info`). `None` only without a
/// current process.
pub(super) fn kill_other(pid: i64, sig: u64) -> Option<i64> {
    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let cur = g.as_mut()?;
    if let Err(e) = ensure_session(cur, &mut s) {
        return Some(e);
    }
    let pid = resolve_vpid(&s, cur.task.ns, pid);
    signal_real_pid(cur, &mut s, pid, sig)
}

/// Deliver to an already-resolved global PID while holding the scheduler lock.
/// Lookup and admission only: every side effect on the target happens in
/// [`signal_reached`], which needs an `ownership::Reached` token that only
/// the Verus-proved `ownership::reach` can mint (P1.3, typed).
fn signal_real_pid(cur: &ProcessContext, s: &mut Sched, pid: i64, sig: u64) -> Option<i64> {
    let us = crate::ownership::Owner {
        pid: cur.pid,
        ns: cur.task.ns,
        parent: cur.task.parent,
    };
    if !s.parked.contains_key(&pid) {
        let hit = running_elsewhere(&s.running, pid, hal::percpu::cpu_id());
        if let Some((c, (_, parent, _, (ns, _)))) = hit {
            let them = crate::ownership::Owner { pid, ns, parent };
            let Some(t) = crate::ownership::reach(us, them) else {
                return Some(-crate::proc::ESRCH);
            };
            return Some(signal_reached(cur, s, t, Some(c), sig));
        }
    }
    let Some(p) = s.parked.get(&pid) else {
        // P1.3: a zombie is reachable only like a live process; its
        // namespace is its (live) parent's, and an orphan's is unknown, so
        // only namespace 0 sees it. Another tenant's zombie is ESRCH, not 0.
        let zombie = s.zombies.iter().any(|z| {
            z.1 == pid && crate::ownership::may_reach_zombie(us, pid, z.0, task_ns(s, z.0))
        });
        return Some(if zombie { 0 } else { -crate::proc::ESRCH });
    };
    // P1.3: another tenant's processes do not exist for this caller.
    let them = crate::ownership::Owner {
        pid: p.proc.pid,
        ns: p.proc.task.ns,
        parent: p.proc.task.parent,
    };
    let Some(t) = crate::ownership::reach(us, them) else {
        return Some(-crate::proc::ESRCH);
    };
    Some(signal_reached(cur, s, t, None, sig))
}

/// The only cross-process signal side effect. It names its target solely
/// through `t` (no raw pid parameter), so it can touch only a process the
/// reach policy admitted. `running` is the CPU the target executes on, or
/// `None` when it is parked.
fn signal_reached(
    cur: &ProcessContext,
    s: &mut Sched,
    t: crate::ownership::Reached,
    running: Option<usize>,
    sig: u64,
) -> i64 {
    let pid = t.pid();
    if let Some(c) = running {
        // Current on another CPU: no syscall may ever park it (a CPU hog),
        // so its CPU's next Ring 3 tick retires it (Linux kill is async).
        if sig == SIGKILL {
            s.doom[c] = Some(pid);
            // Ring 3 resched IPI runs the preempt hook now; if it races
            // this lock, the CPU's next tick retires the task.
            hal::percpu::send_resched_ipi_charged(c);
        } else if sig != 0 {
            // Its disposition lives on that CPU: queue the signal for
            // its next syscall return or park (Linux kill is async).
            s.mail.post_signal(pid, signal::sigbit(sig));
        }
        return 0;
    }
    if sig == 0 {
        return 0;
    }
    let Some(p) = s.parked.get(&pid) else {
        return -crate::proc::ESRCH;
    };
    let h = p
        .proc
        .sigact
        .try_get(sig)
        .map_or(signal::SIG_DFL, |a| a.handler);
    // A signal every thread blocks stays pending (sigwait, signalfd) even
    // when its default action terminates; only SIGKILL ignores the mask.
    let blocked = p.proc.all_threads_block(signal::sigbit(sig));
    if !(sig == SIGKILL || (h == signal::SIG_DFL && default_terminates(sig) && !blocked)) {
        if h == signal::SIG_IGN || (h == signal::SIG_DFL && !blocked) {
            return 0;
        }
        // Caught: queue it and wake the process out of an interruptible
        // wait (it re-issues the call, which sees the signal). A vfork
        // parent waits uninterruptibly for its child to exec or exit.
        let in_vfork = s
            .parked
            .values()
            .any(|c| c.proc.task.vfork_parent == Some(pid))
            || cur.task.vfork_parent == Some(pid);
        let Some(p) = s.parked.get_mut(&pid) else {
            return -crate::proc::ESRCH;
        };
        p.proc.sig_tkill &= !signal::sigbit(sig);
        p.proc.post_signal(sig, None);
        if !in_vfork && s.rq.is_blocked((pid, 0)) {
            // `enqueue` unblocks; `remove` would drop the root's BSP pin.
            s.rq.enqueue((pid, 0));
        }
        return 0;
    }
    kill_parked(
        s,
        pid,
        sig,
        Some((cur.pid, cur.task.ns, no_child_wait(cur))),
    );
    0
}

/// Publish a caller's new group before returning to userspace. While it is
/// executing on another CPU, group delivery reads this scheduler-owned copy.
fn publish_group(s: &mut Sched, pid: i64, pgid: i64) {
    for (entry, published) in s.running.iter().zip(&mut s.running_pgid) {
        if entry.is_some_and(|e| e.0 == pid) {
            *published = pgid;
        }
    }
}

pub(super) fn set_own_group(
    proc: &mut ProcessContext,
    _t: crate::ownership::OwnTarget,
    pgid: i64,
) {
    let mut s = SCHED.lock();
    proc.task.pgid = pgid;
    publish_group(&mut s, proc.pid, pgid);
}

/// Explicit process-group signal. A peer namespace may reuse the same
/// visible PGID after thaw, so membership is keyed by (namespace, pgid).
/// Return whether the caller is a member; it applies its normal self signal
/// after we release the scheduler lock.
pub(super) fn signal_group(group: i64, sig: u64) -> Option<(i64, bool)> {
    with_session(|cur, s| {
        let ns = cur.task.ns;
        // The session root owns the BSP return frame and cannot be retired
        // as an ordinary parked child. Support detached workload groups,
        // not job-control operations against the init process's group.
        if ns == 0 && s.life.root == Some(group) {
            return (-ENOSYS, false);
        }
        let mut members = Vec::new();
        if members
            .try_reserve(s.parked.len() + s.running.len())
            .is_err()
        {
            return (-ENOMEM, false);
        }
        // Membership is typed: only `ownership::reach_group_member` (same
        // namespace and PGID, Verus-proved to imply the reach policy) mints
        // the `Reached` token each delivery needs.
        let us = crate::ownership::Owner {
            pid: cur.pid,
            ns,
            parent: cur.task.parent,
        };
        for p in s.parked.values() {
            let them = crate::ownership::Owner {
                pid: p.proc.pid,
                ns: p.proc.task.ns,
                parent: p.proc.task.parent,
            };
            if let Some(t) = crate::ownership::reach_group_member(us, them, p.proc.task.pgid, group) {
                members.push((t, None));
            }
        }
        for (c, (entry, pgid)) in s.running.iter().zip(s.running_pgid).enumerate() {
            if let Some((pid, parent, _, (n, _))) = *entry {
                if pid == cur.pid || s.parked.contains_key(&pid) {
                    continue;
                }
                let them = crate::ownership::Owner { pid, ns: n, parent };
                if let Some(t) = crate::ownership::reach_group_member(us, them, pgid, group) {
                    members.push((t, Some(c)));
                }
            }
        }
        let myself = cur.task.pgid == group;
        let mut ok = myself;
        for (t, running) in members {
            ok |= signal_reached(cur, s, t, running, sig) == 0;
        }
        (if ok { 0 } else { -crate::proc::ESRCH }, myself)
    })
}

/// The session root adopts children regardless of how their parent died.
fn adopt_children(s: &mut Sched, pid: i64) {
    let Some(root) = s.life.root else { return };
    let mut has_zombie = false;
    for p in s.parked.values_mut() {
        if p.proc.task.parent == pid {
            p.proc.task.parent = root;
        }
    }
    for z in s.zombies.iter_mut() {
        if z.0 == pid {
            z.0 = root;
            // The session root sees global PIDs, not a thaw's frozen vpid.
            z.3 = z.1;
            has_zombie = true;
        }
    }
    for e in s.running.iter_mut().flatten() {
        if e.1 == pid {
            e.1 = root;
        }
    }
    if has_zombie {
        notify_child_exit(s, root);
        s.rq.wake(WaitOn::ChildOf(root));
        child_event(s, root);
    }
}

fn notify_child_exit(s: &mut Sched, parent: i64) {
    // SIGCHLD to a parent that catches it (tokio's child reaper without
    // pidfd); default/ignored SIGCHLD is discarded like Linux unless it is
    // blocked (Linux `sig_ignored`), so a signalfd reader (bwrap) sees it.
    if let Some(p) = s.parked.get_mut(&parent) {
        if queue_process_signal(&mut p.proc, 17) {
            let in_vfork = p.proc.task.vfork_parent.is_some();
            if !in_vfork && s.rq.is_blocked((parent, 0)) {
                // `enqueue` unblocks; `remove` would drop the root's BSP pin.
                s.rq.enqueue((parent, 0));
            }
        }
    } else if s.running.iter().flatten().any(|e| e.0 == parent) {
        // A parent currently executing has no parked ProcessContext.
        // This includes a parent killing its own parked child. Its CPU consumes the signal at syscall return or when parking and
        // applies its own mask/disposition. ChildOf wakes waitpid callers,
        // but alone cannot notify a SIGCHLD-driven event loop.
        s.mail.post_signal(parent, signal::sigbit(17));
    }
}

/// Retire parked `pid` with fatal `sig` (a zombie for its parent).
/// `killer`: the caller's `(pid, ns, no_child_wait)`, which is not parked.
fn kill_parked(s: &mut Sched, pid: i64, sig: u64, killer: Option<(i64, u64, bool)>) {
    let Some(mut p) = s.parked.remove(&pid) else {
        return;
    };
    s.life.futexes.purge(pid);
    s.pids.threads_gone(extra_threads(&p.proc));
    ns_put(s, p.proc.task.ns);
    p.proc.close_all_fds();
    release_vfork(s, &mut p.proc);
    let active = paging::active_pml4();
    if p.proc.task.pml4 != active {
        paging::switch_pml4(p.proc.task.pml4);
        teardown_space(s, p.proc.pid, &mut p.proc.task, active);
    } else {
        // Killed by a CLONE_VM sibling running in this very space.
        mm_put(&mut s.mm_share, &mut p.proc.task);
        p.proc.task.owns_pml4 = false;
        p.proc.task.loaded = None;
    }
    let parent = p.proc.task.parent;
    let pns = match killer {
        Some((k, ns, _)) if k == parent => Some(ns),
        _ => task_ns(s, parent),
    };
    let seen = seen_by_parent(pns, &p.proc);
    let autoreap = match killer {
        Some((k, _, ncw)) if k == parent => ncw,
        _ => s
            .parked
            .get(&parent)
            .is_some_and(|q| no_child_wait(&q.proc)),
    };
    push_zombie(s, autoreap, (parent, pid, SIGNALED | sig as i32, seen));
    notify_child_exit(s, parent);
    adopt_children(s, pid);
    s.rq.remove((pid, 0));
    s.rq.wake(WaitOn::ChildOf(parent));
    child_event(s, parent);
}

/// Per-CPU running entry: `(pid, parent, child_event, (ns, vpid))`.
type RunningEntry = (i64, i64, bool, (u64, i64));

/// The CPU other than `me` on which `pid` is current, with its entry.
fn running_elsewhere(
    running: &[Option<RunningEntry>],
    pid: i64,
    me: usize,
) -> Option<(usize, RunningEntry)> {
    running
        .iter()
        .enumerate()
        .find_map(|(c, e)| e.filter(|e| e.0 == pid && c != me).map(|e| (c, e)))
}

/// A cross-CPU SIGKILL targets exactly the task current on this CPU (a
/// stale mark for a task that already left never kills its successor).
fn take_tick_kill(s: &mut Sched, cpu: usize) -> Option<bool> {
    let current = s.running.get(cpu)?.map(|entry| entry.0);
    Some(root_drain::take_tick_kill(s.doom.get_mut(cpu)?, current))
}

#[cfg(test)]
mod cross_cpu_kill_tests {
    use super::*;

    fn entry(pid: i64) -> Option<RunningEntry> {
        Some((pid, 1, false, (0, pid)))
    }

    #[test]
    fn child_exit_mail_only_interrupts_wait_for_a_caught_sigchld() {
        let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        let bit = signal::sigbit(17);
        for handler in [signal::SIG_DFL, signal::SIG_IGN] {
            p.sigact.get_mut(17).handler = handler;
            assert!(!queue_process_signal(&mut p, 17));
            assert_eq!(p.pending_signals(), 0);
            p.sig_blocked = bit;
            assert!(queue_process_signal(&mut p, 17));
            assert_eq!(p.ready_signals(), 0);
            assert_eq!(p.take_pending_signal(bit), Some(17));
            p.sig_blocked = 0;
        }
        p.sigact.get_mut(17).handler = 0x1000;
        assert!(queue_process_signal(&mut p, 17));
        assert_eq!(p.ready_signals(), bit);
    }

    #[test]
    fn finds_target_only_on_other_cpus() {
        let running = [entry(7), None, entry(9), entry(11)];
        assert_eq!(running_elsewhere(&running, 9, 0).map(|h| h.0), Some(2));
        // The caller's own CPU is never a remote hit.
        assert_eq!(running_elsewhere(&running, 7, 0), None);
        assert_eq!(running_elsewhere(&running, 7, 3).map(|h| h.0), Some(0));
        assert_eq!(running_elsewhere(&running, 42, 0), None);
    }

    #[test]
    fn doom_hits_only_the_marked_current_task() {
        let mut s = super::reseed_tests::empty_sched();
        s.doom[1] = Some(9);
        s.running[1] = entry(9);
        s.doom[2] = Some(10);
        assert_eq!(take_tick_kill(&mut s, usize::MAX), None);
        assert_eq!(take_tick_kill(&mut s, 2), Some(false));
        s.running[2] = entry(11);
        assert_eq!(take_tick_kill(&mut s, 2), Some(false));
        assert_eq!(take_tick_kill(&mut s, 1), Some(true));
        assert_eq!(take_tick_kill(&mut s, 1), Some(false));
        assert_eq!(s.doom[2], Some(10));
    }

    #[test]
    fn kill_after_slice_check_stays_for_next_tick() {
        let mut s = super::reseed_tests::empty_sched();
        s.running[1] = entry(9);
        assert_eq!(take_tick_kill(&mut s, 1), Some(false));
        // The sender takes SCHED between tick admission and switch_out.
        s.doom[1] = Some(9);
        assert!(!root_drain::preemptible(&s.doom, 1, 9));
        assert!(root_drain::preemptible(&s.doom, 1, 10));
        assert!(root_drain::preemptible(&s.doom, 2, 9));
        assert!(!root_drain::preemptible(&s.doom, usize::MAX, 9));
        assert_eq!(take_tick_kill(&mut s, 1), Some(true));
        assert!(root_drain::preemptible(&s.doom, 1, 9));
    }

    #[test]
    fn exit_discards_only_its_own_kill_before_pid_reuse() {
        let mut s = super::reseed_tests::empty_sched();
        let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        s.running[1] = entry(p.pid);
        s.doom[1] = Some(p.pid);
        s.doom[2] = Some(22);
        exit_cpu(&mut s, 1, &mut p);
        assert!(s.running[1].is_none());
        s.running[1] = entry(p.pid);
        assert_eq!(take_tick_kill(&mut s, 1), Some(false));
        assert_eq!(s.doom[2], Some(22));
        s.doom[1] = Some(33);
        exit_cpu(&mut s, 1, &mut p);
        assert_eq!(s.doom[1], Some(33));
    }

    #[test]
    fn pending_kill_precedes_owner_turn() {
        let mut s = super::reseed_tests::empty_sched();
        let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        let regs = UserRegs::default();
        let active = p.active_tid;
        p.runnable.push_back(SavedThread {
            owner_turn: true,
            tid: 11,
            wait_deadline: None,
            sig_blocked: 0,
            sig_pending: 0,
            regs,
            child_tidptr: 0,
            flags: 0,
        });
        s.running[1] = entry(p.pid);
        s.doom[1] = Some(p.pid);
        let result = rotate_or_kill(&mut s, 1, &mut p, 0, &regs).unwrap();
        assert_eq!(result.1, hal::syscall::PREEMPT_KILL_CURRENT);
        assert_eq!(s.doom[1], None);
        assert_eq!(p.active_tid, active);
        assert_eq!(lease::waiting_rewound(&p), Some(0));
        s.doom[1] = Some(p.pid + 1);
        let result = rotate_or_kill(&mut s, 1, &mut p, 0, &regs).unwrap();
        assert_eq!(result.1, p.task.pml4);
        assert_eq!(p.active_tid, 11);
        assert_eq!(s.doom[1], Some(p.pid + 1));
    }
}

#[cfg(test)]
mod reseed_tests {
    use super::*;

    pub(super) fn empty_sched() -> Sched {
        Sched {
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
            pids: crate::quota::TaskLedger::new(PIDS_MAX),
            running_pgid: [0; crate::runq::NCPU],
            running: [None; crate::runq::NCPU],
            running_mm: [const { None }; crate::runq::NCPU],
            doom: [None; crate::runq::NCPU],
            mail: crate::sigmail::SigMail::new(),
            mm_share: BTreeMap::new(),
        }
    }

    #[test]
    fn shared_futex_wake_stays_in_owning_root() {
        let (mut a, mut b) = (empty_sched(), empty_sched());
        // Collide on all guest keys and even the charge domain.
        for s in [&mut a, &mut b] {
            assert!(s.life.adopt(1, 7, 0x1000));
            s.life.futexes.arm(10, 11, 0x5004);
        }
        assert_eq!(wake_in_root(&mut a, 0x5004, 2, 1), 1);
        assert!(a.life.futexes.take_woken(10, 11));
        assert!(!b.life.futexes.take_woken(10, 11));
        let ticket = a.life.begin_drain(1).unwrap();
        a.finish_root_drain(ticket);
        assert_eq!(wake_in_root(&mut b, 0x5004, 1, 1), 1);
        assert!(b.life.futexes.take_woken(10, 11));
    }

    #[test]
    fn counted_remote_futex_wake_survives_timeout() {
        static HINT: AtomicU64 = AtomicU64::new(0);
        let th = |tid| SavedThread {
            owner_turn: false,
            tid,
            wait_deadline: None,
            sig_blocked: 0,
            sig_pending: 0,
            regs: hal::syscall::UserRegs::default(),
            child_tidptr: 0,
            flags: 0,
        };
        for woke in [true, false] {
            let mut a = empty_sched();
            a.mail = crate::sigmail::SigMail::scheduler(&HINT);
            assert!(a.life.adopt(1, 7, 0x1000));
            a.running[1] = Some((10, 1, false, (0, 10)));
            let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
            a.life.futexes.arm_parked(10, 11, 0x5004, 0x5000);
            p.futex_parked.push((0x5000, Some(5), th(11)));
            if woke {
                // Remote CPU chose and counted thread 11 before it expired.
                assert_eq!(wake_in_root(&mut a, 0x5004, 1, 1), 1);
            }
            expire_parked_locked(&mut a, &mut p, 10);
            assert!(p.futex_parked.is_empty());
            let rax = p.runnable.back().unwrap().regs.rax;
            if woke {
                assert_eq!(rax, 0, "counted wake must not become ETIMEDOUT");
            } else {
                assert_eq!(rax, timedwait::timeout_result(SYS_FUTEX) as u64);
                // Timed-out waiter is deregistered: a later wake counts nobody.
                assert_eq!(wake_in_root(&mut a, 0x5004, 1, 1), 0);
            }
            assert!(!crate::sigmail::may_have_mail(&HINT));
        }
    }

    #[test]
    fn remote_kill_stays_in_scheduler_across_root_reuse() {
        let (mut a, mut b) = (empty_sched(), empty_sched());
        static HINT_A: AtomicU64 = AtomicU64::new(0);
        static HINT_B: AtomicU64 = AtomicU64::new(0);
        a.mail = crate::sigmail::SigMail::scheduler(&HINT_A);
        b.mail = crate::sigmail::SigMail::scheduler(&HINT_B);
        let proc = |pid| ProcessContext::new(pid, crate::vfs::CowVfs::new(4096));
        let (sender, mut target_a, mut target_b) = (proc(1), proc(10), proc(10));
        for s in [&mut a, &mut b] {
            assert!(s.life.adopt(1, 7, 0x1000));
            s.running[1] = Some((10, 1, false, (0, 10)));
        }
        assert_eq!(signal_real_pid(&sender, &mut b, 10, 10), Some(0));
        assert!(!take_remote_signals(&mut a, &mut target_a));
        assert_eq!(signal_real_pid(&sender, &mut a, 10, 12), Some(0));
        let ticket = a.life.begin_drain(1).unwrap();
        a.finish_root_drain(ticket);
        assert!(a.life.adopt(1, 7, 0x1000));
        assert!(!take_remote_signals(&mut a, &mut target_a));
        assert!(crate::sigmail::may_have_mail(&HINT_B));
        assert!(take_remote_signals(&mut b, &mut target_b));
        assert_eq!(target_b.pending_signals(), signal::sigbit(10));
        assert!(!crate::sigmail::may_have_mail(&HINT_B));
    }

    #[test]
    fn foreign_drain_cannot_reset_scheduler_with_identical_pid_and_base() {
        let (mut a, mut b) = (empty_sched(), empty_sched());
        assert!(a.life.adopt(1, 7, 0x1000));
        assert!(b.life.adopt(1, 7, 0x1000));
        assert!(b.life.begin_drain(2).is_none());
        let foreign = a.life.begin_drain(1).unwrap();
        let own = b.life.begin_drain(1).unwrap();
        assert!(b.life.begin_drain(1).is_none());
        b.rq.enqueue((1, 0));
        b.zombies.push((1, 3000, 9, 3000));
        let epoch = b.life.lease_epoch;
        b.finish_root_drain(foreign);
        assert_eq!(b.life.lease_epoch, epoch);
        assert!(b.life.draining);
        assert!(b.life.snapshots.is_some());
        assert_eq!(b.zombies.len(), 1);
        assert_eq!(b.rq.pick_next(1), Some((1, 0)));
        b.zombies.clear();
        b.finish_root_drain(own);
        assert_eq!(b.life.lease_epoch, 0);
        assert!(b.life.snapshots.is_none());
    }

    #[test]
    fn cpu_baseline_and_elapsed_are_root_local() {
        let (mut a, mut b) = (empty_sched(), empty_sched());
        assert_eq!(a.usage_at(100), None);
        for s in [&mut a, &mut b] {
            assert!(s.life.adopt(1, 7, 0x1000));
            s.rq.enqueue((1, 0));
            assert_eq!(s.rq.pick_next_on(0, 100), Some((1, 0)));
        }
        a.life.cpu_base_ns = u64::MAX - 1;
        b.life.cpu_base_ns = 42;
        assert_eq!(a.usage_at(110), Some(u64::MAX));
        assert_eq!(b.usage_at(110), Some(52));
        let ticket = a.life.begin_drain(1).unwrap();
        a.rq.release_on(0, 111);
        a.finish_root_drain(ticket);
        assert_eq!(a.usage_at(120), None);
        assert!(a.life.adopt(1, 7, 0x1000));
        assert_eq!(a.usage_at(120), Some(0));
        assert_eq!(b.usage_at(120), Some(62));
        assert_eq!(b.usage_at(120), Some(62));
    }

    #[test]
    fn draining_root_preserves_peer_lifetime() {
        let (mut victim, mut peer) = (empty_sched(), empty_sched());
        assert!(victim.life.adopt(1, 7, 0x1000));
        assert!(peer.life.adopt(1, 9, 0x2000));
        let first = peer.life.ids.alloc().unwrap();
        assert_eq!(victim.life.ids.alloc(), Some(first));
        let ticket = victim.life.begin_drain(1).unwrap();
        assert!(!victim.life.adopt(2, 3, 0x3000));
        peer.rq.enqueue((1, 0));
        peer.pids.spawn(1).unwrap();
        peer.zombies.push((1, first, 9, first));
        victim.finish_root_drain(ticket);
        assert_eq!(lease::admitting_domain(&peer), Some(9));
        assert_eq!(peer.rq.pick_next(1), Some((1, 0)));
        assert_eq!(peer.pids.used(), 1);
        assert_eq!(peer.zombies.as_slice(), &[(1, first, 9, first)]);
        assert_eq!(peer.life.ids.alloc(), Some(first + 1));
        assert_eq!(
            (
                peer.life.root,
                peer.life.root_domain,
                peer.life.base,
                peer.life.draining
            ),
            (Some(1), 9, 0x2000, false)
        );
        assert!(victim.life.adopt(2, 3, 0x3000));
        assert_eq!(victim.life.ids.alloc(), Some(first));
    }

    #[test]
    fn dispatch_restores_root_charge_and_rolls_back_on_return() {
        let _cleanup = RestoreIdleDomain::capture();
        let mut s = empty_sched();
        let child = ProcessContext::new(12, crate::vfs::CowVfs::new(4096));
        s.life.root = Some(11);
        s.life.root_domain = 7;
        for invalid in [0, hal::percpu::MAX_TENANT + 1, u64::MAX] {
            s.life.gate_identity = invalid;
            assert!(s.life.ap_gate().is_none());
        }
        s.life.gate_identity = 42;
        hal::percpu::set_cpu_tenant(43);
        mm::set_current_domain(9);
        {
            let _idle = RestoreIdleDomain::capture();
            s.life.ap_gate().unwrap().bind();
            on_cpu(&mut s, &child);
            assert_eq!(hal::percpu::gate_tenant(hal::percpu::cpu_id()), 42);
            assert_eq!(mm::current_domain(), 7);
            // A rejected user image returns through the same AP scope.
        }
        assert_eq!(mm::current_domain(), 9);
        assert_eq!(hal::percpu::dispatch_override(), 43);
        assert_eq!(lease::admitting_domain(&s), Some(7));
        s.life.draining = true;
        assert_eq!(lease::admitting_domain(&s), None);
        s.life.draining = false;
        s.life.root = None;
        assert_eq!(lease::admitting_domain(&s), None);
        assert_eq!(mm::current_domain(), 9);
    }

    /// SIGCHLD SIG_IGN or SA_NOCLDWAIT auto-reaps (no zombie, pid released).
    #[test]
    fn ignored_sigchld_autoreaps_children() {
        let mut p = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        assert!(!no_child_wait(&p));
        p.sigact.get_mut(17).handler = signal::SIG_IGN;
        assert!(no_child_wait(&p));
        p.sigact.get_mut(17).handler = signal::SIG_DFL;
        p.sigact.get_mut(17).flags = 2;
        assert!(no_child_wait(&p));
        let mut s = empty_sched();
        assert!(s.pids.spawn(2).is_ok());
        push_zombie(&mut s, true, (10, 11, 0, 11));
        push_zombie(&mut s, false, (10, 12, 0, 12));
        assert_eq!(s.zombies.len(), 1);
        assert_eq!(s.pids.used(), 1);
    }

    #[test]
    fn clone_vm_shares_mm_and_fork_copies_it() {
        let mut parent = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        parent.mm().mmap_next = 0x7000_0000;
        let mut forked = spawn_child_context(&parent, 11).unwrap();
        let mut sharer = spawn_child_context(&parent, 12).unwrap();
        sharer.share_mm_of(&parent);
        assert!(parent.mm_shared() && sharer.mm_shared() && !forked.mm_shared());
        // A sharer's mmap cursor and brk move for both (one mm_struct).
        sharer.mm().mmap_next += 0x1000;
        sharer.mm().brk_cur += 0x2000;
        assert_eq!(parent.mm().mmap_next, 0x7000_1000);
        let brk = sharer.mm().brk_cur;
        assert_eq!(parent.mm().brk_cur, brk);
        // A fork child's copy does not.
        forked.mm().mmap_next = 0;
        assert_eq!(parent.mm().mmap_next, 0x7000_1000);
        drop(sharer);
        assert!(!parent.mm_shared());
    }

    /// Every forked / snapshot-captured context is built by
    /// `spawn_child_context`, which must reseed before any Ring 3 return.
    #[test]
    fn every_spawned_child_context_is_reseeded() {
        let mut parent = ProcessContext::new(10, crate::vfs::CowVfs::new(4096));
        for g in 0..4 {
            let child = spawn_child_context(&parent, 11 + g).unwrap();
            assert!(child.rng.fork_epoch() >= 1, "child not reseeded");
            let (mut a, mut b) = (parent.rng.fork(), child.rng.fork());
            assert_ne!(a.next_u64(), b.next_u64(), "child stream == parent");
            parent = child;
        }
    }
}

/// Run `f(vma)` for every VMA of `obj` in every address space among `procs`
/// (switching to each PML4 that is not the active one, as teardown does).
/// Tasks sharing a PML4 (threads) are visited once.
pub(super) fn in_each_mapper<'a>(
    procs: impl Iterator<Item = &'a ProcessContext>,
    obj: &alloc::sync::Arc<super::shm_anon::ShmObject>,
    f: impl FnMut(&Vma),
) {
    let mut seen: Vec<u64> = Vec::new();
    in_each_space(
        procs.map(|p| (p.task.pml4, &**p.mm_arc())),
        obj,
        &mut seen,
        f,
    );
}

/// [`in_each_mapper`] over `(pml4, mm)` spaces, skipping roots in `seen`.
fn in_each_space<'a>(
    spaces: impl Iterator<Item = (u64, &'a SpinLock<super::MmState>)>,
    obj: &alloc::sync::Arc<super::shm_anon::ShmObject>,
    seen: &mut Vec<u64>,
    mut f: impl FnMut(&Vma),
) {
    let active = paging::active_pml4();
    let maps = |v: &Vma| {
        v.shm
            .as_ref()
            .is_some_and(|o| alloc::sync::Arc::ptr_eq(o, obj))
    };
    for (pml4, mm) in spaces {
        let root = if pml4 == 0 { active } else { pml4 };
        if seen.contains(&root) {
            continue;
        }
        let mm = mm.lock();
        if !mm.vmas.iter().any(maps) {
            continue;
        }
        seen.push(root);
        if root != paging::active_pml4() {
            paging::switch_pml4(root);
        }
        for v in mm.vmas.iter().filter(|v| maps(v)) {
            f(v);
        }
    }
    if paging::active_pml4() != active {
        paging::switch_pml4(active);
    }
}

/// The `[lo, hi)` page-index window of `v` as a VA range, if non-empty.
fn shm_span(v: &Vma, lo: u64, hi: u64) -> Option<(u64, u64)> {
    let first = v.file_off / PAGE_SIZE;
    let last = first + (v.end - v.start) / PAGE_SIZE;
    let (a, b) = (lo.max(first), hi.min(last));
    (a < b).then(|| (v.start + (a - first) * PAGE_SIZE, (b - a)))
}

/// Unmap pages `[lo, hi)` of `obj` from every address space that maps it
/// (the caller's and every parked task's), so each refaults to the
/// object's current frame. `false`: some space could not unshare a lazily
/// shared page table (out of memory) and may still map those pages; the
/// caller must not free or replace them.
#[must_use]
pub(super) fn shm_zap(
    cur: &ProcessContext,
    obj: &alloc::sync::Arc<super::shm_anon::ShmObject>,
    lo: u64,
    hi: u64,
) -> bool {
    // Two-phase (K-b3), all-or-nothing under a page-table frame shortage:
    // phase A (`try_prepare_unmap`) makes every mapper's tables private
    // without any user-visible change; only if it succeeded everywhere does
    // phase B unmap, which then needs no frame (Kani cost proofs) unless a
    // fork re-shared a path in between, in which case A runs again.
    // Decisions: `crate::shm_zap_plan::next` (Verus-proved: commit only
    // after an all-mapper B that followed an all-mapper A, <= ZAP_ROUNDS).
    use crate::shm_zap_plan as plan;
    let (mut phase, mut round) = (plan::PREPARE, 0u8);
    loop {
        let ok = if phase == plan::PREPARE {
            shm_prepare_zap(cur, obj, lo, hi)
        } else {
            let failed = core::cell::Cell::new(false);
            shm_each_mapper(cur, obj, |v: &Vma| {
                if let Some((va, n)) = shm_span(v, lo, hi) {
                    if paging::try_unmap_owned_range(va, n, mm::dealloc_frame).is_err() {
                        failed.set(true);
                    }
                }
            });
            !failed.get()
        };
        (phase, round) = plan::next(phase, round, ok);
        if phase == plan::COMMIT {
            return true;
        }
        if phase == plan::ABORT {
            // The caller reports ENOMEM and leaves the object unchanged;
            // a page unmapped by a partial B refaults to the same frame.
            return false;
        }
    }
}

/// Phase A of `shm_zap` alone: make the page tables over `[lo, hi)` of
/// every mapper of `obj` private. No user-visible change; `false` if a
/// table frame could not be had (then nothing should be changed either).
pub(super) fn shm_prepare_zap(
    cur: &ProcessContext,
    obj: &alloc::sync::Arc<super::shm_anon::ShmObject>,
    lo: u64,
    hi: u64,
) -> bool {
    let failed = core::cell::Cell::new(false);
    shm_each_mapper(cur, obj, |v: &Vma| {
        if let Some((va, n)) = shm_span(v, lo, hi) {
            if paging::try_prepare_unmap(va, n).is_err() {
                failed.set(true);
            }
        }
    });
    !failed.get()
}

/// Run `zap` on every VMA mapping `obj`, in the address space of every task
/// that maps it (`cur`, parked and running on other CPUs), each space once.
fn shm_each_mapper(
    cur: &ProcessContext,
    obj: &alloc::sync::Arc<super::shm_anon::ShmObject>,
    zap: impl Fn(&Vma),
) {
    let mut seen: Vec<u64> = Vec::new();
    let s = SCHED.lock();
    let procs = core::iter::once(cur).chain(s.parked.values().map(|p| &*p.proc));
    in_each_space(
        procs.map(|p| (p.task.pml4, &**p.mm_arc())),
        obj,
        &mut seen,
        &zap,
    );
    // Mappers current on other CPUs (SMP) are neither `cur` nor parked:
    // missing them left their stale frame mapped (a lost shared write and
    // leaked shared refs). SCHED stays held so none can tear its space
    // down meanwhile; a remote task may hold its own mm lock while it
    // waits for SCHED, so take those with `try_lock` and retry after
    // briefly releasing SCHED.
    let mut s = s;
    loop {
        let active = paging::active_pml4();
        // Coverage core (`crate::shm_cover::sweep`, Verus): every
        // running root not yet zapped is visited once, a contended mm lock
        // forces another round.
        let running = &s.running_mm;
        let busy = crate::shm_cover::sweep(running, &mut seen, |slot, root| {
            // Use this slot's handle, not a first match by root: a dead
            // weak handle must not hide a later live slot with the same root.
            let Some(m) = running
                .get(slot)
                .and_then(Option::as_ref)
                .and_then(|(_, m)| m.upgrade())
            else {
                return crate::shm_cover::Visit::Gone;
            };
            let Some(g) = m.try_lock() else {
                return crate::shm_cover::Visit::Busy;
            };
            let maps = |v: &&Vma| {
                v.shm
                    .as_ref()
                    .is_some_and(|o| alloc::sync::Arc::ptr_eq(o, obj))
            };
            if g.vmas.iter().any(|v| maps(&v)) {
                if root != paging::active_pml4() {
                    paging::switch_pml4(root);
                }
                for v in g.vmas.iter().filter(maps) {
                    zap(v);
                }
            }
            crate::shm_cover::Visit::Done
        });
        if paging::active_pml4() != active {
            paging::switch_pml4(active);
        }
        if !busy {
            break;
        }
        drop(s);
        // Back off long enough that a remote CPU spinning on SCHED (while
        // holding its mm) wins it, finishes, and drops its mm lock.
        for _ in 0..1024 {
            core::hint::spin_loop();
        }
        s = SCHED.lock();
    }
}

/// A shrinking truncate of a file with shared mappings (Linux
/// `unmap_mapping_range`): pages at index `>= first` leave every mapping
/// (later accesses get SIGBUS) and the object.
pub(super) fn shm_truncate_mappers(
    cur: &ProcessContext,
    obj: &alloc::sync::Arc<super::shm_anon::ShmObject>,
    first: u64,
) {
    // A mapper that could not drop the pages still maps them: keep them in
    // the object (no SIGBUS past EOF there, but no freed frame mapped).
    if shm_zap(cur, obj, first, u64::MAX) {
        obj.truncate_from(first);
    }
}
