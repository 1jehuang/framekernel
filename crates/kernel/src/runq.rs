//! Process scheduler core: run queue, wait queues and CPU charging.
//!
//! Pure policy and bookkeeping (host-tested). `linux_abi` owns the task
//! register images; this module only decides *which* task runs next and
//! which blocked tasks become runnable. Blocking is continuation-style (see
//! ARCHITECTURE.md §5.3): a blocked task re-issues its syscall when woken, so
//! a spurious wakeup is always safe and only costs a re-check.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

/// Scheduler task key: `(pid, tid)`.
pub type TaskKey = (i64, u64);

/// May CPU `cpu` run `t`? `bsp_only` tasks resume into the BSP caller;
/// `ap_only` tasks (satellite threads, docs/THREAD-SMP.md) are dispatched
/// by an AP only.
#[inline]
fn cpu_may_run(cpu: usize, t: TaskKey, bsp_only: &[TaskKey], ap_only: &[TaskKey]) -> bool {
    if cpu == 0 {
        !ap_only.contains(&t)
    } else {
        !bsp_only.contains(&t)
    }
}

/// What a blocked task is waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WaitOn {
    /// Pipe (by buffer identity) became readable or lost its last writer.
    PipeReadable(usize),
    /// Pipe gained space or lost its last reader.
    PipeWritable(usize),
    /// A child of this pid changed state (exit/stop).
    ChildOf(i64),
    /// A leased sibling returned to this running process. Ring-only event.
    Handback(i64),
    /// The vfork child `pid` exec'd or exited.
    VforkDone(i64),
    /// futex word `(address space, uaddr)`.
    Futex(u64, u64),
    /// Only the deadline (nanosleep, poll timeout) wakes it.
    Sleep,
}

#[derive(Clone, Debug)]
struct Blocked {
    on: Vec<WaitOn>,
    deadline_ns: Option<u64>,
}

/// Default time slice before a CPU-bound task is preempted.
pub const SLICE_NS: u64 = 4_000_000;

#[derive(Clone, Copy)]
struct Running {
    task: TaskKey,
    dispatched: u64,
    charged_until: u64,
}

impl Running {
    fn new(task: TaskKey, now: u64) -> Self {
        Self {
            task,
            dispatched: now,
            charged_until: now,
        }
    }

    fn sample(&mut self, acc: u64, now: u64) -> u64 {
        let charged = crate::cpu_acct::charge_step(acc, self.charged_until, now);
        self.charged_until = self.charged_until.max(now);
        charged
    }

    fn slice_expired(&self, now: u64) -> bool {
        now.saturating_sub(self.dispatched) >= SLICE_NS
    }
}

#[cfg(kani)]
#[kani::proof]
fn billing_reads_preserve_slice_and_high_water_charge() {
    let (start, a, b, tick, initial): (u64, u64, u64, u64, u64) = kani::any();
    let task: TaskKey = kani::any();
    let mut r = Running::new(task, start);
    let first = r.sample(initial, a);
    let result = r.sample(first, b);
    let high = start.max(a).max(b);
    let exact = u128::from(initial) + u128::from(high - start);
    assert_eq!(u128::from(result), exact.min(u128::from(u64::MAX)));
    assert_eq!(r.charged_until, high);
    assert_eq!(r.task, task);
    assert_eq!(r.dispatched, start);
    assert_eq!(
        r.slice_expired(tick),
        u128::from(tick) >= u128::from(start) + u128::from(SLICE_NS)
    );
}

pub struct RunQueue {
    ready: VecDeque<TaskKey>,
    blocked: BTreeMap<TaskKey, Blocked>,
    /// `blocked` indexed by wait key and by deadline: a wake or a deadline
    /// expiry visits only the tasks it wakes, never every blocked task of
    /// every tenant (K-a/K-e: cost independent of other tenants).
    by_key: BTreeSet<(WaitOn, TaskKey)>,
    by_deadline: BTreeSet<(u64, TaskKey)>,
    /// Ghost: blocked entries visited by wakes and expiry (cost tests).
    #[cfg(test)]
    examined: usize,
    /// Active CPU charged per task, in TSC-derived nanoseconds.
    cpu_ns: BTreeMap<TaskKey, u64>,
    /// Per-CPU running task and the time it was dispatched.
    current: [Option<Running>; NCPU],
    /// Tasks only CPU 0 may run (the session root resumes into its BSP caller).
    bsp_only: Vec<TaskKey>,
    /// Tasks CPU 0 never runs (satellite threads, docs/THREAD-SMP.md).
    ap_only: Vec<TaskKey>,
    /// Wake events so far and the last [`WAKE_RING`] keys (Verus-proved,
    /// `crate::wake_ring`).
    ring: WakeRing<WaitOn>,
    /// How a newly runnable task interrupts an idle CPU (see [`Kicker`]).
    kicker: Option<Kicker>,
    /// CPUs IPI'd since their last pick (one kick per idle period).
    kicked: [bool; NCPU],
}

/// Idle-CPU wakeup hook of [`RunQueue::enqueue`], the single path by which a
/// task becomes runnable. An idle CPU may halt with no timer armed
/// (tickless idle, K-d), so every enqueue that gives an idle CPU work must
/// IPI it; doing it here makes a forgotten kick at a wake site impossible.
/// Model-checked by `modelcheck::kernel_idle_kick`.
#[derive(Clone, Copy, Debug)]
pub struct Kicker {
    /// Send a resched IPI to CPU `cpu`.
    pub ipi: fn(usize),
    /// The calling CPU.
    pub me: fn() -> usize,
    /// CPUs online.
    pub online: usize,
}

/// Remembered wake keys: a task that blocks after a wake it raced with (it
/// was still running on another CPU) sees it here and is not parked.
pub use crate::wake_ring::{WakeRing, WAKE_RING};

/// Mirror of the latest `wake_seq`, readable without the scheduler lock (a
/// syscall entry snapshots it; anything older than the snapshot was seen).
pub static WAKE_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// CPUs the scheduler tracks (matches `hal::percpu::MAX_CPUS`).
pub const NCPU: usize = hal::percpu::MAX_CPUS;

/// The calling CPU (always 0 in host tests).
#[inline]
fn this_cpu() -> usize {
    #[cfg(test)]
    {
        0
    }
    #[cfg(not(test))]
    {
        hal::percpu::cpu_id()
    }
}

impl RunQueue {
    pub const fn new() -> Self {
        Self {
            ready: VecDeque::new(),
            blocked: BTreeMap::new(),
            by_key: BTreeSet::new(),
            by_deadline: BTreeSet::new(),
            #[cfg(test)]
            examined: 0,
            cpu_ns: BTreeMap::new(),
            current: [None; NCPU],
            bsp_only: Vec::new(),
            ap_only: Vec::new(),
            ring: WakeRing::new(),
            kicker: None,
            kicked: [false; NCPU],
        }
    }

    /// Install the idle-CPU wakeup hook (`None`: no IPIs, host tests).
    pub fn set_kicker(&mut self, k: Option<Kicker>) {
        self.kicker = k;
    }

    /// IPI one idle CPU (not the caller, not already kicked) that can run
    /// newly ready `t`.
    fn kick_for(&mut self, t: TaskKey) {
        let Some(k) = self.kicker else { return };
        let me = (k.me)();
        let target = self.idle_cpus(k.online).find(|&c| {
            c != me && !self.kicked[c] && cpu_may_run(c, t, &self.bsp_only, &self.ap_only)
        });
        if let Some(c) = target {
            self.kicked[c] = true;
            (k.ipi)(c);
        }
    }

    /// Forget every task, in place (no by-value per-CPU table on the stack).
    pub fn reset(&mut self) {
        self.ready.clear();
        self.blocked.clear();
        self.by_key.clear();
        self.by_deadline.clear();
        self.cpu_ns.clear();
        self.current.fill(None);
        self.bsp_only.clear();
        self.ap_only.clear();
        self.ring.reset();
        self.kicked.fill(false);
    }

    fn note_wake(&mut self, key: Option<WaitOn>) {
        self.ring.note(key);
        // x86: plain MOV (TSO store). Release: a syscall entry that reads
        // this value also sees every state change the woken key published.
        WAKE_SEQ.store(self.ring.seq(), core::sync::atomic::Ordering::Release);
    }

    /// Whether any of `on` was signalled after wake event `since` (or the
    /// ring no longer reaches back that far): a task about to block on `on`
    /// that started its check at `since` must re-check instead of sleeping.
    pub fn woken_since(&self, on: &[WaitOn], since: u64) -> bool {
        self.ring.woken_since(|k| on.contains(&k), since)
    }

    /// The owner might already have checked its runnable siblings but not
    /// committed the wait. Publish under SCHED after restoring the image.
    pub fn note_handback(&mut self, pid: i64) {
        self.note_wake(Some(WaitOn::Handback(pid)));
    }

    pub fn retry_before_block(&self, pid: i64, on: &[WaitOn], since: u64) -> bool {
        self.ring
            .woken_since(|k| k == WaitOn::Handback(pid) || on.contains(&k), since)
    }

    /// Drop `t` from `blocked` and its indexes.
    fn unblock(&mut self, t: TaskKey) {
        if let Some(b) = self.blocked.remove(&t) {
            for k in b.on {
                self.by_key.remove(&(k, t));
            }
            if let Some(d) = b.deadline_ns {
                self.by_deadline.remove(&(d, t));
            }
        }
    }

    /// Make a new or woken task runnable (idempotent).
    pub fn enqueue(&mut self, t: TaskKey) {
        self.unblock(t);
        if !self.ready.contains(&t) && !self.is_running(t) {
            self.ready.push_back(t);
            self.kick_for(t);
        }
    }

    /// Park `t` until one of `on` is signalled or `deadline_ns` passes.
    pub fn block(&mut self, t: TaskKey, on: &[WaitOn], deadline_ns: Option<u64>) {
        self.ready.retain(|x| *x != t);
        self.unblock(t);
        for &k in on {
            self.by_key.insert((k, t));
        }
        if let Some(d) = deadline_ns {
            self.by_deadline.insert((d, t));
        }
        self.blocked.insert(
            t,
            Blocked {
                on: on.to_vec(),
                deadline_ns,
            },
        );
    }

    /// Wake every task waiting on `key`. Returns how many woke.
    pub fn wake(&mut self, key: WaitOn) -> usize {
        self.wake_n(key, usize::MAX)
    }

    /// Wake at most `n` tasks waiting on `key`, oldest key order (futex FIFO-ish).
    pub fn wake_n(&mut self, key: WaitOn, n: usize) -> usize {
        self.note_wake(Some(key));
        // O(log n + hits): the key's range of the index, in task order.
        let lo = (key, (i64::MIN, 0));
        let hits: Vec<TaskKey> = self
            .by_key
            .range(lo..)
            .take_while(|(k, _)| *k == key)
            .map(|&(_, t)| t)
            .take(n)
            .collect();
        #[cfg(test)]
        {
            self.examined += hits.len();
        }
        for t in &hits {
            self.enqueue(*t);
        }
        hits.len()
    }

    /// Wake every blocked task (deadlock breaker; waiters re-check).
    pub fn wake_all(&mut self) -> usize {
        self.note_wake(None);
        let hits: Vec<TaskKey> = self.blocked.keys().copied().collect();
        for t in &hits {
            self.enqueue(*t);
        }
        hits.len()
    }

    /// Wake tasks whose deadline is at or before `now_ns`.
    pub fn expire(&mut self, now_ns: u64) -> usize {
        // O(log n + expired): the due prefix of the deadline index.
        let hits: Vec<TaskKey> = self
            .by_deadline
            .range(..=(now_ns, (i64::MAX, u64::MAX)))
            .map(|&(_, t)| t)
            .collect();
        #[cfg(test)]
        {
            self.examined += hits.len();
        }
        for t in &hits {
            self.enqueue(*t);
        }
        hits.len()
    }

    /// Earliest pending deadline (for programming the idle wakeup).
    /// The earliest timed sleeper and its deadline.
    pub fn next_deadline_task(&self) -> Option<(u64, TaskKey)> {
        self.by_deadline.first().copied()
    }

    pub fn next_deadline(&self) -> Option<u64> {
        self.by_deadline.first().map(|&(d, _)| d)
    }

    /// Forget a task entirely (exit). Its charged CPU stays queryable.
    pub fn remove(&mut self, t: TaskKey) {
        self.ready.retain(|x| *x != t);
        self.unblock(t);
        self.bsp_only.retain(|x| *x != t);
        self.ap_only.retain(|x| *x != t);
        for c in self.current.iter_mut() {
            if c.map(|c| c.task) == Some(t) {
                *c = None;
            }
        }
    }

    /// Exit of `t` at `now_ns`: a CPU still running it charges its final
    /// interval first (`cpu_acct::retire_step`, ledger proof
    /// `lemma_ledger_conservation`), then `t` is forgotten as by `remove`.
    pub fn retire(&mut self, t: TaskKey, now_ns: u64) {
        for c in self.current.iter_mut() {
            let Some(r) = *c else { continue };
            let acc = self.cpu_ns.get(&t).copied().unwrap_or(0);
            let (acc, clear) =
                crate::cpu_acct::retire_step(acc, r.charged_until, now_ns, r.task == t);
            if clear {
                self.cpu_ns.insert(t, acc);
                *c = None;
            }
        }
        self.remove(t);
    }

    /// True if `t` is the running task of some CPU.
    pub fn is_running(&self, t: TaskKey) -> bool {
        self.current.iter().any(|c| c.map(|c| c.task) == Some(t))
    }

    /// Stop charging the running task at `now_ns` and requeue it if still runnable.
    fn put_current(&mut self, cpu: usize, now_ns: u64) {
        if let Some(running) = self.current[cpu].take() {
            let t = running.task;
            let c = self.cpu_ns.entry(t).or_default();
            *c = crate::cpu_acct::charge_step(*c, running.charged_until, now_ns);
            if !self.blocked.contains_key(&t) {
                self.ready.push_back(t);
            }
        }
    }

    /// Pick the next task to run at `now_ns`. The previous current task
    /// (if still runnable) goes to the back: round-robin.
    pub fn pick_next(&mut self, now_ns: u64) -> Option<TaskKey> {
        self.pick_next_on(this_cpu(), now_ns)
    }

    /// [`Self::pick_next`] for CPU `cpu`.
    pub fn pick_next_on(&mut self, cpu: usize, now_ns: u64) -> Option<TaskKey> {
        self.kicked[cpu] = false;
        self.expire(now_ns);
        self.put_current(cpu, now_ns);
        let i = self
            .ready
            .iter()
            .position(|t| cpu_may_run(cpu, *t, &self.bsp_only, &self.ap_only))?;
        let t = self.ready.remove(i)?;
        self.current[cpu] = Some(Running::new(t, now_ns));
        Some(t)
    }

    /// Switch CPU `cpu` directly to runnable `t` (vfork child handoff).
    pub fn run_on(&mut self, cpu: usize, t: TaskKey, now_ns: u64) {
        self.kicked[cpu] = false;
        self.put_current(cpu, now_ns);
        self.unblock(t);
        self.ready.retain(|x| *x != t);
        self.current[cpu] = Some(Running::new(t, now_ns));
    }

    /// Only CPU 0 may run `t` from now on.
    pub fn pin_bsp(&mut self, t: TaskKey) {
        if !self.bsp_only.contains(&t) {
            self.bsp_only.push(t);
        }
    }

    /// CPU 0 never runs `t` (a satellite thread) from now on.
    pub fn pin_ap(&mut self, t: TaskKey) {
        if !self.ap_only.contains(&t) {
            self.ap_only.push(t);
        }
    }

    /// True if a CPU other than `cpu` is running a task.
    pub fn running_elsewhere(&self, cpu: usize) -> bool {
        self.current
            .iter()
            .enumerate()
            .any(|(c, t)| c != cpu && t.is_some())
    }

    /// True if some queued task may run on CPU `cpu`.
    pub fn has_work_for(&self, cpu: usize) -> bool {
        self.ready
            .iter()
            .any(|t| cpu_may_run(cpu, *t, &self.bsp_only, &self.ap_only))
    }

    /// Give up CPU `cpu` without picking (it goes idle); the task is
    /// requeued unless blocked.
    pub fn release_on(&mut self, cpu: usize, now_ns: u64) {
        self.put_current(cpu, now_ns);
    }

    /// CPUs in `0..online` with no running task (resched IPI targets when
    /// work is queued).
    pub fn idle_cpus(&self, online: usize) -> impl Iterator<Item = usize> + '_ {
        (0..online.min(NCPU)).filter(|c| self.current[*c].is_none())
    }

    /// CPUs a scheduler-lock holder on `me` must resched-IPI after making
    /// work runnable (`tasks::kick_idle_aps`): every idle CPU other than
    /// `me` that has runnable work, at most one per runnable task. An idle
    /// CPU may be halted with no timer armed (tickless idle, K-d), so a CPU
    /// left out here sleeps until an unrelated interrupt (modelcheck
    /// `kernel_idle_kick`).
    pub fn kick_targets(&self, online: usize, me: usize) -> Vec<usize> {
        let mut budget = self.runnable();
        let mut out = Vec::new();
        for cpu in self.idle_cpus(online) {
            if budget == 0 {
                break;
            }
            if cpu != me && self.has_work_for(cpu) {
                out.push(cpu);
                budget -= 1;
            }
        }
        out
    }

    /// Timer tick: true if the current task used its slice and others wait.
    pub fn should_preempt(&mut self, now_ns: u64) -> bool {
        self.should_preempt_on(this_cpu(), now_ns)
    }

    /// [`Self::should_preempt`] for CPU `cpu`.
    pub fn should_preempt_on(&mut self, cpu: usize, now_ns: u64) -> bool {
        self.expire(now_ns);
        match self.current[cpu] {
            Some(r) => self.has_work_for(cpu) && r.slice_expired(now_ns),
            None => self.has_work_for(cpu),
        }
    }

    /// Charge the running task up to `now_ns` without switching (accounting reads).
    pub fn charge(&mut self, now_ns: u64) {
        for r in self.current.iter_mut().flatten() {
            let c = self.cpu_ns.entry(r.task).or_default();
            *c = r.sample(*c, now_ns);
        }
    }

    /// The calling CPU's running task.
    pub fn current(&self) -> Option<TaskKey> {
        self.current_on(this_cpu())
    }
    pub fn current_on(&self, cpu: usize) -> Option<TaskKey> {
        self.current[cpu].map(|c| c.task)
    }
    pub fn cpu_ns(&self, t: TaskKey) -> u64 {
        self.cpu_ns.get(&t).copied().unwrap_or(0)
    }
    /// Total active CPU of all tasks of `pid` (process `cpu.stat`).
    pub fn pid_cpu_ns(&self, pid: i64) -> u64 {
        self.cpu_ns
            .range((pid, 0)..=(pid, u64::MAX))
            .map(|(_, v)| *v)
            .fold(0, u64::saturating_add)
    }
    /// Total active CPU charged to every task (tenant `cpu.stat`).
    pub fn total_cpu_ns(&self) -> u64 {
        self.cpu_ns.values().copied().fold(0, u64::saturating_add)
    }
    pub fn is_blocked(&self, t: TaskKey) -> bool {
        self.blocked.contains_key(&t)
    }
    pub fn runnable(&self) -> usize {
        self.ready.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_bills_saturate_without_charging_other_pids() {
        let mut rq = RunQueue::new();
        rq.run_on(0, (1, 0), 0);
        rq.run_on(1, (1, 1), u64::MAX - 9);
        rq.run_on(2, (2, 0), u64::MAX - 8);
        rq.charge(u64::MAX - 5);
        assert_eq!(rq.pid_cpu_ns(1), u64::MAX - 1);
        assert_eq!(rq.pid_cpu_ns(2), 3);
        assert_eq!(rq.total_cpu_ns(), u64::MAX);
        rq.charge(u64::MAX);
        assert_eq!(rq.pid_cpu_ns(1), u64::MAX);
        assert_eq!(rq.pid_cpu_ns(2), 8);
        assert_eq!(rq.total_cpu_ns(), u64::MAX);
    }

    #[test]
    fn accounting_reads_do_not_renew_the_running_slice() {
        for direct in [false, true] {
            let mut rq = RunQueue::new();
            let start = 100;
            rq.enqueue((1, 0));
            rq.enqueue((2, 0));
            if direct {
                rq.run_on(1, (1, 0), start);
            } else {
                assert_eq!(rq.pick_next_on(1, start), Some((1, 0)));
            }
            rq.charge(start + SLICE_NS - 1);
            assert!(!rq.should_preempt_on(1, start + SLICE_NS - 1));
            assert!(rq.should_preempt_on(1, start + SLICE_NS));
            assert_eq!(rq.pick_next_on(1, start + SLICE_NS), Some((2, 0)));
            assert_eq!(rq.cpu_ns((1, 0)), SLICE_NS);
        }
    }

    #[test]
    fn reblock_removes_old_futex_and_deadline_without_waking_peer() {
        let mut rq = RunQueue::new();
        let (task, peer) = ((10, 1), (20, 1));
        let old = WaitOn::Futex(10, 0x1000);
        let new = WaitOn::Futex(10, 0x2000);
        let other = WaitOn::Futex(20, 0x1000);
        rq.block(task, &[old], Some(5));
        rq.block(peer, &[other], Some(9));
        rq.block(task, &[new], Some(12));
        assert_eq!(rq.wake(old), 0);
        assert_eq!(rq.expire(5), 0);
        assert!(rq.ready.is_empty());
        assert_eq!(rq.wake(new), 1);
        assert_eq!(rq.ready.iter().copied().collect::<Vec<_>>(), [task]);
        assert_eq!(rq.expire(9), 1);
        assert_eq!(rq.ready.iter().copied().collect::<Vec<_>>(), [task, peer]);
        assert_eq!(rq.wake(other), 0);
        assert_eq!(rq.expire(12), 0);
    }

    #[test]
    fn wake_raced_before_block_is_not_lost() {
        let mut rq = RunQueue::new();
        let p = WaitOn::PipeReadable(7);
        let since = rq.ring.seq();
        // Writer on another CPU wakes before the reader blocked: no hit.
        assert_eq!(rq.wake(p), 0);
        assert!(rq.woken_since(&[p], since));
        assert!(!rq.woken_since(&[WaitOn::PipeReadable(8)], since));
        assert!(!rq.woken_since(&[p], rq.ring.seq()));
    }

    #[test]
    fn wake_ring_overflow_and_wake_all_are_conservative() {
        let mut rq = RunQueue::new();
        let since = rq.ring.seq();
        for i in 0..WAKE_RING {
            rq.wake(WaitOn::Futex(1, i as u64));
        }
        assert!(rq.woken_since(&[WaitOn::Sleep], since));
        let since = rq.ring.seq();
        rq.wake_all();
        assert!(rq.woken_since(&[WaitOn::Sleep], since));
    }

    #[test]
    fn round_robin_and_slice_preemption() {
        let mut rq = RunQueue::new();
        rq.enqueue((1, 1));
        rq.enqueue((2, 2));
        assert_eq!(rq.pick_next(0), Some((1, 1)));
        assert!(!rq.should_preempt(SLICE_NS - 1));
        assert!(rq.should_preempt(SLICE_NS));
        assert_eq!(rq.pick_next(SLICE_NS), Some((2, 2)));
        assert_eq!(rq.pick_next(2 * SLICE_NS), Some((1, 1)));
        assert_eq!(rq.cpu_ns((1, 1)), SLICE_NS);
        assert_eq!(rq.cpu_ns((2, 2)), SLICE_NS);
    }

    #[test]
    fn hog_does_not_starve_interactive_task() {
        // A hog never blocks. The interactive task sleeps and wakes; once
        // woken it must run within one slice.
        let mut rq = RunQueue::new();
        rq.enqueue((1, 1)); // hog
        rq.enqueue((2, 2)); // interactive
        let mut now = 0;
        assert_eq!(rq.pick_next(now), Some((1, 1)));
        now += SLICE_NS;
        assert_eq!(rq.pick_next(now), Some((2, 2)));
        rq.block((2, 2), &[WaitOn::Sleep], Some(now + 1_000_000));
        assert_eq!(rq.pick_next(now), Some((1, 1)));
        now += 1_000_000;
        assert!(!rq.should_preempt(now)); // woke, but hog slice not used up
        now += SLICE_NS;
        assert!(rq.should_preempt(now));
        assert_eq!(rq.pick_next(now), Some((2, 2)));
    }

    /// K-a/K-e cost: a wake and a deadline expiry visit only the tasks
    /// they wake, however many other tenants' tasks are blocked (the old
    /// full scan of `blocked` visited all of them on every wake and every
    /// schedule). Results match the scan.
    #[test]
    fn wake_and_expire_cost_independent_of_other_blocked_tasks() {
        let mut rq = RunQueue::new();
        // 2000 other tenants' tasks blocked on their own pipes, far deadlines.
        for i in 0..2000i64 {
            rq.block(
                (1000 + i, 1),
                &[WaitOn::PipeReadable(i as usize + 10)],
                Some(1_000_000 + i as u64),
            );
        }
        rq.block((1, 1), &[WaitOn::Futex(7, 8), WaitOn::Sleep], Some(50));
        rq.block((1, 2), &[WaitOn::Futex(7, 8)], None);
        rq.block((2, 1), &[WaitOn::PipeReadable(3)], Some(60));
        rq.examined = 0;
        assert_eq!(rq.wake_n(WaitOn::Futex(7, 8), 1), 1);
        assert!(!rq.is_blocked((1, 1)) && rq.is_blocked((1, 2)));
        assert_eq!(rq.next_deadline(), Some(60));
        assert_eq!(rq.expire(55), 0);
        assert_eq!(rq.expire(60), 1);
        assert!(!rq.is_blocked((2, 1)));
        assert_eq!(rq.wake(WaitOn::Futex(7, 8)), 1);
        assert_eq!(rq.wake(WaitOn::PipeReadable(3)), 0);
        assert!(rq.examined <= 3, "visited {} blocked entries", rq.examined);
        // Re-blocking replaces the old keys and deadline.
        rq.block((1, 1), &[WaitOn::ChildOf(1)], Some(70));
        rq.block((1, 1), &[WaitOn::Sleep], None);
        assert_eq!(rq.wake(WaitOn::ChildOf(1)), 0);
        assert_eq!(rq.next_deadline(), Some(1_000_000));
        rq.remove((1000, 1));
        assert_eq!(rq.next_deadline(), Some(1_000_001));
        assert_eq!(rq.wake(WaitOn::PipeReadable(10)), 0);
    }

    #[test]
    fn handback_invalidates_only_the_owners_pending_sleep() {
        let mut rq = RunQueue::new();
        let since = rq.ring.seq();
        rq.note_handback(7);
        let wait = [WaitOn::PipeReadable(8)];
        assert!(rq.retry_before_block(7, &wait, since));
        assert!(!rq.retry_before_block(8, &wait, since));
        assert!(!rq.retry_before_block(7, &wait, rq.ring.seq()));
        rq.wake(wait[0]);
        assert!(rq.retry_before_block(8, &wait, since));
    }

    #[test]
    fn blocked_task_is_not_charged_and_wakes_by_key() {
        let mut rq = RunQueue::new();
        rq.enqueue((1, 1));
        rq.enqueue((2, 2));
        assert_eq!(rq.pick_next(0), Some((1, 1)));
        rq.block((1, 1), &[WaitOn::PipeReadable(7)], None);
        assert_eq!(rq.pick_next(100), Some((2, 2)));
        assert_eq!(rq.pick_next(10_000), Some((2, 2))); // 1 still blocked
        assert_eq!(rq.wake(WaitOn::PipeReadable(8)), 0);
        assert_eq!(rq.wake(WaitOn::PipeReadable(7)), 1);
        assert_eq!(rq.pick_next(20_000), Some((1, 1)));
        assert_eq!(rq.cpu_ns((1, 1)), 100);
        assert_eq!(rq.cpu_ns((2, 2)), 19_900);
        assert_eq!(rq.pid_cpu_ns(2), 19_900);
    }

    #[test]
    fn futex_wake_n_and_multi_key_poll() {
        let mut rq = RunQueue::new();
        for t in 1..=3 {
            rq.block((1, t), &[WaitOn::Futex(9, 0x1000)], None);
        }
        rq.block(
            (2, 1),
            &[WaitOn::PipeReadable(1), WaitOn::PipeReadable(2)],
            Some(50),
        );
        assert_eq!(rq.wake_n(WaitOn::Futex(9, 0x1000), 2), 2);
        assert_eq!(rq.runnable(), 2);
        assert_eq!(rq.wake(WaitOn::PipeReadable(2)), 1);
        assert!(!rq.is_blocked((2, 1)));
        rq.block((2, 1), &[WaitOn::PipeReadable(1)], Some(50));
        assert_eq!(rq.next_deadline(), Some(50));
        assert_eq!(rq.expire(49), 0);
        assert_eq!(rq.expire(50), 1);
    }

    /// Satellite threads (`pin_ap`) run on APs only and stay charged.
    #[test]
    fn ap_only_tasks_never_run_on_bsp() {
        let mut rq = RunQueue::new();
        rq.pin_ap((5, 7));
        rq.enqueue((5, 7));
        assert!(!rq.has_work_for(0));
        assert_eq!(rq.pick_next_on(0, 10), None);
        rq.enqueue((6, 0));
        assert_eq!(rq.pick_next_on(0, 20), Some((6, 0)));
        assert!(rq.has_work_for(1));
        assert_eq!(rq.pick_next_on(1, 30), Some((5, 7)));
        rq.release_on(1, 50);
        rq.remove((5, 7));
        assert_eq!(rq.cpu_ns((5, 7)), 20);
        assert_eq!(rq.pid_cpu_ns(5), 20);
        assert_eq!(rq.pick_next_on(1, 60), None);
    }

    /// Regression: an exiting task still current on its CPU kept its last
    /// interval only if someone charged first; `retire` charges it.
    #[test]
    fn retire_charges_final_interval() {
        let mut rq = RunQueue::new();
        rq.enqueue((5, 7));
        rq.enqueue((6, 0));
        assert_eq!(rq.pick_next_on(1, 30), Some((5, 7)));
        assert_eq!(rq.pick_next_on(0, 40), Some((6, 0)));
        rq.retire((5, 7), 80);
        assert_eq!(rq.cpu_ns((5, 7)), 50);
        assert_eq!(rq.current_on(1), None);
        assert_eq!(rq.current_on(0), Some((6, 0)));
        rq.retire((5, 7), 500);
        assert_eq!(rq.cpu_ns((5, 7)), 50);
        assert_eq!(rq.cpu_ns((6, 0)), 0);
    }

    /// Conservation over SMP (cpu_acct proves the per-CPU step): the tasks'
    /// charges sum to the CPUs' busy time, idle CPUs and blocked tasks are
    /// never charged, an accounting read never double-charges, and a clock
    /// read behind a dispatch stamp charges nothing.
    #[test]
    fn smp_charges_conserve_busy_time_and_skip_idle() {
        let mut rq = RunQueue::new();
        for t in [(1, 0), (1, 1), (2, 0)] {
            rq.enqueue(t);
        }
        assert_eq!(rq.pick_next_on(0, 100), Some((1, 0)));
        assert_eq!(rq.pick_next_on(1, 150), Some((1, 1)));
        rq.charge(200); // read: charges up to 200 and restamps
        rq.charge(200); // a second read at the same instant adds nothing
        assert_eq!(rq.total_cpu_ns(), 100 + 50);
        rq.block((1, 1), &[WaitOn::Sleep], None);
        rq.release_on(1, 260); // CPU 1 idles from 260
        assert_eq!(rq.pick_next_on(0, 300), Some((2, 0)));
        rq.charge(250); // clock behind the stamp (skew): nothing charged
        rq.release_on(0, 400);
        // busy: cpu0 100..300 + 300..400, cpu1 150..260; idle cpu1 260..
        assert_eq!(rq.cpu_ns((1, 0)), 200);
        assert_eq!(rq.cpu_ns((1, 1)), 110);
        assert_eq!(rq.cpu_ns((2, 0)), 100);
        assert_eq!(rq.pid_cpu_ns(1), 310);
        assert_eq!(rq.total_cpu_ns(), 300 + 110);
        rq.charge(10_000); // both CPUs idle: nothing accrues
        assert_eq!(rq.total_cpu_ns(), 410);
    }

    #[test]
    fn idle_when_nothing_runnable() {
        let mut rq = RunQueue::new();
        rq.enqueue((1, 1));
        assert_eq!(rq.pick_next(0), Some((1, 1)));
        rq.block((1, 1), &[WaitOn::ChildOf(1)], None);
        assert_eq!(rq.pick_next(5), None);
        assert_eq!(rq.current(), None);
        rq.remove((1, 1));
        assert_eq!(rq.pick_next(6), None);
        assert_eq!(rq.cpu_ns((1, 1)), 5);
    }

    #[test]
    fn per_cpu_current_runs_distinct_tasks_concurrently() {
        let mut rq = RunQueue::new();
        rq.enqueue((1, 0));
        rq.enqueue((2, 0));
        rq.enqueue((3, 0));
        assert_eq!(rq.pick_next_on(0, 0), Some((1, 0)));
        assert_eq!(rq.pick_next_on(1, 0), Some((2, 0)));
        // A running task is never queued twice (no double dispatch).
        rq.enqueue((1, 0));
        rq.enqueue((2, 0));
        assert_eq!(rq.runnable(), 1);
        assert_eq!(rq.idle_cpus(4).collect::<Vec<_>>(), [2, 3]);
        assert!(!rq.should_preempt_on(1, SLICE_NS - 1));
        assert!(rq.should_preempt_on(1, SLICE_NS));
        assert_eq!(rq.pick_next_on(1, SLICE_NS), Some((3, 0)));
        assert_eq!(rq.current_on(0), Some((1, 0)));
        rq.block((1, 0), &[WaitOn::Sleep], None);
        rq.release_on(0, 2 * SLICE_NS);
        assert_eq!(rq.current_on(0), None);
        assert_eq!(rq.pick_next_on(0, 2 * SLICE_NS), Some((2, 0)));
        assert_eq!(rq.cpu_ns((1, 0)), 2 * SLICE_NS);
        assert_eq!(rq.cpu_ns((2, 0)), SLICE_NS);
    }

    #[test]
    fn bsp_pinned_root_and_direct_handoff() {
        let mut rq = RunQueue::new();
        rq.enqueue((1, 0));
        rq.pin_bsp((1, 0));
        rq.enqueue((2, 0));
        assert!(rq.has_work_for(1));
        assert_eq!(rq.pick_next_on(1, 0), Some((2, 0)));
        assert!(!rq.has_work_for(1));
        assert_eq!(rq.pick_next_on(2, 0), None);
        assert!(rq.running_elsewhere(0));
        assert_eq!(rq.pick_next_on(0, 0), Some((1, 0)));
        rq.block((3, 0), &[WaitOn::Sleep], None);
        rq.run_on(1, (3, 0), 5);
        assert_eq!(rq.current_on(1), Some((3, 0)));
        assert_eq!(rq.runnable(), 1); // (2, 0) went back to the queue
        rq.remove((1, 0));
        rq.enqueue((1, 0));
        assert_eq!(rq.pick_next_on(2, 6), Some((2, 0)));
        assert_eq!(rq.pick_next_on(3, 6), Some((1, 0))); // unpinned on exit
    }

    /// No starvation (bounded-exhaustive): over every sequence of up to
    /// `DEPTH` scheduler operations on two CPUs (picks, preemption via
    /// re-pick, release, block/wake/enqueue of competing tasks, BSP pinning),
    /// a runnable task's position in the ready queue never increases, so it
    /// is dispatched within (position + 1) picks on CPU 0. Competing tasks
    /// can only be appended behind it.
    #[test]
    fn runnable_task_is_never_overtaken() {
        const A: TaskKey = (1, 0);
        const B: TaskKey = (2, 0);
        const C: TaskKey = (3, 0);
        const DEPTH: usize = 6;
        const OPS: usize = 9;
        fn pos(rq: &RunQueue) -> Option<usize> {
            rq.ready.iter().position(|t| *t == A)
        }
        fn step(rq: &mut RunQueue, op: usize, now: u64) -> Option<TaskKey> {
            match op {
                0 => return rq.pick_next_on(0, now),
                1 => return rq.pick_next_on(1, now),
                2 => rq.release_on(1, now),
                3 => rq.block(B, &[WaitOn::Sleep], None),
                4 => rq.block(C, &[WaitOn::PipeReadable(1)], None),
                5 => {
                    rq.wake(WaitOn::Sleep);
                }
                6 => rq.enqueue(B),
                7 => rq.enqueue(C),
                _ => rq.pin_bsp(B),
            }
            None
        }
        fn dfs(rq: &RunQueue, depth: usize, now: u64, seen: &mut u64) {
            *seen += 1;
            if depth == 0 {
                return;
            }
            for op in 0..OPS {
                let mut next = RunQueue::new();
                next.ready = rq.ready.clone();
                next.blocked = rq.blocked.clone();
                next.by_key = rq.by_key.clone();
                next.by_deadline = rq.by_deadline.clone();
                next.current = rq.current;
                next.bsp_only = rq.bsp_only.clone();
                next.ap_only = rq.ap_only.clone();
                let before = pos(rq);
                let picked = step(&mut next, op, now);
                if let Some(p) = before {
                    if op == 0 && p == 0 {
                        assert_eq!(picked, Some(A), "CPU 0 skipped the head of the queue");
                    }
                    if let Some(q) = pos(&next) {
                        assert!(
                            q <= p,
                            "runnable task overtaken: op {op} moved it {p} -> {q}"
                        );
                    } else {
                        assert!(next.is_running(A), "runnable task lost by op {op}");
                    }
                }
                dfs(&next, depth - 1, now + 1, seen);
            }
        }
        let mut rq = RunQueue::new();
        for t in [A, B, C] {
            rq.enqueue(t);
        }
        // Start with A behind both competitors.
        rq.ready = [B, C, A].into_iter().collect();
        let mut seen = 0;
        dfs(&rq, DEPTH, 1, &mut seen);
        assert!(seen > 500_000);
    }

    static KICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    fn rec(cpu: usize) {
        KICKS.fetch_or(1 << cpu, core::sync::atomic::Ordering::SeqCst);
    }
    fn on_cpu2() -> usize {
        2
    }

    /// Every wake path goes through `enqueue`, which IPIs an idle CPU that
    /// can run the task: the BSP for a BSP-pinned task, once per idle period.
    #[test]
    fn enqueue_kicks_an_idle_cpu_once() {
        use core::sync::atomic::Ordering::SeqCst;
        let mut rq = RunQueue::new();
        rq.set_kicker(Some(Kicker {
            ipi: rec,
            me: on_cpu2,
            online: 3,
        }));
        let root = (1, 0);
        rq.pin_bsp(root);
        rq.block(root, &[WaitOn::Futex(1, 8)], None);
        KICKS.store(0, SeqCst);
        rq.wake(WaitOn::Futex(1, 8));
        assert_eq!(
            KICKS.swap(0, SeqCst),
            0b001,
            "BSP-pinned task kicks the BSP only"
        );
        rq.enqueue((2, 0));
        assert_eq!(
            KICKS.swap(0, SeqCst),
            0b010,
            "BSP already kicked: next idle AP"
        );
        rq.enqueue((3, 0));
        assert_eq!(
            KICKS.swap(0, SeqCst),
            0,
            "never the caller, never a kicked CPU twice"
        );
        rq.pick_next_on(1, 0);
        rq.block((4, 0), &[WaitOn::Sleep], Some(5));
        rq.expire(10);
        assert_eq!(KICKS.swap(0, SeqCst), 0, "cpu1 busy, cpu0 still kicked");
        rq.pick_next_on(0, 0);
        rq.release_on(0, 0);
        rq.pick_next_on(0, 0);
        assert!(rq.current_on(0).is_some());
    }
}
