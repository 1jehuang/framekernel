//! In-kernel workload accounting (safe, lock-free, Relaxed atomics).
//!
//! Counts per-syscall invocations and TSC cycles, page faults by kind,
//! zero-fill / copy bytes, VFS lookups, eager ELF pages and TLB activity so
//! each acceptance workload can print where its wall time went. `reset()` at
//! workload start, `report()` at the end. User time is derived as total
//! minus kernel (syscall + fault) time; the kernel has no idle loop during a
//! serialized workload, so idle is reported as the exclusive time spent in
//! `sched_yield` and in futex calls that blocked (see [`guard_wait_cycles`]). All cycles are exclusive of nested frames
//! (a child run inside the parent's execve is not charged to execve).

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const NSYS: usize = 512;

static SYS_COUNT: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
static SYS_CYC: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
/// Part of `SYS_CYC` the CPU sat idle (`pick` halt/spin) inside the call.
static SYS_IDLE: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
/// Idle cycles accrued on each CPU since its current syscall began.
static CUR_IDLE: [AtomicU64; hal::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; hal::percpu::MAX_CPUS];

/// Each CPU's current syscall blocked (parked / switched out / halted).
static CUR_BLOCKED: [core::sync::atomic::AtomicBool; hal::percpu::MAX_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; hal::percpu::MAX_CPUS];
/// Scheduler-guard wait cycles (`idle~`): see [`guard_wait_cycles`].
static WAIT_CYC: AtomicU64 = AtomicU64::new(0);

/// Part of a syscall the scheduler guard counts as waiting (`idle~`), from
/// its exclusive CPU cycles (halt excluded). `sched_yield` always counts: a
/// yield loop is the spin the guard exists to catch. A futex call counts
/// only if it blocked: short EAGAIN / wake calls between threads that really
/// run in parallel (THREAD-SMP leases) are active work, not a spinning
/// waiter. Billing (`cpu.stat`) does not use this.
pub fn guard_wait_cycles(nr: u64, exclusive: u64, blocked: bool) -> u64 {
    match nr {
        24 => exclusive,
        202 if blocked => exclusive,
        _ => 0,
    }
}

/// Blocking-path phases (inclusive cycles), for the poll breakdown.
#[derive(Clone, Copy)]
pub enum Phase {
    /// `block_and_retry` from entry to its returned action.
    Block = 0,
    /// `switch_out` (park, pick, resume selection), idle included.
    SwitchOut,
    /// Sibling-thread rotation.
    Rotate,
}
const NPHASE: usize = 3;
const PHASE_NAMES: [&str; NPHASE] = ["block_and_retry", "switch_out", "rotate"];
static PHASE_N: [AtomicU64; NPHASE] = [const { AtomicU64::new(0) }; NPHASE];
static PHASE_CYC: [AtomicU64; NPHASE] = [const { AtomicU64::new(0) }; NPHASE];

/// Time `f` as `phase` (inclusive).
#[inline]
pub fn phase<R>(phase: Phase, f: impl FnOnce() -> R) -> R {
    if !matches!(phase, Phase::Rotate) {
        CUR_BLOCKED[hal::percpu::cpu_id()].store(true, Relaxed);
    }
    let t0 = now();
    let r = f();
    PHASE_N[phase as usize].fetch_add(1, Relaxed);
    PHASE_CYC[phase as usize].fetch_add(now().wrapping_sub(t0), Relaxed);
    r
}

/// A syscall starts on this CPU: idle before it is not its own.
#[inline]
pub fn syscall_begin() {
    CUR_IDLE[hal::percpu::cpu_id()].store(0, Relaxed);
    CUR_BLOCKED[hal::percpu::cpu_id()].store(false, Relaxed);
}

/// Page-fault kinds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Anonymous zero-fill fault.
    Anon = 0,
    /// Private file-backed fault (copied into a fresh frame).
    FilePrivate,
    /// Shared read-only CAS page cache hit (no copy).
    SharedHit,
    /// Shared read-only CAS page cache miss (fill + insert).
    SharedMiss,
    /// Fork-child private CoW fault.
    ForkCow,
    /// Unresolved (SIGSEGV / kernel fixup).
    Failed,
    /// cgroup `memory.max` reached: OOM kill (or `ENOMEM` in a syscall).
    MemcgOom,
}
const NFAULT: usize = 7;
const FAULT_NAMES: [&str; NFAULT] = [
    "anon",
    "file_priv",
    "shared_hit",
    "shared_miss",
    "fork_cow",
    "failed",
    "memcg_oom",
];
static FAULT_COUNT: [AtomicU64; NFAULT] = [const { AtomicU64::new(0) }; NFAULT];
static FAULT_CYC: [AtomicU64; NFAULT] = [const { AtomicU64::new(0) }; NFAULT];

/// Scalar counters.
#[derive(Clone, Copy)]
pub enum Ctr {
    ZeroBytes = 0,
    CopyBytes,
    VfsLookups,
    WbufReload,
    ElfEagerPages,
    ElfSharedPages,
    FaultAroundPages,
    ReadBytes,
    WriteBytes,
    ConsoleBytes,
    PipeBytes,
}
const NCTR: usize = 11;
const CTR_NAMES: [&str; NCTR] = [
    "zero_bytes",
    "copy_bytes",
    "vfs_lookups",
    "wbuf_reload_bytes",
    "elf_eager_pages",
    "elf_shared_pages",
    "fault_around_pages",
    "read_bytes",
    "write_bytes",
    "console_bytes",
    "pipe_bytes",
];
static CTR: [AtomicU64; NCTR] = [const { AtomicU64::new(0) }; NCTR];

#[inline]
pub fn now() -> u64 {
    hal::rng::rdtsc()
}

// Completed exclusive intervals telescope to the inclusive time of a
// nested call. Never reset this clock: differences cancel earlier workloads,
// including across u64 wrap. Concurrent CPUs are not nested calls.
static COMPLETED: [AtomicU64; hal::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; hal::percpu::MAX_CPUS];

#[must_use]
pub(crate) struct TimingFrame<'a> {
    clock: &'a AtomicU64,
    prior: u64,
    start: u64,
}

impl<'a> TimingFrame<'a> {
    #[inline]
    fn begin(clock: &'a AtomicU64, start: u64) -> Self {
        Self {
            clock,
            prior: clock.load(Relaxed),
            start,
        }
    }

    // Requires same-CPU well-nested calls and an interval shorter than
    // one TSC period. A consumed token cannot be charged twice.
    #[inline]
    fn finish(self, end: u64) -> u64 {
        let nested = self.clock.load(Relaxed).wrapping_sub(self.prior);
        let elapsed = end.wrapping_sub(self.start);
        let exclusive = crate::cpu_acct::charge_step(0, nested, elapsed);
        self.clock.fetch_add(exclusive, Relaxed);
        exclusive
    }
}

#[inline]
pub(crate) fn enter() -> TimingFrame<'static> {
    TimingFrame::begin(&COMPLETED[hal::percpu::cpu_id()], now())
}

#[inline]
pub(crate) fn exit(frame: TimingFrame<'_>) -> u64 {
    frame.finish(now())
}

#[test]
fn interleaved_cpu_frames_are_not_children() {
    let a = AtomicU64::new(u64::MAX - 2);
    let b = AtomicU64::new(0);
    let outer = TimingFrame::begin(&a, 10);
    let peer = TimingFrame::begin(&b, 11);
    let child = TimingFrame::begin(&a, 12);
    assert_eq!(TimingFrame::begin(&a, 13).finish(17), 4);
    assert_eq!(peer.finish(18), 7);
    assert_eq!(child.finish(20), 4);
    assert_eq!(TimingFrame::begin(&a, 21).finish(23), 2);
    assert_eq!(outer.finish(30), 10);
    assert_eq!(a.load(Relaxed), 17);
    assert_eq!(b.load(Relaxed), 7);
    assert_eq!(TimingFrame::begin(&b, u64::MAX - 1).finish(2), 4);
}

static USER_CYC: AtomicU64 = AtomicU64::new(0);

/// cgroup v2 `cpu.stat` accounting of the running tenant, in TSC cycles:
/// Ring 3 time, kernel time (syscalls + faults, exclusive), and the part of
/// that kernel time the CPU sat idle waiting (scheduler halt/spin with
/// nothing runnable). Unlike the workload profile these are only cleared at
/// tenant launch ([`cpu_reset`]), so they are monotonic for billing.
/// Ring 3 time is live: tenant wall time since launch minus kernel time,
/// so a reader mid-run (a billing poll) sees user time still accruing.
/// Interrupt handling between syscalls lands in user time, as tick-based
/// Linux accounting charges it to the interrupted context.
pub(crate) struct BillingSlot {
    start: AtomicU64,
    kernel: AtomicU64,
    idle: AtomicU64,
}

impl BillingSlot {
    const fn new() -> Self {
        Self {
            start: AtomicU64::new(0),
            kernel: AtomicU64::new(0),
            idle: AtomicU64::new(0),
        }
    }

    // Launcher must quiesce the previous owner before reusing a domain.
    fn reset(&self, now: u64) {
        self.kernel.store(0, Relaxed);
        self.idle.store(0, Relaxed);
        self.start.store(now, Relaxed);
    }

    fn usage(&self, now: u64) -> (u64, u64) {
        crate::cpu_acct::raw_cycles(
            self.start.load(Relaxed),
            now,
            self.kernel.load(Relaxed),
            self.idle.load(Relaxed),
        )
    }
}

static BILLING: [BillingSlot; hal::mm::CHARGE_DOMAINS] =
    [const { BillingSlot::new() }; hal::mm::CHARGE_DOMAINS];

/// Resolve once at syscall/fault entry, not after a potential dispatch.
#[inline]
pub(crate) fn billing_slot() -> &'static BillingSlot {
    &BILLING[hal::mm::current_domain() as usize]
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
pub(crate) fn domain_cycles(domain: u8) -> (u64, u64, u64) {
    let s = &BILLING[domain as usize];
    (
        s.start.load(Relaxed),
        s.kernel.load(Relaxed),
        s.idle.load(Relaxed),
    )
}

#[test]
fn billing_reset_preserves_peer() {
    let [a, b] = [BillingSlot::new(), BillingSlot::new()];
    a.reset(10);
    b.reset(50);
    a.kernel.fetch_add(30, Relaxed);
    a.idle.fetch_add(7, Relaxed);
    b.kernel.fetch_add(4, Relaxed);
    assert_eq!(a.usage(100), (60, 23));
    assert_eq!(b.usage(100), (46, 4));
    b.reset(100);
    assert_eq!(b.usage(99), (0, 0));
    assert_eq!(b.usage(100), (0, 0));
    assert_eq!(a.usage(100), (60, 23));
}

/// Run Ring 3 (`enter_user_mode`) and charge its exclusive time as user time.
#[inline]
pub fn user<R>(f: impl FnOnce() -> R) -> R {
    let frame = enter();
    let r = f();
    let cyc = exit(frame);
    USER_CYC.fetch_add(cyc, Relaxed);
    r
}

#[inline]
pub(crate) fn syscall(billing: &BillingSlot, nr: u64, cycles: u64) {
    let i = (nr as usize).min(NSYS - 1);
    // The profile charges a syscall only its CPU work: a blocked poll that
    // halted in `pick` waited, it did not compute. Billing is unchanged
    // (domain kernel cycles minus domain idle cycles).
    let cpu = hal::percpu::cpu_id();
    let idle = CUR_IDLE[cpu].swap(0, Relaxed);
    let blocked = CUR_BLOCKED[cpu].swap(false, Relaxed) || idle != 0;
    WAIT_CYC.fetch_add(
        guard_wait_cycles(nr, cycles.saturating_sub(idle), blocked),
        Relaxed,
    );
    SYS_COUNT[i].fetch_add(1, Relaxed);
    SYS_CYC[i].fetch_add(cycles.saturating_sub(idle), Relaxed);
    SYS_IDLE[i].fetch_add(idle, Relaxed);
    billing.kernel.fetch_add(cycles, Relaxed);
}

#[inline]
pub(crate) fn fault(billing: &BillingSlot, kind: Fault, cycles: u64) {
    FAULT_COUNT[kind as usize].fetch_add(1, Relaxed);
    FAULT_CYC[kind as usize].fetch_add(cycles, Relaxed);
    billing.kernel.fetch_add(cycles, Relaxed);
}

/// Idle-wait cycles inside a syscall (nothing runnable): not CPU usage.
#[inline]
pub(crate) fn idle(billing: &BillingSlot, cycles: u64) {
    billing.idle.fetch_add(cycles, Relaxed);
    CUR_IDLE[hal::percpu::cpu_id()].fetch_add(cycles, Relaxed);
}

/// A new tenant cgroup starts at zero usage and the default weight.
pub fn cpu_reset() {
    billing_slot().reset(hal::rng::rdtsc());
    set_cpu_weight(CPU_WEIGHT_DFL);
    if let Some(slot) = CPU_STAT_LAST
        .lock()
        .get_mut(hal::mm::current_domain() as usize)
    {
        *slot = (0, 0);
    }
}

/// Last reported `cpu.stat` `(user_usec, system_usec)` per tenant charge
/// domain: one tenant's reads never clamp or reveal another's (Verus
/// `cpu_acct::stat_step_at` touches only the reader's slot).
static CPU_STAT_LAST: hal::mm::SpinLock<[(u64, u64); hal::mm::CHARGE_DOMAINS]> =
    hal::mm::SpinLock::new([(0, 0); hal::mm::CHARGE_DOMAINS]);

/// Report a raw `(usage_usec, system_usec)` sample as `(user, system)`
/// through the Verus-proved [`crate::cpu_acct::stat_step`]: neither counter
/// (nor their sum) ever goes backward across reads, for billing.
pub fn cpu_stat_monotone(usage_usec: u64, system_usec: u64) -> (u64, u64) {
    let d = hal::mm::current_domain() as usize;
    crate::cpu_acct::stat_step_at(&mut *CPU_STAT_LAST.lock(), d, usage_usec, system_usec)
}

/// cgroup v2 `cpu.weight` (Linux `CGROUP_WEIGHT_{MIN,DFL,MAX}`). Recorded
/// for the control plane; one tenant runs per host session, so it has no
/// sibling to be weighted against yet.
const CPU_WEIGHT_DFL: u64 = 100;
struct CpuWeights([AtomicU64; hal::mm::CHARGE_DOMAINS]);

impl CpuWeights {
    const fn new() -> Self {
        Self([const { AtomicU64::new(CPU_WEIGHT_DFL) }; hal::mm::CHARGE_DOMAINS])
    }

    fn get(&self, domain: usize) -> u64 {
        self.0
            .get(domain)
            .map_or(CPU_WEIGHT_DFL, |w| w.load(Relaxed))
    }

    fn set(&self, domain: usize, weight: u64) {
        if let Some(w) = self.0.get(domain) {
            w.store(weight, Relaxed);
        }
    }
}

static CPU_WEIGHTS: CpuWeights = CpuWeights::new();

pub fn cpu_weight() -> u64 {
    CPU_WEIGHTS.get(hal::mm::current_domain() as usize)
}

/// Linux `cpu_weight_write_u64` + kernfs parsing: a decimal in 1..=10000
/// (surrounding whitespace allowed), else `ERANGE`; non-numbers `EINVAL`.
pub fn parse_cpu_weight(src: &[u8]) -> Result<u64, i64> {
    let s = core::str::from_utf8(src).map_err(|_| -22)?.trim();
    let w: u64 = s.parse().map_err(|_| -22)?;
    crate::linux_abi::argcheck::cpu_weight(w)
}

pub fn set_cpu_weight(w: u64) {
    CPU_WEIGHTS.set(hal::mm::current_domain() as usize, w);
}

#[cfg(test)]
mod cpu_tests {
    use super::*;

    /// Scheduler guard `idle~`: parallel futex traffic is active work, a
    /// blocked futex waiter and any yield are waiting, other calls never.
    #[test]
    fn guard_counts_only_blocked_futex_and_yield() {
        assert_eq!(guard_wait_cycles(202, 2500, false), 0);
        assert_eq!(guard_wait_cycles(202, 2500, true), 2500);
        assert_eq!(guard_wait_cycles(24, 700, false), 700);
        assert_eq!(guard_wait_cycles(0, 900, true), 0);
        // 21065 short futex calls between leased threads add nothing.
        let parallel: u64 = (0..21065)
            .map(|_| guard_wait_cycles(202, 2506, false))
            .sum();
        assert_eq!(parallel, 0);
    }

    #[test]
    fn cpu_weight_reset_leaves_peer_unchanged() {
        let weights = CpuWeights::new();
        weights.set(1, 40);
        weights.set(2, 800);
        assert_eq!(weights.get(1), 40);
        weights.set(1, CPU_WEIGHT_DFL);
        weights.set(hal::mm::CHARGE_DOMAINS, 900);
        assert_eq!(weights.get(1), CPU_WEIGHT_DFL);
        assert_eq!(weights.get(2), 800);
        assert_eq!(weights.get(hal::mm::CHARGE_DOMAINS), CPU_WEIGHT_DFL);
    }

    #[test]
    fn cpu_weight_parses_like_linux() {
        assert_eq!(parse_cpu_weight(b"100\n"), Ok(100));
        assert_eq!(parse_cpu_weight(b"1"), Ok(1));
        assert_eq!(parse_cpu_weight(b"10000\n"), Ok(10_000));
        assert_eq!(parse_cpu_weight(b"0\n"), Err(-34));
        assert_eq!(parse_cpu_weight(b"10001"), Err(-34));
        assert_eq!(parse_cpu_weight(b"18446744073709551615"), Err(-34));
        assert_eq!(parse_cpu_weight(b"18446744073709551616"), Err(-22));
        assert_eq!(parse_cpu_weight(b"max"), Err(-22));
        assert_eq!(parse_cpu_weight(b"-5"), Err(-22));
    }

    /// Golden: the key sequence of Linux 7.2 `cpu.stat` in a cgroup with the
    /// cpu controller (captured from the host), and usage = user + system.
    #[test]
    fn cpu_stat_matches_linux_layout() {
        let t = render_cpu_stat(7, 5);
        let keys: alloc::vec::Vec<&str> = t.lines().map(|l| l.split(' ').next().unwrap()).collect();
        assert_eq!(
            keys,
            [
                "usage_usec",
                "user_usec",
                "system_usec",
                "nice_usec",
                "core_sched.force_idle_usec",
                "nr_periods",
                "nr_throttled",
                "throttled_usec",
                "nr_bursts",
                "burst_usec"
            ]
        );
        assert!(t.starts_with("usage_usec 12\nuser_usec 7\nsystem_usec 5\n"));
        assert!(t.ends_with("burst_usec 0\n") && t.lines().all(|l| l.split(' ').count() == 2));
    }
}

/// `(user, system)` cycles: system excludes idle waits.
pub fn cpu_usage_cycles() -> (u64, u64) {
    billing_slot().usage(hal::rng::rdtsc())
}

/// Linux `cpu.stat` text for `(user, system)` microseconds (cgroup with the
/// cpu controller enabled; key order as Linux 6.x/7.x prints it). No CFS
/// bandwidth limit or burst exists, so those counters are zero, as on Linux
/// without `cpu.max`.
pub fn render_cpu_stat(user_usec: u64, system_usec: u64) -> alloc::string::String {
    alloc::format!(
        "usage_usec {}\nuser_usec {user_usec}\nsystem_usec {system_usec}\nnice_usec 0\n\
         core_sched.force_idle_usec 0\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\n\
         nr_bursts 0\nburst_usec 0\n",
        user_usec + system_usec
    )
}

#[inline]
pub fn add(c: Ctr, n: u64) {
    CTR[c as usize].fetch_add(n, Relaxed);
}

static TLB_BASE: AtomicU64 = AtomicU64::new(0);
/// `hal::tlb::cycle_stats()` at `reset()`: per kind (rounds, cycles), then
/// responder (answers, cycles).
const TLB_CYC_N: usize = hal::tlb::KINDS * 2 + 2;
static TLB_CYC_BASE: [AtomicU64; TLB_CYC_N] = [const { AtomicU64::new(0) }; TLB_CYC_N];

fn tlb_cycle_snapshot() -> [u64; TLB_CYC_N] {
    let (k, r) = hal::tlb::cycle_stats();
    let mut s = [0; TLB_CYC_N];
    for (i, (n, c)) in k.iter().enumerate() {
        s[2 * i] = *n;
        s[2 * i + 1] = *c;
    }
    s[TLB_CYC_N - 2] = r.0;
    s[TLB_CYC_N - 1] = r.1;
    s
}
/// `linux_abi::sched_counters()` (preempts, switches) at `reset()`, so each
/// workload record carries its own scheduler deltas.
static SCHED_BASE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Clear all counters at the start of a workload.
pub fn reset() {
    // `cost` feature: count HAL work per op for every workload
    // (scripts/waste-report.sh, scripts/cost-budget.sh).
    #[cfg(feature = "cost")]
    hal::cost::set_enabled(true);
    hal::cost::reset();
    for a in SYS_COUNT
        .iter()
        .chain(SYS_CYC.iter())
        .chain(SYS_IDLE.iter())
        .chain(PHASE_N.iter())
        .chain(PHASE_CYC.iter())
    {
        a.store(0, Relaxed);
    }
    USER_CYC.store(0, Relaxed);
    WAIT_CYC.store(0, Relaxed);
    // Each workload launch is a fresh tenant cgroup.
    cpu_reset();
    for a in FAULT_COUNT.iter().chain(FAULT_CYC.iter()).chain(CTR.iter()) {
        a.store(0, Relaxed);
    }
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    TLB_BASE.store(hal::tlb::stats().0, Relaxed);
    for (b, v) in TLB_CYC_BASE.iter().zip(tlb_cycle_snapshot()) {
        b.store(v, Relaxed);
    }
    let (p, w) = crate::linux_abi::sched_counters();
    SCHED_BASE[0].store(p, Relaxed);
    SCHED_BASE[1].store(w, Relaxed);
}

/// Print a compact per-workload profile. `total` is the workload wall cycles.
#[cfg(any(target_os = "uefi", target_os = "none"))]
pub fn report(tag: &str, total: u64) {
    let mut sys_total = 0u64;
    let mut sys_n = 0u64;
    let mut top: [(u64, usize); 10] = [(0, 0); 10];
    for i in 0..NSYS {
        let c = SYS_CYC[i].load(Relaxed);
        sys_total += c;
        sys_n += SYS_COUNT[i].load(Relaxed);
        if c > top[9].0 {
            top[9] = (c, i);
            top.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        }
    }
    let mut fault_total = 0u64;
    let mut fault_n = 0u64;
    for i in 0..NFAULT {
        fault_total += FAULT_CYC[i].load(Relaxed);
        fault_n += FAULT_COUNT[i].load(Relaxed);
    }
    let idle = WAIT_CYC.load(Relaxed);
    let user = USER_CYC.load(Relaxed);
    let other = total.saturating_sub(sys_total + fault_total + user);
    let (p, w) = crate::linux_abi::sched_counters();
    let preempts = p.wrapping_sub(SCHED_BASE[0].load(Relaxed));
    let switches = w.wrapping_sub(SCHED_BASE[1].load(Relaxed));
    record(
        tag,
        [
            total,
            user,
            sys_total,
            fault_total,
            idle,
            switches,
            preempts,
        ],
    );
    let pct = |x: u64| if total == 0 { 0 } else { x * 100 / total };
    hal::kprintln!(
        "[acct] {} total={} user={} ({}%) exec_setup+teardown={} ({}%) syscalls={} n={} ({}%) faults={} n={} ({}%) idle~={}",
        tag,
        total,
        user,
        pct(user),
        other,
        pct(other),
        sys_total,
        sys_n,
        pct(sys_total),
        fault_total,
        fault_n,
        pct(fault_total),
        idle
    );
    for (c, i) in top.iter().filter(|t| t.0 > 0) {
        hal::kprintln!(
            "[acct]   sys {:>3} n={} cyc={} ({}%) avg={} idle={}",
            i,
            SYS_COUNT[*i].load(Relaxed),
            c,
            pct(*c),
            c / SYS_COUNT[*i].load(Relaxed).max(1),
            SYS_IDLE[*i].load(Relaxed)
        );
    }
    for k in 0..NPHASE {
        let n = PHASE_N[k].load(Relaxed);
        if n > 0 {
            let c = PHASE_CYC[k].load(Relaxed);
            hal::kprintln!(
                "[acct]   phase {} n={} cyc={} avg={}",
                PHASE_NAMES[k],
                n,
                c,
                c / n
            );
        }
    }
    for i in 0..NFAULT {
        let n = FAULT_COUNT[i].load(Relaxed);
        if n > 0 {
            let c = FAULT_CYC[i].load(Relaxed);
            hal::kprintln!(
                "[acct]   pf {} n={} cyc={} ({}%) avg={}",
                FAULT_NAMES[i],
                n,
                c,
                pct(c),
                c / n
            );
        }
    }
    let mut line = alloc::string::String::new();
    for i in 0..NCTR {
        line.push_str(&alloc::format!(
            " {}={}",
            CTR_NAMES[i],
            CTR[i].load(Relaxed)
        ));
    }
    let (shoot, _) = hal::tlb::stats();
    hal::kprintln!(
        "[acct]  {} tlb_shootdowns={}",
        line,
        shoot.wrapping_sub(TLB_BASE.load(Relaxed))
    );
    // Per-shootdown cost by kind: initiator cycles per remote round (lock
    // wait + local flush + IPI + ack spin) and responder cycles per answer.
    let now = tlb_cycle_snapshot();
    let d = |i: usize| now[i].wrapping_sub(TLB_CYC_BASE[i].load(Relaxed));
    let mut tl = alloc::string::String::new();
    for (k, name) in hal::tlb::KIND_NAMES.iter().enumerate() {
        let (n, c) = (d(2 * k), d(2 * k + 1));
        if n != 0 {
            tl.push_str(&alloc::format!(" {}=n{}/cyc{}/avg{}", name, n, c, c / n));
        }
    }
    report_cost(tag);
    let (rn, rc) = (d(TLB_CYC_N - 2), d(TLB_CYC_N - 1));
    hal::kprintln!(
        "[acct]   tlb_cycles{} resp=n{}/cyc{}/avg{}",
        tl,
        rn,
        rc,
        rc.checked_div(rn).unwrap_or(0)
    );
}

/// Per-sample records kept so a compact summary can be re-printed at the end
/// of the run. On AWS the serial console is only readable as a 64 KiB window,
/// so per-sample lines from a fast release kernel can scroll out before the
/// harness polls; the end-of-run summary always survives.
const NREC: usize = 256;
const REC_FIELDS: usize = 10; // tag[0..3], total, user, sys, fault, idle, switches, preempts
static REC: [AtomicU64; NREC * REC_FIELDS] = [const { AtomicU64::new(0) }; NREC * REC_FIELDS];
static NREC_USED: AtomicU64 = AtomicU64::new(0);

fn pack_tag(tag: &str) -> [u64; 3] {
    let mut b = [0u8; 24];
    let n = tag.len().min(24);
    b[..n].copy_from_slice(&tag.as_bytes()[tag.len() - n..]);
    let w = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
    [w(0), w(1), w(2)]
}

fn unpack_tag(t: [u64; 3]) -> alloc::string::String {
    let mut b = [0u8; 24];
    for (i, w) in t.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
    }
    let end = b.iter().position(|&c| c == 0).unwrap_or(24);
    alloc::string::String::from_utf8_lossy(&b[..end]).into_owned()
}

#[cfg_attr(not(any(target_os = "uefi", target_os = "none")), allow(dead_code))]
static LABEL: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Group the following workload samples under `label` in the end-of-run
/// summary (e.g. the acceptance.d stem), instead of their argv tag. `None`
/// restores argv tags.
pub fn set_summary_label(label: Option<&str>) {
    let t = label.map(pack_tag).unwrap_or([0; 3]);
    for (a, w) in LABEL.iter().zip(t) {
        a.store(w, Relaxed);
    }
}

/// The current summary label (empty if none).
pub fn summary_label() -> alloc::string::String {
    unpack_tag([
        LABEL[0].load(Relaxed),
        LABEL[1].load(Relaxed),
        LABEL[2].load(Relaxed),
    ])
}

fn record(tag: &str, f: [u64; REC_FIELDS - 3]) {
    let i = NREC_USED.load(Relaxed) as usize;
    if i >= NREC {
        return;
    }
    let l = [
        LABEL[0].load(Relaxed),
        LABEL[1].load(Relaxed),
        LABEL[2].load(Relaxed),
    ];
    let t = if l[0] != 0 { l } else { pack_tag(tag) };
    let mut v = [0u64; REC_FIELDS];
    v[..3].copy_from_slice(&t);
    v[3..].copy_from_slice(&f);
    for (k, x) in v.iter().enumerate() {
        REC[i * REC_FIELDS + k].store(*x, Relaxed);
    }
    NREC_USED.store(i as u64 + 1, Relaxed);
    // Stream each sample as it completes so a harness TTL kill keeps the
    // samples already done (the host appends every console snapshot).
    hal::kprintln!("[bench-sample] {} i={} cyc={}", unpack_tag(t), i, f[0]);
}

fn median(v: &mut [u64]) -> u64 {
    v.sort_unstable();
    if v.is_empty() { 0 } else { v[v.len() / 2] }
}

/// Re-print every run of consecutive same-tag workload samples as one line:
/// sample count, wall-cycle median/min/max, and the median user/syscall/fault/
/// exec-other/idle split. The first sample of a run is the acceptance run and
/// is reported separately as `first=`; the statistics cover the rest.
pub fn print_summary() {
    let n = (NREC_USED.load(Relaxed) as usize).min(NREC);
    let get = |i: usize, k: usize| REC[i * REC_FIELDS + k].load(Relaxed);
    let tag_of = |i: usize| [get(i, 0), get(i, 1), get(i, 2)];
    let mut i = 0;
    while i < n {
        let mut j = i + 1;
        while j < n && tag_of(j) == tag_of(i) {
            j += 1;
        }
        let s = if j - i > 1 { i + 1 } else { i };
        let col = |k: usize| (s..j).map(|r| get(r, k)).collect::<alloc::vec::Vec<u64>>();
        let mut tot = col(3);
        let (mn, mx) = (
            *tot.iter().min().unwrap_or(&0),
            *tot.iter().max().unwrap_or(&0),
        );
        let mt = median(&mut tot);
        let (mu, ms, mf, mi) = (
            median(&mut col(4)),
            median(&mut col(5)),
            median(&mut col(6)),
            median(&mut col(7)),
        );
        let (msw, mpr) = (median(&mut col(8)), median(&mut col(9)));
        hal::kprintln!(
            "[bench-summary] {} n={} first={} med={} min={} max={} user={} sys={} fault={} other={} idle~={} cyc switches={} preempts={} console=captured",
            unpack_tag(tag_of(i)),
            j - s,
            get(i, 3),
            mt,
            mn,
            mx,
            mu,
            ms,
            mf,
            mt.saturating_sub(mu + ms + mf),
            mi,
            msw,
            mpr
        );
        i = j;
    }
}

/// Hardware verdicts re-printed by [`print_verdicts`] at end of run, so the
/// AWS harness can require them even after early boot lines scroll out of
/// the serial console window.
#[derive(Clone, Copy)]
pub enum Verdict {
    NvmeOk,
    NvmeDisabled,
    EnaInitOk,
    EnaInitFailed,
    EnaImdsHttp,
    EnaInternetHttp,
}
const NVERDICT: usize = 6;
static VERDICT: [AtomicU64; NVERDICT] = [const { AtomicU64::new(0) }; NVERDICT];
static IMDS_ID: hal::mm::SpinLock<[u8; 32]> = hal::mm::SpinLock::new([0; 32]);

pub fn verdict(v: Verdict) {
    VERDICT[v as usize].fetch_add(1, Relaxed);
}

/// Remember the instance-id IMDS returned (truncated to 32 bytes).
pub fn set_imds_instance_id(id: &str) {
    let mut b = IMDS_ID.lock();
    *b = [0; 32];
    let n = id.len().min(32);
    b[..n].copy_from_slice(&id.as_bytes()[..n]);
}

pub fn print_verdicts() {
    let g = |v: Verdict| VERDICT[v as usize].load(Relaxed);
    let (attached, ledger) = hal::iommu::usage();
    let id = *IMDS_ID.lock();
    let n = id.iter().position(|&c| c == 0).unwrap_or(32);
    let id = core::str::from_utf8(&id[..n]).unwrap_or("?");
    let ena = if g(Verdict::EnaInitFailed) > 0 {
        "failed"
    } else if g(Verdict::EnaInitOk) > 0 {
        "ok"
    } else {
        "absent"
    };
    hal::kprintln!(
        "[verdict] iommu={} attached={} dma_ledger={}/{} nvme_ok={} nvme_disabled={} ena={} imds_http={} internet_http={} imds_instance_id=\"{}\"",
        hal::iommu::kind_name(),
        attached,
        ledger,
        hal::iommu::MAX_DMA_FRAMES,
        g(Verdict::NvmeOk),
        g(Verdict::NvmeDisabled),
        ena,
        g(Verdict::EnaImdsHttp) > 0,
        g(Verdict::EnaInternetHttp) > 0,
        id,
    );
}

/// One `[cost]` line per op that ran during the workload: invocations,
/// exclusive ticks (retired instructions under `-icount`), and every nonzero
/// HAL cost counter (`hal::cost::NAMES`). Parsed by `scripts/waste-report.py`.
#[cfg(any(target_os = "uefi", target_os = "none"))]
fn report_cost(tag: &str) {
    if !hal::cost::enabled() {
        return;
    }
    for op in 0..hal::cost::NOPS {
        let n = hal::cost::calls(op);
        let r = hal::cost::row(op);
        if n == 0 && r.iter().all(|&v| v == 0) {
            continue;
        }
        let mut line = alloc::string::String::new();
        for (i, v) in r.iter().enumerate() {
            if *v != 0 {
                line.push_str(&alloc::format!(" {}={}", hal::cost::NAMES[i], v));
            }
        }
        match hal::cost::op_name(op) {
            Some(name) => hal::kprintln!(
                "[cost] {} op={} n={} ticks={}{}",
                tag,
                name,
                n,
                hal::cost::ticks(op),
                line
            ),
            None => hal::kprintln!(
                "[cost] {} op=sys{} n={} ticks={}{}",
                tag,
                op,
                n,
                hal::cost::ticks(op),
                line
            ),
        }
    }
}
