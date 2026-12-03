//! In-kernel workload accounting (safe, lock-free, Relaxed atomics).
//!
//! Counts per-syscall invocations and TSC cycles, page faults by kind,
//! zero-fill / copy bytes, VFS lookups, eager ELF pages and TLB activity so
//! each acceptance workload can print where its wall time went. `reset()` at
//! workload start, `report()` at the end. User time is derived as total
//! minus kernel (syscall + fault) time; the kernel has no idle loop during a
//! serialized workload, so idle is reported as the exclusive time spent in
//! `sched_yield`/futex syscalls. All cycles are exclusive of nested frames
//! (a child run inside the parent's execve is not charged to execve).

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const NSYS: usize = 512;

static SYS_COUNT: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];
static SYS_CYC: [AtomicU64; NSYS] = [const { AtomicU64::new(0) }; NSYS];

/// Page-fault kinds.
#[derive(Clone, Copy)]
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
}
const NFAULT: usize = 6;
const FAULT_NAMES: [&str; NFAULT] = [
    "anon",
    "file_priv",
    "shared_hit",
    "shared_miss",
    "fork_cow",
    "failed",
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
    TFaultIn,
    TCopyIn,
    TBufWrite,
}
const NCTR: usize = 14;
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
    "t_faultin",
    "t_copyin",
    "t_bwrite",
];
static CTR: [AtomicU64; NCTR] = [const { AtomicU64::new(0) }; NCTR];

#[inline]
pub fn now() -> u64 {
    hal::rng::rdtsc()
}

// Nesting stack: execve/vfork run the child to completion inside the parent's
// syscall, and usercopy can fault inside a syscall. Each frame records the
// time spent in nested frames so every counter reports *exclusive* cycles.
const MAXD: usize = 16;
static DEPTH: AtomicU64 = AtomicU64::new(0);
static INNER: [AtomicU64; MAXD + 1] = [const { AtomicU64::new(0) }; MAXD + 1];

/// Enter a kernel frame; returns `(depth, t0)` for `exit`.
#[inline]
pub fn enter() -> (usize, u64) {
    let d = DEPTH.fetch_add(1, Relaxed) as usize;
    if d < MAXD {
        INNER[d + 1].store(0, Relaxed);
    }
    (d, now())
}

/// Leave a kernel frame; returns exclusive cycles.
#[inline]
pub fn exit((d, t0): (usize, u64)) -> u64 {
    let elapsed = now().wrapping_sub(t0);
    DEPTH.fetch_sub(1, Relaxed);
    let inner = if d < MAXD {
        INNER[d + 1].load(Relaxed)
    } else {
        0
    };
    if d <= MAXD {
        INNER[d].fetch_add(elapsed, Relaxed);
    }
    elapsed.saturating_sub(inner)
}

static USER_CYC: AtomicU64 = AtomicU64::new(0);

/// Run Ring 3 (`enter_user_mode`) and charge its exclusive time as user time.
#[inline]
pub fn user<R>(f: impl FnOnce() -> R) -> R {
    let frame = enter();
    let r = f();
    USER_CYC.fetch_add(exit(frame), Relaxed);
    r
}

#[inline]
pub fn syscall(nr: u64, cycles: u64) {
    let i = (nr as usize).min(NSYS - 1);
    SYS_COUNT[i].fetch_add(1, Relaxed);
    SYS_CYC[i].fetch_add(cycles, Relaxed);
}

#[inline]
pub fn fault(kind: Fault, cycles: u64) {
    FAULT_COUNT[kind as usize].fetch_add(1, Relaxed);
    FAULT_CYC[kind as usize].fetch_add(cycles, Relaxed);
}

#[inline]
pub fn add(c: Ctr, n: u64) {
    CTR[c as usize].fetch_add(n, Relaxed);
}

static TLB_BASE: AtomicU64 = AtomicU64::new(0);

/// Clear all counters at the start of a workload.
pub fn reset() {
    for a in SYS_COUNT.iter().chain(SYS_CYC.iter()) {
        a.store(0, Relaxed);
    }
    USER_CYC.store(0, Relaxed);
    DEPTH.store(0, Relaxed);
    for a in FAULT_COUNT.iter().chain(FAULT_CYC.iter()).chain(CTR.iter()) {
        a.store(0, Relaxed);
    }
    #[cfg(any(target_os = "uefi", target_os = "none"))]
    TLB_BASE.store(hal::tlb::stats().0, Relaxed);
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
    let idle = SYS_CYC[24].load(Relaxed) + SYS_CYC[202].load(Relaxed);
    let user = USER_CYC.load(Relaxed);
    let other = total.saturating_sub(sys_total + fault_total + user);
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
            "[acct]   sys {:>3} n={} cyc={} ({}%) avg={}",
            i,
            SYS_COUNT[*i].load(Relaxed),
            c,
            pct(*c),
            c / SYS_COUNT[*i].load(Relaxed).max(1)
        );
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
}
