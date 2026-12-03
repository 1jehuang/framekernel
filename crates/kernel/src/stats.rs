//! In-kernel workload accounting (safe, lock-free, Relaxed atomics).
//!
//! Counts per-syscall invocations and TSC cycles, page faults by kind,
//! zero-fill / copy bytes, VFS lookups, eager ELF pages and TLB activity so
//! each acceptance workload can print where its wall time went. `reset()` at
//! workload start, `report()` at the end. User time is derived as total
//! minus kernel (syscall + fault) time; the kernel has no idle loop during a
//! serialized workload, so idle is reported as the time spent blocked in
//! `sched_yield`/futex-wait syscalls.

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
    VfsReadFile,
    ElfEagerPages,
    FaultAroundPages,
    ReadBytes,
    WriteBytes,
    MmapCalls,
    VmaScan,
}
const NCTR: usize = 10;
const CTR_NAMES: [&str; NCTR] = [
    "zero_bytes",
    "copy_bytes",
    "vfs_lookups",
    "vfs_read_file",
    "elf_eager_pages",
    "fault_around_pages",
    "read_bytes",
    "write_bytes",
    "mmap_calls",
    "vma_scan_steps",
];
static CTR: [AtomicU64; NCTR] = [const { AtomicU64::new(0) }; NCTR];

#[inline]
pub fn now() -> u64 {
    hal::rng::rdtsc()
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
    let idle = SYS_CYC[24].load(Relaxed) + SYS_CYC[202].load(Relaxed) / 2;
    let kernel = sys_total + fault_total;
    let pct = |x: u64| if total == 0 { 0 } else { x * 100 / total };
    hal::kprintln!(
        "[acct] {} total={} user~={} ({}%) syscalls={} n={} ({}%) faults={} n={} ({}%) idle~={}",
        tag,
        total,
        total.saturating_sub(kernel),
        pct(total.saturating_sub(kernel)),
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
