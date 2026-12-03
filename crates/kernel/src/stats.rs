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
/// `linux_abi::sched_counters()` (preempts, switches) at `reset()`, so each
/// workload record carries its own scheduler deltas.
static SCHED_BASE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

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
    let idle = SYS_CYC[24].load(Relaxed) + SYS_CYC[202].load(Relaxed);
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
    hal::kprintln!(
        "[bench-sample] {} i={} cyc={}",
        unpack_tag(t),
        i,
        f[0]
    );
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
