//! HAL cost vocabulary: hardware-level work counters attributed per op.
//!
//! Every counter is one unit of work the HAL performs on the kernel's behalf
//! (a CR3 write, an IPI, a TLB invalidation, a zeroed page, a usercopy byte,
//! a page-table page, a lock acquisition, an allocation). Counts are charged
//! to the calling CPU's *current op*: a Linux syscall number (`0..NSYS`) or
//! one of the kernel ops below (fork, exec, page fault, freeze, thaw,
//! rollback, export). The kernel opens an op with [`scope`]; nested scopes
//! (fork inside clone, a fault inside a usercopy) charge the innermost op,
//! so each row is exclusive work.
//!
//! Off by default. When [`enabled`] is false every hook is one Relaxed load
//! and a predicted branch. `scripts/waste-report.sh` and
//! `scripts/cost-budget.sh` turn it on with the `rk.cost=1` workload knob
//! (see `kernel::stats`) and read the `[cost]` lines printed per workload.
//!
//! Deterministic by construction: counters count events, not time, so the
//! same workload on the same build yields the same counts (modulo timer
//! preemption and SMP races, which the budget gate runs on `-smp 1`).

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering::Relaxed};

use crate::percpu::MAX_CPUS;

/// Cost kinds. Keep [`NAMES`] in sync.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cost {
    /// Rust-side CR3 loads (address-space switches). KPTI entry/exit CR3
    /// writes in the asm stubs are a fixed 2 per syscall and not counted.
    Cr3Switch = 0,
    /// IPIs sent (TLB shootdown, reschedule, NMI).
    Ipi,
    /// Local single-address invalidations (`invlpg` / `invpcid` type 0).
    TlbLocalPage,
    /// Local whole-context or whole-TLB flushes.
    TlbLocalFull,
    /// Remote shootdown rounds for one VA or a VA range.
    TlbRemotePage,
    /// Remote shootdown rounds that flush whole TLBs.
    TlbRemoteFull,
    /// 4 KiB pages zeroed by the HAL (frames + page tables).
    PageZeroed,
    /// Bytes copied user -> kernel.
    CopyInBytes,
    /// Bytes copied kernel -> user.
    CopyOutBytes,
    /// Usercopy calls (both directions; per-call fixed cost: STAC/CLAC, fixup).
    CopyCalls,
    /// Page faults taken from user mode or a usercopy.
    PageFault,
    /// Page-table pages allocated.
    PtPageAlloc,
    /// Physical 4 KiB frames allocated.
    FrameAlloc,
    /// Spinlock acquisitions.
    LockAcquire,
    /// Spinlock spin iterations (contention).
    LockSpin,
    /// Kernel heap allocations.
    HeapAlloc,
}

/// Number of [`Cost`] kinds.
pub const NCOST: usize = 16;
/// Short names, indexed by `Cost as usize`.
pub const NAMES: [&str; NCOST] = [
    "cr3",
    "ipi",
    "tlb_lpg",
    "tlb_lfull",
    "tlb_rpg",
    "tlb_rfull",
    "zero_pg",
    "cin_b",
    "cout_b",
    "copies",
    "pf",
    "pt_pg",
    "frames",
    "locks",
    "spins",
    "allocs",
];

/// Syscall-number ops occupy `0..NSYS`.
pub const NSYS: usize = 512;
/// Kernel ops (not syscalls).
pub const OP_FORK: u16 = NSYS as u16;
pub const OP_EXEC: u16 = OP_FORK + 1;
pub const OP_FAULT: u16 = OP_FORK + 2;
pub const OP_FREEZE: u16 = OP_FORK + 3;
pub const OP_THAW: u16 = OP_FORK + 4;
pub const OP_ROLLBACK: u16 = OP_FORK + 5;
pub const OP_EXPORT: u16 = OP_FORK + 6;
/// Work outside any op (boot, interrupts between syscalls, scheduler).
pub const OP_OTHER: u16 = OP_FORK + 7;
/// Total op rows.
pub const NOPS: usize = NSYS + 8;
const OP_NAMES: [&str; 8] = [
    "fork", "exec", "fault", "freeze", "thaw", "rollback", "export", "other",
];

/// Display name of op `op` (`None` for syscall numbers).
pub fn op_name(op: usize) -> Option<&'static str> {
    op.checked_sub(NSYS).and_then(|i| OP_NAMES.get(i).copied())
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static CUR: [AtomicU16; MAX_CPUS] = [const { AtomicU16::new(OP_OTHER) }; MAX_CPUS];
static TABLE: [AtomicU64; NOPS * NCOST] = [const { AtomicU64::new(0) }; NOPS * NCOST];
static CALLS: [AtomicU64; NOPS] = [const { AtomicU64::new(0) }; NOPS];
/// Exclusive TSC ticks per op. Under QEMU TCG `-icount shift=0` the TSC
/// advances with retired instructions, so this is a deterministic
/// instruction count; on KVM/metal it is cycles.
static TICKS: [AtomicU64; NOPS] = [const { AtomicU64::new(0) }; NOPS];
/// Per CPU: TSC when the current op last started or resumed.
static SINCE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Charge ticks since the last switch on `cpu` to `op`; restart the clock.
#[inline]
fn charge(cpu: usize, op: u16) {
    let now = crate::rng::rdtsc();
    let t0 = SINCE[cpu].swap(now, Relaxed);
    if t0 != 0 {
        TICKS[(op as usize).min(NOPS - 1)].fetch_add(now.wrapping_sub(t0), Relaxed);
    }
}

/// Turn counting on or off.
pub fn set_enabled(on: bool) {
    let now = crate::rng::rdtsc();
    for s in SINCE.iter() {
        s.store(now, Relaxed);
    }
    ENABLED.store(on, Relaxed);
}

/// Counting is on.
#[inline(always)]
pub fn enabled() -> bool {
    ENABLED.load(Relaxed)
}

/// Charge `n` units of `c` to the calling CPU's current op.
#[inline(always)]
pub fn add(c: Cost, n: u64) {
    if enabled() {
        add_slow(c, n);
    }
}

#[cold]
#[inline(never)]
fn add_slow(c: Cost, n: u64) {
    let op = CUR[crate::percpu::cpu_id()].load(Relaxed) as usize;
    TABLE[op.min(NOPS - 1) * NCOST + c as usize].fetch_add(n, Relaxed);
}

/// An open op on this CPU; dropping it restores the enclosing op.
pub struct Scope {
    prev: u16,
    cpu: u16,
    live: bool,
}

/// Open op `op` (a syscall number or `OP_*`) on this CPU.
#[inline(always)]
pub fn scope(op: u16) -> Scope {
    if !enabled() {
        return Scope {
            prev: 0,
            cpu: 0,
            live: false,
        };
    }
    scope_slow(op)
}

#[cold]
#[inline(never)]
fn scope_slow(op: u16) -> Scope {
    let op = op.min(NOPS as u16 - 1);
    let cpu = crate::percpu::cpu_id();
    CALLS[op as usize].fetch_add(1, Relaxed);
    let prev = CUR[cpu].swap(op, Relaxed);
    charge(cpu, prev);
    Scope {
        prev,
        cpu: cpu as u16,
        live: true,
    }
}

impl Drop for Scope {
    #[inline(always)]
    fn drop(&mut self) {
        if self.live {
            let cpu = self.cpu as usize;
            charge(cpu, CUR[cpu].load(Relaxed));
            CUR[cpu].store(self.prev, Relaxed);
        }
    }
}

/// Clear every counter (start of a measured workload). Ops left open keep
/// their attribution.
pub fn reset() {
    for a in TABLE.iter().chain(CALLS.iter()).chain(TICKS.iter()) {
        a.store(0, Relaxed);
    }
}

/// Invocations of `op` since [`reset`].
pub fn calls(op: usize) -> u64 {
    CALLS.get(op).map_or(0, |a| a.load(Relaxed))
}

/// Exclusive TSC ticks (instructions under `-icount`) spent in `op`.
pub fn ticks(op: usize) -> u64 {
    TICKS.get(op).map_or(0, |a| a.load(Relaxed))
}

/// Count of `c` charged to `op` since [`reset`].
pub fn get(op: usize, c: Cost) -> u64 {
    TABLE
        .get(op * NCOST + c as usize)
        .map_or(0, |a| a.load(Relaxed))
}

/// Row of `op` by kind index.
pub fn row(op: usize) -> [u64; NCOST] {
    let mut r = [0; NCOST];
    if op < NOPS {
        for (i, v) in r.iter_mut().enumerate() {
            *v = TABLE[op * NCOST + i].load(Relaxed);
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_attribution_and_nesting() {
        set_enabled(true);
        reset();
        {
            let _s = scope(0); // read
            add(Cost::CopyOutBytes, 100);
            {
                let _f = scope(OP_FAULT);
                add(Cost::PageFault, 1);
            }
            add(Cost::CopyCalls, 1);
        }
        assert_eq!(get(0, Cost::CopyOutBytes), 100);
        assert_eq!(get(0, Cost::CopyCalls), 1);
        assert_eq!(get(0, Cost::PageFault), 0);
        assert_eq!(get(OP_FAULT as usize, Cost::PageFault), 1);
        assert_eq!(calls(0), 1);
        assert_eq!(calls(OP_FAULT as usize), 1);
        set_enabled(false);
        add(Cost::Ipi, 1);
        assert_eq!(get(OP_OTHER as usize, Cost::Ipi), 0);
        assert_eq!(op_name(OP_EXPORT as usize), Some("export"));
        assert_eq!(NAMES.len(), Cost::HeapAlloc as usize + 1);
    }
}
