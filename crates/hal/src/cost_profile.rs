//! HAL cost profiles: per-op hardware latency constants and boot calibration.
//!
//! [`crate::cost`] counts events (CR3 writes, IPIs, invalidations, zeroed
//! pages, copied bytes). The paging cost proofs (`paging_cost_proofs`, Kani)
//! bound those counts per operation. This module turns counts into time:
//! `predicted = proved op counts x CostProfile`, in picoseconds
//! ([`predicted_ps`]).
//!
//! Profiles: `qemu_kvm` holds QEMU/KVM boot medians but stays uncalibrated
//! (hybrid, unpinned dev host). `c7i`, `c8i`, `c7a`, `c8a` hold first estimates and are marked
//! UNCALIBRATED (`calibrated: false`) until a metal boot replaces them. At
//! boot, [`calibrate`] measures every op with the TSC and the kernel logs
//! the drift against the profile picked by [`detect`]. A ratio above 2x in
//! either direction is a finding ([`drift_finding`]).
//!
//! Where the cheapest strategy differs by CPU ([`cheapest_remote_flush`]):
//! Intel (c7i/c8i) has no INVLPGB, so a remote flush is always an IPI round.
//! AMD Zen 3+ (c7a/c8a) broadcasts with INVLPGB + TLBSYNC without
//! interrupting the remote CPUs, which beats an IPI round for small ranges.
//! For large ranges a full flush per CPU wins again.

/// Profiled hardware ops. Keep [`OP_NAMES`] in sync.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// `mov cr3` with NOFLUSH (address-space switch, PCID kept).
    Cr3Write = 0,
    /// `invlpg` of one VA.
    Invlpg,
    /// `invpcid` type 0 (one VA in one PCID).
    Invpcid,
    /// `mov cr3` without NOFLUSH (whole non-global TLB).
    FullFlush,
    /// TLB shootdown IPI to the other CPUs until all acknowledge.
    IpiRoundTrip,
    /// AMD `invlpgb` of one VA (broadcast, no remote interrupt).
    Invlpgb,
    /// AMD `tlbsync` (wait for this CPU's earlier INVLPGBs everywhere).
    Tlbsync,
    /// IOMMU global IOTLB invalidation plus completion wait.
    IotlbInv,
    /// Kernel memcpy, per byte (cache-warm 16 KiB copy / 16384).
    CopyByte,
    /// Zeroing one 4 KiB page.
    Zero4k,
    /// ENA completion distrust gate, per completion (1581afa):
    /// `ena_slots::{rx_accept, tx_accept}` plus the device-ownership bit
    /// check and clear. Boot-measured over a full ring.
    EnaCdesc,
    // Kernel perf rows (PROOF-COVERAGE "Kernel guarantees", perf). Not
    // boot-measured: `calibrate` leaves them `None`; the .metal run
    // (`scripts/aws-metal-calibrate.sh`) derives them from the workload's
    // `[cost]` ticks/op and `[bench] tsc_hz`.
    /// `syscall` + `sysret` round trip incl. KPTI CR3 pair (`getpid`).
    SyscallRtt,
    /// `fstat` on an open fd through the stat fast path, excl. entry/exit.
    FstatFast,
    /// User page fault on a present VMA (trap, walk, one frame map, iret).
    PageFault,
    /// Voluntary context switch between two tasks of one tenant
    /// (`sched_yield` with a runnable peer), excl. entry/exit.
    CtxSwitch,
    /// `poll` wake: pipe write to a parked poller resumed on its CPU.
    PollWake,
}

/// Number of [`Op`]s.
pub const NOP: usize = 16;
/// Log names, indexed by `Op as usize`.
pub const OP_NAMES: [&str; NOP] = [
    "cr3",
    "invlpg",
    "invpcid",
    "full_flush",
    "ipi_rtt",
    "invlpgb",
    "tlbsync",
    "iotlb_inv",
    "copy_byte",
    "zero_4k",
    "ena_cdesc",
    "syscall_rtt",
    "fstat_fast",
    "page_fault",
    "ctx_switch",
    "poll_wake",
];

/// `[cost]` workload op (`hal::cost` row) each kernel perf [`Op`] is read
/// from by the .metal calibration (`ticks / n`, TSC ticks).
pub const WORKLOAD_OPS: [(Op, &str); 5] = [
    (Op::SyscallRtt, "sys39"),
    (Op::FstatFast, "sys5"),
    (Op::PageFault, "fault"),
    (Op::CtxSwitch, "sys24"),
    (Op::PollWake, "sys7"),
];

/// Latency per op in picoseconds (`None`: the CPU does not have the op).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CostProfile {
    pub name: &'static str,
    /// `false`: estimates only, not yet confirmed by a boot measurement.
    pub calibrated: bool,
    pub ps: [Option<u64>; NOP],
}

const fn us(n: u64) -> Option<u64> {
    Some(n * 1_000_000)
}
const fn ns(n: u64) -> Option<u64> {
    Some(n * 1_000)
}
const fn ps(n: u64) -> Option<u64> {
    Some(n)
}

/// QEMU/KVM (`scripts/run-qemu.sh`: `-accel kvm -cpu host`, 2 vCPUs).
/// Values are boot `[cost-profile]` medians (2026-12-04). INVPCID and
/// INVLPGB are not exposed to this guest and the default boot has no IOMMU.
/// Marked UNCALIBRATED on purpose: the guest is unpinned and the dev host is
/// a hybrid CPU (Core Ultra, P + E cores). Rounds within one boot agree
/// within 1.3x, but whole boots differ by up to 6x (copy 6 vs 33 ps/byte,
/// INVLPG 60 vs 139 ns) depending on which core type the vCPU landed on.
/// That is a real hardware difference, not noise, so it is not a drift
/// finding.
pub const QEMU_KVM: CostProfile = CostProfile {
    name: "qemu_kvm",
    calibrated: false,
    ps: [
        ns(140),
        ns(90),
        None,
        ns(160),
        us(4),
        None,
        None,
        None,
        ps(40),
        ns(160),
        ns(21),
        ns(900),
        ns(300),
        ns(2500),
        ns(3000),
        ns(8000),
    ],
};
/// c7i (Sapphire Rapids). UNCALIBRATED estimate.
pub const C7I: CostProfile = CostProfile {
    name: "c7i",
    calibrated: false,
    ps: [
        ns(60),
        ns(80),
        ns(70),
        ns(120),
        ns(1500),
        None,
        None,
        ns(1000),
        ps(40),
        ns(150),
        ns(15),
        ns(250),
        ns(120),
        ns(900),
        ns(1200),
        ns(3000),
    ],
};
/// c8i (Granite Rapids). UNCALIBRATED estimate.
pub const C8I: CostProfile = CostProfile {
    name: "c8i",
    calibrated: false,
    ps: [
        ns(55),
        ns(75),
        ns(65),
        ns(110),
        ns(1300),
        None,
        None,
        ns(1000),
        ps(35),
        ns(130),
        ns(14),
        ns(230),
        ns(110),
        ns(850),
        ns(1100),
        ns(2800),
    ],
};
/// c7a (Genoa, Zen 4). UNCALIBRATED estimate.
pub const C7A: CostProfile = CostProfile {
    name: "c7a",
    calibrated: false,
    ps: [
        ns(50),
        ns(60),
        ns(60),
        ns(100),
        ns(2000),
        ns(150),
        ns(800),
        ns(1500),
        ps(40),
        ns(140),
        ns(14),
        ns(220),
        ns(110),
        ns(800),
        ns(1100),
        ns(2800),
    ],
};
/// c8a (Turin, Zen 5). UNCALIBRATED estimate.
pub const C8A: CostProfile = CostProfile {
    name: "c8a",
    calibrated: false,
    ps: [
        ns(45),
        ns(55),
        ns(55),
        ns(90),
        ns(1800),
        ns(130),
        ns(700),
        ns(1500),
        ps(30),
        ns(120),
        ns(13),
        ns(200),
        ns(100),
        ns(750),
        ns(1000),
        ns(2600),
    ],
};

/// Every known profile.
pub const PROFILES: [&CostProfile; 5] = [&QEMU_KVM, &C7I, &C8I, &C7A, &C8A];

/// Profile for a CPU: `hypervisor` (CPUID.1:ECX[31]) picks `qemu_kvm`;
/// otherwise vendor (`amd`), display family and model.
pub const fn profile_for(
    hypervisor: bool,
    amd: bool,
    family: u32,
    model: u32,
) -> Option<&'static CostProfile> {
    if hypervisor {
        return Some(&QEMU_KVM);
    }
    match (amd, family, model) {
        (false, 6, 0x8f) => Some(&C7I), // Sapphire Rapids
        (false, 6, 0xad) => Some(&C8I), // Granite Rapids
        (true, 0x19, _) => Some(&C7A),  // Zen 4
        (true, 0x1a, _) => Some(&C8A),  // Zen 5
        _ => None,
    }
}

/// Which [`Op`] each [`crate::cost::Cost`] counter costs (`None`: no
/// hardware latency profiled for it). Remote rounds already count their IPI
/// in `Cost::Ipi`; the remote kinds add the flush each target CPU runs.
pub const fn op_for(c: crate::cost::Cost) -> Option<(Op, u64)> {
    use crate::cost::Cost::*;
    match c {
        Cr3Switch => Some((Op::Cr3Write, 1)),
        Ipi => Some((Op::IpiRoundTrip, 1)),
        TlbLocalPage => Some((Op::Invlpg, 1)),
        TlbLocalFull => Some((Op::FullFlush, 1)),
        TlbRemotePage => Some((Op::Invlpg, 1)),
        TlbRemoteFull => Some((Op::FullFlush, 1)),
        PageZeroed => Some((Op::Zero4k, 1)),
        CopyInBytes | CopyOutBytes => Some((Op::CopyByte, 1)),
        _ => None,
    }
}

/// Every [`crate::cost::Cost`], indexed by `Cost as usize`.
pub const COSTS: [crate::cost::Cost; crate::cost::NCOST] = {
    use crate::cost::Cost::*;
    [
        Cr3Switch,
        Ipi,
        TlbLocalPage,
        TlbLocalFull,
        TlbRemotePage,
        TlbRemoteFull,
        PageZeroed,
        CopyInBytes,
        CopyOutBytes,
        CopyCalls,
        PageFault,
        PtPageAlloc,
        FrameAlloc,
        LockAcquire,
        LockSpin,
        HeapAlloc,
    ]
};

/// Predicted picoseconds for a [`crate::cost`] count row (for example the
/// counts a paging cost proof bounds) under profile `p`. Saturating, and
/// monotone in every count.
pub fn predicted_ps(counts: &[u64; crate::cost::NCOST], p: &CostProfile) -> u64 {
    let mut t = 0u64;
    for (i, &n) in counts.iter().enumerate() {
        if let Some((op, k)) = op_for(COSTS[i]) {
            let per = p.ps[op as usize].unwrap_or(0);
            t = t.saturating_add(n.saturating_mul(k).saturating_mul(per));
        }
    }
    t
}

/// Remote TLB invalidation strategy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RemoteFlush {
    /// IPI round; each target runs `npages` INVLPGs.
    IpiPages,
    /// IPI round; each target runs one full flush.
    IpiFull,
    /// INVLPGB per page + one TLBSYNC, no remote interrupt (AMD only).
    Invlpgb,
}

/// Cheapest way to invalidate `npages` user pages on the other CPUs under
/// `p`, by predicted initiator latency. Never picks INVLPGB when the
/// profile lacks it. Ties go to the IPI strategies.
pub fn cheapest_remote_flush(p: &CostProfile, npages: u64) -> RemoteFlush {
    let g = |o: Op| p.ps[o as usize];
    let ipi = g(Op::IpiRoundTrip).unwrap_or(0);
    let pages = ipi.saturating_add(npages.saturating_mul(g(Op::Invlpg).unwrap_or(0)));
    let full = ipi.saturating_add(g(Op::FullFlush).unwrap_or(0));
    let (mut best, mut cost) = if pages <= full {
        (RemoteFlush::IpiPages, pages)
    } else {
        (RemoteFlush::IpiFull, full)
    };
    if let (Some(b), Some(s)) = (g(Op::Invlpgb), g(Op::Tlbsync)) {
        let c = npages.saturating_mul(b).saturating_add(s);
        if c < cost {
            best = RemoteFlush::Invlpgb;
            cost = c;
        }
    }
    let _ = cost;
    best
}

/// Drift of a measurement against a profile entry: `Some(ratio_x100)`
/// (`measured * 100 / profiled`) when it is a finding (above 2x or below
/// 0.5x); `None` when within 2x or either side is missing or zero.
pub const fn drift_finding(measured: Option<u64>, profiled: Option<u64>) -> Option<u64> {
    match (measured, profiled) {
        (Some(m), Some(p)) if m > 0 && p > 0 => {
            let r = (m as u128 * 100 / p as u128) as u64;
            if r > 200 || r < 50 { Some(r) } else { None }
        }
        _ => None,
    }
}

/// Measured latencies of every op on this CPU, picoseconds.
pub type Measured = [Option<u64>; NOP];

/// Spread of one op across independent calibration rounds, picoseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spread {
    pub min: u64,
    pub median: u64,
    pub max: u64,
}

impl Spread {
    /// `max * 100 / min`: 100 means every round agreed.
    pub const fn spread_x100(&self) -> u64 {
        if self.min == 0 {
            0
        } else {
            (self.max as u128 * 100 / self.min as u128) as u64
        }
    }
}

/// Calibration rounds used at boot.
pub const ROUNDS: usize = 5;

/// Per-op min/median/max over `rounds`. An op is `None` unless every
/// round measured it (an op present in only some rounds is not trusted).
pub fn summarize(rounds: &[Measured]) -> [Option<Spread>; NOP] {
    let mut out = [None; NOP];
    if rounds.is_empty() || rounds.len() > 16 {
        return out;
    }
    for (i, slot) in out.iter_mut().enumerate() {
        let mut v = [0u64; 16];
        let mut n = 0;
        for r in rounds {
            match r[i] {
                Some(x) => {
                    v[n] = x;
                    n += 1;
                }
                None => break,
            }
        }
        if n != rounds.len() {
            continue;
        }
        let v = &mut v[..n];
        v.sort_unstable();
        *slot = Some(Spread {
            min: v[0],
            median: v[n / 2],
            max: v[n - 1],
        });
    }
    out
}

/// Noise-robust drift: a finding only when the median drifts over 2x AND
/// every round lies beyond 2x on the same side (min above 2x, or max below
/// 0.5x). An outlier round (host preemption, frequency dip) therefore
/// cannot raise a finding. Returns the median's `ratio_x100`.
pub const fn robust_drift_finding(s: Option<Spread>, profiled: Option<u64>) -> Option<u64> {
    let Some(s) = s else { return None };
    let Some(r) = drift_finding(Some(s.median), profiled) else {
        return None;
    };
    let Some(p) = profiled else { return None };
    let p = p as u128;
    if (s.min as u128) * 100 > p * 200 || (s.max as u128) * 100 < p * 50 {
        Some(r)
    } else {
        None
    }
}

/// [`calibrate`] run [`ROUNDS`] times and [`summarize`]d.
pub fn calibrate_robust() -> [Option<Spread>; NOP] {
    let mut r = [[None; NOP]; ROUNDS];
    for m in r.iter_mut() {
        *m = calibrate();
    }
    summarize(&r)
}

/// Boot microbenchmark: TSC-time every [`Op`] on the calling CPU (minimum
/// over repetitions, so preemption and cold misses do not inflate it).
/// Must run in Ring 0 with the kernel root loaded. `None` for ops the CPU
/// lacks, for the IPI round on a single CPU, and for the IOTLB with no IOMMU.
pub fn calibrate() -> Measured {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::calibrate();
    #[allow(unreachable_code)]
    [None; NOP]
}

/// Profile matching the running CPU (CPUID), if any.
pub fn detect() -> Option<&'static CostProfile> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return hw::detect();
    #[allow(unreachable_code)]
    None
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod hw {
    use super::{Measured, NOP, Op};
    use core::arch::asm;
    use core::arch::x86_64::{__cpuid, __cpuid_count};

    const REPS: usize = 32;

    fn min_cycles(mut f: impl FnMut()) -> u64 {
        let mut best = u64::MAX;
        for _ in 0..REPS {
            let t0 = crate::rng::rdtsc();
            f();
            best = best.min(crate::rng::rdtsc().wrapping_sub(t0));
        }
        best
    }

    pub(super) fn detect() -> Option<&'static super::CostProfile> {
        let v = __cpuid(0);
        let amd = v.ebx == 0x6874_7541; // "Auth"
        let l1 = __cpuid(1);
        let base_fam = (l1.eax >> 8) & 0xf;
        let family = if base_fam == 0xf {
            base_fam + ((l1.eax >> 20) & 0xff)
        } else {
            base_fam
        };
        let model = ((l1.eax >> 4) & 0xf) | (((l1.eax >> 16) & 0xf) << 4);
        super::profile_for(l1.ecx & (1 << 31) != 0, amd, family, model)
    }

    fn read_cr3() -> u64 {
        let v: u64;
        // SAFETY: reading CR3 has no side effects.
        unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    fn pcide() -> bool {
        let cr4: u64;
        // SAFETY: reading CR4 has no side effects.
        unsafe { asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags)) };
        cr4 & (1 << 17) != 0
    }

    static BUF: crate::spinlock::SpinLock<[u8; 32768]> = crate::spinlock::SpinLock::new([0; 32768]);

    pub(super) fn calibrate() -> Measured {
        let mut out: Measured = [None; NOP];
        let hz = crate::rng::tsc_hz().0;
        if hz == 0 {
            return out;
        }
        let to_ps = |cyc: u64, per: u64| -> u64 {
            (cyc as u128 * 1_000_000_000_000 / hz as u128 / per.max(1) as u128) as u64
        };
        let cr3 = read_cr3();
        let probe = &BUF as *const _ as u64; // a mapped kernel VA
        if pcide() {
            // SAFETY: reloading the active CR3 value (same root and PCID)
            // with NOFLUSH changes no translation and keeps the TLB.
            let c = min_cycles(|| unsafe {
                asm!("mov cr3, {}", in(reg) cr3 | (1 << 63), options(nostack, preserves_flags))
            });
            out[Op::Cr3Write as usize] = Some(to_ps(c, 1));
        }
        // SAFETY: reloading the active CR3 value (same root) only drops
        // non-global TLB entries, which are refilled from the same tables.
        let c = min_cycles(|| unsafe {
            asm!("mov cr3, {}", in(reg) cr3 & !(1u64 << 63), options(nostack, preserves_flags))
        });
        out[Op::FullFlush as usize] = Some(to_ps(c, 1));
        if !pcide() {
            out[Op::Cr3Write as usize] = out[Op::FullFlush as usize];
        }
        // SAFETY: `invlpg` only invalidates a TLB entry.
        let c = min_cycles(|| unsafe {
            asm!("invlpg [{}]", in(reg) probe, options(nostack, preserves_flags))
        });
        out[Op::Invlpg as usize] = Some(to_ps(c, 1));
        if __cpuid(0).eax >= 7 && (__cpuid_count(7, 0).ebx >> 10) & 1 == 1 && pcide() {
            let desc: [u64; 2] = [cr3 & 0xfff, probe];
            // SAFETY: INVPCID is supported (CPUID.07H:EBX[10]) and CR4.PCIDE
            // is set; type 0 with the current PCID and a canonical VA only
            // invalidates that one entry. `desc` is a valid 16-byte operand.
            let c = min_cycles(|| unsafe {
                asm!("invpcid {}, [{}]", in(reg) 0u64, in(reg) desc.as_ptr(), options(nostack, preserves_flags))
            });
            out[Op::Invpcid as usize] = Some(to_ps(c, 1));
        }
        if __cpuid(0x8000_0000).eax >= 0x8000_0008 && (__cpuid(0x8000_0008).ebx >> 3) & 1 == 1 {
            // SAFETY: INVLPGB/TLBSYNC are supported (CPUID 8000_0008h:EBX[3]).
            // rax = VA | valid-VA, ecx = 0 (one page), edx = 0 (PCID/ASID 0
            // not marked valid): drops only that VA's translations on every
            // CPU, which the page tables refill. TLBSYNC just waits.
            let c = min_cycles(|| unsafe {
                asm!(".byte 0x0f, 0x01, 0xfe", in("rax") (probe & !0xfff) | 1, in("ecx") 0u32, in("edx") 0u32, options(nostack, preserves_flags))
            });
            out[Op::Invlpgb as usize] = Some(to_ps(c, 1));
            // SAFETY: as above.
            let c = min_cycles(|| unsafe {
                asm!(".byte 0x0f, 0x01, 0xff", options(nostack, preserves_flags))
            });
            out[Op::Tlbsync as usize] = Some(to_ps(c, 1));
        }
        if crate::tlb::registered_cpus() > 1 {
            let c = min_cycles(|| {
                let _ = crate::tlb::flush_page(probe);
            });
            out[Op::IpiRoundTrip as usize] = Some(to_ps(c, 1));
        }
        out[Op::IotlbInv as usize] = (0..4)
            .filter_map(|_| crate::iommu::bench_iotlb_flush())
            .min()
            .map(|c| to_ps(c, 1));
        let mut b = BUF.lock();
        let (src, dst) = b.split_at_mut(16384);
        let c = min_cycles(|| {
            dst.copy_from_slice(core::hint::black_box(&*src));
        });
        out[Op::CopyByte as usize] = Some(to_ps(c, 16384));
        let c = min_cycles(|| {
            core::hint::black_box(&mut dst[..4096]).fill(0);
        });
        out[Op::Zero4k as usize] = Some(to_ps(c, 1));
        drop(b);
        // ENA distrust gate over a full ring of completions: ownership
        // check, `rx_accept`/`tx_accept`, ownership clear (production fns).
        let mut owned = [u64::MAX; crate::ena::ENA_RING_DEPTH / 64];
        let n = crate::ena::ENA_RING_DEPTH;
        let c = min_cycles(|| {
            let o = core::hint::black_box(&mut owned);
            for id in 0..n {
                let (w, m) = crate::ena::owned_bit(id);
                let own = o[w] & m != 0;
                let rx = crate::ena::rx_accept(true, true, id as u16, 1500, 2048, own);
                let tx = crate::ena::tx_accept(id as u16, own);
                if rx.is_some() && tx {
                    o[w] &= !m;
                }
            }
            o.fill(u64::MAX);
        });
        out[Op::EnaCdesc as usize] = Some(to_ps(c, n as u64));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::{Cost, NCOST};

    #[test]
    fn predicted_cost_is_counts_times_profile() {
        let mut row = [0u64; NCOST];
        row[Cost::Cr3Switch as usize] = 2;
        row[Cost::Ipi as usize] = 1;
        row[Cost::PageZeroed as usize] = 3;
        row[Cost::CopyInBytes as usize] = 100;
        row[Cost::LockAcquire as usize] = 50; // unprofiled: free
        let p = &C7I;
        let want = 2 * 60_000 + 1_500_000 + 3 * 150_000 + 100 * 40;
        assert_eq!(predicted_ps(&row, p), want);
        let mut more = row;
        more[Cost::TlbRemotePage as usize] += 1;
        assert!(predicted_ps(&more, p) > predicted_ps(&row, p));
        assert_eq!(predicted_ps(&[u64::MAX; NCOST], p), u64::MAX);
    }

    #[test]
    fn op_mapping_covers_the_tlb_and_copy_counters() {
        for (i, c) in COSTS.iter().enumerate() {
            assert_eq!(*c as usize, i);
        }
        for c in [
            Cost::Cr3Switch,
            Cost::Ipi,
            Cost::TlbLocalPage,
            Cost::TlbLocalFull,
            Cost::TlbRemotePage,
            Cost::TlbRemoteFull,
            Cost::PageZeroed,
            Cost::CopyInBytes,
            Cost::CopyOutBytes,
        ] {
            assert!(op_for(c).is_some(), "{c:?}");
        }
    }

    #[test]
    fn strategy_differs_intel_vs_amd() {
        for p in [&C7I, &C8I, &QEMU_KVM] {
            assert_eq!(
                cheapest_remote_flush(p, 1),
                RemoteFlush::IpiPages,
                "{}",
                p.name
            );
            assert_ne!(cheapest_remote_flush(p, 1 << 20), RemoteFlush::Invlpgb);
        }
        for p in [&C7A, &C8A] {
            assert_eq!(
                cheapest_remote_flush(p, 1),
                RemoteFlush::Invlpgb,
                "{}",
                p.name
            );
            assert_eq!(
                cheapest_remote_flush(p, 1 << 20),
                RemoteFlush::IpiFull,
                "{}",
                p.name
            );
        }
    }

    #[test]
    fn drift_flags_over_2x_either_way() {
        assert_eq!(drift_finding(Some(300), Some(100)), Some(300));
        assert_eq!(drift_finding(Some(40), Some(100)), Some(40));
        assert_eq!(drift_finding(Some(150), Some(100)), None);
        assert_eq!(drift_finding(None, Some(100)), None);
        assert_eq!(drift_finding(Some(1), None), None);
    }

    #[test]
    fn summarize_takes_median_and_spread_and_drops_partial_ops() {
        let mut r = [[None; NOP]; 5];
        for (k, v) in [50u64, 10, 40, 30, 20].iter().enumerate() {
            r[k][0] = Some(*v);
            r[k][1] = if k == 2 { None } else { Some(1) };
        }
        let s = summarize(&r);
        assert_eq!(
            s[0],
            Some(Spread {
                min: 10,
                median: 30,
                max: 50
            })
        );
        assert_eq!(s[0].unwrap().spread_x100(), 500);
        assert_eq!(s[1], None);
        assert_eq!(s[2], None);
    }

    #[test]
    fn robust_drift_ignores_one_outlier_round() {
        let sp = |min, median, max| Some(Spread { min, median, max });
        // Median drifted but one round agrees with the profile: not a finding.
        assert_eq!(robust_drift_finding(sp(150, 300, 400), Some(100)), None);
        assert_eq!(robust_drift_finding(sp(10, 30, 60), Some(100)), None);
        // Every round beyond 2x: finding, reported at the median.
        assert_eq!(
            robust_drift_finding(sp(250, 300, 900), Some(100)),
            Some(300)
        );
        assert_eq!(robust_drift_finding(sp(10, 20, 40), Some(100)), Some(20));
        // One wild round cannot raise a finding when the median is in range.
        assert_eq!(robust_drift_finding(sp(90, 110, 10_000), Some(100)), None);
        assert_eq!(robust_drift_finding(None, Some(100)), None);
        assert_eq!(robust_drift_finding(sp(300, 300, 300), None), None);
    }

    #[test]
    fn perf_rows_priced_in_every_profile_and_read_from_workload() {
        for p in PROFILES {
            for op in [
                Op::EnaCdesc,
                Op::SyscallRtt,
                Op::FstatFast,
                Op::PageFault,
                Op::CtxSwitch,
                Op::PollWake,
            ] {
                assert!(p.ps[op as usize].is_some(), "{} {:?}", p.name, op);
            }
            // A fault or switch includes at least one syscall-class entry.
            assert!(p.ps[Op::PageFault as usize] > p.ps[Op::FstatFast as usize]);
        }
        assert_eq!(OP_NAMES.len(), NOP);
        assert_eq!(Op::PollWake as usize, NOP - 1);
        for (op, row) in WORKLOAD_OPS {
            assert!(
                op as usize > Op::EnaCdesc as usize,
                "{row}: boot-measured op"
            );
        }
    }

    #[test]
    fn profiles_detected_and_amd_only_invlpgb() {
        assert_eq!(profile_for(true, false, 6, 0x8f).unwrap().name, "qemu_kvm");
        assert_eq!(profile_for(false, false, 6, 0x8f).unwrap().name, "c7i");
        assert_eq!(profile_for(false, false, 6, 0xad).unwrap().name, "c8i");
        assert_eq!(profile_for(false, true, 0x19, 0x11).unwrap().name, "c7a");
        assert_eq!(profile_for(false, true, 0x1a, 0x02).unwrap().name, "c8a");
        assert!(profile_for(false, false, 6, 0x55).is_none());
        for p in PROFILES {
            let amd = p.name.ends_with('a');
            assert_eq!(p.ps[Op::Invlpgb as usize].is_some(), amd, "{}", p.name);
            assert!(
                !p.calibrated,
                "{}: no profile is metal-calibrated yet",
                p.name
            );
        }
    }
}
