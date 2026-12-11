//! Hardware microarchitectural side-channel mitigations and IOMMU discovery (`crates/hal`).
//!
//! Cross-tenant switch barriers for bare-metal multi-tenant isolation:
//! `IBPB` (`IA32_PRED_CMD`, Spectre v2 branch-target poisoning), `VERW`
//! (MDS/TAA fill/store/load-port buffers) and the L1D flush
//! (`IA32_FLUSH_CMD`, L1TF/L1D residue), each issued only when the CPU both
//! supports it (CPUID) and needs it (`IA32_ARCH_CAPABILITIES` `*_NO` bits).
//!
//! [`enter_tenant`] is the one place a CPU starts running a tenant's Ring 3
//! code: it records the tenant on this CPU and, when it differs from the one
//! that ran there last, issues the barriers first. The decision is the pure
//! [`switch_actions`], proven in `proofs::prove_cross_tenant_barrier`.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

// Pure policy (types, `policy`, `switch_actions`): Verus-verified in
// `mitigation_policy`, re-exported here unchanged.
pub use crate::mitigation_policy::*;

/// Verus-verified issue glue (`issue_on` / `enter_on`): the barriers
/// executed are exactly the policy's, VERW last.
#[path = "switch_fence.rs"]
pub mod switch_fence;

/// The real barrier primitives behind the verified glue.
struct Hw;

impl switch_fence::BarrierHw for Hw {
    #[inline]
    fn ibpb(&mut self) {
        ibpb_barrier();
    }
    #[inline]
    fn l1d(&mut self) {
        l1d_flush();
    }
    #[inline]
    fn verw(&mut self) {
        verw_mds_clear();
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::CpuMitigationCaps;
    use core::arch::asm;

    const IA32_PRED_CMD: u32 = 0x49;
    const IA32_ARCH_CAPABILITIES: u32 = 0x10a;
    const IA32_FLUSH_CMD: u32 = 0x10b;

    #[inline]
    fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        let (eax, ebx, ecx, edx): (u32, u64, u32, u32);
        // SAFETY: `cpuid` is always valid on x86_64; `rbx` is preserved via `xchg`.
        unsafe {
            asm!(
                "xchg rbx, {tmp:r}",
                "cpuid",
                "xchg rbx, {tmp:r}",
                tmp = out(reg) ebx,
                inout("eax") leaf => eax,
                inout("ecx") subleaf => ecx,
                lateout("edx") edx,
                options(nomem, nostack),
            );
        }
        (eax, ebx as u32, ecx, edx)
    }

    pub fn detect_caps() -> CpuMitigationCaps {
        let (max_leaf, _, _, _) = cpuid(0, 0);
        let (_, _, ecx1, _) = cpuid(1, 0);
        let pcid = (ecx1 & (1 << 17)) != 0;
        let edx7 = if max_leaf >= 7 { cpuid(7, 0).3 } else { 0 };
        let intel_ibpb = (edx7 & (1 << 26)) != 0;
        let md_clear = (edx7 & (1 << 10)) != 0;
        let l1d_flush = (edx7 & (1 << 28)) != 0;
        let arch_caps = if edx7 & (1 << 29) != 0 {
            // SAFETY: CPUID.7.EDX[29] enumerates IA32_ARCH_CAPABILITIES, so
            // the read-only MSR exists; rdmsr only writes eax/edx.
            unsafe {
                let (lo, hi): (u32, u32);
                asm!("rdmsr", in("ecx") IA32_ARCH_CAPABILITIES, out("eax") lo, out("edx") hi,
                     options(nomem, nostack, preserves_flags));
                (hi as u64) << 32 | lo as u64
            }
        } else {
            0
        };
        let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
        let ebx8 = if max_ext >= 0x8000_0008 {
            cpuid(0x8000_0008, 0).1
        } else {
            0
        };
        let amd_ibpb = (ebx8 & (1 << 12)) != 0;
        CpuMitigationCaps {
            ibpb: intel_ibpb || amd_ibpb,
            md_clear,
            pcid,
            l1d_flush,
            arch_caps,
        }
    }

    /// Issue an Indirect Branch Prediction Barrier (`IA32_PRED_CMD = 1`) on cross-tenant switch.
    #[inline]
    pub fn ibpb_barrier() {
        // SAFETY: Caller verified `caps.ibpb` is supported; writing 1 to `IA32_PRED_CMD`
        // flushes indirect branch predictors without altering architectural state.
        unsafe {
            asm!(
                "wrmsr",
                in("ecx") IA32_PRED_CMD,
                in("eax") 1u32,
                in("edx") 0u32,
                options(nomem, nostack),
            );
        }
    }

    /// Execute `VERW` on the kernel data segment selector to scrub CPU MDS/TAA buffers.
    #[inline]
    pub fn verw_mds_clear() {
        let ds: u16 = 0x10;
        // SAFETY: `verw` on a valid stack slot containing a data selector only updates
        // ZF and clears microarchitectural fill buffers.
        unsafe {
            asm!("verw [{0}]", in(reg) &ds, options(nostack));
        }
    }

    /// Write back and invalidate the L1 data cache (`IA32_FLUSH_CMD.L1D_FLUSH`).
    #[inline]
    pub fn l1d_flush() {
        // SAFETY: only called when CPUID.7.EDX[28] enumerates IA32_FLUSH_CMD;
        // bit 0 writes back and invalidates L1D, no architectural state
        // changes (memory contents are preserved by the write-back).
        unsafe {
            asm!("wrmsr", in("ecx") IA32_FLUSH_CMD, in("eax") 1u32, in("edx") 0u32,
                 options(nostack));
        }
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
mod imp {
    use super::CpuMitigationCaps;
    pub fn detect_caps() -> CpuMitigationCaps {
        CpuMitigationCaps::default()
    }
    // Kani ghost cost: each stub call is one executed hardware barrier.
    pub fn ibpb_barrier() {
        #[cfg(kani)]
        super::GHOST_BARRIERS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        #[cfg(kani)]
        super::GHOST_IBPB.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    pub fn verw_mds_clear() {
        #[cfg(kani)]
        super::GHOST_BARRIERS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        #[cfg(kani)]
        super::GHOST_VERW.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    pub fn l1d_flush() {
        #[cfg(kani)]
        super::GHOST_BARRIERS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(kani)]
pub(crate) static GHOST_BARRIERS: AtomicU64 = AtomicU64::new(0);
/// Kani ghosts: IBPB / VERW barriers executed (per kind).
#[cfg(kani)]
pub(crate) static GHOST_IBPB: AtomicU64 = AtomicU64::new(0);
#[cfg(kani)]
pub(crate) static GHOST_VERW: AtomicU64 = AtomicU64::new(0);
/// Kani: install a switch policy directly (production stores it in `init`).
#[cfg(kani)]
pub(crate) fn kani_set_policy(p: SwitchPolicy) {
    POLICY.store(p.bits(), Ordering::Release);
}

pub use imp::{detect_caps, ibpb_barrier, l1d_flush, verw_mds_clear};

/// Execute all supported hardware barriers when switching between two distinct tenants.
#[inline]
pub fn cross_tenant_barrier(caps: CpuMitigationCaps) {
    issue(policy(caps));
}

#[inline]
fn issue(a: SwitchPolicy) {
    switch_fence::issue_on(&mut Hw, a);
}

/// Boot-detected policy (all CPUs of a host share one microcode level).
static POLICY: AtomicU8 = AtomicU8::new(0);
static CAPS_ARCH: AtomicU64 = AtomicU64::new(0);
static SWITCHES: AtomicU64 = AtomicU64::new(0);
static SWITCH_CYCLES: AtomicU64 = AtomicU64::new(0);

/// Detect caps once (BSP, at boot) and fix the switch policy.
pub fn init() -> (CpuMitigationCaps, SwitchPolicy) {
    let caps = detect_caps();
    let p = policy(caps);
    POLICY.store(p.bits(), Ordering::Release);
    CAPS_ARCH.store(caps.arch_caps, Ordering::Relaxed);
    (caps, p)
}

/// The active switch policy.
pub fn current_policy() -> SwitchPolicy {
    SwitchPolicy::from_bits(POLICY.load(Ordering::Acquire))
}

/// The calling CPU is about to run Ring 3 code of tenant `id`
/// (`!= NO_TENANT`). Issues the policy's barriers iff another party ran on
/// this CPU since; returns whether it did.
pub fn enter_tenant(id: u64) -> bool {
    let prev = crate::percpu::set_current_tenant(id);
    // Same tenant: `switch_actions` names no barrier (Verus
    // `lemma_same_tenant_free`), so skip the timing too.
    if prev == id {
        return false;
    }
    let t0 = crate::rng::rdtsc();
    let fenced = switch_fence::enter_on(&mut Hw, prev, id, current_policy());
    debug_assert!(fenced);
    SWITCH_CYCLES.fetch_add(crate::rng::rdtsc().wrapping_sub(t0), Ordering::Relaxed);
    SWITCHES.fetch_add(1, Ordering::Relaxed);
    true
}

/// `(cross-tenant switches fenced, TSC cycles spent in their barriers)`.
pub fn switch_stats() -> (u64, u64) {
    (
        SWITCHES.load(Ordering::Relaxed),
        SWITCH_CYCLES.load(Ordering::Relaxed),
    )
}

/// ACPI IOMMU table kind (Intel VT-d `DMAR` or AMD-Vi `IVRS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuKind {
    IntelVtd,
    AmdVi,
}

/// Identify an IOMMU ACPI table signature (`b"DMAR"` or `b"IVRS"`).
pub fn identify_iommu_signature(sig: &[u8; 4]) -> Option<IommuKind> {
    match sig {
        b"DMAR" => Some(IommuKind::IntelVtd),
        b"IVRS" => Some(IommuKind::AmdVi),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_follows_cpuid_and_arch_capabilities() {
        let all = CpuMitigationCaps {
            ibpb: true,
            md_clear: true,
            pcid: true,
            l1d_flush: true,
            arch_caps: 0,
        };
        assert_eq!(
            policy(all),
            SwitchPolicy {
                ibpb: true,
                verw: true,
                l1d: true
            }
        );
        // Not L1TF-affected: no L1D flush.
        let rdcl = CpuMitigationCaps {
            arch_caps: ARCH_CAP_RDCL_NO,
            ..all
        };
        assert_eq!(
            policy(rdcl),
            SwitchPolicy {
                ibpb: true,
                verw: true,
                l1d: false
            }
        );
        // MDS_NO alone still needs VERW for TAA; both bits drop it.
        let mds = CpuMitigationCaps {
            arch_caps: ARCH_CAP_MDS_NO,
            ..all
        };
        assert!(policy(mds).verw);
        let immune = CpuMitigationCaps {
            arch_caps: ARCH_CAP_MDS_NO | ARCH_CAP_TAA_NO | ARCH_CAP_RDCL_NO,
            ..all
        };
        assert_eq!(
            policy(immune),
            SwitchPolicy {
                ibpb: true,
                verw: false,
                l1d: false
            }
        );
        // Unsupported barriers are never issued.
        assert_eq!(
            policy(CpuMitigationCaps::default()),
            SwitchPolicy::default()
        );
        for b in 0..8 {
            assert_eq!(SwitchPolicy::from_bits(b).bits(), b);
        }
    }

    #[test]
    fn switch_fences_only_tenant_changes() {
        let p = SwitchPolicy {
            ibpb: true,
            verw: true,
            l1d: false,
        };
        assert_eq!(switch_actions(3, 3, p), SwitchPolicy::default());
        assert_eq!(switch_actions(3, 4, p), p);
        assert_eq!(switch_actions(crate::percpu::NO_TENANT, 4, p), p);
    }

    #[test]
    fn identifies_intel_and_amd_iommu_tables() {
        assert_eq!(identify_iommu_signature(b"DMAR"), Some(IommuKind::IntelVtd));
        assert_eq!(identify_iommu_signature(b"IVRS"), Some(IommuKind::AmdVi));
        assert_eq!(identify_iommu_signature(b"APIC"), None);
    }
}

/// Cross-tenant residue (Kani): on one CPU, model the branch predictor /
/// fill buffers / L1D as tagged with the last party whose code ran and the
/// barriers as clearing the tag. For any sequence of tenant entries, no
/// tenant ever starts with another party's residue in a structure the policy
/// covers, and same-tenant re-entries never pay for a barrier.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Cost contract for `enter_tenant` (production code, ghost-counted
    /// barrier stubs): a same-tenant re-entry executes zero barriers and no
    /// switch accounting; a cross-tenant entry executes exactly one barrier
    /// per policy bit, each once.
    #[kani::proof]
    fn cost_enter_tenant_barriers_once_per_switch() {
        let bits: u8 = kani::any();
        kani::assume(bits < 8);
        POLICY.store(bits, Ordering::Release);
        let p = current_policy();
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        kani::assume(a != crate::percpu::NO_TENANT && b != crate::percpu::NO_TENANT);
        enter_tenant(a);
        let g0 = GHOST_BARRIERS.load(Ordering::Relaxed);
        let s0 = SWITCHES.load(Ordering::Relaxed);
        let did = enter_tenant(b);
        let n = GHOST_BARRIERS.load(Ordering::Relaxed) - g0;
        let s = SWITCHES.load(Ordering::Relaxed) - s0;
        if a == b {
            assert!(!did && n == 0 && s == 0);
        } else {
            assert!(did && s == 1);
            assert_eq!(n, p.ibpb as u64 + p.verw as u64 + p.l1d as u64);
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_cross_tenant_barrier() {
        let p = SwitchPolicy {
            ibpb: kani::any(),
            verw: kani::any(),
            l1d: kani::any(),
        };
        let mut on_cpu = crate::percpu::NO_TENANT;
        // Residue owner per structure (BTB, buffers, L1D).
        let mut res = [crate::percpu::NO_TENANT; 3];
        for _ in 0..8 {
            let next: u64 = kani::any();
            kani::assume(next != crate::percpu::NO_TENANT);
            let a = switch_actions(on_cpu, next, p);
            if next == on_cpu {
                assert_eq!(a, SwitchPolicy::default());
            }
            for (i, f) in [a.ibpb, a.verw, a.l1d].into_iter().enumerate() {
                if f {
                    res[i] = next; // cleared: only `next` contributes from here
                }
            }
            for (i, covered) in [p.ibpb, p.verw, p.l1d].into_iter().enumerate() {
                if covered {
                    assert_eq!(res[i], next);
                }
            }
            on_cpu = next;
            res = res.map(|_| next);
        }
    }
}
