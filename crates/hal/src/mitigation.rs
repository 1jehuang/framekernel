//! Hardware microarchitectural side-channel mitigations and IOMMU discovery (`crates/hal`).
//!
//! Provides `IBPB` (`IA32_PRED_CMD`), `VERW` (MDS/TAA buffer clear), `PCID` detection,
//! and cross-tenant switch barriers for bare-metal multi-tenant isolation.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuMitigationCaps {
    pub ibpb: bool,
    pub md_clear: bool,
    pub pcid: bool,
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::CpuMitigationCaps;
    use core::arch::asm;

    const IA32_PRED_CMD: u32 = 0x49;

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
        let (_, _, ecx1, _) = cpuid(1, 0);
        let pcid = (ecx1 & (1 << 17)) != 0;
        let (_, _, _, edx7) = cpuid(7, 0);
        let intel_ibpb = (edx7 & (1 << 26)) != 0;
        let md_clear = (edx7 & (1 << 10)) != 0;
        let (_, ebx8, _, _) = cpuid(0x8000_0008, 0);
        let amd_ibpb = (ebx8 & (1 << 12)) != 0;
        CpuMitigationCaps {
            ibpb: intel_ibpb || amd_ibpb,
            md_clear,
            pcid,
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
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
mod imp {
    use super::CpuMitigationCaps;
    pub fn detect_caps() -> CpuMitigationCaps {
        CpuMitigationCaps::default()
    }
    pub fn ibpb_barrier() {}
    pub fn verw_mds_clear() {}
}

pub use imp::{detect_caps, ibpb_barrier, verw_mds_clear};

/// Execute all supported hardware barriers when switching between two distinct tenants.
#[inline]
pub fn cross_tenant_barrier(caps: CpuMitigationCaps) {
    if caps.ibpb {
        ibpb_barrier();
    }
    if caps.md_clear {
        verw_mds_clear();
    }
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
    fn identifies_intel_and_amd_iommu_tables() {
        assert_eq!(identify_iommu_signature(b"DMAR"), Some(IommuKind::IntelVtd));
        assert_eq!(identify_iommu_signature(b"IVRS"), Some(IommuKind::AmdVi));
        assert_eq!(identify_iommu_signature(b"APIC"), None);
    }
}
