//! Minimal NVMe PCIe controller MMIO probe (shared by QEMU `-device nvme` and AWS Nitro `.metal`).

use crate::pci::PciDevice;

#[derive(Debug, Clone, Copy)]
pub struct NvmeInfo {
    pub bar0_phys: u64,
    pub version_major: u16,
    pub version_minor: u8,
    pub version_tertiary: u8,
    pub max_queue_entries: u16,
}

/// Probe an NVMe controller's BAR0 MMIO `CAP` (0x00) and `VS` (0x08) registers.
pub fn probe_controller(dev: &PciDevice) -> Option<NvmeInfo> {
    if !dev.is_nvme() {
        return None;
    }
    let bar0_phys = dev.bar0;
    if bar0_phys == 0 {
        return None;
    }

    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        // SAFETY: Under UEFI identity mapping, `bar0_phys` is the NVMe controller's
        // MMIO register block (`CAP` at +0x00, `VS` at +0x08).
        let (cap, vs) = unsafe {
            let cap = core::ptr::read_volatile(bar0_phys as *const u64);
            let vs = core::ptr::read_volatile((bar0_phys + 0x08) as *const u32);
            (cap, vs)
        };
        Some(NvmeInfo {
            bar0_phys,
            version_major: (vs >> 16) as u16,
            version_minor: ((vs >> 8) & 0xFF) as u8,
            version_tertiary: (vs & 0xFF) as u8,
            max_queue_entries: ((cap & 0xFFFF) as u16).saturating_add(1),
        })
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        Some(NvmeInfo {
            bar0_phys,
            version_major: 1,
            version_minor: 4,
            version_tertiary: 0,
            max_queue_entries: 64,
        })
    }
}
