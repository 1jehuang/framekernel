//! PCI/PCIe bus enumeration for discovering NVMe controllers and AWS ENA NICs.

pub const MAX_PCI_DEVICES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDevice {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub bar0: u64,
}

impl PciDevice {
    pub const EMPTY: Self = Self {
        bus: 0,
        dev: 0,
        func: 0,
        vendor_id: 0,
        device_id: 0,
        class: 0,
        subclass: 0,
        prog_if: 0,
        bar0: 0,
    };

    /// Standard NVMe controller (Mass Storage / Non-Volatile Memory / NVM Express).
    #[inline]
    pub const fn is_nvme(&self) -> bool {
        self.class == 0x01 && self.subclass == 0x08 && self.prog_if == 0x02
    }

    /// Amazon Elastic Network Adapter (AWS ENA, PCI Network Controller class 0x02).
    #[inline]
    pub const fn is_aws_ena(&self) -> bool {
        self.class == 0x02
            && self.vendor_id == 0x1D0F
            && (self.device_id == 0xEC20 || self.device_id == 0xEC21)
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod x86_64 {
    use core::arch::asm;

    use super::*;

    const CONFIG_ADDR: u16 = 0xCF8;
    const CONFIG_DATA: u16 = 0xCFC;

    #[inline]
    unsafe fn config_read_u32(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
        let addr: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | ((dev as u32) << 11)
            | ((func as u32) << 8)
            | ((offset as u32) & 0xFC);
        let val: u32;
        // SAFETY: Ports 0xCF8/0xCFC are the standard x86_64 PCI Configuration Mechanism #1 ports.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") CONFIG_ADDR,
                in("eax") addr,
                options(nomem, nostack, preserves_flags),
            );
            asm!(
                "in eax, dx",
                out("eax") val,
                in("dx") CONFIG_DATA,
                options(nomem, nostack, preserves_flags),
            );
        }
        val
    }

    #[inline]
    unsafe fn config_write_u32(bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
        let addr: u32 = 0x8000_0000
            | ((bus as u32) << 16)
            | ((dev as u32) << 11)
            | ((func as u32) << 8)
            | ((offset as u32) & 0xFC);
        // SAFETY: Ports 0xCF8/0xCFC are the standard x86_64 PCI Configuration Mechanism #1 ports.
        unsafe {
            asm!(
                "out dx, eax",
                in("dx") CONFIG_ADDR,
                in("eax") addr,
                options(nomem, nostack, preserves_flags),
            );
            asm!(
                "out dx, eax",
                in("dx") CONFIG_DATA,
                in("eax") val,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    /// Enable PCI Memory Space (bit 1) and Bus Master DMA (bit 2) for `dev`.
    pub fn enable_bus_master(dev: &PciDevice) {
        // SAFETY: Reading and setting Memory Space + Bus Master bits in PCI Command register (0x04).
        unsafe {
            let cmd = config_read_u32(dev.bus, dev.dev, dev.func, 0x04);
            config_write_u32(dev.bus, dev.dev, dev.func, 0x04, cmd | 0x6);
        }
    }

    /// Scan all 256 segment-0 buses and fill `out` with endpoint devices the
    /// kernel can drive. AWS `.metal` hosts put NVMe/ENA behind root ports on
    /// high bus numbers and expose hundreds of CPU uncore functions, so bridges
    /// (class 0x06), base system peripherals (0x08), signal-processing (0x11)
    /// and unassigned (0xFF) functions are skipped to keep `out` for drivable
    /// endpoints. Returns the count recorded.
    pub fn enumerate(out: &mut [PciDevice; MAX_PCI_DEVICES]) -> usize {
        let mut count = 0usize;
        for bus in 0u8..=255 {
            for dev in 0u8..32 {
                // SAFETY: Reading vendor/device ID at offset 0 for (bus, dev, 0) is always safe.
                let id0 = unsafe { config_read_u32(bus, dev, 0, 0x00) };
                let vendor0 = (id0 & 0xFFFF) as u16;
                if vendor0 == 0xFFFF {
                    continue;
                }
                // SAFETY: Header type at offset 0x0C bit 7 indicates multi-function device.
                let hdr = unsafe { config_read_u32(bus, dev, 0, 0x0C) };
                let max_func = if ((hdr >> 16) & 0x80) != 0 { 8 } else { 1 };

                for func in 0u8..max_func {
                    // SAFETY: Reading PCI config header for present device function.
                    let id = unsafe { config_read_u32(bus, dev, func, 0x00) };
                    let vendor_id = (id & 0xFFFF) as u16;
                    if vendor_id == 0xFFFF {
                        continue;
                    }
                    let device_id = ((id >> 16) & 0xFFFF) as u16;
                    let class_reg = unsafe { config_read_u32(bus, dev, func, 0x08) };
                    if matches!(class_reg >> 24, 0x06 | 0x08 | 0x11 | 0xFF) {
                        continue;
                    }
                    let bar0_lo = unsafe { config_read_u32(bus, dev, func, 0x10) };
                    let bar0 = if (bar0_lo & 0x1) == 0 && (bar0_lo & 0x6) == 0x4 {
                        // 64-bit memory BAR: combine BAR0 (low) and BAR1 (high).
                        let bar0_hi = unsafe { config_read_u32(bus, dev, func, 0x14) };
                        ((bar0_hi as u64) << 32) | ((bar0_lo & !0xFu32) as u64)
                    } else {
                        (bar0_lo & !0xFu32) as u64
                    };

                    if count < MAX_PCI_DEVICES {
                        out[count] = PciDevice {
                            bus,
                            dev,
                            func,
                            vendor_id,
                            device_id,
                            class: ((class_reg >> 24) & 0xFF) as u8,
                            subclass: ((class_reg >> 16) & 0xFF) as u8,
                            prog_if: ((class_reg >> 8) & 0xFF) as u8,
                            bar0,
                        };
                        count += 1;
                    }
                }
            }
        }
        count
    }
}

/// Enable PCI Memory Space and Bus Master DMA for `dev`.
pub fn enable_bus_master(dev: &PciDevice) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::enable_bus_master(dev);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = dev;
}

/// Enumerate PCI devices on buses 0..=7 into `out`, returning the number of devices found.
pub fn enumerate(out: &mut [PciDevice; MAX_PCI_DEVICES]) -> usize {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::enumerate(out)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = out;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_device_classification() {
        let nvme = PciDevice {
            class: 0x01,
            subclass: 0x08,
            prog_if: 0x02,
            ..PciDevice::EMPTY
        };
        assert!(nvme.is_nvme());
        assert!(!nvme.is_aws_ena());

        let ena = PciDevice {
            vendor_id: 0x1D0F,
            device_id: 0xEC20,
            class: 0x02,
            ..PciDevice::EMPTY
        };
        assert!(ena.is_aws_ena());
        assert!(!ena.is_nvme());
    }
}
