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

    /// Read one dword of PCI configuration space (side-effect free for the
    /// standard header registers the kernel inspects).
    pub fn read_config(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
        // SAFETY: Configuration Mechanism #1 reads of header dwords have no side effects.
        unsafe { config_read_u32(bus, dev, func, offset) }
    }

    /// Size BAR `idx` (0..=5) of `d`: returns `(raw, size)` where `size == 0` means
    /// unimplemented. Memory/IO decode is disabled while all-ones is written.
    pub fn probe_bar(d: &PciDevice, idx: u8) -> (u32, u64) {
        let off = 0x10 + idx * 4;
        // SAFETY: Standard BAR sizing protocol on a present function with decode
        // disabled, restoring the original BAR and command register afterwards.
        unsafe {
            let cmd = config_read_u32(d.bus, d.dev, d.func, 0x04);
            config_write_u32(d.bus, d.dev, d.func, 0x04, cmd & !0x3);
            let raw = config_read_u32(d.bus, d.dev, d.func, off);
            config_write_u32(d.bus, d.dev, d.func, off, 0xFFFF_FFFF);
            let lo = config_read_u32(d.bus, d.dev, d.func, off);
            config_write_u32(d.bus, d.dev, d.func, off, raw);
            let mut size_mask: u64 = if raw & 1 == 1 {
                (lo & !0x3) as u64 | 0xFFFF_FFFF_0000_0000
            } else {
                (lo & !0xF) as u64 | 0xFFFF_FFFF_0000_0000
            };
            if raw & 1 == 0 && (raw & 0x6) == 0x4 && idx < 5 {
                let rawhi = config_read_u32(d.bus, d.dev, d.func, off + 4);
                config_write_u32(d.bus, d.dev, d.func, off + 4, 0xFFFF_FFFF);
                let hi = config_read_u32(d.bus, d.dev, d.func, off + 4);
                config_write_u32(d.bus, d.dev, d.func, off + 4, rawhi);
                size_mask = ((hi as u64) << 32) | (lo & !0xF) as u64;
            }
            config_write_u32(d.bus, d.dev, d.func, 0x04, cmd);
            let size = if size_mask == 0xFFFF_FFFF_0000_0000 || lo == 0 {
                0
            } else {
                (!size_mask).wrapping_add(1)
            };
            (raw, size)
        }
    }

    /// Enable MSI-X with the function-wide mask set (no interrupt can be delivered).
    /// Some devices (AWS ENA) refuse I/O completion queues unless MSI-X is enabled.
    /// Returns the table size, or `None` without an MSI-X capability.
    pub fn enable_msix_masked(d: &PciDevice) -> Option<u16> {
        // SAFETY: Walks the standard capability list of a present function and sets
        // MSI-X Enable + Function Mask (bits 15/14 of Message Control) only.
        unsafe {
            if (config_read_u32(d.bus, d.dev, d.func, 0x04) >> 16) & 0x10 == 0 {
                return None;
            }
            let mut ptr = (config_read_u32(d.bus, d.dev, d.func, 0x34) & 0xFC) as u8;
            for _ in 0..48 {
                if ptr < 0x40 {
                    return None;
                }
                let hdr = config_read_u32(d.bus, d.dev, d.func, ptr);
                if hdr & 0xFF == 0x11 {
                    config_write_u32(d.bus, d.dev, d.func, ptr, hdr | (0xC000 << 16));
                    return Some((((hdr >> 16) & 0x7FF) + 1) as u16);
                }
                ptr = ((hdr >> 8) & 0xFC) as u8;
            }
            None
        }
    }

    /// Program memory BAR `idx` of `d` with `addr` (64-bit BARs also write the high
    /// dword) and update `d.bar0` when `idx == 0`. Decode is off while writing.
    pub fn assign_bar(d: &mut PciDevice, idx: u8, addr: u64) {
        let off = 0x10 + idx * 4;
        // SAFETY: Writing a firmware-unassigned BAR of a present function with decode
        // disabled; the caller picks `addr` inside the upstream bridge window.
        unsafe {
            let cmd = config_read_u32(d.bus, d.dev, d.func, 0x04);
            config_write_u32(d.bus, d.dev, d.func, 0x04, cmd & !0x3);
            let raw = config_read_u32(d.bus, d.dev, d.func, off);
            config_write_u32(
                d.bus,
                d.dev,
                d.func,
                off,
                (addr as u32 & !0xF) | (raw & 0xF),
            );
            if (raw & 0x6) == 0x4 && idx < 5 {
                config_write_u32(d.bus, d.dev, d.func, off + 4, (addr >> 32) as u32);
            }
            config_write_u32(d.bus, d.dev, d.func, 0x04, cmd | 0x2);
        }
        if idx == 0 {
            d.bar0 = addr;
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

/// Read one configuration dword (returns all-ones off bare metal).
pub fn read_config(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::read_config(bus, dev, func, offset)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (bus, dev, func, offset);
        0xFFFF_FFFF
    }
}

/// Enable MSI-X fully masked (see the x86_64 backend); `None` if absent.
pub fn enable_msix_masked(d: &PciDevice) -> Option<u16> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::enable_msix_masked(d)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = d;
        None
    }
}

/// Size BAR `idx` of `d`: `(raw, size)`.
pub fn probe_bar(d: &PciDevice, idx: u8) -> (u32, u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::probe_bar(d, idx)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (d, idx);
        (0, 0)
    }
}

/// A PCI-to-PCI bridge with its bus range and forwarding windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBridge {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub secondary: u8,
    pub subordinate: u8,
    /// Non-prefetchable memory window `[base, limit]` (`None` if disabled).
    pub mem: Option<(u64, u64)>,
    /// Prefetchable memory window `[base, limit]` (`None` if disabled).
    pub pref: Option<(u64, u64)>,
}

/// Decode a type-1 header's windows from config dwords 0x18, 0x20, 0x24, 0x28, 0x2C.
pub fn decode_bridge(bus: u8, dev: u8, func: u8, r: [u32; 5]) -> PciBridge {
    let [buses, mem, pref, pref_hi_base, pref_hi_lim] = r;
    let mem_base = ((mem & 0xFFF0) as u64) << 16;
    let mem_lim = (((mem >> 16) & 0xFFF0) as u64) << 16 | 0xF_FFFF;
    let mut pb = ((pref & 0xFFF0) as u64) << 16;
    let mut pl = (((pref >> 16) & 0xFFF0) as u64) << 16 | 0xF_FFFF;
    if pref & 0xF == 1 {
        pb |= (pref_hi_base as u64) << 32;
        pl |= (pref_hi_lim as u64) << 32;
    }
    PciBridge {
        bus,
        dev,
        func,
        secondary: (buses >> 8) as u8,
        subordinate: (buses >> 16) as u8,
        mem: (mem_base < mem_lim).then_some((mem_base, mem_lim)),
        pref: (pb < pl).then_some((pb, pl)),
    }
}

/// Collect PCI-to-PCI bridges (class 0x0604) on all buses into `out`.
pub fn bridges(out: &mut [PciBridge]) -> usize {
    let mut n = 0;
    for bus in 0u8..=255 {
        for dev in 0u8..32 {
            if read_config(bus, dev, 0, 0) & 0xFFFF == 0xFFFF {
                continue;
            }
            let multi = (read_config(bus, dev, 0, 0x0C) >> 16) & 0x80 != 0;
            for func in 0..if multi { 8 } else { 1 } {
                if read_config(bus, dev, func, 0) & 0xFFFF == 0xFFFF
                    || read_config(bus, dev, func, 0x08) >> 16 != 0x0604
                {
                    continue;
                }
                if n < out.len() {
                    let r = [0x18, 0x20, 0x24, 0x28, 0x2C].map(|o| read_config(bus, dev, func, o));
                    out[n] = decode_bridge(bus, dev, func, r);
                    n += 1;
                }
            }
        }
    }
    n
}

/// Give an AWS ENA (or any endpoint) whose firmware left BAR0 unassigned a BAR0
/// inside its nearest upstream bridge window. Legacy-BIOS Nitro `.metal` firmware
/// leaves the ENA BAR0 at zero for the OS to assign (Linux does the same via
/// `pci_assign_unassigned_resources`). Returns the chosen address.
pub fn assign_unassigned_bar0(
    d: &mut PciDevice,
    bridges: &[PciBridge],
    used: &[(u64, u64)],
) -> Result<u64, &'static str> {
    if d.bar0 != 0 {
        return Ok(d.bar0);
    }
    let (raw, size) = probe_bar(d, 0);
    if size == 0 || raw & 1 == 1 {
        return Err("BAR0 unimplemented or I/O");
    }
    let is64 = raw & 0x6 == 0x4;
    let prefetch = raw & 0x8 != 0;
    let up = bridges
        .iter()
        .filter(|b| b.secondary <= d.bus && d.bus <= b.subordinate && b.secondary != 0)
        .max_by_key(|b| b.secondary)
        .ok_or("no upstream bridge")?;
    let win = match (prefetch && is64, up.pref, up.mem) {
        (true, Some(p), _) => p,
        (_, _, Some(m)) => m,
        (_, Some(p), None) if prefetch => p,
        _ => return Err("upstream bridge has no usable window"),
    };
    let addr = place_bar(win, size, used).ok_or("BAR0 does not fit upstream window")?;
    if addr + size - 1 > win.1 || (!is64 && addr + size > 1 << 32) {
        return Err("BAR0 does not fit upstream window");
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::assign_bar(d, 0, addr);
    Ok(addr)
}

/// Lowest `size`-aligned address in inclusive window `win` whose range
/// `[addr, addr + size)` overlaps none of the inclusive `used` ranges.
pub fn place_bar(win: (u64, u64), size: u64, used: &[(u64, u64)]) -> Option<u64> {
    if size == 0 || !size.is_power_of_two() {
        return None;
    }
    let mut addr = win.0.checked_add(size - 1)? & !(size - 1);
    'retry: loop {
        let end = addr.checked_add(size - 1)?;
        if end > win.1 {
            return None;
        }
        for &(s, e) in used {
            if s <= end && addr <= e {
                addr = e.checked_add(size)? & !(size - 1);
                continue 'retry;
            }
        }
        return Some(addr);
    }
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
    fn place_bar_skips_used_ranges() {
        let win = (0xa000_0000, 0xa00f_ffff);
        assert_eq!(place_bar(win, 0x4000, &[]), Some(0xa000_0000));
        let used = [(0xa000_0000, 0xa000_3fff), (0xa000_4000, 0xa000_5fff)];
        assert_eq!(place_bar(win, 0x4000, &used), Some(0xa000_8000));
        assert_eq!(place_bar((0xa000_0000, 0xa000_3fff), 0x4000, &used), None);
        assert_eq!(place_bar(win, 0x3000, &[]), None);
    }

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

    #[test]
    fn bridge_window_decode() {
        // secondary 0x32, subordinate 0x32; mem 0xa0000000..0xa01fffff; pref 64-bit
        // 0x20_0000_0000..0x20_000f_ffff; disabled windows decode to None.
        let b = decode_bridge(
            0x31,
            0,
            0,
            [0x0032_3231, 0xa010_a000, 0x0001_0001, 0x20, 0x20],
        );
        assert_eq!((b.secondary, b.subordinate), (0x32, 0x32));
        assert_eq!(b.mem, Some((0xa000_0000, 0xa01f_ffff)));
        assert_eq!(b.pref, Some((0x20_0000_0000, 0x20_000f_ffff)));
        let off = decode_bridge(0, 1, 0, [0x0101_0000, 0x0000_fff0, 0x0001_fff1, 0, 0]);
        assert_eq!((off.mem, off.pref), (None, None));
    }
}
