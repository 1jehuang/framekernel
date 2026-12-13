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

/// Configuration-space dword accessor. Production: port I/O mechanism #1
/// (`x86_64::Ports`). Kani: a model function with BAR/command semantics.
pub(crate) trait ConfigSpace {
    fn read(&mut self, bus: u8, dev: u8, func: u8, offset: u8) -> u32;
    fn write(&mut self, bus: u8, dev: u8, func: u8, offset: u8, val: u32);
}

/// Mechanism #1 CONFIG_ADDRESS: enable bit, bus/dev/func, dword-aligned offset.
/// Verus-proved well formed and injective (root `crates/hal/verus/pci_cfg.rs`).
#[path = "pci_cfg.rs"]
mod cfg_addr;
#[allow(unused_imports)] // used by the port-I/O backend and Kani `proofs`
pub(crate) use cfg_addr::config_address;
use cfg_addr::{bar_lo, cap_next, decode_off, msix_enable_masked, msix_table_size};

/// Read only Command: the upper half of this dword is Status, including
/// write-one-to-clear error flags that must not be echoed by command updates.
fn command_with<C: ConfigSpace>(c: &mut C, d: &PciDevice) -> u32 {
    c.read(d.bus, d.dev, d.func, 0x04) & 0xffff
}

/// Set Memory Space + Bus Master in the command register, nothing else.
pub(crate) fn enable_bus_master_with<C: ConfigSpace>(c: &mut C, d: &PciDevice) {
    let cmd = command_with(c, d);
    c.write(d.bus, d.dev, d.func, 0x04, cmd | 0x6);
}

/// BAR sizing with decode disabled; restores BAR(s) and command afterwards.
pub(crate) fn probe_bar_with<C: ConfigSpace>(c: &mut C, d: &PciDevice, idx: u8) -> (u32, u64) {
    if idx > 5 {
        return (0, 0);
    }
    let off = 0x10 + idx * 4;
    let cmd = command_with(c, d);
    c.write(d.bus, d.dev, d.func, 0x04, decode_off(cmd));
    let raw = c.read(d.bus, d.dev, d.func, off);
    c.write(d.bus, d.dev, d.func, off, 0xFFFF_FFFF);
    let lo = c.read(d.bus, d.dev, d.func, off);
    c.write(d.bus, d.dev, d.func, off, raw);
    let mut size_mask: u64 = if raw & 1 == 1 {
        (lo & !0x3) as u64 | 0xFFFF_FFFF_0000_0000
    } else {
        (lo & !0xF) as u64 | 0xFFFF_FFFF_0000_0000
    };
    let is64 = raw & 1 == 0 && (raw & 0x6) == 0x4 && idx < 5;
    if is64 {
        let rawhi = c.read(d.bus, d.dev, d.func, off + 4);
        c.write(d.bus, d.dev, d.func, off + 4, 0xFFFF_FFFF);
        let hi = c.read(d.bus, d.dev, d.func, off + 4);
        c.write(d.bus, d.dev, d.func, off + 4, rawhi);
        size_mask = ((hi as u64) << 32) | (lo & !0xF) as u64;
    }
    c.write(d.bus, d.dev, d.func, 0x04, cmd);
    // A 64-bit BAR of exactly 4 GiB has an all-zero low size field, so only
    // 32-bit BARs treat `0xFFFF_FFFF_0000_0000` as "unimplemented".
    let unimplemented = if is64 {
        size_mask == 0
    } else {
        size_mask == 0xFFFF_FFFF_0000_0000 || lo == 0
    };
    let size = if unimplemented {
        0
    } else {
        (!size_mask).wrapping_add(1)
    };
    (raw, size)
}

/// Walk the capability list (bounded) and set MSI-X Enable + Function Mask only.
pub(crate) fn enable_msix_masked_with<C: ConfigSpace>(c: &mut C, d: &PciDevice) -> Option<u16> {
    if (c.read(d.bus, d.dev, d.func, 0x04) >> 16) & 0x10 == 0 {
        return None;
    }
    let mut ptr = (c.read(d.bus, d.dev, d.func, 0x34) & 0xFC) as u8;
    for _ in 0..48 {
        if ptr < 0x40 {
            return None;
        }
        let hdr = c.read(d.bus, d.dev, d.func, ptr);
        if hdr & 0xFF == 0x11 {
            ptr.checked_add(8)?; // header, table and PBA must fit conventional config space
            let masked = msix_enable_masked(hdr);
            c.write(d.bus, d.dev, d.func, ptr, masked);
            if c.read(d.bus, d.dev, d.func, ptr) != masked {
                return None;
            }
            return Some(msix_table_size(hdr));
        }
        ptr = cap_next(hdr);
    }
    None
}

/// Program and enable plain MSI (capability 0x05) with one message
/// `(addr, data)`, single vector (MME = 0), and disable legacy INTx. Returns
/// false if the function has no MSI capability.
pub(crate) fn enable_msi_with<C: ConfigSpace>(
    c: &mut C,
    d: &PciDevice,
    addr: u32,
    data: u16,
) -> bool {
    let cmd = c.read(d.bus, d.dev, d.func, 0x04);
    if (cmd >> 16) & 0x10 == 0 {
        return false;
    }
    let mut ptr = (c.read(d.bus, d.dev, d.func, 0x34) & 0xFC) as u8;
    for _ in 0..48 {
        if ptr < 0x40 {
            return false;
        }
        let hdr = c.read(d.bus, d.dev, d.func, ptr);
        if hdr & 0xFF == 0x05 {
            let is64 = (hdr >> 16) & 0x80 != 0;
            let Some(data_off) = ptr.checked_add(if is64 { 12 } else { 8 }) else {
                return false; // Reject before any write, including disabling MSI.
            };
            // Disabled while programming: Enable off, MME = 0.
            c.write(d.bus, d.dev, d.func, ptr, hdr & !(0x0071 << 16));
            c.write(d.bus, d.dev, d.func, ptr + 4, addr);
            if is64 {
                c.write(d.bus, d.dev, d.func, ptr + 8, 0);
            }
            let old = c.read(d.bus, d.dev, d.func, data_off);
            c.write(
                d.bus,
                d.dev,
                d.func,
                data_off,
                (old & 0xFFFF_0000) | data as u32,
            );
            // INTx Disable (command bit 10), then MSI Enable.
            c.write(d.bus, d.dev, d.func, 0x04, (cmd & 0xFFFF) | (1 << 10));
            c.write(
                d.bus,
                d.dev,
                d.func,
                ptr,
                (hdr & !(0x0070 << 16)) | (0x0001 << 16),
            );
            return true;
        }
        ptr = cap_next(hdr);
    }
    false
}

/// Locate the MSI-X capability: (config offset, table size, table BIR, table offset).
fn msix_cap_with<C: ConfigSpace>(c: &mut C, d: &PciDevice) -> Option<(u8, u16, u8, u32)> {
    if (c.read(d.bus, d.dev, d.func, 0x04) >> 16) & 0x10 == 0 {
        return None;
    }
    let mut ptr = (c.read(d.bus, d.dev, d.func, 0x34) & 0xFC) as u8;
    for _ in 0..48 {
        if ptr < 0x40 {
            return None;
        }
        let hdr = c.read(d.bus, d.dev, d.func, ptr);
        if hdr & 0xFF == 0x11 {
            ptr.checked_add(8)?; // includes the PBA dword
            let t = c.read(d.bus, d.dev, d.func, ptr + 4);
            return Some((
                ptr,
                (((hdr >> 16) & 0x7FF) + 1) as u16,
                (t & 7) as u8,
                t & !7,
            ));
        }
        ptr = cap_next(hdr);
    }
    None
}

/// Physical address and size of the MSI-X table, from its BAR (64-bit aware).
/// `None` when there is no MSI-X capability or the BIR names an unassigned BAR.
pub(crate) fn msix_table_with<C: ConfigSpace>(c: &mut C, d: &PciDevice) -> Option<(u64, u16)> {
    let (_, n, bir, off) = msix_cap_with(c, d)?;
    let table = bar_base_with(c, d, bir)?.checked_add(u64::from(off))?;
    table.checked_add(u64::from(n) * 16 - 1)?; // last byte of the last entry
    Some((table, n))
}

/// Physical base of memory BAR `bir` (64-bit aware); `None` for I/O, out-of-range
/// or unassigned BARs.
pub(crate) fn bar_base_with<C: ConfigSpace>(c: &mut C, d: &PciDevice, bir: u8) -> Option<u64> {
    // Type 1 bridges have just two BAR dwords; offsets after BAR1 hold
    // bus numbers and forwarding windows. Ignore the multifunction bit.
    let slots = match (c.read(d.bus, d.dev, d.func, 0x0c) >> 16) & 0x7f {
        0 => 6,
        1 => 2,
        _ => return None,
    };
    if bir >= slots {
        return None;
    }
    // Walk BAR starts: the upper half of a 64-bit BAR is address data,
    // even when its low bits look like a valid standalone BAR.
    let mut i = 0;
    while i <= bir {
        let off = 0x10 + i * 4;
        let lo = c.read(d.bus, d.dev, d.func, off);
        let wide = lo & 7 == 4;
        if i == bir {
            let mut base = u64::from(lo & !0xf);
            match lo & 7 {
                0 => (),
                2 if base < (1 << 20) => (),
                4 if i + 1 < slots => {
                    base |= u64::from(c.read(d.bus, d.dev, d.func, off + 4)) << 32
                }
                _ => return None,
            }
            return (base != 0).then_some(base);
        }
        i += if wide { 2 } else { 1 };
    }
    None
}

/// Clear the MSI-X Function Mask, keeping Enable set (per-vector masks then gate
/// delivery). A failed readback does not imply the write was undone.
pub(crate) fn msix_unmask_function_with<C: ConfigSpace>(c: &mut C, d: &PciDevice) -> bool {
    let Some((ptr, count, ..)) = msix_cap_with(c, d) else {
        return false;
    };
    let hdr = c.read(d.bus, d.dev, d.func, ptr);
    // Unmask must not implicitly enable a disabled or changed capability.
    if hdr & 0xff != 0x11 || hdr >> 30 != 3 || msix_table_size(hdr) != count {
        return false;
    }
    let unmasked = hdr & !(1 << 30);
    c.write(d.bus, d.dev, d.func, ptr, unmasked);
    c.read(d.bus, d.dev, d.func, ptr) == unmasked
}

/// Program memory BAR `idx` with decode off, then enable memory decode.
pub(crate) fn assign_bar_with<C: ConfigSpace>(c: &mut C, d: &mut PciDevice, idx: u8, addr: u64) {
    if idx > 5 {
        return;
    }
    let off = 0x10 + idx * 4;
    let cmd = command_with(c, d);
    c.write(d.bus, d.dev, d.func, 0x04, decode_off(cmd));
    let raw = c.read(d.bus, d.dev, d.func, off);
    c.write(d.bus, d.dev, d.func, off, bar_lo(addr, raw));
    if (raw & 0x6) == 0x4 && idx < 5 {
        c.write(d.bus, d.dev, d.func, off + 4, (addr >> 32) as u32);
    }
    c.write(d.bus, d.dev, d.func, 0x04, cmd | 0x2);
    if idx == 0 {
        d.bar0 = addr;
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
        let addr = config_address(bus, dev, func, offset);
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
        let addr = config_address(bus, dev, func, offset);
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
        enable_bus_master_with(&mut Ports, dev)
    }

    /// Read one dword of PCI configuration space (side-effect free for the
    /// standard header registers the kernel inspects).
    pub fn read_config(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
        // SAFETY: Configuration Mechanism #1 reads of header dwords have no side effects.
        unsafe { config_read_u32(bus, dev, func, offset) }
    }

    /// Port I/O Configuration Mechanism #1 backend for the generic protocols.
    struct Ports;
    impl ConfigSpace for Ports {
        #[inline]
        fn read(&mut self, bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
            // SAFETY: Mechanism #1 dword access to a function the caller enumerated;
            // the generic protocol only touches header, BAR and capability dwords.
            unsafe { config_read_u32(bus, dev, func, offset) }
        }
        #[inline]
        fn write(&mut self, bus: u8, dev: u8, func: u8, offset: u8, val: u32) {
            // SAFETY: as `read`; the written values are fixed by the Kani-proved
            // protocols in `super` (decode off while sizing, restore afterwards).
            unsafe { config_write_u32(bus, dev, func, offset, val) }
        }
    }

    pub fn probe_bar(d: &PciDevice, idx: u8) -> (u32, u64) {
        probe_bar_with(&mut Ports, d, idx)
    }

    pub fn enable_msix_masked(d: &PciDevice) -> Option<u16> {
        enable_msix_masked_with(&mut Ports, d)
    }

    pub fn assign_bar(d: &mut PciDevice, idx: u8, addr: u64) {
        assign_bar_with(&mut Ports, d, idx, addr)
    }

    pub fn msix_table(d: &PciDevice) -> Option<(u64, u16)> {
        msix_table_with(&mut Ports, d)
    }

    pub fn bar_base(d: &PciDevice, bir: u8) -> Option<u64> {
        bar_base_with(&mut Ports, d, bir)
    }

    pub fn msix_unmask_function(d: &PciDevice) -> bool {
        msix_unmask_function_with(&mut Ports, d)
    }

    pub fn enable_msi(d: &PciDevice, addr: u32, data: u16) -> bool {
        enable_msi_with(&mut Ports, d, addr, data)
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

/// Both drivers route vectors 0 and 1. Never expose stale firmware routes
/// when clearing Function Mask: set Vector Mask on every other entry.
pub(crate) fn write_msix_pair(
    count: u16,
    addr: u32,
    data: u32,
    mut write: impl FnMut(u64, u32),
) -> bool {
    if !(2..=2048).contains(&count) {
        return false;
    }
    for v in 0..u64::from(count) {
        let entry = 16 * v;
        if v < 2 {
            for (i, val) in [addr, 0, data, 0].into_iter().enumerate() {
                write(entry + 4 * i as u64, val);
            }
        } else {
            write(entry + 12, 1);
        }
    }
    true
}

/// MSI-X table physical address and entry count; reject spans outside the direct map.
pub fn msix_table(d: &PciDevice) -> Option<(u64, u16)> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::msix_table(d).filter(|&(base, count)| {
            cfg_addr::msix_fits(base, count, crate::phys::KERNEL_SCRATCH_BASE - crate::phys::DIRECT_MAP_BASE)
        })
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = d;
        None
    }
}

/// Physical base of memory BAR `bir`; `None` if absent, I/O, or unassigned.
pub fn bar_base(d: &PciDevice, bir: u8) -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::bar_base(d, bir)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (d, bir);
        None
    }
}

/// Program and enable single-vector MSI with `(addr, data)`; INTx off.
pub fn enable_msi(d: &PciDevice, addr: u32, data: u16) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::enable_msi(d, addr, data)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (d, addr, data);
        false
    }
}

/// Clear the MSI-X function mask (Enable stays set). True requires an exact
/// header readback. False does not guarantee the function is still masked.
pub fn msix_unmask_function(d: &PciDevice) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::msix_unmask_function(d)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = d;
        false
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
    assign_unassigned_bar(d, 0, bridges, used)
}

/// Assign memory BAR `bir` (left at zero by firmware) inside its nearest
/// upstream bridge window: 64-bit prefetchable BARs go to the prefetchable
/// window, others to the non-prefetchable one. c8a.metal UEFI firmware leaves
/// the ENA device-memory BAR2 (LLQ rings) unassigned, so LLQ needs this.
pub fn assign_unassigned_bar(
    d: &mut PciDevice,
    bir: u8,
    bridges: &[PciBridge],
    used: &[(u64, u64)],
) -> Result<u64, &'static str> {
    if bir > 5 {
        return Err("BAR index out of range");
    }
    let (raw, size) = probe_bar(d, bir);
    if size == 0 || raw & 1 == 1 {
        return Err("BAR unimplemented or I/O");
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
    let addr = place_bar(win, size, used).ok_or("BAR does not fit upstream window")?;
    if addr + size - 1 > win.1 || (!is64 && addr + size > 1 << 32) {
        return Err("BAR does not fit upstream window");
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::assign_bar(d, bir, addr);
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
        let n = x86_64::enumerate(out);
        crate::boottime::mark(crate::boottime::Phase::PciScan);
        n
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

    struct Cfg([u32; 64]);
    impl ConfigSpace for Cfg {
        fn read(&mut self, _b: u8, _d: u8, _f: u8, off: u8) -> u32 {
            self.0[off as usize / 4]
        }
        fn write(&mut self, _b: u8, _d: u8, _f: u8, off: u8, val: u32) {
            self.0[off as usize / 4] = val;
        }
    }

    #[test]
    fn bar_lookup_only_accepts_complete_memory_bar_starts() {
        let mut c = Cfg([0; 64]);
        c.0[4..10].copy_from_slice(&[0x1004, 0x2004, 0x3000, 0x4006, 0x5001, 0x6004]);
        let dev = PciDevice::EMPTY;
        assert_eq!(bar_base_with(&mut c, &dev, 0), Some(0x2004_0000_1000));
        assert_eq!(bar_base_with(&mut c, &dev, 2), Some(0x3000));
        for idx in [1, 3, 4, 5, 6] {
            assert_eq!(bar_base_with(&mut c, &dev, idx), None);
        }
    }

    #[test]
    fn bridge_forwarding_registers_are_not_memory_bars() {
        let mut c = Cfg([0; 64]);
        let dev = PciDevice::EMPTY;
        c.0[3] = 0x81 << 16; // multifunction bridge
        c.0[4..10].copy_from_slice(&[0x2000, 0x3004, 0x4000, 0x5000, 0x6000, 0x7000]);
        assert_eq!(bar_base_with(&mut c, &dev, 0), Some(0x2000));
        for idx in 1..6 {
            assert_eq!(bar_base_with(&mut c, &dev, idx), None);
        }
        c.0[4] = 0x2004;
        c.0[5] = 1;
        assert_eq!(bar_base_with(&mut c, &dev, 0), Some(0x1_0000_2000));
        c.0[3] = 2 << 16; // unsupported CardBus layout
        assert_eq!(bar_base_with(&mut c, &dev, 0), None);
    }

    #[test]
    fn msix_pair_masks_every_unused_entry() {
        for count in [0, 1, 2049, u16::MAX] {
            assert!(!write_msix_pair(count, 1, 2, |_, _| panic!()));
        }
        for count in 2..=2048 {
            let mut next = 0;
            assert!(write_msix_pair(count, 17, 31, |offset, value| {
                if next < 8 {
                    assert_eq!(offset, next * 4);
                    assert_eq!(value, [17, 0, 31, 0][next as usize % 4]);
                } else {
                    assert_eq!(offset, (next - 6) * 16 + 12);
                    assert_eq!(value, 1);
                }
                next += 1;
            }));
            assert_eq!(next, u64::from(count) + 6);
        }
    }

    #[test]
    fn msix_enable_requires_matching_readback() {
        struct Changed(Cfg, u32);
        impl ConfigSpace for Changed {
            fn read(&mut self, b: u8, d: u8, f: u8, off: u8) -> u32 {
                self.0.read(b, d, f, off)
            }
            fn write(&mut self, b: u8, d: u8, f: u8, off: u8, val: u32) {
                self.0.write(b, d, f, off, val ^ self.1);
            }
        }
        for delta in [0, 1 << 31, 1 << 30, 1 << 16, 1] {
            let mut cfg = Cfg([0; 64]);
            cfg.0[1] = 1 << 20;
            cfg.0[0x34 / 4] = 0x50;
            cfg.0[0x50 / 4] = 0x0001_0011;
            let result = enable_msix_masked_with(&mut Changed(cfg, delta), &PciDevice::EMPTY);
            assert_eq!(result, (delta == 0).then_some(2));
            let mut masked = Cfg([0; 64]);
            masked.0[1] = 1 << 20;
            masked.0[0x34 / 4] = 0x50;
            masked.0[0x50 / 4] = 0xc001_0011;
            let ok = msix_unmask_function_with(&mut Changed(masked, delta), &PciDevice::EMPTY);
            assert_eq!(ok, delta == 0);
        }
    }

    /// MSI-X table lookup (64-bit BAR 2 + offset) and function-unmask keep Enable.
    #[test]
    fn msix_table_and_function_unmask() {
        let mut c = Cfg([0; 64]);
        c.0[1] = 0x0010_0006; // status: capability list
        c.0[0x34 / 4] = 0x50;
        c.0[0x50 / 4] = 0xC083_0011; // MSI-X, enable+mask, 132 entries, next 0
        c.0[0x54 / 4] = 0x2000 | 2; // table at BAR2 + 0x2000
        c.0[(0x10 + 8) / 4] = 0x8100_000C; // 64-bit prefetchable mem
        c.0[(0x10 + 12) / 4] = 0x1;
        let d = PciDevice::EMPTY;
        assert_eq!(msix_table_with(&mut c, &d), Some((0x1_8100_2000, 132)));
        assert!(msix_unmask_function_with(&mut c, &d));
        assert_eq!(c.0[0x50 / 4] >> 16, 0x8083);
        c.0[(0x10 + 8) / 4] = 0; // unassigned BAR
        c.0[(0x10 + 12) / 4] = 0;
        assert_eq!(msix_table_with(&mut c, &d), None);
    }

    #[test]
    fn unmask_does_not_enable_a_disabled_function() {
        let mut c = Cfg([0; 64]);
        c.0[1] = 0x0010_0006;
        c.0[0x34 / 4] = 0x50;
        c.0[0x50 / 4] = 0x4000_0011;
        let before = c.0;
        assert!(!msix_unmask_function_with(&mut c, &PciDevice::EMPTY));
        assert_eq!(before, c.0);
    }

    #[test]
    fn truncated_interrupt_caps_leave_configuration_unchanged() {
        let dev = PciDevice::EMPTY;
        for (ptr, hdr, msix) in [
            (0xfc, 5, false),
            (0xf8, 0x0080_0005, false),
            (0xf8, 0x11, true),
        ] {
            let mut c = Cfg([0; 64]);
            c.0[1] = 0x0010_0006;
            c.0[0x34 / 4] = ptr;
            c.0[ptr as usize / 4] = hdr;
            let before = c.0;
            if msix {
                assert_eq!(enable_msix_masked_with(&mut c, &dev), None);
                assert_eq!(msix_table_with(&mut c, &dev), None);
                assert!(!msix_unmask_function_with(&mut c, &dev));
            } else {
                assert!(!enable_msi_with(&mut c, &dev, 0xfee00000, 64));
            }
            assert_eq!(c.0, before);
        }
    }

    #[test]
    fn msix_span_excludes_scratch_and_wraparound() {
        let limit = crate::phys::KERNEL_SCRATCH_BASE - crate::phys::DIRECT_MAP_BASE;
        for n in 1..=2048u16 {
            let end_fit = limit - 16 * u64::from(n);
            assert!(cfg_addr::msix_fits(end_fit, n, limit));
            for bad in [0, end_fit - 4, end_fit + 8, limit, u64::MAX - 7] {
                assert!(!cfg_addr::msix_fits(bad, n, limit));
            }
        }
        for n in [0, 2049] {
            assert!(!cfg_addr::msix_fits(8, n, limit));
        }
    }

    #[test]
    fn msix_table_requires_entire_physical_extent() {
        let mut c = Cfg([0; 64]);
        c.0[1] = 0x0010_0006;
        c.0[0x34 / 4] = 0xf4;
        c.0[0xf4 / 4] = 0x11;
        c.0[0x10 / 4] = 0xffff_fff4;
        c.0[0x14 / 4] = u32::MAX;
        assert_eq!(
            msix_table_with(&mut c, &PciDevice::EMPTY),
            Some((u64::MAX - 15, 1))
        );
        c.0[0xf4 / 4] |= 1 << 16;
        assert_eq!(msix_table_with(&mut c, &PciDevice::EMPTY), None);
        c.0[0xf8 / 4] = 16;
        assert_eq!(msix_table_with(&mut c, &PciDevice::EMPTY), None);
    }

    /// MSI programming: 64-bit cap gets addr/upper=0/data at +12, MME cleared,
    /// Enable set, INTx disabled; 32-bit cap puts data at +8; no cap -> false.
    #[test]
    fn msi_enable_programs_message() {
        let mut c = Cfg([0; 64]);
        c.0[1] = 0x0010_0006;
        c.0[0x34 / 4] = 0x50;
        c.0[0x50 / 4] = 0x00A0_0005; // MSI, 64-bit, MME=2 (must be cleared), next 0
        c.0[0x5C / 4] = 0xBEEF_0000;
        let d = PciDevice::EMPTY;
        assert!(enable_msi_with(&mut c, &d, 0xFEE0_1000, 0x00F5));
        assert_eq!(c.0[0x54 / 4], 0xFEE0_1000);
        assert_eq!(c.0[0x58 / 4], 0);
        assert_eq!(c.0[0x5C / 4], 0xBEEF_00F5);
        assert_eq!(c.0[0x50 / 4] >> 16, 0x0081);
        assert_ne!(c.0[1] & (1 << 10), 0);
        c.0[1] = 0x0010_0006; // status is RW1C; the mock does not keep it
        c.0[0x50 / 4] = 0x0000_0005; // 32-bit
        assert!(enable_msi_with(&mut c, &d, 0xFEE0_0000, 0x22));
        assert_eq!(c.0[0x58 / 4] & 0xFFFF, 0x22);
        c.0[1] = 0x0010_0006;
        c.0[0x50 / 4] = 0x0000_0011; // MSI-X only
        assert!(!enable_msi_with(&mut c, &d, 0xFEE0_0000, 0x22));
    }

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

#[cfg(kani)]
mod proofs {
    use super::*;

    /// One PCI function: command register, one BAR (32- or 64-bit memory),
    /// hardware size mask semantics, and a decode-safety monitor.
    struct Model {
        cmd: u32,
        idx: u8,
        bar_lo: u32,
        bar_hi: u32,
        is64: bool,
        size_log2: u32,
        /// A BAR was written while memory/IO decode was enabled.
        decode_violation: bool,
        /// A dword other than command/BAR was written.
        stray_write: bool,
    }

    impl Model {
        fn mask(&self) -> u64 {
            !((1u64 << self.size_log2) - 1)
        }
    }

    impl ConfigSpace for Model {
        fn read(&mut self, _b: u8, _d: u8, _f: u8, off: u8) -> u32 {
            let lo = 0x10 + self.idx * 4;
            if off == 0x04 {
                self.cmd
            } else if off == lo {
                self.bar_lo
            } else if self.is64 && off == lo + 4 {
                self.bar_hi
            } else {
                kani::any()
            }
        }
        fn write(&mut self, _b: u8, _d: u8, _f: u8, off: u8, val: u32) {
            let lo = 0x10 + self.idx * 4;
            if off == 0x04 {
                // Model every upper bit as W1C, a conservative monitor for
                // command-only writes (real status also has read-only bits).
                self.cmd = (self.cmd & !val & 0xffff_0000) | (val & 0xffff);
            } else if off == lo || (self.is64 && off == lo + 4) {
                if self.cmd & 0x3 != 0 {
                    self.decode_violation = true;
                }
                let m = self.mask();
                if off == lo {
                    self.bar_lo = (val & (m as u32) & !0xF) | (self.bar_lo & 0xF);
                } else {
                    self.bar_hi = val & ((m >> 32) as u32);
                }
            } else {
                self.stray_write = true;
            }
        }
    }

    fn any_model() -> Model {
        let idx: u8 = kani::any();
        kani::assume(idx < 5);
        let is64: bool = kani::any();
        let size_log2: u32 = kani::any();
        kani::assume(size_log2 >= 4 && size_log2 <= if is64 { 40 } else { 31 });
        let base: u64 = kani::any();
        let m = !((1u64 << size_log2) - 1);
        let base = base & m & if is64 { u64::MAX } else { 0xFFFF_FFFF };
        Model {
            cmd: kani::any(),
            idx,
            bar_lo: (base as u32 & !0xF) | if is64 { 0x4 } else { 0x0 },
            bar_hi: (base >> 32) as u32,
            is64,
            size_log2,
            decode_violation: false,
            stray_write: false,
        }
    }

    #[kani::proof]
    fn prove_bus_master_preserves_status() {
        let mut m = any_model();
        let before = m.cmd;
        enable_bus_master_with(&mut m, &PciDevice::EMPTY);
        assert_eq!(m.cmd, before | 6);
        assert!(!m.stray_write);
    }

    /// @proves_module:pci
    /// Production `probe_bar_with` (driven by the port-I/O backend on metal):
    /// writes all-ones only with decode off, touches only command/BAR dwords,
    /// restores command and BAR exactly, and returns the true BAR size.
    #[kani::proof]
    fn prove_probe_bar_restores_and_sizes() {
        let mut m = any_model();
        let (cmd0, lo0, hi0) = (m.cmd, m.bar_lo, m.bar_hi);
        let d = PciDevice::EMPTY;
        let idx = m.idx;
        let (raw, size) = probe_bar_with(&mut m, &d, idx);
        assert!(!m.decode_violation);
        assert!(!m.stray_write);
        assert_eq!(m.cmd, cmd0);
        assert_eq!(m.bar_lo, lo0);
        assert_eq!(m.bar_hi, hi0);
        assert_eq!(raw, lo0);
        assert_eq!(size, 1u64 << m.size_log2);
    }

    /// @proves_module:pci
    /// Production `assign_bar_with`: decode off while programming, only the
    /// address bits change, and afterwards only Memory Space is newly enabled.
    #[kani::proof]
    fn prove_assign_bar_decode_off_and_preserves_flags() {
        let mut m = any_model();
        let (cmd0, lo0) = (m.cmd, m.bar_lo);
        let addr: u64 = kani::any();
        let mut d = PciDevice::EMPTY;
        let idx = m.idx;
        assign_bar_with(&mut m, &mut d, idx, addr);
        assert!(!m.decode_violation);
        assert!(!m.stray_write);
        assert_eq!(m.cmd, cmd0 | 0x2);
        assert_eq!(m.bar_lo & 0xF, lo0 & 0xF);
        if idx == 0 {
            assert_eq!(d.bar0, addr);
        }
    }

    /// Arbitrary device returning arbitrary capability dwords; records writes.
    struct Caps<const UNMASK: bool> {
        last_read: Option<(u8, u32)>,
        last_write: Option<(u8, u32)>,
        writes: u32,
        bad_write: bool,
    }

    impl<const UNMASK: bool> ConfigSpace for Caps<UNMASK> {
        fn read(&mut self, _b: u8, _d: u8, _f: u8, off: u8) -> u32 {
            let v: u32 = kani::any();
            self.last_read = Some((off, v));
            v
        }
        fn write(&mut self, _b: u8, _d: u8, _f: u8, off: u8, val: u32) {
            self.writes += 1;
            match self.last_read {
                Some((o, v))
                    if UNMASK
                        && o == off
                        && (0x40..=0xf4).contains(&off)
                        && v & 0xff == 0x11
                        && v >> 30 == 3
                        && val == v & !(1 << 30) => {}
                Some((o, v))
                    if !UNMASK
                        && o == off
                        && off <= 0xf4
                        && v & 0xFF == 0x11
                        && val == v | 0xC000_0000 => {}
                _ => self.bad_write = true,
            }
            self.last_write = Some((off, val));
            self.last_read = None;
        }
    }

    /// @proves_module:pci
    /// Production `enable_msix_masked_with` against an arbitrary (malicious)
    /// capability list: terminates, writes at most one dword, and that write is
    /// a complete MSI-X capability’s Message Control with only Enable + Function Mask added.
    #[kani::proof]
    #[kani::unwind(50)]
    fn prove_msix_enable_only_sets_enable_and_mask() {
        let mut c = Caps::<false> {
            last_read: None,
            last_write: None,
            writes: 0,
            bad_write: false,
        };
        let r = enable_msix_masked_with(&mut c, &PciDevice::EMPTY);
        assert!(c.writes <= 1);
        assert!(!c.bad_write);
        if let Some(n) = r {
            assert!(n >= 1 && n <= 2048);
            assert_eq!(c.writes, 1);
            assert_eq!(c.last_read, c.last_write);
            let (_, observed) = c.last_read.unwrap();
            assert_eq!(observed >> 30, 3);
            assert_eq!(n, ((observed >> 16) & 2047) as u16 + 1);
        }
    }

    /// @proves_module:pci
    /// Rejection before submission writes nothing. Once submitted, success
    /// requires a matching readback even if every read changes independently.
    #[kani::proof]
    #[kani::unwind(50)]
    fn prove_msix_unmask_preserves_enable() {
        let mut c = Caps::<true> {
            last_read: None,
            last_write: None,
            writes: 0,
            bad_write: false,
        };
        let ok = msix_unmask_function_with(&mut c, &PciDevice::EMPTY);
        assert!(c.writes <= 1);
        assert_eq!(ok, c.writes == 1 && c.last_read == c.last_write);
        assert!(!c.bad_write);
        kani::cover!(ok);
        kani::cover!(!ok && c.writes == 0);
        kani::cover!(!ok && c.writes == 1);
    }

    /// @proves_module:pci
    /// CONFIG_ADDRESS encoding is injective over (bus, dev<32, func<8, dword)
    /// and never sets reserved bits 24..30 or the low two bits.
    #[kani::proof]
    fn prove_config_address_injective() {
        let (b1, d1, f1, o1): (u8, u8, u8, u8) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let (b2, d2, f2, o2): (u8, u8, u8, u8) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        kani::assume(d1 < 32 && d2 < 32 && f1 < 8 && f2 < 8);
        let a1 = config_address(b1, d1, f1, o1);
        assert!(a1 & 0x8000_0000 != 0 && a1 & 0x7F00_0003 == 0);
        if a1 == config_address(b2, d2, f2, o2) {
            assert!(b1 == b2 && d1 == d2 && f1 == f2 && o1 & 0xFC == o2 & 0xFC);
        }
    }
}
