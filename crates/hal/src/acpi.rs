//! Minimal ACPI RSDP -> XSDT/RSDT -> MADT parser for Local APIC and CPU topology discovery.

pub const MAX_CPUS: usize = 256;

#[derive(Debug, Clone, Copy)]
pub struct CpuTopology {
    pub lapic_addr: u64,
    pub apic_ids: [u8; MAX_CPUS],
    pub cpu_count: usize,
}

impl CpuTopology {
    pub const fn empty() -> Self {
        Self {
            lapic_addr: 0xFEE0_0000,
            apic_ids: [0; MAX_CPUS],
            cpu_count: 0,
        }
    }

    pub fn apic_ids(&self) -> &[u8] {
        &self.apic_ids[..self.cpu_count]
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV1 {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_addr: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct RsdpV2 {
    v1: RsdpV1,
    length: u32,
    xsdt_addr: u64,
    ext_checksum: u8,
    _reserved: [u8; 3],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct SdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: u32,
    creator_revision: u32,
}

/// Parse ACPI RSDP and MADT to discover the Local APIC base address and enabled CPU APIC IDs.
pub fn parse_topology(rsdp_addr: u64) -> Option<CpuTopology> {
    if rsdp_addr == 0 {
        return None;
    }
    // SAFETY: Under UEFI identity mapping, `rsdp_addr` points to firmware-provided ACPI RSDP.
    let v1 = unsafe { core::ptr::read_unaligned(rsdp_addr as *const RsdpV1) };
    if &v1.signature != b"RSD PTR " {
        return None;
    }

    let madt_addr = if v1.revision >= 2 {
        // SAFETY: ACPI 2.0+ RSDP extends RsdpV1 with xsdt_addr.
        let v2 = unsafe { core::ptr::read_unaligned(rsdp_addr as *const RsdpV2) };
        find_table_xsdt(v2.xsdt_addr, *b"APIC")
    } else {
        find_table_rsdt(v1.rsdt_addr as u64, *b"APIC")
    }?;

    parse_madt(madt_addr)
}

fn find_table_xsdt(xsdt_addr: u64, sig: [u8; 4]) -> Option<u64> {
    if xsdt_addr == 0 {
        return None;
    }
    // SAFETY: `xsdt_addr` is a valid firmware ACPI XSDT header.
    let hdr = unsafe { core::ptr::read_unaligned(xsdt_addr as *const SdtHeader) };
    let hdr_size = core::mem::size_of::<SdtHeader>();
    if &hdr.signature != b"XSDT" || (hdr.length as usize) < hdr_size {
        return None;
    }
    let entries = (hdr.length as usize - hdr_size) / 8;
    let base = (xsdt_addr as usize) + hdr_size;
    for i in 0..entries {
        // SAFETY: Entry `i` lies within `hdr.length`.
        let addr = unsafe { core::ptr::read_unaligned((base + i * 8) as *const u64) };
        if addr == 0 {
            continue;
        }
        // SAFETY: Each XSDT entry points to a valid SDT header.
        let th = unsafe { core::ptr::read_unaligned(addr as *const SdtHeader) };
        if th.signature == sig {
            return Some(addr);
        }
    }
    None
}

fn find_table_rsdt(rsdt_addr: u64, sig: [u8; 4]) -> Option<u64> {
    if rsdt_addr == 0 {
        return None;
    }
    // SAFETY: `rsdt_addr` is a valid firmware ACPI RSDT header.
    let hdr = unsafe { core::ptr::read_unaligned(rsdt_addr as *const SdtHeader) };
    let hdr_size = core::mem::size_of::<SdtHeader>();
    if &hdr.signature != b"RSDT" || (hdr.length as usize) < hdr_size {
        return None;
    }
    let entries = (hdr.length as usize - hdr_size) / 4;
    let base = (rsdt_addr as usize) + hdr_size;
    for i in 0..entries {
        // SAFETY: Entry `i` lies within `hdr.length`.
        let addr = unsafe { core::ptr::read_unaligned((base + i * 4) as *const u32) } as u64;
        if addr == 0 {
            continue;
        }
        // SAFETY: Each RSDT entry points to a valid SDT header.
        let th = unsafe { core::ptr::read_unaligned(addr as *const SdtHeader) };
        if th.signature == sig {
            return Some(addr);
        }
    }
    None
}

fn parse_madt(madt_addr: u64) -> Option<CpuTopology> {
    // SAFETY: `madt_addr` points to the ACPI MADT ("APIC") table.
    let hdr = unsafe { core::ptr::read_unaligned(madt_addr as *const SdtHeader) };
    let hdr_size = core::mem::size_of::<SdtHeader>();
    let total_len = hdr.length as usize;
    if &hdr.signature != b"APIC" || total_len < hdr_size + 8 {
        return None;
    }

    let mut topo = CpuTopology::empty();
    // SAFETY: Bytes `hdr_size..hdr_size+4` hold the 32-bit Local APIC physical base address.
    let lapic32 =
        unsafe { core::ptr::read_unaligned(((madt_addr as usize) + hdr_size) as *const u32) };
    topo.lapic_addr = lapic32 as u64;

    let mut offset = hdr_size + 8;
    while offset + 2 <= total_len {
        let ptr = (madt_addr as usize) + offset;
        // SAFETY: `offset + 2 <= total_len` bounds-checks the MADT entry header.
        let entry_type = unsafe { *(ptr as *const u8) };
        let entry_len = unsafe { *((ptr + 1) as *const u8) } as usize;
        if entry_len < 2 || offset + entry_len > total_len {
            break;
        }

        match entry_type {
            // Type 0: Processor Local APIC
            0 if entry_len >= 8 => {
                // SAFETY: Entry length >= 8 guarantees apic_id and flags are in bounds.
                let apic_id = unsafe { *((ptr + 3) as *const u8) };
                let flags = unsafe { core::ptr::read_unaligned((ptr + 4) as *const u32) };
                // Bit 0: Processor Enabled, Bit 1: Online Capable
                if (flags & 0x3) != 0 && topo.cpu_count < MAX_CPUS {
                    topo.apic_ids[topo.cpu_count] = apic_id;
                    topo.cpu_count += 1;
                }
            }
            // Type 5: Local APIC Address Override (64-bit)
            5 if entry_len >= 12 => {
                // SAFETY: Entry length >= 12 guarantees 64-bit address is in bounds.
                topo.lapic_addr = unsafe { core::ptr::read_unaligned((ptr + 4) as *const u64) };
            }
            // Type 9: Processor Local x2APIC (used on modern AWS Nitro c7i/c8i/c8a)
            9 if entry_len >= 16 => {
                // SAFETY: Entry length >= 16 guarantees x2apic_id (offset 4) and flags (offset 8) are in bounds.
                let x2apic_id = unsafe { core::ptr::read_unaligned((ptr + 4) as *const u32) };
                let flags = unsafe { core::ptr::read_unaligned((ptr + 8) as *const u32) };
                if (flags & 0x3) != 0 && topo.cpu_count < MAX_CPUS {
                    topo.apic_ids[topo.cpu_count] = x2apic_id as u8;
                    topo.cpu_count += 1;
                }
            }
            _ => {}
        }
        offset += entry_len;
    }

    if topo.cpu_count == 0 {
        crate::kprintln!(
            "[rust-kernel] ACPI MADT warn: 0 CPUs parsed (total_len={total_len}, hdr_size={hdr_size}); dumping first entries:"
        );
        let mut off = hdr_size + 8;
        let mut shown = 0usize;
        while off + 2 <= total_len && shown < 8 {
            let ptr = (madt_addr as usize) + off;
            // SAFETY: `off + 2 <= total_len` bounds-checks the entry header.
            let et = unsafe { *(ptr as *const u8) };
            let el = unsafe { *((ptr + 1) as *const u8) } as usize;
            crate::kprintln!("[rust-kernel]   madt[{shown}] type={et} len={el}");
            if el < 2 || off + el > total_len {
                break;
            }
            off += el;
            shown += 1;
        }
        // Safe BSP fallback so single-CPU boot continues even on non-standard firmware MADT.
        topo.apic_ids[0] = 0;
        topo.cpu_count = 1;
    }

    Some(topo)
}

/// Scan ACPI XSDT/RSDT for an IOMMU remapping table (`DMAR` for Intel VT-d or `IVRS` for AMD-Vi).
/// Returns `(IommuKind, table_phys_addr)` when present on bare-metal hardware.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn find_iommu_table(rsdp_addr: u64) -> Option<(crate::mitigation::IommuKind, u64)> {
    if rsdp_addr == 0 {
        return None;
    }
    // SAFETY: `rsdp_addr` was provided by UEFI firmware as an ACPI RSDP.
    let v1 = unsafe { core::ptr::read_unaligned(rsdp_addr as *const RsdpV1) };
    if &v1.signature != b"RSD PTR " {
        return None;
    }
    let (use_xsdt, root_addr) = if v1.revision >= 2 {
        // SAFETY: Revision >= 2 guarantees RSDP v2 layout with `xsdt_address`.
        let v2 = unsafe { core::ptr::read_unaligned(rsdp_addr as *const RsdpV2) };
        if v2.xsdt_addr != 0 {
            (true, v2.xsdt_addr)
        } else {
            (false, v1.rsdt_addr as u64)
        }
    } else {
        (false, v1.rsdt_addr as u64)
    };
    if root_addr == 0 {
        return None;
    }
    for (sig, kind) in [
        (b"DMAR", crate::mitigation::IommuKind::IntelVtd),
        (b"IVRS", crate::mitigation::IommuKind::AmdVi),
    ] {
        let found = if use_xsdt {
            find_table_xsdt(root_addr, *sig)
        } else {
            find_table_rsdt(root_addr, *sig)
        };
        if let Some(addr) = found {
            return Some((kind, addr));
        }
    }
    None
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn find_iommu_table(_rsdp_addr: u64) -> Option<(crate::mitigation::IommuKind, u64)> {
    None
}
