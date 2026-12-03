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
    let v1 = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<RsdpV1>((rsdp_addr) as u64)) };
    if &v1.signature != b"RSD PTR " {
        return None;
    }

    let madt_addr = if v1.revision >= 2 {
        // SAFETY: ACPI 2.0+ RSDP extends RsdpV1 with xsdt_addr.
        let v2 =
            unsafe { core::ptr::read_unaligned(crate::phys::ptr::<RsdpV2>((rsdp_addr) as u64)) };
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
    let hdr =
        unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((xsdt_addr) as u64)) };
    let hdr_size = core::mem::size_of::<SdtHeader>();
    if &hdr.signature != b"XSDT" || (hdr.length as usize) < hdr_size {
        return None;
    }
    let entries = (hdr.length as usize - hdr_size) / 8;
    let base = (xsdt_addr as usize) + hdr_size;
    for i in 0..entries {
        // SAFETY: Entry `i` lies within `hdr.length`.
        let addr =
            unsafe { core::ptr::read_unaligned(crate::phys::ptr::<u64>((base + i * 8) as u64)) };
        if addr == 0 {
            continue;
        }
        // SAFETY: Each XSDT entry points to a valid SDT header.
        let th = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((addr) as u64)) };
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
    let hdr =
        unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((rsdt_addr) as u64)) };
    let hdr_size = core::mem::size_of::<SdtHeader>();
    if &hdr.signature != b"RSDT" || (hdr.length as usize) < hdr_size {
        return None;
    }
    let entries = (hdr.length as usize - hdr_size) / 4;
    let base = (rsdt_addr as usize) + hdr_size;
    for i in 0..entries {
        // SAFETY: Entry `i` lies within `hdr.length`.
        let addr =
            unsafe { core::ptr::read_unaligned(crate::phys::ptr::<u32>((base + i * 4) as u64)) }
                as u64;
        if addr == 0 {
            continue;
        }
        // SAFETY: Each RSDT entry points to a valid SDT header.
        let th = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((addr) as u64)) };
        if th.signature == sig {
            return Some(addr);
        }
    }
    None
}

/// Parse the ACPI MADT ("APIC") table at `madt_addr`.
fn parse_madt(madt_addr: u64) -> Option<CpuTopology> {
    // SAFETY: `madt_addr` points to the firmware-provided ACPI MADT table, whose
    // header is at least `size_of::<SdtHeader>()` bytes.
    let hdr =
        unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((madt_addr) as u64)) };
    let total_len = hdr.length as usize;
    if total_len < core::mem::size_of::<SdtHeader>() {
        return None;
    }
    // SAFETY: ACPI guarantees the MADT occupies `hdr.length` contiguous bytes of
    // firmware-reserved memory that stays mapped and unmodified during boot. All
    // further parsing goes through the bounds-checked safe slice parser below.
    let table =
        unsafe { core::slice::from_raw_parts(crate::phys::ptr::<u8>(madt_addr as u64), total_len) };
    let topo = parse_madt_bytes(table)?;
    if topo.cpu_count == 0 {
        crate::kprintln!(
            "[rust-kernel] ACPI MADT warn: 0 CPUs parsed (total_len={total_len}); using BSP fallback"
        );
        let mut fallback = topo;
        // Safe BSP fallback so single-CPU boot continues even on non-standard firmware MADT.
        fallback.apic_ids[0] = 0;
        fallback.cpu_count = 1;
        return Some(fallback);
    }
    Some(topo)
}

#[inline]
fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn le_u64(b: &[u8], at: usize) -> Option<u64> {
    let lo = le_u32(b, at)? as u64;
    let hi = le_u32(b, at.checked_add(4)?)? as u64;
    Some(lo | (hi << 32))
}

/// Safe, panic-free MADT parser over the raw table bytes (header included).
///
/// Firmware tables are untrusted input: arbitrary bytes never panic, never read
/// outside `table`, and never record more than `MAX_CPUS` APIC IDs. Returns
/// `None` if the signature is not `APIC` or the table is shorter than its
/// header plus the 8-byte MADT prefix. A returned topology may have
/// `cpu_count == 0`; the caller applies the BSP fallback.
pub fn parse_madt_bytes(table: &[u8]) -> Option<CpuTopology> {
    const HDR: usize = core::mem::size_of::<SdtHeader>();
    if table.len() < HDR + 8 || table.get(0..4)? != b"APIC" {
        return None;
    }
    let total_len = (le_u32(table, 4)? as usize).min(table.len());
    if total_len < HDR + 8 {
        return None;
    }
    let table = &table[..total_len];

    let mut topo = CpuTopology::empty();
    topo.lapic_addr = le_u32(table, HDR)? as u64;

    let mut offset = HDR + 8;
    while let Some(&[entry_type, len]) = table.get(offset..offset + 2) {
        let entry_len = len as usize;
        let Some(entry) = table.get(offset..offset.saturating_add(entry_len)) else {
            break;
        };
        if entry_len < 2 {
            break;
        }
        match entry_type {
            // Type 0: Processor Local APIC. Flags bit 0: enabled, bit 1: online capable.
            0 if entry_len >= 8 => {
                let apic_id = entry[3];
                let flags = le_u32(entry, 4).unwrap_or(0);
                if (flags & 0x3) != 0 && topo.cpu_count < MAX_CPUS {
                    topo.apic_ids[topo.cpu_count] = apic_id;
                    topo.cpu_count += 1;
                }
            }
            // Type 5: Local APIC Address Override (64-bit).
            5 if entry_len >= 12 => {
                if let Some(addr) = le_u64(entry, 4) {
                    topo.lapic_addr = addr;
                }
            }
            // Type 9: Processor Local x2APIC (modern AWS Nitro c7i/c8i/c8a).
            9 if entry_len >= 16 => {
                let x2apic_id = le_u32(entry, 4).unwrap_or(0);
                let flags = le_u32(entry, 8).unwrap_or(0);
                if (flags & 0x3) != 0 && topo.cpu_count < MAX_CPUS {
                    topo.apic_ids[topo.cpu_count] = x2apic_id as u8;
                    topo.cpu_count += 1;
                }
            }
            _ => {}
        }
        offset += entry_len;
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
    let v1 = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<RsdpV1>((rsdp_addr) as u64)) };
    if &v1.signature != b"RSD PTR " {
        return None;
    }
    let (use_xsdt, root_addr) = if v1.revision >= 2 {
        // SAFETY: Revision >= 2 guarantees RSDP v2 layout with `xsdt_address`.
        let v2 =
            unsafe { core::ptr::read_unaligned(crate::phys::ptr::<RsdpV2>((rsdp_addr) as u64)) };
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
        // Try the XSDT, then fall back to the RSDT (some firmware lists
        // tables in only one of them).
        let found = if use_xsdt {
            find_table_xsdt(root_addr, *sig).or_else(|| find_table_rsdt(v1.rsdt_addr as u64, *sig))
        } else {
            find_table_rsdt(root_addr, *sig)
        };
        if let Some(addr) = found {
            return Some((kind, addr));
        }
    }
    // Diagnostics for hosts without an IOMMU table: list every signature.
    let xsdt = if use_xsdt { root_addr } else { 0 };
    log_signatures("XSDT", xsdt, 8);
    log_signatures("RSDT", v1.rsdt_addr as u64, 4);
    None
}

/// Print `ACPI <root> tables: SIG SIG ...` on one line (bounded to 64 entries).
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn log_signatures(name: &str, root: u64, width: usize) {
    if root == 0 {
        crate::kprintln!("[rust-kernel] ACPI {name} tables: (absent)");
        return;
    }
    // SAFETY: `root` is the firmware XSDT/RSDT address from the RSDP.
    let hdr = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((root) as u64)) };
    let hdr_size = core::mem::size_of::<SdtHeader>();
    if (hdr.length as usize) < hdr_size {
        crate::kprintln!("[rust-kernel] ACPI {name} tables: (bad header)");
        return;
    }
    let entries = ((hdr.length as usize - hdr_size) / width).min(64);
    let mut line = [b' '; 64 * 5];
    let mut n = 0;
    for i in 0..entries {
        let at = root as usize + hdr_size + i * width;
        // SAFETY: Entry `i` lies within `hdr.length` of the root table.
        let addr = unsafe {
            if width == 8 {
                core::ptr::read_unaligned(crate::phys::ptr::<u64>((at) as u64))
            } else {
                core::ptr::read_unaligned(crate::phys::ptr::<u32>((at) as u64)) as u64
            }
        };
        if addr == 0 {
            continue;
        }
        // SAFETY: Each root-table entry points to an SDT header.
        let th = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>((addr) as u64)) };
        for (j, b) in th.signature.iter().enumerate() {
            line[n * 5 + j] = if b.is_ascii_graphic() { *b } else { b'?' };
        }
        n += 1;
    }
    let text = core::str::from_utf8(&line[..n * 5]).unwrap_or("?");
    crate::kprintln!(
        "[rust-kernel] ACPI {name} @ {root:#x} rev {} tables: {text}",
        hdr.revision
    );
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn find_iommu_table(_rsdp_addr: u64) -> Option<(crate::mitigation::IommuKind, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn madt(entries: &[&[u8]]) -> std::vec::Vec<u8> {
        let mut t = std::vec![0u8; 36 + 8];
        t[0..4].copy_from_slice(b"APIC");
        t[36..40].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        for e in entries {
            t.extend_from_slice(e);
        }
        let len = t.len() as u32;
        t[4..8].copy_from_slice(&len.to_le_bytes());
        t
    }

    #[test]
    fn parses_enabled_lapic_and_x2apic_and_override() {
        let lapic_on = [0u8, 8, 0, 3, 1, 0, 0, 0];
        let lapic_off = [0u8, 8, 1, 4, 0, 0, 0, 0];
        let mut x2 = [0u8; 16];
        x2[0] = 9;
        x2[1] = 16;
        x2[4] = 7;
        x2[8] = 1;
        let mut ovr = [0u8; 12];
        ovr[0] = 5;
        ovr[1] = 12;
        ovr[4..12].copy_from_slice(&0x1234_5000u64.to_le_bytes());
        let t = madt(&[&lapic_on, &lapic_off, &x2, &ovr]);
        let topo = parse_madt_bytes(&t).unwrap();
        assert_eq!(topo.apic_ids(), &[3, 7]);
        assert_eq!(topo.lapic_addr, 0x1234_5000);
    }

    #[test]
    fn rejects_bad_signature_and_stops_on_malformed_entries() {
        let mut t = madt(&[&[0u8, 8, 0, 1, 1, 0, 0, 0]]);
        t[0] = b'X';
        assert!(parse_madt_bytes(&t).is_none());
        // Zero-length entry and an entry overrunning the table both stop parsing.
        let t = madt(&[&[0u8, 0], &[0u8, 8, 0, 1, 1, 0, 0, 0]]);
        assert_eq!(parse_madt_bytes(&t).unwrap().cpu_count, 0);
        let t = madt(&[&[0u8, 200, 0, 1, 1, 0, 0, 0]]);
        assert_eq!(parse_madt_bytes(&t).unwrap().cpu_count, 0);
        // A header length larger than the buffer is clamped, never over-read.
        let mut t = madt(&[&[0u8, 8, 0, 2, 1, 0, 0, 0]]);
        t[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_madt_bytes(&t).unwrap().apic_ids(), &[2]);
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:acpi
    /// Proof: the production MADT parser is panic-free on arbitrary firmware
    /// bytes (bounded to a 44-byte header plus 24 entry bytes), never reads
    /// outside the table and records at most one CPU per 8 entry bytes.
    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_madt_parser_panic_free_and_bounded() {
        let mut buf: [u8; 68] = kani::any();
        buf[0..4].copy_from_slice(b"APIC");
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Some(topo) = parse_madt_bytes(&buf[..len]) {
            assert!(len >= 44);
            assert!(topo.cpu_count <= MAX_CPUS);
            assert!(topo.cpu_count <= (len - 44) / 8);
        }
    }
}
