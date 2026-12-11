//! Minimal ACPI RSDP -> XSDT/RSDT -> MADT parser for Local APIC and CPU topology discovery.

// MADT parser and topology: index-based and Verus-proved panic-free and
// bounded for every byte string (root `crates/hal/verus/acpi_madt.rs`).
#[path = "acpi_madt.rs"]
mod madt;
pub use madt::{CpuTopology, MAX_CPUS, parse_madt_bytes};
// RSDP / RSDT / XSDT parsing: Verus-proved over firmware bytes (root
// `crates/hal/verus/acpi_root.rs`): checksummed RSDP, length-capped tables,
// every entry read in bounds.
#[path = "acpi_root.rs"]
pub mod root;
const _: () = assert!(root::SDT_HDR == core::mem::size_of::<SdtHeader>());
const _: () = assert!(madt::SDT_HDR == core::mem::size_of::<SdtHeader>());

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

/// Root-table pointers of the RSDP at `rsdp_addr` (checksums validated).
fn rsdp_roots(rsdp_addr: u64) -> Option<root::RsdpRoots> {
    if rsdp_addr == 0 {
        return None;
    }
    // SAFETY: UEFI reports the RSDP in firmware-reserved, identity-reachable
    // memory; its 20-byte ACPI 1.0 part always exists. Contents are untrusted
    // and validated by the Verus-proved `root::rsdp_parse`.
    let v1 = unsafe {
        core::slice::from_raw_parts(crate::phys::ptr::<u8>(rsdp_addr), root::RSDP_V1_LEN)
    };
    let len = if v1[15] >= 2 {
        root::RSDP_V2_LEN
    } else {
        root::RSDP_V1_LEN
    };
    // SAFETY: as above; a revision >= 2 RSDP is 36 bytes.
    let b = unsafe { core::slice::from_raw_parts(crate::phys::ptr::<u8>(rsdp_addr), len) };
    let r = root::rsdp_parse(b);
    if r.is_none() {
        crate::kprintln!("[rust-kernel] ACPI RSDP @ {rsdp_addr:#x} rejected (signature/checksum)");
    }
    r
}

/// The SDT at `pa` as a slice of its header `length`, capped at `cap`.
fn sdt_slice(pa: u64, cap: usize) -> Option<&'static [u8]> {
    if pa == 0 {
        return None;
    }
    // SAFETY: `pa` is a firmware ACPI table pointer (RSDP/RSDT/XSDT entry);
    // the 36-byte header lies in firmware-reserved memory.
    let hdr = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>(pa)) };
    let len = root::table_len(hdr.length, cap)?;
    // SAFETY: ACPI tables occupy `length` contiguous bytes of firmware memory,
    // unmodified during boot; `len` is capped by the proved `table_len`.
    Some(unsafe { core::slice::from_raw_parts(crate::phys::ptr::<u8>(pa), len) })
}

/// Address of the first table with signature `sig` listed in the root table
/// at `root_addr` (`width` 8 for the XSDT, 4 for the RSDT).
fn find_table_root(root_addr: u64, width: usize, sig: [u8; 4]) -> Option<u64> {
    let rsig = if width == 8 { b"XSDT" } else { b"RSDT" };
    let t = sdt_slice(root_addr, root::MAX_ROOT_LEN)?;
    let n = root::root_entries(t, rsig, width)?;
    if !root::checksum_ok(t, t.len()) {
        // Linux warns and continues on a bad SDT checksum; so do we.
        crate::kprintln!(
            "[rust-kernel] ACPI {:?} checksum mismatch",
            core::str::from_utf8(rsig)
        );
    }
    for i in 0..n {
        let addr = root::root_entry(t, width, i)?;
        if addr == 0 {
            continue;
        }
        // SAFETY: Each root-table entry points to an SDT header.
        let th = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<SdtHeader>(addr)) };
        if th.signature == sig {
            return Some(addr);
        }
    }
    None
}

fn find_table_xsdt(xsdt_addr: u64, sig: [u8; 4]) -> Option<u64> {
    find_table_root(xsdt_addr, 8, sig)
}

fn find_table_rsdt(rsdt_addr: u64, sig: [u8; 4]) -> Option<u64> {
    find_table_root(rsdt_addr, 4, sig)
}

/// Parse ACPI RSDP and MADT to discover the Local APIC base address and enabled CPU APIC IDs.
pub fn parse_topology(rsdp_addr: u64) -> Option<CpuTopology> {
    let r = rsdp_roots(rsdp_addr)?;
    let madt_addr = if r.xsdt != 0 {
        find_table_xsdt(r.xsdt, *b"APIC").or_else(|| find_table_rsdt(r.rsdt, *b"APIC"))
    } else {
        find_table_rsdt(r.rsdt, *b"APIC")
    }?;
    parse_madt(madt_addr)
}

/// Parse the ACPI MADT ("APIC") table at `madt_addr`.
fn parse_madt(madt_addr: u64) -> Option<CpuTopology> {
    let table = sdt_slice(madt_addr, root::MAX_MADT_LEN)?;
    let total_len = table.len();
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

/// Scan ACPI XSDT/RSDT for an IOMMU remapping table (`DMAR` for Intel VT-d or `IVRS` for AMD-Vi).
/// Returns `(IommuKind, table_phys_addr)` when present on bare-metal hardware.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn find_iommu_table(rsdp_addr: u64) -> Option<(crate::mitigation::IommuKind, u64)> {
    if rsdp_addr == 0 {
        return None;
    }
    let r = rsdp_roots(rsdp_addr)?;
    let (use_xsdt, root_addr) = if r.xsdt != 0 {
        (true, r.xsdt)
    } else {
        (false, r.rsdt)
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
            find_table_xsdt(root_addr, *sig).or_else(|| find_table_rsdt(r.rsdt, *sig))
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
    log_signatures("RSDT", r.rsdt, 4);
    None
}

/// Print `ACPI <root> tables: SIG SIG ...` on one line (bounded to 64 entries).
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn log_signatures(name: &str, root: u64, width: usize) {
    if root == 0 {
        crate::kprintln!("[rust-kernel] ACPI {name} tables: (absent)");
        return;
    }
    let rsig = if width == 8 { b"XSDT" } else { b"RSDT" };
    let Some((t, entries)) = sdt_slice(root, root::MAX_ROOT_LEN)
        .and_then(|t| Some((t, root::root_entries(t, rsig, width)?)))
    else {
        crate::kprintln!("[rust-kernel] ACPI {name} tables: (bad header)");
        return;
    };
    let entries = entries.min(64);
    let mut line = [b' '; 64 * 5];
    let mut n = 0;
    for i in 0..entries {
        let Some(addr) = root::root_entry(t, width, i) else {
            break;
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
        t[8]
    );
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn find_iommu_table(_rsdp_addr: u64) -> Option<(crate::mitigation::IommuKind, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix_sum(b: &mut [u8], at: usize, n: usize) {
        b[at] = 0;
        let s = b[..n].iter().fold(0u8, |a, x| a.wrapping_add(*x));
        b[at] = s.wrapping_neg();
    }

    fn rsdp2(xsdt: u64) -> [u8; 36] {
        let mut b = [0u8; 36];
        b[..8].copy_from_slice(b"RSD PTR ");
        b[15] = 2;
        b[16..20].copy_from_slice(&0x1234u32.to_le_bytes());
        b[20..24].copy_from_slice(&36u32.to_le_bytes());
        b[24..32].copy_from_slice(&xsdt.to_le_bytes());
        fix_sum(&mut b, 8, 20);
        fix_sum(&mut b, 32, 36);
        b
    }

    #[test]
    fn rsdp_rejects_bad_firmware_values() {
        let good = rsdp2(0xdead_0000);
        assert_eq!(
            root::rsdp_parse(&good),
            Some(root::RsdpRoots {
                rsdt: 0x1234,
                xsdt: 0xdead_0000
            })
        );
        // Bad ACPI 1.0 checksum: rejected outright.
        let mut b = good;
        b[9] ^= 1;
        assert_eq!(root::rsdp_parse(&b), None);
        // Bad extended checksum: XSDT distrusted, RSDT fallback.
        let mut b = good;
        b[33] ^= 1;
        assert_eq!(
            root::rsdp_parse(&b),
            Some(root::RsdpRoots {
                rsdt: 0x1234,
                xsdt: 0
            })
        );
        // Bad signature, short buffer.
        let mut b = good;
        b[0] = b'X';
        assert_eq!(root::rsdp_parse(&b), None);
        assert_eq!(root::rsdp_parse(&good[..19]), None);
        // Revision 0: only 20 bytes are read, XSDT ignored.
        let mut v1 = [0u8; 20];
        v1.copy_from_slice(&good[..20]);
        v1[15] = 0;
        fix_sum(&mut v1, 8, 20);
        assert_eq!(
            root::rsdp_parse(&v1),
            Some(root::RsdpRoots {
                rsdt: 0x1234,
                xsdt: 0
            })
        );
    }

    #[test]
    fn root_table_bounds_hostile_lengths() {
        assert_eq!(root::table_len(35, root::MAX_ROOT_LEN), None);
        assert_eq!(root::table_len(u32::MAX, root::MAX_ROOT_LEN), None);
        assert_eq!(root::table_len(52, root::MAX_ROOT_LEN), Some(52));
        let mut t = std::vec![0u8; 36 + 8 * 2 + 3];
        t[..4].copy_from_slice(b"XSDT");
        t[36..44].copy_from_slice(&0xaaaa_bbbbu64.to_le_bytes());
        t[44..52].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(root::root_entries(&t, b"XSDT", 8), Some(2));
        assert_eq!(root::root_entries(&t, b"RSDT", 4), None);
        assert_eq!(root::root_entry(&t, 8, 0), Some(0xaaaa_bbbb));
        assert_eq!(root::root_entry(&t, 8, 1), Some(0x1122_3344_5566_7788));
        assert_eq!(root::root_entry(&t, 8, 2), None);
        assert_eq!(root::root_entry(&t, 4, 1), Some(0));
        assert!(!root::checksum_ok(&t, t.len()));
        let n = t.len();
        fix_sum(&mut t, 9, n);
        assert!(root::checksum_ok(&t, t.len()));
    }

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
    fn wide_x2apic_id_cannot_alias_a_unicast_id() {
        let mut x2 = [0u8; 16];
        x2[..2].copy_from_slice(&[9, 16]);
        x2[4..8].copy_from_slice(&259u32.to_le_bytes());
        for flags in [1, 2, 3] {
            x2[8] = flags;
            assert!(parse_madt_bytes(&madt(&[&x2])).is_none());
        }
        x2[8] = 0;
        assert_eq!(parse_madt_bytes(&madt(&[&x2])).unwrap().cpu_count, 0);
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

    /// Production root walkers use only these two widths. Include bad signatures,
    /// partial final entries, and indices all the way through usize::MAX.
    #[kani::proof]
    #[kani::unwind(10)]
    fn root_table_entries_match_complete_words() {
        let bytes: [u8; 60] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let table = &bytes[..len];
        let (width, sig) = if kani::any() {
            (4, b"RSDT")
        } else {
            (8, b"XSDT")
        };
        let count = len.saturating_sub(36) / width;
        assert_eq!(
            root::root_entries(table, sig, width),
            (len >= 36 && &bytes[..4] == sig).then_some(count)
        );
        let index: usize = kani::any();
        let entry = root::root_entry(table, width, index);
        assert_eq!(entry.is_some(), index < count);
        if index < count {
            let start = 36 + width * index;
            let mut word = [0u8; 8];
            word[..width].copy_from_slice(&bytes[start..start + width]);
            assert_eq!(entry, Some(u64::from_le_bytes(word)));
        }
    }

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
