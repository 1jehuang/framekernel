//! Panic-free MADT parser for `acpi.rs` (index-based so Verus can check it).
//!
//! Verus (root `crates/hal/verus/acpi_madt.rs`, every byte string of any
//! length): never indexes outside `table` (every access is bounds-proved),
//! accepts only an `APIC` table at least 44 bytes long, never records more
//! than `MAX_CPUS` APIC IDs, and records at most one CPU per 8 entry bytes
//! (`cpu_count * 8 + 44 <= table.len()`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_CPUS: usize = 256;

/// Size of the ACPI SDT header.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SDT_HDR: usize = 36;

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy)]
pub struct CpuTopology {
    pub lapic_addr: u64,
    pub apic_ids: [u8; MAX_CPUS],
    pub cpu_count: usize,
}

/// Topology with no CPUs and the architectural default LAPIC base.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.cpu_count == 0,))]
pub const fn empty_topology() -> CpuTopology {
    CpuTopology {
        lapic_addr: 0xFEE0_0000,
        apic_ids: [0; MAX_CPUS],
        cpu_count: 0,
    }
}

impl CpuTopology {
    pub const fn empty() -> Self {
        empty_topology()
    }

    #[cfg(not(verus_keep_ghost))]
    pub fn apic_ids(&self) -> &[u8] {
        &self.apic_ids[..self.cpu_count]
    }
}

/// Little-endian u32 at `at`, or `None` past the end of `b`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_some() == (at + 4 <= b.len()),
))]
pub fn le_u32_at(b: &[u8], at: usize) -> Option<u32> {
    if at > b.len() || b.len() - at < 4 {
        return None;
    }
    Some(
        b[at] as u32
            | (b[at + 1] as u32) << 8
            | (b[at + 2] as u32) << 16
            | (b[at + 3] as u32) << 24,
    )
}

/// Little-endian u64 at `at`, or `None` past the end of `b`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub fn le_u64_at(b: &[u8], at: usize) -> Option<u64> {
    let lo = le_u32_at(b, at)? as u64;
    if at > usize::MAX - 4 {
        return None;
    }
    let hi = le_u32_at(b, at + 4)? as u64;
    Some(lo | (hi << 32))
}

/// Record one enabled CPU (flags bit 0 enabled, bit 1 online capable).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires old(topo).cpu_count <= MAX_CPUS,
    ensures
        final(topo).cpu_count <= MAX_CPUS,
        final(topo).cpu_count == old(topo).cpu_count
            || final(topo).cpu_count == old(topo).cpu_count + 1,
))]
fn record_cpu(topo: &mut CpuTopology, apic_id: u8, flags: u32) {
    if (flags & 0x3) != 0 && topo.cpu_count < MAX_CPUS {
        topo.apic_ids[topo.cpu_count] = apic_id;
        topo.cpu_count += 1;
    }
}

/// Safe, panic-free MADT parser over the raw table bytes (header included).
///
/// Firmware tables are untrusted input: arbitrary bytes never panic, never read
/// outside `table`, and never record more than `MAX_CPUS` APIC IDs. Returns
/// `None` if the signature is not `APIC` or the table is shorter than its
/// header plus the 8-byte MADT prefix, or an eligible x2APIC ID cannot be
/// represented by the current 8-bit topology. A returned topology may have
/// `cpu_count == 0`; the caller applies the BSP fallback.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(t) => table.len() >= SDT_HDR + 8
                && t.cpu_count <= MAX_CPUS
                && t.cpu_count * 8 + SDT_HDR + 8 <= table.len(),
            None => true,
        },
))]
pub fn parse_madt_bytes(table: &[u8]) -> Option<CpuTopology> {
    if table.len() < SDT_HDR + 8
        || table[0] != b'A'
        || table[1] != b'P'
        || table[2] != b'I'
        || table[3] != b'C'
    {
        return None;
    }
    let hdr_len = le_u32_at(table, 4)? as usize;
    let total_len = if hdr_len < table.len() {
        hdr_len
    } else {
        table.len()
    };
    if total_len < SDT_HDR + 8 {
        return None;
    }

    let mut topo = empty_topology();
    topo.lapic_addr = le_u32_at(table, SDT_HDR)? as u64;

    let mut offset = SDT_HDR + 8;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            total_len <= table.len(),
            SDT_HDR + 8 <= offset,
            topo.cpu_count <= MAX_CPUS,
            topo.cpu_count * 8 + SDT_HDR + 8 <= offset,
            offset <= total_len || topo.cpu_count * 8 + SDT_HDR + 8 <= total_len,
        decreases total_len - offset,
    ))]
    while offset <= total_len && total_len - offset >= 2 {
        let entry_type = table[offset];
        let entry_len = table[offset + 1] as usize;
        if entry_len < 2 || entry_len > total_len - offset {
            break;
        }
        let e = offset;
        if entry_type == 0 && entry_len >= 8 {
            // Type 0: Processor Local APIC. Flags bit 0: enabled, bit 1: online capable.
            let apic_id = table[e + 3];
            let flags = le_u32_at(table, e + 4).unwrap_or(0);
            record_cpu(&mut topo, apic_id, flags);
        } else if entry_type == 5 && entry_len >= 12 {
            // Type 5: Local APIC Address Override (64-bit).
            if let Some(addr) = le_u64_at(table, e + 4) {
                topo.lapic_addr = addr;
            }
        } else if entry_type == 9 && entry_len >= 16 {
            // Type 9: Processor Local x2APIC (modern AWS Nitro c7i/c8i/c8a).
            let x2apic_id = le_u32_at(table, e + 4).unwrap_or(0);
            let flags = le_u32_at(table, e + 8).unwrap_or(0);
            if flags & 3 != 0 && x2apic_id > u8::MAX as u32 {
                return None;
            }
            record_cpu(&mut topo, x2apic_id as u8, flags);
        }
        offset += entry_len;
    }
    Some(topo)
}
