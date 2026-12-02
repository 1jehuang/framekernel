//! Safe, panic-free parser for the ACPI DMA Remapping Reporting table (`DMAR`,
//! Intel VT-d spec chapter 8).
//!
//! Firmware tables are untrusted input: arbitrary bytes never panic, never read
//! outside the slice and never record more than the fixed capacities below.

pub const MAX_DRHD: usize = 8;
pub const MAX_SCOPES: usize = 16;
pub const MAX_RMRR: usize = 8;

const HDR: usize = 36;
const DMAR_PREFIX: usize = HDR + 12;

/// One PCI endpoint/bridge named by a DMAR device scope (first path hop only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceScope {
    /// 1 = PCI endpoint, 2 = PCI sub-hierarchy, 3 = IOAPIC, 4 = HPET, 5 = ACPI namespace.
    pub kind: u8,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

impl DeviceScope {
    #[inline]
    pub const fn matches(&self, bus: u8, dev: u8, func: u8) -> bool {
        (self.kind == 1 || self.kind == 2)
            && self.bus == bus
            && self.dev == dev
            && self.func == func
    }
}

/// DMA Remapping Hardware unit Definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drhd {
    pub reg_base: u64,
    pub segment: u16,
    /// `INCLUDE_PCI_ALL`: this unit owns every device not claimed by another unit.
    pub include_all: bool,
    pub scopes: [DeviceScope; MAX_SCOPES],
    pub scope_count: usize,
}

impl Drhd {
    const EMPTY: Self = Self {
        reg_base: 0,
        segment: 0,
        include_all: false,
        scopes: [DeviceScope {
            kind: 0,
            bus: 0,
            dev: 0,
            func: 0,
        }; MAX_SCOPES],
        scope_count: 0,
    };

    pub fn scopes(&self) -> &[DeviceScope] {
        &self.scopes[..self.scope_count]
    }

    pub fn claims(&self, bus: u8, dev: u8, func: u8) -> bool {
        self.scopes().iter().any(|s| s.matches(bus, dev, func))
    }
}

/// Reserved Memory Region Reporting: firmware ranges devices may DMA to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rmrr {
    pub base: u64,
    /// Inclusive limit address.
    pub limit: u64,
    pub scopes: [DeviceScope; MAX_SCOPES],
    pub scope_count: usize,
}

impl Rmrr {
    const EMPTY: Self = Self {
        base: 0,
        limit: 0,
        scopes: [DeviceScope {
            kind: 0,
            bus: 0,
            dev: 0,
            func: 0,
        }; MAX_SCOPES],
        scope_count: 0,
    };

    pub fn scopes(&self) -> &[DeviceScope] {
        &self.scopes[..self.scope_count]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmarInfo {
    /// Host address width (bits) = HAW field + 1.
    pub host_addr_width: u8,
    pub flags: u8,
    pub drhd: [Drhd; MAX_DRHD],
    pub drhd_count: usize,
    pub rmrr: [Rmrr; MAX_RMRR],
    pub rmrr_count: usize,
}

impl DmarInfo {
    pub fn units(&self) -> &[Drhd] {
        &self.drhd[..self.drhd_count]
    }

    pub fn rmrrs(&self) -> &[Rmrr] {
        &self.rmrr[..self.rmrr_count]
    }

    /// Index of the remapping unit translating segment-0 device `bus:dev.func`:
    /// an explicit scope match wins, otherwise the `INCLUDE_PCI_ALL` unit.
    pub fn unit_for(&self, bus: u8, dev: u8, func: u8) -> Option<usize> {
        let units = self.units();
        units
            .iter()
            .position(|u| u.segment == 0 && u.claims(bus, dev, func))
            .or_else(|| units.iter().position(|u| u.segment == 0 && u.include_all))
    }
}

#[inline]
fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// Parse device scopes in `b`, appending up to `MAX_SCOPES`.
fn parse_scopes(mut b: &[u8], out: &mut [DeviceScope; MAX_SCOPES]) -> usize {
    let mut n = 0;
    while let Some(&[kind, len]) = b.get(0..2) {
        let len = len as usize;
        if len < 6 || len > b.len() {
            break;
        }
        let entry = &b[..len];
        // Path is (device, function) pairs starting at offset 6; take the first hop.
        if len >= 8 && n < MAX_SCOPES {
            out[n] = DeviceScope {
                kind,
                bus: entry[5],
                dev: entry[6] & 0x1f,
                func: entry[7] & 0x7,
            };
            n += 1;
        }
        b = &b[len..];
    }
    n
}

/// Parse a full `DMAR` table (header included). Returns `None` for a bad
/// signature or a table shorter than the 48-byte DMAR prefix.
pub fn parse_dmar_bytes(table: &[u8]) -> Option<DmarInfo> {
    if table.len() < DMAR_PREFIX || table.get(0..4)? != b"DMAR" {
        return None;
    }
    let total =
        (u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize).min(table.len());
    if total < DMAR_PREFIX {
        return None;
    }
    let table = &table[..total];
    let mut info = DmarInfo {
        host_addr_width: table[HDR].saturating_add(1),
        flags: table[HDR + 1],
        drhd: [Drhd::EMPTY; MAX_DRHD],
        drhd_count: 0,
        rmrr: [Rmrr::EMPTY; MAX_RMRR],
        rmrr_count: 0,
    };
    let mut off = DMAR_PREFIX;
    while let (Some(ty), Some(len)) = (u16_at(table, off), u16_at(table, off + 2)) {
        let len = len as usize;
        if len < 4 {
            break;
        }
        let Some(s) = table.get(off..off.saturating_add(len)) else {
            break;
        };
        match ty {
            0 if len >= 16 && info.drhd_count < MAX_DRHD => {
                let d = &mut info.drhd[info.drhd_count];
                d.include_all = s[4] & 1 != 0;
                d.segment = u16_at(s, 6).unwrap_or(0);
                d.reg_base = u64_at(s, 8).unwrap_or(0);
                d.scope_count = parse_scopes(&s[16..], &mut d.scopes);
                if d.reg_base != 0 && d.reg_base & 0xfff == 0 {
                    info.drhd_count += 1;
                }
            }
            1 if len >= 24 && info.rmrr_count < MAX_RMRR => {
                let r = &mut info.rmrr[info.rmrr_count];
                r.base = u64_at(s, 8).unwrap_or(0);
                r.limit = u64_at(s, 16).unwrap_or(0);
                r.scope_count = parse_scopes(&s[24..], &mut r.scopes);
                if u16_at(s, 6) == Some(0) && r.base <= r.limit {
                    info.rmrr_count += 1;
                }
            }
            _ => {}
        }
        off += len;
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::vec::Vec;

    pub fn dmar(structs: &[&[u8]]) -> Vec<u8> {
        let mut t = std::vec![0u8; DMAR_PREFIX];
        t[0..4].copy_from_slice(b"DMAR");
        t[HDR] = 38; // 39-bit host address width
        for s in structs {
            t.extend_from_slice(s);
        }
        let n = t.len() as u32;
        t[4..8].copy_from_slice(&n.to_le_bytes());
        t
    }

    pub fn drhd(base: u64, include_all: bool, scopes: &[(u8, u8, u8)]) -> Vec<u8> {
        let mut s = std::vec![0u8; 16];
        s[0] = 0;
        s[4] = include_all as u8;
        s[8..16].copy_from_slice(&base.to_le_bytes());
        for &(bus, dev, func) in scopes {
            s.extend_from_slice(&[1, 8, 0, 0, 0, bus, dev, func]);
        }
        let n = s.len() as u16;
        s[2..4].copy_from_slice(&n.to_le_bytes());
        s
    }

    #[test]
    fn parses_units_scopes_and_rmrr() {
        let mut rmrr = std::vec![0u8; 24];
        rmrr[0] = 1;
        rmrr[8..16].copy_from_slice(&0x7000u64.to_le_bytes());
        rmrr[16..24].copy_from_slice(&0x7fffu64.to_le_bytes());
        rmrr.extend_from_slice(&[1, 8, 0, 0, 0, 0, 0x14, 0]);
        let n = rmrr.len() as u16;
        rmrr[2..4].copy_from_slice(&n.to_le_bytes());
        let t = dmar(&[
            &drhd(0xfed9_1000, false, &[(0, 2, 0)]),
            &drhd(0xfed9_0000, true, &[]),
            &rmrr,
        ]);
        let info = parse_dmar_bytes(&t).unwrap();
        assert_eq!(info.host_addr_width, 39);
        assert_eq!(info.units().len(), 2);
        assert_eq!(info.unit_for(0, 2, 0), Some(0));
        assert_eq!(info.unit_for(0, 3, 0), Some(1));
        assert_eq!(info.rmrrs()[0].base, 0x7000);
        assert!(info.rmrrs()[0].scopes()[0].matches(0, 0x14, 0));
    }

    #[test]
    fn malformed_tables_never_panic_or_overread() {
        assert!(parse_dmar_bytes(b"APIC").is_none());
        let mut t = dmar(&[&drhd(0x1000, true, &[])]);
        t[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_dmar_bytes(&t).unwrap().units().len(), 1);
        // Zero-length structure stops parsing; misaligned base is rejected.
        let t = dmar(&[&[0, 0, 0, 0], &drhd(0x1000, true, &[])]);
        assert_eq!(parse_dmar_bytes(&t).unwrap().units().len(), 0);
        let t = dmar(&[&drhd(0x1234, true, &[])]);
        assert_eq!(parse_dmar_bytes(&t).unwrap().units().len(), 0);
        for cut in 0..t.len() {
            let _ = parse_dmar_bytes(&t[..cut]);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:dmar
    /// The production DMAR parser is panic-free on arbitrary firmware bytes
    /// (48-byte prefix plus 16 structure bytes), stays within capacity, and
    /// only records page-aligned non-zero remapping register bases.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_dmar_parser_panic_free_and_bounded() {
        let mut buf: [u8; 64] = kani::any();
        buf[0..4].copy_from_slice(b"DMAR");
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Some(info) = parse_dmar_bytes(&buf[..len]) {
            assert!(len >= DMAR_PREFIX);
            assert!(info.drhd_count <= MAX_DRHD && info.rmrr_count <= MAX_RMRR);
            for u in info.units() {
                assert!(u.reg_base != 0 && u.reg_base & 0xfff == 0);
                assert!(u.scope_count <= MAX_SCOPES);
            }
        }
    }
}
