//! Safe, panic-free parser for the ACPI DMA Remapping Reporting table (`DMAR`,
//! Intel VT-d spec chapter 8).
//!
//! Firmware tables are untrusted input: arbitrary bytes never panic, never read
//! outside the slice and never record more than the fixed capacities below.

#[cfg(not(kani))]
pub const MAX_DRHD: usize = 8;
/// Proof bound: smaller capacity keeps CBMC tractable; every capacity check
/// uses the same constant, so the bounds argument is structural.
#[cfg(kani)]
pub const MAX_DRHD: usize = 2;
#[cfg(not(kani))]
pub const MAX_SCOPES: usize = 16;
/// Proof bound: smaller capacity keeps CBMC tractable; every capacity check
/// uses the same constant, so the bounds argument is structural.
#[cfg(kani)]
pub const MAX_SCOPES: usize = 2;
#[cfg(not(kani))]
pub const MAX_RMRR: usize = 8;
/// Proof bound: smaller capacity keeps CBMC tractable; every capacity check
/// uses the same constant, so the bounds argument is structural.
#[cfg(kani)]
pub const MAX_RMRR: usize = 2;
/// Device-scope path hops kept (PCIe switch trees on `.metal` use 2-4).
pub const MAX_PATH: usize = 6;

const HDR: usize = 36;
const DMAR_PREFIX: usize = HDR + 12;

/// One PCI endpoint/bridge named by a DMAR device scope: start bus plus a
/// path of (device, function) hops through bridges (VT-d spec 8.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceScope {
    /// 1 = PCI endpoint, 2 = PCI sub-hierarchy, 3 = IOAPIC, 4 = HPET, 5 = ACPI namespace.
    pub kind: u8,
    /// Start bus number.
    pub bus: u8,
    /// First hop (kept for single-hop callers).
    pub dev: u8,
    pub func: u8,
    pub path: [(u8, u8); MAX_PATH],
    pub path_len: u8,
}

/// Bridge lookup: `(bus, dev, func)` -> `Some((secondary, subordinate))` if it
/// is a present type-1 (PCI-to-PCI) function. Production reads config space.
pub trait BridgeLookup {
    fn bridge(&self, bus: u8, dev: u8, func: u8) -> Option<(u8, u8)>;
}

/// No bridge information: only single-hop scopes resolve.
pub struct NoBridges;
impl BridgeLookup for NoBridges {
    fn bridge(&self, _: u8, _: u8, _: u8) -> Option<(u8, u8)> {
        None
    }
}

impl DeviceScope {
    /// Exact single-hop match (legacy helper, ignores later hops).
    #[inline]
    pub const fn matches(&self, bus: u8, dev: u8, func: u8) -> bool {
        (self.kind == 1 || self.kind == 2)
            && self.path_len == 1
            && self.bus == bus
            && self.dev == dev
            && self.func == func
    }

    /// Walk the path through bridges to the BDF it finally names.
    pub fn resolve<B: BridgeLookup>(&self, b: &B) -> Option<(u8, u8, u8)> {
        let n = (self.path_len as usize).min(MAX_PATH);
        if n == 0 {
            return None;
        }
        let mut bus = self.bus;
        let mut i = 0;
        while i + 1 < n {
            let (d, f) = self.path[i];
            let (sec, _) = b.bridge(bus, d, f)?;
            bus = sec;
            i += 1;
        }
        let (d, f) = self.path[n - 1];
        Some((bus, d, f))
    }

    /// Does this scope cover `bus:dev.func`? Endpoints: exact BDF after the
    /// path walk. Sub-hierarchies: the bridge itself or any bus in its
    /// `[secondary, subordinate]` range.
    pub fn covers<B: BridgeLookup>(&self, b: &B, bus: u8, dev: u8, func: u8) -> bool {
        if self.kind != 1 && self.kind != 2 {
            return false;
        }
        let Some(t) = self.resolve(b) else {
            return false;
        };
        if t == (bus, dev, func) {
            return true;
        }
        if self.kind == 2 {
            if let Some((sec, sub)) = b.bridge(t.0, t.1, t.2) {
                return sec != 0 && sec <= bus && bus <= sub;
            }
        }
        false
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
            path: [(0, 0); MAX_PATH],
            path_len: 0,
        }; MAX_SCOPES],
        scope_count: 0,
    };

    pub fn scopes(&self) -> &[DeviceScope] {
        &self.scopes[..self.scope_count]
    }

    pub fn claims(&self, bus: u8, dev: u8, func: u8) -> bool {
        self.claims_with(&NoBridges, bus, dev, func)
    }

    pub fn claims_with<B: BridgeLookup>(&self, b: &B, bus: u8, dev: u8, func: u8) -> bool {
        self.scopes().iter().any(|s| s.covers(b, bus, dev, func))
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
            path: [(0, 0); MAX_PATH],
            path_len: 0,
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
        self.unit_for_with(&NoBridges, bus, dev, func)
    }

    /// As [`Self::unit_for`], resolving multi-hop paths and sub-hierarchy
    /// scopes through `b` (PCIe switches behind root ports on `.metal`).
    pub fn unit_for_with<B: BridgeLookup>(
        &self,
        b: &B,
        bus: u8,
        dev: u8,
        func: u8,
    ) -> Option<usize> {
        let units = self.units();
        units
            .iter()
            .position(|u| u.segment == 0 && u.claims_with(b, bus, dev, func))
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
        // Path is (device, function) pairs starting at offset 6.
        let hops = (len - 6) / 2;
        if len >= 8 && hops <= MAX_PATH && n < MAX_SCOPES {
            let mut path = [(0u8, 0u8); MAX_PATH];
            let mut i = 0;
            while i < hops {
                path[i] = (entry[6 + 2 * i] & 0x1f, entry[7 + 2 * i] & 0x7);
                i += 1;
            }
            out[n] = DeviceScope {
                kind,
                bus: entry[5],
                dev: path[0].0,
                func: path[0].1,
                path,
                path_len: hops as u8,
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

    fn drhd_paths(base: u64, include_all: bool, scopes: &[(u8, u8, &[(u8, u8)])]) -> Vec<u8> {
        let mut s = std::vec![0u8; 16];
        s[4] = include_all as u8;
        s[8..16].copy_from_slice(&base.to_le_bytes());
        for &(kind, bus, path) in scopes {
            let len = 6 + 2 * path.len();
            s.extend_from_slice(&[kind, len as u8, 0, 0, 0, bus]);
            for &(d, f) in path {
                s.extend_from_slice(&[d, f]);
            }
        }
        let n = s.len() as u16;
        s[2..4].copy_from_slice(&n.to_le_bytes());
        s
    }

    /// Bridges observed on c7i.metal-24xl run 11 (bus ranges from the log).
    struct C7iBridges;
    impl BridgeLookup for C7iBridges {
        fn bridge(&self, bus: u8, dev: u8, func: u8) -> Option<(u8, u8)> {
            match (bus, dev, func) {
                (0x06, 0x01, 0) => Some((0x07, 0x40)),
                (0x07, 0x00, 0) => Some((0x08, 0x40)),
                (0x08, 0x00, 3) => Some((0x0c, 0x0c)),
                (0x08, 0x05, 1) => Some((0x32, 0x32)),
                (0x9a, 0x01, 0) => Some((0x9b, 0x9b)),
                _ => None,
            }
        }
    }

    /// Synthetic c7i.metal DMAR: 8 units, none INCLUDE_PCI_ALL, sub-hierarchy
    /// scopes on root ports (single- and multi-hop), and an endpoint scope
    /// reached through two bridges.
    fn c7i_dmar() -> DmarInfo {
        let bases = [
            0x9e7f_c000u64,
            0xcb7f_c000,
            0xf87f_c000,
            0xf8ff_c000,
            0xf97f_c000,
            0xf9ff_c000,
            0xfa7f_c000,
            0xfaff_c000,
        ];
        let u0 = drhd_paths(bases[0], false, &[(2, 0x06, &[(0x01, 0)])]);
        let u1 = drhd_paths(bases[1], false, &[(2, 0x9a, &[(0x01, 0)])]);
        let u2 = drhd_paths(
            bases[2],
            false,
            &[(1, 0x06, &[(0x01, 0), (0x00, 0), (0x05, 1)])],
        );
        let u3 = drhd_paths(bases[3], false, &[(3, 0x00, &[(0x1e, 0)])]);
        let rest: std::vec::Vec<std::vec::Vec<u8>> = bases[4..]
            .iter()
            .map(|&b| drhd_paths(b, false, &[]))
            .collect();
        let mut all: std::vec::Vec<&[u8]> = std::vec![&u0, &u1, &u2, &u3];
        all.extend(rest.iter().map(|v| v.as_slice()));
        parse_dmar_bytes(&dmar(&all)).unwrap()
    }

    #[test]
    fn c7i_metal_devices_behind_pcie_switches_are_covered() {
        let info = c7i_dmar();
        assert_eq!(info.units().len(), 8);
        assert!(info.units().iter().all(|u| !u.include_all));
        // NVMe 0c:00.0 behind 06:01.0 -> 07:00.0 -> 08:00.3 (sub-hierarchy).
        assert_eq!(info.unit_for_with(&C7iBridges, 0x0c, 0, 0), Some(0));
        // ENA 32:00.0 behind 08:05.1 is also under 06:01.0's subtree.
        assert_eq!(info.unit_for_with(&C7iBridges, 0x32, 0, 0), Some(0));
        // The root port itself.
        assert_eq!(info.unit_for_with(&C7iBridges, 0x06, 1, 0), Some(0));
        // Another root port's subtree.
        assert_eq!(info.unit_for_with(&C7iBridges, 0x9b, 0, 0), Some(1));
        // Uncovered device: no unit, and no INCLUDE_PCI_ALL fallback.
        assert_eq!(info.unit_for_with(&C7iBridges, 0x50, 0, 0), None);
        // Without bridge info, the old first-hop matcher misses them (the bug).
        assert_eq!(info.unit_for(0x0c, 0, 0), None);
        // IOAPIC scopes never claim PCI functions.
        assert_eq!(info.unit_for_with(&C7iBridges, 0x00, 0x1e, 0), None);
    }

    #[test]
    fn multi_hop_endpoint_scope_resolves_through_bridges() {
        let info = c7i_dmar();
        let s = info.units()[2].scopes()[0];
        assert_eq!(s.path_len, 3);
        assert_eq!(s.resolve(&C7iBridges), Some((0x08, 0x05, 1)));
        assert!(s.covers(&C7iBridges, 0x08, 0x05, 1));
        // Endpoint scopes do not extend to the bridge's subtree.
        assert!(!s.covers(&C7iBridges, 0x32, 0, 0));
        // A missing intermediate bridge resolves to nothing.
        assert_eq!(s.resolve(&NoBridges), None);
    }

    #[test]
    fn include_all_still_catches_unclaimed_devices() {
        let u0 = drhd_paths(0x1000, false, &[(2, 0x06, &[(0x01, 0)])]);
        let u1 = drhd_paths(0x2000, true, &[]);
        let info = parse_dmar_bytes(&dmar(&[&u0, &u1])).unwrap();
        assert_eq!(info.unit_for_with(&C7iBridges, 0x0c, 0, 0), Some(0));
        assert_eq!(info.unit_for_with(&C7iBridges, 0x50, 0, 0), Some(1));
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
    /// (48-byte prefix plus 24 structure bytes: enough for a DRHD carrying one
    /// 1-hop device scope), stays within capacity, and only records page-aligned
    /// non-zero remapping register bases. Under Kani the table capacities are
    /// 2 (see `MAX_DRHD`); the 64-byte/8-scope-slot version stopped finishing
    /// once scopes grew a 6-hop path (dbdad85: >2 h, previously 715 s).
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_dmar_parser_panic_free_and_bounded() {
        let mut buf: [u8; 72] = kani::any();
        buf[0..4].copy_from_slice(b"DMAR");
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Some(info) = parse_dmar_bytes(&buf[..len]) {
            assert!(len >= DMAR_PREFIX);
            assert!(info.drhd_count <= MAX_DRHD && info.rmrr_count <= MAX_RMRR);
            for u in info.units() {
                assert!(u.reg_base != 0 && u.reg_base & 0xfff == 0);
                assert!(u.scope_count <= MAX_SCOPES);
                for sc in u.scopes() {
                    assert!(sc.path_len as usize <= MAX_PATH && sc.path_len >= 1);
                }
            }
        }
    }

    /// @proves_module:dmar
    /// Device-scope parsing alone, at production path length (MAX_PATH = 6): any 16 scope
    /// bytes yield at most `MAX_SCOPES` scopes with 1..=MAX_PATH hops, and
    /// device/function fields are masked to 5/3 bits.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_dmar_scope_parser_bounded() {
        let buf: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let mut out = Drhd::EMPTY.scopes;
        let n = parse_scopes(&buf[..len], &mut out);
        assert!(n <= MAX_SCOPES);
        for sc in &out[..n] {
            let h = sc.path_len as usize;
            assert!(h >= 1 && h <= MAX_PATH);
            for &(d, f) in &sc.path[..h] {
                assert!(d < 32 && f < 8);
            }
        }
    }
}
