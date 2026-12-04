//! Safe, panic-free parser for the ACPI DMA Remapping Reporting table (`DMAR`,
//! Intel VT-d spec chapter 8).
//!
//! Firmware tables are untrusted input: arbitrary bytes never panic, never read
//! outside the slice and never record more than the fixed capacities below.

// Parser and table types: index-based and Verus-proved (root
// `crates/hal/verus/dmar_parse.rs`, all byte strings, production capacities).
#[path = "dmar_parse.rs"]
mod parse;
#[allow(unused_imports)]
pub use parse::{
    DMAR_PREFIX, DeviceScope, DmarInfo, Drhd, HDR, MAX_DRHD, MAX_PATH, MAX_RMRR, MAX_SCOPES, Rmrr,
    parse_dmar_bytes, parse_scopes,
};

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

impl Drhd {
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

impl Rmrr {
    pub fn scopes(&self) -> &[DeviceScope] {
        &self.scopes[..self.scope_count]
    }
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
        let mut out = parse::empty_drhd().scopes;
        let n = parse_scopes(&buf, 0, len, &mut out);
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
