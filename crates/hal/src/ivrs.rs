//! Safe, panic-free parser for the ACPI I/O Virtualization Reporting
//! Structure (`IVRS`, AMD I/O Virtualization Technology spec, chapter 5).
//!
//! Firmware tables are untrusted input: arbitrary bytes never panic, never
//! read outside the slice and never record more than the fixed capacities.

// Parser and table types: index-based and Verus-proved (root
// `crates/hal/verus/ivrs_parse.rs`, all byte strings, production capacities).
#[path = "ivrs_parse.rs"]
mod parse;
#[allow(unused_imports)]
pub use parse::{
    DevRange, HDR, IVRS_PREFIX, Ivhd, Ivmd, IvrsInfo, MAX_IVHD, MAX_IVMD, MAX_RANGES,
    parse_entries, parse_ivrs_bytes,
};

impl Ivhd {
    pub fn ranges(&self) -> &[DevRange] {
        &self.ranges[..self.range_count]
    }

    pub fn covers(&self, devid: u16) -> bool {
        self.all
            || self
                .ranges()
                .iter()
                .any(|r| r.start <= devid && devid <= r.end)
    }
}

impl IvrsInfo {
    pub fn units(&self) -> &[Ivhd] {
        &self.ivhd[..self.ivhd_count]
    }

    pub fn unity(&self) -> &[Ivmd] {
        &self.ivmd[..self.ivmd_count]
    }

    /// The IOMMU that translates requests from `devid`. An explicit range
    /// claim wins over a "select all" unit.
    pub fn unit_for(&self, devid: u16) -> Option<usize> {
        let u = self.units();
        u.iter()
            .position(|h| !h.all && h.covers(devid))
            .or_else(|| u.iter().position(|h| h.all))
    }

    /// Highest DeviceID any unit claims explicitly (sizing the device table).
    pub fn max_devid(&self) -> u16 {
        let mut m = 0;
        for h in self.units() {
            if h.all {
                return u16::MAX;
            }
            for r in h.ranges() {
                m = m.max(r.end);
            }
        }
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn ivrs(blocks: &[&[u8]]) -> Vec<u8> {
        let mut t = std::vec![0u8; IVRS_PREFIX];
        t[0..4].copy_from_slice(b"IVRS");
        for b in blocks {
            t.extend_from_slice(b);
        }
        let n = t.len() as u32;
        t[4..8].copy_from_slice(&n.to_le_bytes());
        t
    }

    fn ivhd(ty: u8, base: u64, entries: &[u8]) -> Vec<u8> {
        let hdr = if ty == 0x10 { 24 } else { 40 };
        let mut s = std::vec![0u8; hdr];
        s[0] = ty;
        s[4..6].copy_from_slice(&0x0010u16.to_le_bytes());
        s[8..16].copy_from_slice(&base.to_le_bytes());
        s.extend_from_slice(entries);
        let n = s.len() as u16;
        s[2..4].copy_from_slice(&n.to_le_bytes());
        s
    }

    #[test]
    fn parses_select_range_alias_and_dedupes_by_base() {
        let entries = [
            2, 0x08, 0x00, 0, // select 00:01.0
            3, 0x00, 0x32, 0, // range start 32:00.0
            4, 0xff, 0x32, 0, // range end 32:1f.7
            0x42, 0x10, 0x00, 0, 0, 0x18, 0x00, 0, // alias 00:02.0 -> 00:03.0
            0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0xaa,
            0xbb, // ACPI HID, uid len 2
            2, 0x20, 0x00, 0, // select 00:04.0
        ];
        let t = ivrs(&[
            &ivhd(0x10, 0xfeb8_0000, &[1, 0, 0, 0]),
            &ivhd(0x11, 0xfeb8_0000, &entries),
        ]);
        let info = parse_ivrs_bytes(&t).unwrap();
        assert_eq!(info.units().len(), 1);
        let u = &info.units()[0];
        assert_eq!(u.kind, 0x11);
        assert!(!u.all);
        assert!(u.covers(0x0008));
        assert!(u.covers(0x3200) && u.covers(0x32ff));
        assert!(u.covers(0x0010) && u.covers(0x0018) && u.covers(0x0020));
        assert!(!u.covers(0x3300));
        assert_eq!(info.unit_for(0x3210), Some(0));
        assert_eq!(info.unit_for(0x4000), None);
        assert_eq!(info.max_devid(), 0x32ff);
    }

    #[test]
    fn unity_blocks_and_select_all() {
        let mut m = std::vec![0u8; 32];
        m[0] = 0x21;
        m[1] = 0b0111;
        m[2] = 32;
        m[4..6].copy_from_slice(&0x0008u16.to_le_bytes());
        m[16..24].copy_from_slice(&0x000e_0000u64.to_le_bytes());
        m[24..32].copy_from_slice(&0x2000u64.to_le_bytes());
        let mut excl = m.clone();
        excl[1] = 0b1001;
        let t = ivrs(&[&ivhd(0x40, 0xfd00_0000, &[1, 0, 0, 0]), &m, &excl]);
        let info = parse_ivrs_bytes(&t).unwrap();
        assert!(info.units()[0].all);
        assert_eq!(info.unit_for(0xabcd), Some(0));
        assert_eq!(info.max_devid(), u16::MAX);
        assert_eq!(info.unity().len(), 1);
        let r = info.unity()[0];
        assert_eq!((r.base, r.limit, r.write), (0xe0000, 0xe1fff, true));
        assert_eq!(r.devs, DevRange { start: 8, end: 8 });
    }

    #[test]
    fn ioapic_special_entry_marks_ir_capable() {
        let plain = ivrs(&[&ivhd(0x10, 0xfed8_0000, &[1, 0, 0, 0])]);
        assert!(!parse_ivrs_bytes(&plain).unwrap().units()[0].ioapic);
        // QEMU intremap=on: variety 1 (IOAPIC) id 0, devid 0x00a0.
        let sp = [0x48, 0, 0, 0, 0, 0xa0, 0x00, 1];
        let t = ivrs(&[&ivhd(0x10, 0xfed8_0000, &[&[1, 0, 0, 0][..], &sp].concat())]);
        assert!(parse_ivrs_bytes(&t).unwrap().units()[0].ioapic);
        // HPET (variety 2) is not an IOAPIC.
        let hp = [0x48, 0, 0, 0, 0, 0xa0, 0x00, 2];
        let t = ivrs(&[&ivhd(0x10, 0xfed8_0000, &hp)]);
        assert!(!parse_ivrs_bytes(&t).unwrap().units()[0].ioapic);
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(parse_ivrs_bytes(b"IVRS").is_none());
        assert!(parse_ivrs_bytes(&[0u8; 64]).is_none());
        let mut seed = 0x1234_5678u32;
        for _ in 0..2000 {
            let mut t = ivrs(&[]);
            for _ in 0..(seed % 200) {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                t.push((seed >> 16) as u8);
            }
            let n = (seed as usize % (t.len() + 8)) as u32;
            t[4..8].copy_from_slice(&n.to_le_bytes());
            let _ = parse_ivrs_bytes(&t);
            if t.len() > IVRS_PREFIX {
                t[IVRS_PREFIX] = [0x10, 0x11, 0x40, 0x21][seed as usize % 4];
                let _ = parse_ivrs_bytes(&t);
            }
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:ivrs
    /// AMD-Vi parity with `prove_dmar_parser_panic_free_and_bounded`: the
    /// production IVRS parser is panic-free on arbitrary firmware bytes (48-byte
    /// prefix plus a 24-byte IVHD header and 8 device-entry bytes), stays within
    /// capacity, records only non-zero 16 KiB-aligned register bases, only
    /// non-empty ranges and unity blocks, and `unit_for` names a unit that
    /// covers the DeviceID.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_ivrs_parser_panic_free_and_bounded() {
        let mut buf: [u8; 80] = kani::any();
        buf[0..4].copy_from_slice(b"IVRS");
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Some(info) = parse_ivrs_bytes(&buf[..len]) {
            assert!(len >= IVRS_PREFIX);
            assert!(info.ivhd_count <= MAX_IVHD && info.ivmd_count <= MAX_IVMD);
            for u in info.units() {
                assert!(u.reg_base != 0 && u.reg_base & 0x3fff == 0);
                assert!(u.range_count <= MAX_RANGES);
                for r in u.ranges() {
                    assert!(r.start <= r.end);
                }
            }
            for m in info.unity() {
                assert!(m.base <= m.limit && m.devs.start <= m.devs.end);
            }
            let devid: u16 = kani::any();
            if let Some(i) = info.unit_for(devid) {
                assert!(i < info.ivhd_count && info.units()[i].covers(devid));
            }
        }
    }
}
