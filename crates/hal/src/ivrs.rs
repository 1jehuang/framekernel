//! Safe, panic-free parser for the ACPI I/O Virtualization Reporting
//! Structure (`IVRS`, AMD I/O Virtualization Technology spec, chapter 5).
//!
//! Firmware tables are untrusted input: arbitrary bytes never panic, never
//! read outside the slice and never record more than the fixed capacities.

#[cfg(not(kani))]
pub const MAX_IVHD: usize = 8;
/// Smaller capacities under Kani keep the parser harness tractable (same
/// code paths; the capacity checks are exercised at 2).
#[cfg(kani)]
pub const MAX_IVHD: usize = 2;
#[cfg(not(kani))]
pub const MAX_RANGES: usize = 32;
#[cfg(kani)]
pub const MAX_RANGES: usize = 2;
#[cfg(not(kani))]
pub const MAX_IVMD: usize = 8;
#[cfg(kani)]
pub const MAX_IVMD: usize = 2;

const HDR: usize = 36;
/// ACPI header + IVinfo (4) + reserved (8).
const IVRS_PREFIX: usize = HDR + 12;

/// Inclusive DeviceID range `[start, end]` (`bus << 8 | dev << 3 | func`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevRange {
    pub start: u16,
    pub end: u16,
}

/// One IOMMU (I/O Virtualization Hardware Definition block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ivhd {
    /// Highest IVHD block type seen for this IOMMU (0x10, 0x11 or 0x40).
    pub kind: u8,
    /// DeviceID of the IOMMU itself.
    pub devid: u16,
    pub reg_base: u64,
    pub segment: u16,
    /// A "select all" device entry: owns every DeviceID on the segment.
    pub all: bool,
    pub ranges: [DevRange; MAX_RANGES],
    pub range_count: usize,
    /// An IOAPIC special-device entry (type 0x48, variety 1) is listed.
    /// Like Linux, treat this as the firmware's statement that the unit
    /// remaps interrupts: without it (e.g. QEMU `amd-iommu,intremap=off`)
    /// a DTE with IV=1 drops every MSI instead of confining it.
    pub ioapic: bool,
}

impl Ivhd {
    const EMPTY: Self = Self {
        kind: 0,
        devid: 0,
        reg_base: 0,
        segment: 0,
        all: false,
        ranges: [DevRange { start: 0, end: 0 }; MAX_RANGES],
        range_count: 0,
        ioapic: false,
    };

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

    fn push(&mut self, start: u16, end: u16) {
        if start <= end && self.range_count < MAX_RANGES {
            self.ranges[self.range_count] = DevRange { start, end };
            self.range_count += 1;
        }
    }
}

/// Unity-mapped memory block (IVMD) a device must keep reaching (RMRR analogue).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ivmd {
    pub devs: DevRange,
    /// Applies to every device (IVMD type 0x20).
    pub all: bool,
    pub base: u64,
    /// Inclusive last byte.
    pub limit: u64,
    pub write: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvrsInfo {
    pub ivinfo: u32,
    pub ivhd: [Ivhd; MAX_IVHD],
    pub ivhd_count: usize,
    pub ivmd: [Ivmd; MAX_IVMD],
    pub ivmd_count: usize,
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

#[inline]
fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}
#[inline]
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
#[inline]
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// Parse IVHD device entries (`b` = bytes after the IVHD header).
fn parse_entries(mut b: &[u8], h: &mut Ivhd) {
    let mut range_start: Option<u16> = None;
    while let Some(&ty) = b.first() {
        let len = match ty {
            0xf0 => match b.get(21) {
                Some(&uid_len) => 22 + uid_len as usize,
                None => break,
            },
            _ => 4usize << (ty >> 6),
        };
        let Some(e) = b.get(..len) else {
            break;
        };
        let id = u16_at(e, 1).unwrap_or(0);
        match ty {
            1 => h.all = true,
            0x48 if e.get(7) == Some(&1) => h.ioapic = true,
            2 | 0x46 => h.push(id, id),
            3 | 0x47 => range_start = Some(id),
            0x43 => {
                range_start = Some(id);
                // Requests arrive tagged with the alias DeviceID.
                let alias = u16_at(e, 5).unwrap_or(0);
                h.push(alias, alias);
            }
            4 => {
                if let Some(s) = range_start.take() {
                    h.push(s, id);
                }
            }
            0x42 => {
                h.push(id, id);
                let alias = u16_at(e, 5).unwrap_or(0);
                h.push(alias, alias);
            }
            _ => {}
        }
        b = &b[len..];
    }
}

/// Parse a full `IVRS` table (header included). Returns `None` for a bad
/// signature or a table shorter than the 48-byte prefix.
pub fn parse_ivrs_bytes(table: &[u8]) -> Option<IvrsInfo> {
    if table.len() < IVRS_PREFIX || table.get(0..4)? != b"IVRS" {
        return None;
    }
    let total = (u32_at(table, 4)? as usize).min(table.len());
    if total < IVRS_PREFIX {
        return None;
    }
    let table = &table[..total];
    let mut info = IvrsInfo {
        ivinfo: u32_at(table, HDR).unwrap_or(0),
        ivhd: [Ivhd::EMPTY; MAX_IVHD],
        ivhd_count: 0,
        ivmd: [Ivmd {
            devs: DevRange { start: 0, end: 0 },
            all: false,
            base: 0,
            limit: 0,
            write: false,
        }; MAX_IVMD],
        ivmd_count: 0,
    };
    let mut off = IVRS_PREFIX;
    while let (Some(&ty), Some(len)) = (table.get(off), u16_at(table, off + 2)) {
        let len = len as usize;
        if len < 4 {
            break;
        }
        let Some(s) = table.get(off..off.saturating_add(len)) else {
            break;
        };
        match ty {
            0x10 | 0x11 | 0x40 if len >= 24 => {
                let base = u64_at(s, 8).unwrap_or(0);
                let hdr = if ty == 0x10 { 24 } else { 40 };
                if base != 0 && base & 0x3fff == 0 && s.len() >= hdr {
                    // Firmware lists one IOMMU once per supported block type;
                    // keep the highest type's view.
                    let existing = info.units().iter().position(|u| u.reg_base == base);
                    let slot = match existing {
                        Some(i) if info.ivhd[i].kind < ty => Some(i),
                        Some(_) => None,
                        None if info.ivhd_count < MAX_IVHD => {
                            info.ivhd_count += 1;
                            Some(info.ivhd_count - 1)
                        }
                        None => None,
                    };
                    if let Some(i) = slot {
                        let mut h = Ivhd::EMPTY;
                        h.kind = ty;
                        h.devid = u16_at(s, 4).unwrap_or(0);
                        h.reg_base = base;
                        h.segment = u16_at(s, 16).unwrap_or(0);
                        parse_entries(&s[hdr..], &mut h);
                        info.ivhd[i] = h;
                    }
                }
            }
            0x20..=0x22 if len >= 32 && info.ivmd_count < MAX_IVMD => {
                let flags = s[1];
                let id = u16_at(s, 4).unwrap_or(0);
                let aux = u16_at(s, 6).unwrap_or(0);
                let base = u64_at(s, 16).unwrap_or(0);
                let size = u64_at(s, 24).unwrap_or(0);
                // Unity-mapped (bit 0) and not an exclusion range (bit 3).
                if flags & 1 != 0 && flags & 8 == 0 && size != 0 {
                    if let Some(limit) = base.checked_add(size - 1) {
                        let (devs, all) = match ty {
                            0x20 => (
                                DevRange {
                                    start: 0,
                                    end: u16::MAX,
                                },
                                true,
                            ),
                            0x21 => (DevRange { start: id, end: id }, false),
                            _ => (
                                DevRange {
                                    start: id,
                                    end: aux,
                                },
                                false,
                            ),
                        };
                        if devs.start <= devs.end {
                            info.ivmd[info.ivmd_count] = Ivmd {
                                devs,
                                all,
                                base,
                                limit,
                                write: flags & 4 != 0,
                            };
                            info.ivmd_count += 1;
                        }
                    }
                }
            }
            _ => {}
        }
        off += len;
    }
    Some(info)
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
