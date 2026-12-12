//! Index-based IVRS (AMD-Vi ACPI table) parser for `ivrs.rs`.
//!
//! Verus (root `crates/hal/verus/ivrs_parse.rs`, every byte string of any
//! length, production capacities): every index is bounds-proved (no panic,
//! no over-read), a returned table had the 48-byte prefix, IVHD/IVMD/range
//! counts stay within their capacities, every recorded unit has a non-zero
//! 16 KiB-aligned register base and only non-empty DeviceID ranges, and every
//! unity block has `base <= limit` and a non-empty DeviceID range. An IVMD
//! marked for all devices must span the entire DeviceID space.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

#[cfg(not(kani))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_IVHD: usize = 8;
/// Smaller capacities under Kani keep the parser harness tractable (same
/// code paths; the capacity checks are exercised at 2).
#[cfg(kani)]
pub const MAX_IVHD: usize = 2;
#[cfg(not(kani))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_RANGES: usize = 32;
#[cfg(kani)]
pub const MAX_RANGES: usize = 2;
#[cfg(not(kani))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_IVMD: usize = 8;
#[cfg(kani)]
pub const MAX_IVMD: usize = 2;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HDR: usize = 36;
/// ACPI header + IVinfo (4) + reserved (8).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const IVRS_PREFIX: usize = HDR + 12;

/// Inclusive DeviceID range `[start, end]` (`bus << 8 | dev << 3 | func`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DevRange {
    pub start: u16,
    pub end: u16,
}

/// One IOMMU (I/O Virtualization Hardware Definition block).
#[cfg_attr(verus_keep_ghost, verus_verify)]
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

/// Unity-mapped memory block (IVMD) a device must keep reaching (RMRR analogue).
#[cfg_attr(verus_keep_ghost, verus_verify)]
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

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IvrsInfo {
    pub ivinfo: u32,
    pub ivhd: [Ivhd; MAX_IVHD],
    pub ivhd_count: usize,
    pub ivmd: [Ivmd; MAX_IVMD],
    pub ivmd_count: usize,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.range_count == 0,
))]
pub const fn empty_ivhd() -> Ivhd {
    Ivhd {
        kind: 0,
        devid: 0,
        reg_base: 0,
        segment: 0,
        all: false,
        ranges: [DevRange { start: 0, end: 0 }; MAX_RANGES],
        range_count: 0,
        ioapic: false,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
pub open spec fn ranges_ok(h: Ivhd) -> bool {
    h.range_count <= MAX_RANGES
        && forall|k: int| 0 <= k < h.range_count ==> (#[trigger] h.ranges@[k]).start <= h.ranges@[k].end
}

pub open spec fn ivhd_ok(h: Ivhd) -> bool {
    h.reg_base != 0 && h.reg_base & 0x3fff == 0 && ranges_ok(h)
}

pub open spec fn ivmd_ok(m: Ivmd) -> bool {
    m.base <= m.limit && m.devs.start <= m.devs.end
        && (m.all ==> m.devs.start == 0 && m.devs.end == u16::MAX)
}

pub open spec fn info_ok(i: IvrsInfo) -> bool {
    i.ivhd_count <= MAX_IVHD && i.ivmd_count <= MAX_IVMD
        && (forall|k: int| 0 <= k < i.ivhd_count ==> ivhd_ok(#[trigger] i.ivhd@[k]))
        && (forall|k: int| 0 <= k < i.ivmd_count ==> ivmd_ok(#[trigger] i.ivmd@[k]))
}
}

/// Little-endian u16 at `at` (caller proves `at + 2 <= b.len()`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires at + 2 <= b.len(),
))]
fn le16(b: &[u8], at: usize) -> u16 {
    b[at] as u16 | (b[at + 1] as u16) << 8
}

/// Little-endian u64 at `at` (caller proves `at + 8 <= b.len()`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires at + 8 <= b.len(),
))]
fn le64(b: &[u8], at: usize) -> u64 {
    let mut v = 0u64;
    let mut i = 8;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant at + 8 <= b.len(), i <= 8,
        decreases i,
    ))]
    while i > 0 {
        i -= 1;
        v = v << 8 | b[at + i] as u64;
    }
    v
}

/// Record the DeviceID range `[start, end]` if non-empty and there is room.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires ranges_ok(*old(h)),
    ensures
        ranges_ok(*final(h)),
        final(h).reg_base == old(h).reg_base,
))]
fn push_range(h: &mut Ivhd, start: u16, end: u16) {
    if start <= end && h.range_count < MAX_RANGES {
        h.ranges[h.range_count] = DevRange { start, end };
        h.range_count += 1;
    }
}

/// Parse IVHD device entries in `b[start..end]` into `h`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires start <= end, end <= b.len(), ranges_ok(*old(h)),
    ensures
        ranges_ok(*final(h)),
        final(h).reg_base == old(h).reg_base,
))]
pub fn parse_entries(b: &[u8], start: usize, end: usize, h: &mut Ivhd) {
    let mut range_start: Option<u16> = None;
    let mut at = start;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            start <= at, at <= end, end <= b.len(),
            ranges_ok(*h), h.reg_base == old(h).reg_base,
        decreases end - at,
    ))]
    while at < end {
        let ty = b[at];
        let len = if ty == 0xf0 {
            if end - at < 22 {
                break;
            }
            22 + b[at + 21] as usize
        } else {
            // `4 << (ty >> 6)`: the top two type bits encode the entry size.
            if ty < 0x40 {
                4
            } else if ty < 0x80 {
                8
            } else if ty < 0xc0 {
                16
            } else {
                32
            }
        };
        if len > end - at {
            break;
        }
        let id = le16(b, at + 1);
        if ty == 1 {
            h.all = true;
        } else if ty == 0x48 {
            if b[at + 7] == 1 {
                h.ioapic = true;
            }
        } else if ty == 2 || ty == 0x46 {
            push_range(h, id, id);
        } else if ty == 3 || ty == 0x47 {
            range_start = Some(id);
        } else if ty == 0x43 {
            range_start = Some(id);
            // Requests arrive tagged with the alias DeviceID.
            let alias = le16(b, at + 5);
            push_range(h, alias, alias);
        } else if ty == 4 {
            if let Some(s) = range_start {
                push_range(h, s, id);
            }
            range_start = None;
        } else if ty == 0x42 {
            push_range(h, id, id);
            let alias = le16(b, at + 5);
            push_range(h, alias, alias);
        }
        at += len;
    }
}

/// Parse a full `IVRS` table (header included). Returns `None` for a bad
/// signature or a table shorter than the 48-byte prefix.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(i) => table.len() >= IVRS_PREFIX && info_ok(i),
            None => true,
        },
))]
pub fn parse_ivrs_bytes(table: &[u8]) -> Option<IvrsInfo> {
    if table.len() < IVRS_PREFIX
        || table[0] != b'I'
        || table[1] != b'V'
        || table[2] != b'R'
        || table[3] != b'S'
    {
        return None;
    }
    let hdr_len = (table[4] as u32
        | (table[5] as u32) << 8
        | (table[6] as u32) << 16
        | (table[7] as u32) << 24) as usize;
    let total = if hdr_len < table.len() {
        hdr_len
    } else {
        table.len()
    };
    if total < IVRS_PREFIX {
        return None;
    }
    let mut info = IvrsInfo {
        ivinfo: table[HDR] as u32
            | (table[HDR + 1] as u32) << 8
            | (table[HDR + 2] as u32) << 16
            | (table[HDR + 3] as u32) << 24,
        ivhd: [empty_ivhd(); MAX_IVHD],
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
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            IVRS_PREFIX <= off, off <= total, total <= table.len(),
            info_ok(info),
        decreases total - off,
    ))]
    loop {
        // Block header (type, flags, length) must fit before `total`.
        if total - off < 4 {
            break;
        }
        let ty = table[off];
        let len = le16(table, off + 2) as usize;
        if len < 4 || len > total - off {
            break;
        }
        let end = off + len;
        if (ty == 0x10 || ty == 0x11 || ty == 0x40) && len >= 24 {
            let base = le64(table, off + 8);
            let hdr = if ty == 0x10 { 24 } else { 40 };
            if base != 0 && base & 0x3fff == 0 && len >= hdr {
                // Firmware lists one IOMMU once per supported block type;
                // keep the highest type's view.
                let mut existing = info.ivhd_count;
                let mut k = 0;
                #[cfg_attr(verus_keep_ghost, verus_spec(
                    invariant
                        k <= info.ivhd_count, info.ivhd_count <= MAX_IVHD,
                        existing <= info.ivhd_count,
                    decreases info.ivhd_count - k,
                ))]
                while k < info.ivhd_count {
                    if info.ivhd[k].reg_base == base {
                        existing = k;
                        break;
                    }
                    k += 1;
                }
                let slot = if existing < info.ivhd_count {
                    if info.ivhd[existing].kind < ty {
                        Some(existing)
                    } else {
                        None
                    }
                } else if info.ivhd_count < MAX_IVHD {
                    info.ivhd_count += 1;
                    Some(info.ivhd_count - 1)
                } else {
                    None
                };
                if let Some(i) = slot {
                    let mut h = empty_ivhd();
                    h.kind = ty;
                    h.devid = le16(table, off + 4);
                    h.reg_base = base;
                    h.segment = le16(table, off + 16);
                    parse_entries(table, off + hdr, end, &mut h);
                    info.ivhd[i] = h;
                }
            }
        } else if (ty == 0x20 || ty == 0x21 || ty == 0x22)
            && len >= 32
            && info.ivmd_count < MAX_IVMD
        {
            let flags = table[off + 1];
            let id = le16(table, off + 4);
            let aux = le16(table, off + 6);
            let base = le64(table, off + 16);
            let size = le64(table, off + 24);
            // Unity-mapped (bit 0) and not an exclusion range (bit 3).
            if flags & 1 != 0 && flags & 8 == 0 && size != 0 && size - 1 <= u64::MAX - base {
                let limit = base + (size - 1);
                let (devs, all) = if ty == 0x20 {
                    (
                        DevRange {
                            start: 0,
                            end: u16::MAX,
                        },
                        true,
                    )
                } else if ty == 0x21 {
                    (DevRange { start: id, end: id }, false)
                } else {
                    (
                        DevRange {
                            start: id,
                            end: aux,
                        },
                        false,
                    )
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
        off = end;
    }
    Some(info)
}
