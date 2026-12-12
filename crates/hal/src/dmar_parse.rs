//! Index-based DMAR (Intel VT-d ACPI table) parser for `dmar.rs`.
//!
//! Verus (root `crates/hal/verus/dmar_parse.rs`, every byte string of any
//! length, production capacities): every index is bounds-proved (no panic,
//! no over-read), a returned table had the 48-byte prefix, the DRHD/RMRR/scope
//! counts stay within their capacities, every recorded unit has a non-zero
//! 4 KiB-aligned register base, every recorded RMRR has `base <= limit`, and
//! every recorded device scope has 1..=MAX_PATH hops with device/function
//! fields masked to 5/3 bits.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

#[cfg(not(kani))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_DRHD: usize = 8;
/// Proof bound: smaller capacity keeps CBMC tractable; every capacity check
/// uses the same constant, so the bounds argument is structural.
#[cfg(kani)]
pub const MAX_DRHD: usize = 2;
#[cfg(not(kani))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_SCOPES: usize = 16;
/// Proof bound: smaller capacity keeps CBMC tractable; every capacity check
/// uses the same constant, so the bounds argument is structural.
#[cfg(kani)]
pub const MAX_SCOPES: usize = 2;
#[cfg(not(kani))]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_RMRR: usize = 8;
/// Proof bound: smaller capacity keeps CBMC tractable; every capacity check
/// uses the same constant, so the bounds argument is structural.
#[cfg(kani)]
pub const MAX_RMRR: usize = 2;
/// Device-scope path hops kept (PCIe switch trees on `.metal` use 2-4).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_PATH: usize = 6;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HDR: usize = 36;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DMAR_PREFIX: usize = HDR + 12;

/// One PCI endpoint/bridge named by a DMAR device scope: start bus plus a
/// path of (device, function) hops through bridges (VT-d spec 8.3.1).
#[cfg_attr(verus_keep_ghost, verus_verify)]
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

/// DMA Remapping Hardware unit Definition.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Drhd {
    pub reg_base: u64,
    pub segment: u16,
    /// `INCLUDE_PCI_ALL`: this unit owns every device not claimed by another unit.
    pub include_all: bool,
    pub scopes: [DeviceScope; MAX_SCOPES],
    pub scope_count: usize,
}

/// Reserved Memory Region Reporting: firmware ranges devices may DMA to.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rmrr {
    pub base: u64,
    /// Inclusive limit address.
    pub limit: u64,
    pub scopes: [DeviceScope; MAX_SCOPES],
    pub scope_count: usize,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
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

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn empty_scope() -> DeviceScope {
    DeviceScope {
        kind: 0,
        bus: 0,
        dev: 0,
        func: 0,
        path: [(0, 0); MAX_PATH],
        path_len: 0,
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn empty_drhd() -> Drhd {
    Drhd {
        reg_base: 0,
        segment: 0,
        include_all: false,
        scopes: [empty_scope(); MAX_SCOPES],
        scope_count: 0,
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn empty_rmrr() -> Rmrr {
    Rmrr {
        base: 0,
        limit: 0,
        scopes: [empty_scope(); MAX_SCOPES],
        scope_count: 0,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
/// A recorded device scope: 1..=MAX_PATH hops, each (dev < 32, func < 8).
pub open spec fn scope_ok(s: DeviceScope) -> bool {
    1 <= s.path_len <= MAX_PATH
        && s.dev < 32 && s.func < 8
        && s.dev == s.path@[0].0 && s.func == s.path@[0].1
        && forall|h: int| 0 <= h < s.path_len ==> s.path@[h].0 < 32 && s.path@[h].1 < 8
}

pub open spec fn scopes_ok(out: [DeviceScope; MAX_SCOPES], n: usize) -> bool {
    n <= MAX_SCOPES && forall|k: int| 0 <= k < n ==> scope_ok(#[trigger] out@[k])
}

pub open spec fn drhd_ok(d: Drhd) -> bool {
    d.reg_base != 0 && d.reg_base & 0xfff == 0 && scopes_ok(d.scopes, d.scope_count)
}

pub open spec fn rmrr_ok(r: Rmrr) -> bool {
    r.base <= r.limit && scopes_ok(r.scopes, r.scope_count)
}

pub open spec fn info_ok(i: DmarInfo) -> bool {
    i.drhd_count <= MAX_DRHD && i.rmrr_count <= MAX_RMRR
        && (forall|k: int| 0 <= k < i.drhd_count ==> drhd_ok(#[trigger] i.drhd@[k]))
        && (forall|k: int| 0 <= k < i.rmrr_count ==> rmrr_ok(#[trigger] i.rmrr@[k]))
}
}

/// Little-endian u16 at `at`, or `None` past `end` (`end <= b.len()`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires end <= b.len(),
    ensures r.is_some() == (at + 2 <= end),
))]
fn u16_at(b: &[u8], end: usize, at: usize) -> Option<u16> {
    if at > end || end - at < 2 {
        return None;
    }
    Some(b[at] as u16 | (b[at + 1] as u16) << 8)
}

/// Little-endian u64 at `at`, or `None` past `end` (`end <= b.len()`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires end <= b.len(),
))]
fn u64_at(b: &[u8], end: usize, at: usize) -> Option<u64> {
    if at > end || end - at < 8 {
        return None;
    }
    let mut v = 0u64;
    let mut i = 8;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant at + 8 <= end, end <= b.len(), i <= 8,
        decreases i,
    ))]
    while i > 0 {
        i -= 1;
        v = v << 8 | b[at + i] as u64;
    }
    Some(v)
}

/// Parse device scopes in `b[start..end]`, writing up to `MAX_SCOPES` into `out`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(n =>
    requires start <= end, end <= b.len(),
    ensures scopes_ok(*final(out), n),
))]
pub fn parse_scopes(
    b: &[u8],
    start: usize,
    end: usize,
    out: &mut [DeviceScope; MAX_SCOPES],
) -> usize {
    let mut n = 0;
    let mut at = start;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            start <= at, at <= end, end <= b.len(),
            scopes_ok(*out, n),
        decreases end - at,
    ))]
    while end - at >= 2 {
        let kind = b[at];
        let len = b[at + 1] as usize;
        if len < 6 || len > end - at {
            break;
        }
        // Path is (device, function) pairs starting at offset 6.
        let hops = (len - 6) / 2;
        if len >= 8 && hops <= MAX_PATH && n < MAX_SCOPES {
            let mut path = [(0u8, 0u8); MAX_PATH];
            let mut i = 0;
            #[cfg_attr(verus_keep_ghost, verus_spec(
                invariant
                    1 <= hops <= MAX_PATH, i <= hops,
                    at + 6 + 2 * hops <= end, end <= b.len(),
                    forall|h: int| 0 <= h < i ==> path@[h].0 < 32 && path@[h].1 < 8,
                decreases hops - i,
            ))]
            while i < hops {
                let d = b[at + 6 + 2 * i];
                let f = b[at + 7 + 2 * i];
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(d & 0x1f < 32 && f & 0x7 < 8) by (bit_vector);
                }
                path[i] = (d & 0x1f, f & 0x7);
                i += 1;
            }
            out[n] = DeviceScope {
                kind,
                bus: b[at + 5],
                dev: path[0].0,
                func: path[0].1,
                path,
                path_len: hops as u8,
            };
            n += 1;
        }
        at += len;
    }
    n
}

/// Parse a full `DMAR` table (header included). Returns `None` for a bad
/// signature or a table shorter than the 48-byte DMAR prefix.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(i) => table.len() >= DMAR_PREFIX && info_ok(i),
            None => true,
        },
))]
pub fn parse_dmar_bytes(table: &[u8]) -> Option<DmarInfo> {
    if table.len() < DMAR_PREFIX
        || table[0] != b'D'
        || table[1] != b'M'
        || table[2] != b'A'
        || table[3] != b'R'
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
    if total < DMAR_PREFIX {
        return None;
    }
    let mut info = DmarInfo {
        host_addr_width: table[HDR].saturating_add(1),
        flags: table[HDR + 1],
        drhd: [empty_drhd(); MAX_DRHD],
        drhd_count: 0,
        rmrr: [empty_rmrr(); MAX_RMRR],
        rmrr_count: 0,
    };
    let mut off = DMAR_PREFIX;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            DMAR_PREFIX <= off, off <= total, total <= table.len(),
            info_ok(info),
        decreases total + 4 - off,
    ))]
    loop {
        // Structure header (type, length) must fit before `total`.
        if total - off < 4 {
            break;
        }
        let ty = table[off] as u16 | (table[off + 1] as u16) << 8;
        let len = (table[off + 2] as u16 | (table[off + 3] as u16) << 8) as usize;
        if len < 4 || len > total - off {
            break;
        }
        let end = off + len;
        if ty == 0 && len >= 16 && info.drhd_count < MAX_DRHD {
            let mut d = info.drhd[info.drhd_count];
            d.include_all = table[off + 4] & 1 != 0;
            d.segment = match u16_at(table, end, off + 6) {
                Some(v) => v,
                None => 0,
            };
            d.reg_base = match u64_at(table, end, off + 8) {
                Some(v) => v,
                None => 0,
            };
            d.scope_count = parse_scopes(table, off + 16, end, &mut d.scopes);
            info.drhd[info.drhd_count] = d;
            if d.reg_base != 0 && d.reg_base & 0xfff == 0 {
                info.drhd_count += 1;
            }
        } else if ty == 1 && len >= 24 && info.rmrr_count < MAX_RMRR {
            let mut r = info.rmrr[info.rmrr_count];
            r.base = match u64_at(table, end, off + 8) {
                Some(v) => v,
                None => 0,
            };
            r.limit = match u64_at(table, end, off + 16) {
                Some(v) => v,
                None => 0,
            };
            r.scope_count = parse_scopes(table, off + 24, end, &mut r.scopes);
            info.rmrr[info.rmrr_count] = r;
            if matches!(u16_at(table, end, off + 6), Some(0)) && r.base <= r.limit {
                info.rmrr_count += 1;
            }
        }
        off = end;
    }
    Some(info)
}
