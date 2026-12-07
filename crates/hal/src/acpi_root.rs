//! Firmware-distrusting ACPI root parsing for `acpi.rs`: the RSDP and the
//! RSDT/XSDT, over byte slices so Verus can check them.
//!
//! Verus (root `crates/hal/verus/acpi_root.rs`, every byte string of any
//! length):
//! - `rsdp_parse` accepts only `RSD PTR ` with a valid ACPI 1.0 checksum
//!   over the first 20 bytes; the XSDT is used only for revision >= 2 with a
//!   36-byte structure whose extended checksum is valid (otherwise it falls
//!   back to the RSDT, as Linux does);
//! - `table_len` caps a table at `MAX_ROOT_LEN` / `MAX_MADT_LEN`, so a hostile `length`
//!   field cannot make the kernel map or scan gigabytes;
//! - `root_entries`/`root_entry` accept only the expected signature and
//!   never read past the table: entry `i` lies inside `36 + n * width`;
//! - `checksum_ok` is exactly "the bytes sum to 0 mod 256".

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// SDT header size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SDT_HDR: usize = 36;

/// Largest root table accepted: 512 XSDT entries (Linux-sized firmware
/// lists a few dozen tables).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_ROOT_LEN: usize = SDT_HDR + 8 * 512;

/// ACPI 1.0 RSDP size (checksummed part) and the ACPI 2.0 RSDP size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RSDP_V1_LEN: usize = 20;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RSDP_V2_LEN: usize = 36;

#[cfg(verus_keep_ghost)]
verus! {

/// Sum of the first `n` bytes.
pub open spec fn byte_sum(s: Seq<u8>, n: int) -> int
    decreases n,
{
    if n <= 0 { 0 } else { byte_sum(s, n - 1) + s[n - 1] as int }
}

pub open spec fn rsdp_sig(s: Seq<u8>) -> bool {
    s.len() >= 8 && s[0] == 0x52 && s[1] == 0x53 && s[2] == 0x44 && s[3] == 0x20
        && s[4] == 0x50 && s[5] == 0x54 && s[6] == 0x52 && s[7] == 0x20
}

/// Interpret n bytes starting at `at` as a little-endian physical address.
pub open spec fn entry_word(s: Seq<u8>, at: int, n: int) -> u64
    decreases n,
{
    if n <= 0 { 0 } else {
        entry_word(s, at, n - 1) | ((s[at + n - 1] as u64) << ((8 * (n - 1)) as u64))
    }
}

} // verus!

/// True iff the first `n` bytes of `b` sum to 0 mod 256.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires n <= b.len(),
    ensures r == (byte_sum(b@, n as int) % 256 == 0),
))]
pub fn checksum_ok(b: &[u8], n: usize) -> bool {
    let mut sum: u8 = 0;
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= n, n <= b.len(),
            sum as int == byte_sum(b@, i as int) % 256,
        decreases n - i,
    ))]
    while i < n {
        sum = sum.wrapping_add(b[i]);
        i += 1;
    }
    sum == 0
}

/// Root-table pointers from an RSDP: the RSDT (32-bit) and, for a valid
/// ACPI 2.0 RSDP, the XSDT (0 when absent or not trusted).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsdpRoots {
    pub rsdt: u64,
    pub xsdt: u64,
}

/// Parse an RSDP (`b` is 20 bytes for revision < 2, else 36).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() ==> b.len() >= RSDP_V1_LEN && rsdp_sig(b@)
            && byte_sum(b@, RSDP_V1_LEN as int) % 256 == 0,
        match r {
            Some(x) => x.xsdt != 0 ==> b@[15] >= 2 && b.len() >= RSDP_V2_LEN
                && byte_sum(b@, RSDP_V2_LEN as int) % 256 == 0,
            None => true,
        },
))]
pub fn rsdp_parse(b: &[u8]) -> Option<RsdpRoots> {
    if b.len() < RSDP_V1_LEN {
        return None;
    }
    if !(b[0] == b'R'
        && b[1] == b'S'
        && b[2] == b'D'
        && b[3] == b' '
        && b[4] == b'P'
        && b[5] == b'T'
        && b[6] == b'R'
        && b[7] == b' ')
    {
        return None;
    }
    if !checksum_ok(b, RSDP_V1_LEN) {
        return None;
    }
    let rsdt = (b[16] as u64) | (b[17] as u64) << 8 | (b[18] as u64) << 16 | (b[19] as u64) << 24;
    let mut xsdt = 0u64;
    if b[15] >= 2 && b.len() >= RSDP_V2_LEN {
        let len =
            (b[20] as u32) | (b[21] as u32) << 8 | (b[22] as u32) << 16 | (b[23] as u32) << 24;
        if len as usize == RSDP_V2_LEN && checksum_ok(b, RSDP_V2_LEN) {
            xsdt = (b[24] as u64)
                | (b[25] as u64) << 8
                | (b[26] as u64) << 16
                | (b[27] as u64) << 24
                | (b[28] as u64) << 32
                | (b[29] as u64) << 40
                | (b[30] as u64) << 48
                | (b[31] as u64) << 56;
        }
    }
    Some(RsdpRoots { rsdt, xsdt })
}

/// Largest MADT accepted (256 CPUs need ~4 KiB; leaves room for x2APIC,
/// NMI and override entries).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_MADT_LEN: usize = 64 * 1024;

/// Bytes of an SDT to map, from its header `length`: `None` unless
/// `SDT_HDR <= length <= cap`, so a hostile `length` cannot make the kernel
/// map or scan gigabytes of firmware memory.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(n) => n == length as usize && SDT_HDR <= n <= cap,
        None => (length as usize) < SDT_HDR || length as usize > cap,
    },
))]
pub fn table_len(length: u32, cap: usize) -> Option<usize> {
    let n = length as usize;
    if n < SDT_HDR {
        None
    } else if n > cap {
        None
    } else {
        Some(n)
    }
}

/// Entry count of a root table with signature `sig` and `width`-byte
/// entries (4 RSDT, 8 XSDT); `None` on a wrong signature or short table.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires width == 4 || width == 8,
    ensures match r {
        Some(n) => table.len() >= SDT_HDR && SDT_HDR + n * width <= table.len()
            && n == (table.len() as int - SDT_HDR as int) / width as int
            && table@[0] == sig[0] && table@[1] == sig[1]
            && table@[2] == sig[2] && table@[3] == sig[3],
        None => table.len() < SDT_HDR || table@[0] != sig[0] || table@[1] != sig[1]
            || table@[2] != sig[2] || table@[3] != sig[3],
    },
))]
pub fn root_entries(table: &[u8], sig: &[u8; 4], width: usize) -> Option<usize> {
    if table.len() < SDT_HDR {
        return None;
    }
    let sig_ok =
        table[0] == sig[0] && table[1] == sig[1] && table[2] == sig[2] && table[3] == sig[3];
    if !sig_ok {
        return None;
    }
    Some((table.len() - SDT_HDR) / width)
}

/// Physical address in entry `i` (`None` past the end of `table`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires width == 4 || width == 8,
    ensures r.is_some() <==> (SDT_HDR as int + (i as int + 1) * width as int <= table.len()),
        match r { Some(v) => v == entry_word(table@, SDT_HDR as int + i as int * width as int, width as int), None => true },
))]
pub fn root_entry(table: &[u8], width: usize, i: usize) -> Option<u64> {
    if table.len() < SDT_HDR || i >= (table.len() - SDT_HDR) / width {
        return None;
    }
    let at = SDT_HDR + i * width;
    let mut v: u64 = 0;
    let mut k: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= width, width == 4 || width == 8,
            at + width <= table.len(),
            at == SDT_HDR as int + i as int * width as int,
            v == entry_word(table@, at as int, k as int),
        decreases width - k,
    ))]
    while k < width {
        v |= (table[at + k] as u64) << (8 * k as u64);
        k += 1;
    }
    Some(v)
}
