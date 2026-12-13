//! Pure relocation arithmetic for `highhalf.rs`.
//!
//! Verus (root `crates/hal/verus/highhalf_plan.rs`): every DIR64 slot handed
//! to the patcher lies wholly inside the image (`rva + 8 <= size_of_image`),
//! every complete slot is accepted (including the final eight bytes),
//! and relocation moves exactly the in-image pointers, by exactly the
//! direct-map offset, without overflow for an image and offset below the
//! address-space limits the caller guarantees.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Skip the final low slot so the alias never touches reserved slot 511.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_some() <==> i < 255,
        r matches Some(j) ==> j == i + 256 && 256 <= j < 511,
))]
pub const fn mirror_index(i: usize) -> Option<usize> {
    if i < 255 { Some(i + 256) } else { None }
}

/// Neither overwrite a live destination nor synthesize a present entry.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_some() <==> low & 1 == 1 && high & 1 == 0,
        r matches Some(word) ==> word & 4 == 0 && word & 1 == 1
            && word & !4u64 == low & !4u64,
))]
pub fn mirror_entry(low: u64, high: u64) -> Option<u64> {
    if low & 1 != 1 || high & 1 != 0 {
        return None;
    }
    let word = low & !4u64;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(word & 4 == 0 && word & 1 == 1 && word & !4u64 == low & !4u64)
            by (bit_vector) requires low & 1 == 1, word == low & !4u64;
    }
    Some(word)
}

/// RVA of one DIR64 relocation entry `v` in the block for `page`, if the
/// 8-byte slot lies inside the image.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() <==> page as int + (v & 0xfff) as int + 8 <= size_of_image as int,
        r matches Some(rva) ==> rva as int == page as int + (v & 0xfff) as int
            && rva as u64 + 8 <= size_of_image as u64,
))]
pub const fn dir64_rva(page: u32, v: u16, size_of_image: u32) -> Option<u32> {
    let Some(rva) = page.checked_add((v & 0xfff) as u32) else {
        return None;
    };
    if rva as u64 + 8 > size_of_image as u64 {
        return None;
    }
    Some(rva)
}

/// An unaligned patch must not touch even one byte of the live directory.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <==> len == 0 || slot as int + 8 <= start as int || start as int + len as int <= slot as int,
))]
pub const fn outside_directory(slot: u32, start: u32, len: u32) -> bool {
    len == 0 || slot as u64 + 8 <= start as u64 || start as u64 + len as u64 <= slot as u64
}

/// ELF64 static PIE uses symbol zero, type R_X86_64_RELATIVE. Compare
/// mathematical endpoints even when a malformed slot would wrap a u64.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <==> info == 8 && lo <= slot && slot as int + 8 <= hi as int
        && (len == 0 || slot as int + 8 <= table as int || table as int + len as int <= slot as int),
))]
pub fn relative_slot(info: u64, slot: u64, lo: u64, hi: u64, table: u64, len: u64) -> bool {
    let end = slot as u128 + 8;
    info == 8 && lo <= slot && end <= hi as u128
        && (len == 0 || end <= table as u128 || table as u128 + len as u128 <= slot as u128)
}

/// Move `v` by `off` iff it points into the image `[base, base + size)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires base + size <= 1u64 << 47, off <= u64::MAX - ((1u64 << 47) - 1),
    ensures
        base <= v < base + size ==> r == v + off,
        !(base <= v < base + size) ==> r == v,
))]
pub const fn relocate_value(v: u64, base: u64, size: u64, off: u64) -> u64 {
    if v >= base && v - base < size {
        v + off
    } else {
        v
    }
}
