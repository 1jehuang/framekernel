//! Pure frame-admission predicates of `mm.rs` (forged/foreign frame
//! rejection on the public raw-frame write path and the vvar store path).
//!
//! Verus (root `crates/hal/verus/mm_plan.rs`), for every u64/usize input:
//! - [`page_overlaps_range`] is exactly "the 4 KiB page containing `addr`
//!   shares a byte with `[start, end)`" (no wrap at the top page), so every
//!   address inside a reserved range is caught;
//! - [`published_store_admitted`] admits exactly the 8-aligned u64 slots
//!   lying entirely inside the page (no wrap for huge offsets);
//! - [`frame_aligned`] admits exactly 4 KiB-aligned frame addresses.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Frame size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE: u64 = 4096;

/// True when the 4 KiB page containing `addr` overlaps `[start, end)`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (start < end && (addr - addr % 4096) < end && start < (addr - addr % 4096) + 4096),
        start <= addr && addr < end ==> r,
))]
pub const fn page_overlaps_range(addr: u64, start: u64, end: u64) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(addr & !4095u64 == addr - addr % 4096) by (bit_vector);
        assert((addr & !4095u64) <= 0xffff_ffff_ffff_f000u64) by (bit_vector);
    }
    let page = addr & !(PAGE - 1);
    let page_end = page.saturating_add(PAGE);
    start < end && page < end && start < page_end
}

/// One 8-aligned u64 fully inside the page. Written without `offset + 8`
/// so huge offsets cannot wrap past the bound.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (offset % 8 == 0 && offset + 8 <= 4096),
))]
pub const fn published_store_admitted(offset: usize) -> bool {
    offset % 8 == 0 && offset <= PAGE as usize - 8
}

/// A frame address the allocator could have issued: 4 KiB aligned.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (addr % 4096 == 0),
))]
pub const fn frame_aligned(addr: u64) -> bool {
    addr % PAGE == 0
}
