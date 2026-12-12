//! Return-slot placement for `context.rs` (`CpuContext::new_with_stack`).
//!
//! Verus (root `crates/hal/verus/context_slot.rs`, every base/len): a slot
//! exists exactly when `base + len` does not wrap and its 16-byte-aligned top
//! leaves room for the slot; the slot then lies inside the stack, is 16-byte
//! aligned (so `ret` leaves RSP % 16 == 8 at SysV function entry) and sits
//! exactly 16 bytes below the aligned top. The entire 16-byte window stays
//! inside this stack, with less than one alignment unit of trailing padding.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

/// Offset of the synthetic return slot within a stack at `base` of `len` bytes.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (base + len <= usize::MAX
            && (((base + len) as usize) & !15usize) >= base + 16),
        match r {
            Some(off) => off + 8 <= len
                && off + 16 <= len && len < off + 32
                && base + off + 16 <= usize::MAX
                && (base + off + 8) % 16 == 8
                && (base + off) % 16 == 0
                && base + off + 16 == (((base + len) as usize) & !15usize),
            None => true,
        },
))]
pub fn return_slot_offset(base: usize, len: usize) -> Option<usize> {
    let end = base.checked_add(len)?;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((end & !15usize) <= end && (end & !15usize) % 16 == 0 && end - (end & !15usize) < 16) by (bit_vector);
    }
    let top = end & !15;
    let slot = top.checked_sub(16)?;
    let offset = slot.checked_sub(base)?;
    if offset.checked_add(8)? <= len {
        Some(offset)
    } else {
        None
    }
}
