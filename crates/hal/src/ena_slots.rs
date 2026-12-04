//! ENA ring/doorbell geometry for `ena.rs`.
//!
//! Verus (root `crates/hal/verus/ena_slots.rs`, every counter/offset): admin
//! slots are 64-byte aligned inside their 4 KiB frame, I/O slots of every
//! descriptor size the driver uses (<= 16 bytes) stay inside one 4 KiB frame
//! and are entry-aligned, `doorbell_offset_admitted` admits exactly the 4-byte
//! aligned registers in `0x1000..ENA_DOORBELL_WINDOW`, and every in-ring RX/TX
//! buffer index selects an owned buffer frame.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

/// Admin queue geometry (64-byte entries).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADMIN_ENTRY_SIZE: usize = 64;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADMIN_QUEUE_DEPTH: u16 = 32;

/// I/O ring depth (power of 2, free-running u16 counters are masked with depth-1).
/// 256 = Linux's ENA_MIN_RING_SIZE: smaller IO rings are untested by AWS's own
/// driver and are the leading suspect for c8a.metal's CREATE_SQ status 6.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ENA_RING_DEPTH: usize = 256;
/// Per-descriptor packet buffer size. MTU is forced to 1500 so frames fit one buffer.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUF_SIZE: usize = 2048;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUFS_PER_FRAME: usize = 4096 / BUF_SIZE;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUF_FRAMES: usize = ENA_RING_DEPTH / BUFS_PER_FRAME;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TX_DESC_SIZE: usize = 16;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TX_CDESC_SIZE: usize = 8;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RX_DESC_SIZE: usize = 16;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RX_CDESC_SIZE: usize = 16;

/// Size of the BAR0 window the HAL will write I/O doorbells into.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ENA_DOORBELL_WINDOW: usize = 0x4000;

/// Byte offset of admin slot `counter` inside its 4 KiB AQ/ACQ frame.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    ensures
        off % ADMIN_ENTRY_SIZE == 0,
        off + ADMIN_ENTRY_SIZE <= 4096,
))]
pub const fn admin_slot_offset(counter: u16) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! {
        let c = counter as usize;
        assert(c & 31usize <= 31) by (bit_vector);
    }
    ((counter as usize) & (ADMIN_QUEUE_DEPTH as usize - 1)) * ADMIN_ENTRY_SIZE
}

/// Admission for a device-reported doorbell register offset: 4-byte aligned, inside the
/// doorbell window and not one of the control registers below `0x1000`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (offset % 4 == 0 && offset >= 0x1000 && offset + 4 <= ENA_DOORBELL_WINDOW),
))]
pub const fn doorbell_offset_admitted(offset: usize) -> bool {
    offset.is_multiple_of(4) && offset >= 0x1000 && offset <= ENA_DOORBELL_WINDOW - 4
}

/// Byte offset of I/O ring slot `counter` for `entry` sized descriptors (`depth` entries).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    requires
        1 <= entry <= 16,
    ensures
        off % entry == 0,
        off + entry <= 4096,
))]
pub const fn io_slot_offset(counter: u16, entry: usize) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! {
        let c = counter as usize;
        let i = c & 255usize;
        assert(i <= 255) by (bit_vector) requires i == c & 255usize;
        let (ii, e) = (i as int, entry as int);
        assert(ii * e + e <= 4096) by (nonlinear_arith)
            requires 0 <= ii <= 255, 1 <= e <= 16;
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(ii, e);
    }
    ((counter as usize) & (ENA_RING_DEPTH - 1)) * entry
}

#[cfg(verus_keep_ghost)]
verus! {
/// Every in-ring buffer index (`req_id < ENA_RING_DEPTH`, the driver's bounds
/// check) selects an owned buffer frame and a buffer inside that frame.
pub proof fn lemma_buf_index_bounded(id: usize)
    requires id < ENA_RING_DEPTH,
    ensures
        id / BUFS_PER_FRAME < BUF_FRAMES,
        (id % BUFS_PER_FRAME) * BUF_SIZE + BUF_SIZE <= 4096,
{
}
}
