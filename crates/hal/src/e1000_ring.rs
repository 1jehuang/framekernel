//! Pure ring/descriptor logic of the `e1000` driver ([`crate::e1000`]).
//!
//! This exact file is compiled by rustc into `hal` (as `e1000::ring`) and
//! verified by Verus (`scripts/verify-verus.sh`, crate root
//! `crates/hal/verus/e1000_ring.rs`), for every input. The driver's unsafe
//! shell (volatile MMIO, descriptor and buffer copies) only dereferences
//! addresses this module computes, so its bounds arguments rest on the
//! `ensures` below:
//!
//! * [`reg_addr`]: every MMIO register access is aligned and inside BAR0.
//! * [`desc_offset`]: a 16-byte descriptor at the returned offset lies inside
//!   the ring's 4 KiB frame for ANY index (the index is reduced mod
//!   [`RING_LEN`]).
//! * [`buf_loc`]: slot `i < RING_LEN` names a buffer frame that exists and a
//!   [`BUF_SIZE`] window inside it; distinct slots never share bytes.
//! * [`decode_rx_desc`]: a frame is reported only with `1 <= len <= BUF_SIZE`.
//! * [`rx_plan`]: a received frame is copied only if it fits `out`; a slot is
//!   handed back to the device only if its buffer is still granted; after a
//!   revoked buffer the ring halts, so a completed (DD) descriptor is never
//!   re-read as a fresh frame (the old code advanced past it and replayed the
//!   stale frame one lap later).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Descriptors per ring (16 bytes each, one 4 KiB frame holds 256).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RING_LEN: usize = 32;
/// Per-descriptor packet buffer size (RCTL.BSIZE = 2048).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUF_SIZE: usize = 2048;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUFS_PER_FRAME: usize = 4096 / BUF_SIZE;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUF_FRAMES: usize = RING_LEN / BUFS_PER_FRAME;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DESC_DD: u8 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RX_EOP: u8 = 1 << 1;

/// Require independent descriptor completion and attributed remapping evidence.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <==> (status & 1u8 != 0 && faults != 0),
))]
pub fn probe_complete(status: u8, faults: usize) -> bool {
    status & DESC_DD != 0 && faults > 0
}

/// Size of the e1000 register BAR (BAR0, 128 KiB).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BAR_LEN: u64 = 0x2_0000;

/// Address of the 32-bit register at `reg` in the BAR at `bar0`, or `None`
/// if the access would be misaligned, leave the BAR, or wrap. Verus: a
/// returned address is 4-byte aligned (given an aligned BAR) and the whole
/// 4-byte access lies in `[bar0, bar0 + BAR_LEN)`. `E1000::rd`/`wr` only
/// dereference addresses from here.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (reg % 4 == 0 && reg + 4 <= BAR_LEN
            && bar0 as int + BAR_LEN as int <= u64::MAX as int),
        r.is_some() ==> (r.unwrap() as int == bar0 as int + reg as int
            && bar0 as int <= r.unwrap() as int
            && r.unwrap() as int + 4 <= bar0 as int + BAR_LEN as int
            && (bar0 % 4 == 0 ==> r.unwrap() % 4 == 0)),
))]
pub fn reg_addr(bar0: u64, reg: u64) -> Option<u64> {
    if reg % 4 != 0 || reg > BAR_LEN - 4 || bar0 > u64::MAX - BAR_LEN {
        return None;
    }
    Some(bar0 + reg)
}

/// Byte offset of descriptor `i` in its ring frame.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r as int == (i % RING_LEN) as int * 16,
        r % 16 == 0,
        r + 16 <= 4096,
        r + 16 <= RING_LEN as u64 * 16,
))]
pub fn desc_offset(i: usize) -> u64 {
    ((i % RING_LEN) * 16) as u64
}

/// The slot after `i`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires i < RING_LEN,
    ensures r < RING_LEN, r as int == (i as int + 1) % (RING_LEN as int),
))]
pub fn next(i: usize) -> usize {
    (i + 1) % RING_LEN
}

/// `(buffer frame index, byte offset in that frame)` of slot `i`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires i < RING_LEN,
    ensures
        r.0 < BUF_FRAMES,
        r.1 as int + BUF_SIZE as int <= 4096,
        r.0 as int * 4096 + r.1 as int == i as int * BUF_SIZE as int,
))]
pub fn buf_loc(i: usize) -> (usize, u64) {
    (i / BUFS_PER_FRAME, ((i % BUFS_PER_FRAME) * BUF_SIZE) as u64)
}

/// Admit exactly the nonempty frames that fit a TX slot. The returned descriptor
/// length is lossless and also bounds the CPU copy and DMA grant check.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_some() == (1 <= n <= BUF_SIZE),
        r.is_some() ==> r.unwrap() as int == n as int,
))]
pub fn tx_len(n: usize) -> Option<u16> {
    if n == 0 || n > BUF_SIZE {
        None
    } else {
        Some(n as u16)
    }
}

/// Decode a legacy RX descriptor write-back: `Some(Ok(len))` once DD is set
/// on an EOP descriptor with no errors; `Some(Err(()))` for a completed but
/// unusable descriptor; `None` while the device still owns it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_none() == (desc[12] & DESC_DD == 0),
        desc[12] & DESC_DD != 0 && desc[12] & RX_EOP != 0 && desc[13] == 0
            && 1 <= desc[8] as int + desc[9] as int * 256 <= BUF_SIZE
            ==> (r matches Some(Ok(_))),
        r matches Some(Ok(len)) ==> 1 <= len <= BUF_SIZE
            && len as int == desc[8] as int + desc[9] as int * 256
            && desc[12] & RX_EOP != 0 && desc[13] == 0,
))]
pub fn decode_rx_desc(desc: &[u8; 16]) -> Option<Result<usize, ()>> {
    let status = desc[12];
    if status & DESC_DD == 0 {
        return None;
    }
    let len = desc[8] as usize + desc[9] as usize * 256;
    if status & RX_EOP == 0 || desc[13] != 0 || len == 0 || len > BUF_SIZE {
        return Some(Err(()));
    }
    Some(Ok(len))
}

/// What `E1000::receive` does with the descriptor at `rx_next`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RxPlan {
    /// Copy this many bytes from the slot's buffer into `out`.
    pub copy: Option<usize>,
    /// Hand the slot back to the device (fresh descriptor, RDT = slot).
    pub rearm: bool,
    /// Advance `rx_next` past the slot.
    pub advance: bool,
    /// Stop receiving for good: the slot's buffer is no longer granted, so it
    /// can be neither re-armed nor skipped (skipping replays it next lap).
    pub halt: bool,
}

/// Decide one RX step from the decoded descriptor, the caller's buffer
/// length, and whether the slot buffer is still granted to the device.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        res.is_none() ==> r.copy.is_none() && !r.rearm && !r.advance && !r.halt,
        r.copy matches Some(n) ==> n <= out_len && 1 <= n <= BUF_SIZE && res == Some(Ok::<usize, ()>(n)),
        r.rearm ==> granted && res.is_some(),
        r.advance ==> r.rearm,
        res.is_some() && !granted ==> r.halt && !r.rearm && !r.advance,
        r.halt == (res.is_some() && !granted),
        res.is_some() && granted ==> r.rearm,
))]
pub fn rx_plan(res: Option<Result<usize, ()>>, out_len: usize, granted: bool) -> RxPlan {
    match res {
        None => RxPlan {
            copy: None,
            rearm: false,
            advance: false,
            halt: false,
        },
        Some(d) => {
            let copy = match d {
                Ok(n) => {
                    if 1 <= n && n <= BUF_SIZE && n <= out_len {
                        Some(n)
                    } else {
                        None
                    }
                }
                Err(()) => None,
            };
            RxPlan {
                copy,
                rearm: granted,
                advance: granted,
                halt: !granted,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reg_addr_stays_in_bar() {
        let b = 0xfebc_0000u64;
        assert_eq!(super::reg_addr(b, 0x3818), Some(b + 0x3818));
        assert_eq!(
            super::reg_addr(b, super::BAR_LEN - 4),
            Some(b + super::BAR_LEN - 4)
        );
        assert_eq!(super::reg_addr(b, super::BAR_LEN), None);
        assert_eq!(super::reg_addr(b, 0x3816), None);
        assert_eq!(super::reg_addr(u64::MAX - 8, 0), None);
    }

    use super::*;

    #[test]
    fn revoked_slot_halts_instead_of_replaying() {
        let p = rx_plan(Some(Ok(64)), 1514, false);
        assert_eq!(
            p,
            RxPlan {
                copy: Some(64),
                rearm: false,
                advance: false,
                halt: true
            }
        );
        let p = rx_plan(Some(Ok(64)), 1514, true);
        assert_eq!(
            p,
            RxPlan {
                copy: Some(64),
                rearm: true,
                advance: true,
                halt: false
            }
        );
        assert_eq!(rx_plan(Some(Ok(64)), 10, true).copy, None);
        assert_eq!(
            rx_plan(None, 10, false),
            RxPlan {
                copy: None,
                rearm: false,
                advance: false,
                halt: false
            }
        );
    }

    #[test]
    fn tx_length_fits_one_slot_without_narrowing() {
        for n in 1..=BUF_SIZE {
            assert_eq!(tx_len(n).map(usize::from), Some(n));
        }
        for n in [0, BUF_SIZE + 1, u16::MAX as usize + 2, usize::MAX] {
            assert_eq!(tx_len(n), None);
        }
    }

    #[test]
    fn valid_rx_lengths_are_not_dropped() {
        let mut d = [0; 16];
        d[12] = DESC_DD | RX_EOP;
        for len in 1..=BUF_SIZE {
            d[8..10].copy_from_slice(&(len as u16).to_le_bytes());
            assert_eq!(decode_rx_desc(&d), Some(Ok(len)));
        }
    }

    #[test]
    fn offsets_stay_in_frames() {
        for i in 0..RING_LEN * 3 {
            assert!(desc_offset(i) + 16 <= 4096);
        }
        for i in 0..RING_LEN {
            let (f, o) = buf_loc(i);
            assert!(f < BUF_FRAMES && o as usize + BUF_SIZE <= 4096);
        }
    }
}
