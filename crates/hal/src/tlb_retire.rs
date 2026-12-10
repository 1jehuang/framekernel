//! Pure core of FA-3 (a frame is freed only after unmap and TLB ack): the
//! single decision every page-table path uses before releasing the frame a
//! cleared or replaced leaf pointed at.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/tlb_retire.rs`).
//!
//! Proved (refinement of `frame_spec::quiescent` for the TLB component):
//! - a leaf that was present (so may be cached in some CPU's TLB) is released
//!   only if the shootdown was acknowledged by every target CPU;
//! - an unacknowledged shootdown always leaks (never frees) the frame;
//! - a non-present leaf was never cached (SDM 4.10.2.3) and needs no ack.
//!
//! - [`reclaim_leaf`] hands back (owned or shared) only the frame of a
//!   live (present or PROT_NONE) leaf whose shootdown was acknowledged, else leaks;
//! - [`may_retire`] retires a stale (no-shootdown) leaf only on an
//!   acknowledged flush of the same root that began after the leaf was
//!   cleared.
//!
//! Every frame-releasing page-table path routes its ack through one of these:
//! `map_4k_borrowed`, `cow_break_commit`, `move_range`, `destroy_user_pml4`
//! (`may_release`), `unmap_4k_entry`, batched unmap, `retire_stale`
//! (`reclaim_leaf`/`may_retire`).
//! Not covered here: that `acked` truthfully reflects the IPI handshake
//! (`crate::tlb`, unsafe).

#![cfg_attr(not(any(target_os = "uefi", target_os = "none")), allow(dead_code))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Whether the frame behind a cleared/replaced leaf may be released.
/// `was_present`: the old leaf was present (cacheable). `acked`: every CPU
/// acknowledged invalidating it.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (!was_present || acked),
        was_present && !acked ==> !r,
))]
#[inline]
pub fn may_release(was_present: bool, acked: bool) -> bool {
    !was_present || acked
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const FLAG_PRESENT: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const FLAG_SHARED: u64 = 1 << 9;
/// Software bit of a non-present PROT_NONE leaf that still owns its frame
/// (`pt_core::FLAG_PROT_NONE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const FLAG_PROT_NONE: u64 = 1 << 10;
/// A leaf holding a frame: present, or PROT_NONE (`pt_core::leaf_live`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const LEAF_LIVE: u64 = FLAG_PRESENT | FLAG_PROT_NONE;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const LEAF_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// What may happen to the frame of a cleared leaf (`entry`) once its TLB
/// shootdown finished (`acked`): nothing is reclaimed unless every CPU
/// acknowledged, so a frame that another CPU may still reach is leaked, never
/// reissued. Shared by every unmap path and the Kani lifecycle proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum Reclaim {
    Leak,
    Owned(u64),
    Shared(u64),
}

/// Reclaim decision for a cleared leaf.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Reclaim::Leak => !acked || entry & LEAF_LIVE == 0,
            Reclaim::Owned(a) => acked && entry & LEAF_LIVE != 0
                && entry & FLAG_SHARED == 0 && a == entry & LEAF_ADDR_MASK,
            Reclaim::Shared(a) => acked && entry & LEAF_LIVE != 0
                && entry & FLAG_SHARED != 0 && a == entry & LEAF_ADDR_MASK,
        },
))]
#[inline]
pub(crate) fn reclaim_leaf(entry: u64, acked: bool) -> Reclaim {
    // A PROT_NONE leaf still owns its frame: treating it as dead leaked
    // the frame (and its tenant charge) on munmap of a PROT_NONE page.
    if !acked || entry & LEAF_LIVE == 0 {
        Reclaim::Leak
    } else if entry & FLAG_SHARED != 0 {
        Reclaim::Shared(entry & LEAF_ADDR_MASK)
    } else {
        Reclaim::Owned(entry & LEAF_ADDR_MASK)
    }
}

/// A stale leaf cleared at `leaf_seq` in `leaf_root` may be retired by the
/// flush `(ack_seq, ack_root, ok)` only if that flush was acknowledged,
/// covered the same root and began after the leaf was cleared.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (ok && leaf_root == ack_root && leaf_seq < ack_seq),
))]
#[inline]
pub(crate) fn may_retire(
    leaf_seq: u64,
    leaf_root: u64,
    ack_seq: u64,
    ack_root: u64,
    ok: bool,
) -> bool {
    ok && leaf_root == ack_root && leaf_seq < ack_seq
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression (domain-3 frame leak): munmap of a PROT_NONE leaf must
    /// release its frame after an acknowledged flush, never leak it.
    #[test]
    fn prot_none_leaf_is_reclaimed() {
        let e = 0x8000_0000_3492_6000 | FLAG_PROT_NONE | 0x4;
        assert_eq!(reclaim_leaf(e, true), Reclaim::Owned(0x3492_6000));
        assert_eq!(reclaim_leaf(e, false), Reclaim::Leak);
        assert_eq!(reclaim_leaf(0x3492_6004, true), Reclaim::Leak);
    }
}
