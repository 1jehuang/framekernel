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
//! Not covered here: that `acked` truthfully reflects the IPI handshake
//! (`crate::tlb`, unsafe), and that every call site routes through this.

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
