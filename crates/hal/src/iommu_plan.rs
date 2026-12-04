//! Pure IOMMU decision and publication plans (IO-1/IO-3), shared by the
//! VT-d and AMD-Vi shells in [`crate::iommu`].
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/iommu_plan.rs`)
//! for every input; Kani harnesses in `iommu.rs` connect the plans to the
//! production table/DTE writers. Proved:
//! - [`admit_plan`]: untranslated bus mastering only with no IOMMU, no init
//!   failure and an explicit opt-out; a failed init is never admitted;
//! - [`dma_gate`]: a `Failed` IOMMU refuses every DMA map (no-DMA mode);
//! - [`map_flush_end`] / [`attach_end`]: after a failed invalidation the
//!   shell may release grants only if a rollback invalidation completed;
//!   otherwise the IOMMU must enter `Failed`;
//! - [`amd_dte_publish`]: a DTE is first blocked (valid, translation valid,
//!   mode 0, no IR/IW), then quadwords 3..1 are written, and the translating
//!   quadword 0 is the final store, so hardware never translates with a
//!   half-written entry ([`dte_translates`] is false at every prefix).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// DTE quadword 0 bits (AMD IOMMU spec): V, TV, IR, IW, Mode 11:9.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DTE_V: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DTE_TV: u64 = 1 << 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DTE_IR: u64 = 1 << 61;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DTE_IW: u64 = 1 << 62;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DTE_MODE_SHIFT: u64 = 9;
/// Fail-closed DTE quadword 0: V=1, TV=1, Mode=0, IR=IW=0 (all DMA denied).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DTE_BLOCKED: u64 = 0b11;

/// Hardware rule: quadword 0 lets the DeviceID's DMA be translated.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn dte_translates(q0: u64) -> bool {
    q0 & 1 != 0 && q0 & 2 != 0 && (q0 >> 9) & 7 != 0 && q0 & 0x6000_0000_0000_0000 != 0
}

/// Store order to publish DTE `(q0, did, intr)`: `(byte offset, value)`
/// pairs, applied in order with a fence after the first and before the last.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r[0].0 == 0 && r[0].1 == DTE_BLOCKED,
        r[4].0 == 0 && r[4].1 == q0,
        r[1].0 == 24 && r[1].1 == 0,
        r[2].0 == 16 && r[2].1 == intr,
        r[3].0 == 8 && r[3].1 == did as u64,
        !dte_translates(r[0].1),
))]
pub const fn amd_dte_publish(q0: u64, did: u16, intr: u64) -> [(u64, u64); 5] {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(!(3u64 & 1 != 0 && 3u64 & 2 != 0 && (3u64 >> 9u64) & 7 != 0
            && 3u64 & 0x6000_0000_0000_0000u64 != 0)) by (bit_vector);
    }
    [
        (0, DTE_BLOCKED),
        (24, 0),
        (16, intr),
        (8, did as u64),
        (0, q0),
    ]
}

/// Attach admission. `Some(true)` = translated, `Some(false)` = untranslated
/// (no IOMMU, explicit `RK_REQUIRE_IOMMU=0`), `None` = refuse bus mastering.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        failed ==> r.is_none(),
        r == Some(true) ==> active && !failed,
        r == Some(false) ==> !active && !failed && !require,
        (active && !failed) ==> r == Some(true),
))]
pub const fn admit_plan(active: bool, failed: bool, require: bool) -> Option<bool> {
    if failed {
        None
    } else if active {
        Some(true)
    } else if require {
        None
    } else {
        Some(false)
    }
}

/// DMA map/unmap gate by IOMMU phase: `None` = refuse (Failed: no-DMA mode),
/// `Some(true)` = translate through the domain, `Some(false)` = no IOMMU.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        failed ==> r.is_none(),
        r == Some(true) ==> active && !failed,
))]
pub const fn dma_gate(active: bool, failed: bool) -> Option<bool> {
    if failed { None } else { Some(active) }
}

/// Outcome after a failed post-map invalidation.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlushEnd {
    /// PTE cleared and a retry invalidation completed: release the grant.
    Release,
    /// Hardware state unknown: keep grants, enter `Failed` (no DMA).
    Poison,
}

/// A grant may be released after a failed invalidation only if the PTE was
/// cleared and a retry invalidation then completed.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures (r == FlushEnd::Release) == (cleared && reflush_ok),
))]
pub const fn map_flush_end(cleared: bool, reflush_ok: bool) -> FlushEnd {
    if cleared && reflush_ok {
        FlushEnd::Release
    } else {
        FlushEnd::Poison
    }
}

/// Outcome of a device attach.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachEnd {
    /// Published and invalidated: record the attachment.
    Attached,
    /// Unpublished (blocked entry) and invalidated: destroy the domain.
    Destroyed,
    /// Rollback invalidation failed: keep grants, enter `Failed`.
    Poison,
}

/// Attach end state from whether publication (+ invalidation) succeeded and,
/// if not, whether the rollback (blocked entry + invalidation) completed.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r == AttachEnd::Attached) == published,
        r == AttachEnd::Destroyed ==> !published && rollback_ok,
        (!published && !rollback_ok) ==> r == AttachEnd::Poison,
))]
pub const fn attach_end(published: bool, rollback_ok: bool) -> AttachEnd {
    if published {
        AttachEnd::Attached
    } else if rollback_ok {
        AttachEnd::Destroyed
    } else {
        AttachEnd::Poison
    }
}
