//! Pure local TLB flush selection for [`crate::tlb`] (re-exported there
//! unchanged): which invalidation instruction to run for a request, given
//! the CPU's INVPCID / CR4.PCIDE support.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/tlb_plan.rs`).
//!
//! `hits` / `legal` transcribe the SDM semantics (the same table as the host
//! test / Kani `tlb::model`). Proved for every capability set, PCID, address
//! and global bit:
//! - [`plan_addr`]: legal (never #GP/#UD) and invalidates non-global
//!   (`pcid`, `va`).
//! - [`plan_ctx`]: legal and invalidates every non-global entry of `pcid`.
//! - [`plan_all`]: legal and invalidates everything, globals included.
//! - [`plan_all_nonglobal`]: legal and invalidates every non-global entry.
//! - [`plan_local_dual`] (KPTI): both ops legal, and together they
//!   invalidate `va` in the current PCID and its KPTI partner, global or not.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// A CR3 read includes the current PCID. Replace the root only when its
/// frame number matches the original firmware frame and both supplied roots
/// are distinct, nonzero, untagged page addresses.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (
    bootstrap != 0 && kernel != 0 && kernel != bootstrap
    && bootstrap % 4096 == 0 && kernel % 4096 == 0
    && cr3 / 4096 == bootstrap / 4096
)))]
pub(crate) fn needs_bootstrap_handoff(cr3: u64, bootstrap: u64, kernel: u64) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((cr3 & !0xfffu64 == bootstrap) == (bootstrap % 4096 == 0 && cr3 / 4096 == bootstrap / 4096)) by (bit_vector);
    }
    bootstrap != 0
        && kernel != 0
        && bootstrap != kernel
        && kernel % 4096 == 0
        && cr3 & !0xfff == bootstrap
}

/// Zero means broadcast. Never filter on the kernel root (which CPUs do not
/// record), and never narrow a broadcast or manufacture a different root.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r != 0) == (enabled && root != 0 && root != kernel),
    r != 0 ==> r == root,
))]
pub(crate) fn root_filter(enabled: bool, root: u64, kernel: u64) -> u64 {
    if enabled && root != kernel { root } else { 0 }
}

/// Before a kernel root is known, or for that root itself, include every online CPU.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (kernel != 0 && root != 0 && root != kernel)))]
pub(crate) fn root_request_is_user_only(root: u64, kernel: u64) -> bool {
    root != 0 && kernel != 0 && root != kernel
}

/// Local flush primitives available on this CPU.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlushCaps {
    /// CPUID.07H:EBX[10].
    pub invpcid: bool,
    /// CR4.PCIDE (bit 17).
    pub pcide: bool,
}

/// One local TLB invalidation instruction.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlushOp {
    /// `invlpg`: `va` in the current PCID, plus a global entry for `va`.
    Invlpg(u64),
    /// INVPCID type 0: non-global `va` in `pcid`.
    InvpcidAddr { pcid: u16, va: u64 },
    /// INVPCID type 1: every non-global entry of `pcid`.
    InvpcidCtx(u16),
    /// INVPCID type 2: everything, globals included.
    InvpcidAll,
    /// INVPCID type 3: every non-global entry of every PCID.
    InvpcidAllNonGlobal,
    /// `mov cr3, cr3` (bit 63 clear): non-global entries of the current PCID.
    Cr3Reload,
    /// CR4.PGE toggle: everything, every PCID.
    Cr4PgeToggle,
}

/// KPTI pairs: the user PCID is the kernel PCID with this bit set (Linux's
/// convention), so a CPU always knows the partner of its current PCID.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const KPTI_USER_PCID_BIT: u16 = 1 << 11;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PCID_MAX: u16 = 0xfff;

/// 48-bit canonical: bits 63..47 all equal.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == canonical_spec(va)))]
pub(crate) fn canonical(va: u64) -> bool {
    va < 0x0000_8000_0000_0000 || va >= 0xffff_8000_0000_0000
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn canonical_spec(va: u64) -> bool {
    va < 0x0000_8000_0000_0000u64 || va >= 0xffff_8000_0000_0000u64
}

/// SDM: does `op`, run with `c` and CR3 PCID `current`, invalidate a cached
/// entry (`pcid`, `va`, `global`)? (PCIDs read as 0 when CR4.PCIDE = 0.)
pub open spec fn hits(op: FlushOp, c: FlushCaps, current: u16, pcid: u16, va: u64, global: bool) -> bool {
    let pc = if c.pcide { pcid } else { 0u16 };
    let cur = if c.pcide { current } else { 0u16 };
    match op {
        FlushOp::Invlpg(v) => v == va && (global || pc == cur),
        FlushOp::InvpcidAddr { pcid: p, va: v } => v == va && p == pc && !global,
        FlushOp::InvpcidCtx(p) => p == pc && !global,
        FlushOp::InvpcidAll => true,
        FlushOp::InvpcidAllNonGlobal => !global,
        FlushOp::Cr3Reload => !global && pc == cur,
        FlushOp::Cr4PgeToggle => true,
    }
}

/// SDM: is `op` legal on `c` (no #GP / #UD)?
pub open spec fn legal(op: FlushOp, c: FlushCaps) -> bool {
    match op {
        FlushOp::InvpcidAddr { pcid: p, va: v } => c.invpcid && c.pcide && p <= PCID_MAX && canonical_spec(v),
        FlushOp::InvpcidCtx(p) => c.invpcid && c.pcide && p <= PCID_MAX,
        FlushOp::InvpcidAll => c.invpcid,
        FlushOp::InvpcidAllNonGlobal => c.invpcid,
        _ => true,
    }
}

} // verus!

/// Invalidate non-global `va` in `pcid` (`current` is the PCID in CR3).
/// Never emits an instruction that would #GP on `c`; over-flushes instead.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures legal(r, c), hits(r, c, current, pcid, va, false),
        (!c.pcide || pcid == current) ==> r == FlushOp::Invlpg(va),
))]
pub fn plan_addr(c: FlushCaps, pcid: u16, va: u64, current: u16) -> FlushOp {
    if !c.pcide || pcid == current {
        FlushOp::Invlpg(va)
    } else if c.invpcid && pcid <= PCID_MAX && canonical(va) {
        FlushOp::InvpcidAddr { pcid, va }
    } else {
        FlushOp::Cr4PgeToggle
    }
}

/// Invalidate every non-global entry of `pcid`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures legal(r, c), forall|va: u64| #[trigger] hits(r, c, current, pcid, va, false),
))]
pub fn plan_ctx(c: FlushCaps, pcid: u16, current: u16) -> FlushOp {
    if !c.pcide {
        FlushOp::Cr3Reload
    } else if c.invpcid && pcid <= PCID_MAX {
        FlushOp::InvpcidCtx(pcid)
    } else if pcid == current {
        FlushOp::Cr3Reload
    } else {
        FlushOp::Cr4PgeToggle
    }
}

/// Invalidate every non-global entry of every PCID (all user mappings).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures legal(r, c),
        forall|cur: u16, p: u16, va: u64| #[trigger] hits(r, c, cur, p, va, false),
))]
pub fn plan_all_nonglobal(c: FlushCaps) -> FlushOp {
    if c.invpcid {
        FlushOp::InvpcidAllNonGlobal
    } else if c.pcide {
        FlushOp::Cr4PgeToggle
    } else {
        FlushOp::Cr3Reload
    }
}

/// Invalidate everything, globals and every PCID (the shootdown responder).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures legal(r, c),
        forall|cur: u16, p: u16, va: u64, g: bool| #[trigger] hits(r, c, cur, p, va, g),
))]
pub fn plan_all(c: FlushCaps) -> FlushOp {
    if c.invpcid {
        FlushOp::InvpcidAll
    } else {
        FlushOp::Cr4PgeToggle
    }
}

/// Initiator's local flush of `va`: the current PCID and its KPTI partner.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures legal(r[0], c), legal(r[1], c),
        forall|g: bool| #[trigger] hits(r[0], c, current, current, va, g)
            || hits(r[1], c, current, current, va, g),
        forall|g: bool| #[trigger] hits(r[0], c, current, current ^ KPTI_USER_PCID_BIT, va, g)
            || hits(r[1], c, current, current ^ KPTI_USER_PCID_BIT, va, g),
))]
pub fn plan_local_dual(c: FlushCaps, va: u64, current: u16) -> [FlushOp; 2] {
    [
        plan_addr(c, current, va, current),
        plan_addr(c, current ^ KPTI_USER_PCID_BIT, va, current),
    ]
}
