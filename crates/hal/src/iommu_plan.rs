//! Pure IOMMU decision and publication plans (IO-1/IO-3), shared by the
//! VT-d and AMD-Vi shells in [`crate::iommu`].
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/iommu_plan.rs`)
//! for every input; Kani harnesses in `iommu.rs` connect the plans to the
//! production table/DTE writers. Proved:
//! - [`admit_plan`]: untranslated bus mastering only with no IOMMU, no init
//!   failure and an explicit opt-out; a failed init is never admitted;
//! - [`translation_gate`]: failed and uninitialized IOMMUs refuse maps and revocations;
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

/// Diagnostic polling counts all records. VT-d probes require the exact
/// requester, full fault page and direction, not a command identifier.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <==> expected.is_none() || expected == Some((sid, page, write)),
))]
pub fn vtd_matches(expected: Option<(u16, u64, bool)>, sid: u16, page: u64, write: bool) -> bool {
    match expected {
        Some((id, addr, wr)) => id == sid && addr == page && wr == write,
        None => true,
    }
}

/// QEMU AMD-Vi reports address zero even for nonzero probe pages. Only
/// attribute I/O page fault events (code 2) to the matching requester.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <==> expected.is_none() || (expected.unwrap().0 == sid && code == 2),
))]
pub fn amd_matches(expected: Option<(u16, u64, bool)>, sid: u16, code: u64) -> bool {
    match expected {
        Some((id, _, _)) => id == sid && code == 2,
        None => true,
    }
}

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
))]
pub const fn amd_dte_publish(q0: u64, did: u16, intr: u64) -> [(u64, u64); 5] {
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

/// Hardware state protected by the IOMMU state lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum Phase {
    Uninit,
    Absent,
    Active,
    Failed,
}

/// Only a known-absent IOMMU in explicit development mode permits a
/// caller-quiesced device to retire a mapping without an invalidation.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    (r == Some(true)) == (phase == Phase::Active),
    (r == Some(false)) == (phase == Phase::Absent && !require),
    r.is_none() == (phase == Phase::Uninit || phase == Phase::Failed || (phase == Phase::Absent && require)),
))]
pub(crate) const fn translation_gate(phase: Phase, require: bool) -> Option<bool> {
    match phase {
        Phase::Active => Some(true),
        Phase::Absent if !require => Some(false),
        _ => None,
    }
}

#[cfg(any(test, target_os = "uefi", target_os = "none"))]
pub(crate) fn revoke_if_ready(
    phase: Phase,
    require: bool,
    invalidate: impl FnOnce() -> bool,
) -> bool {
    match translation_gate(phase, require) {
        None => false,
        Some(false) => true,
        Some(true) => invalidate(),
    }
}

#[cfg(test)]
#[test]
fn revoke_never_certifies_unknown_device_state() {
    for phase in [Phase::Uninit, Phase::Absent, Phase::Active, Phase::Failed] {
        for require in [false, true] {
            for completed in [false, true] {
                let mut ran = false;
                let retired = revoke_if_ready(phase, require, || {
                    ran = true;
                    completed
                });
                assert_eq!(ran, phase == Phase::Active);
                assert_eq!(
                    retired,
                    (phase == Phase::Active && completed) || (phase == Phase::Absent && !require)
                );
            }
        }
    }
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

// ---------------------------------------------------------------------------
// Hardware encodings, proved field-by-field against the spec bit layouts
// (Intel VT-d 4.1 sections 9.1/9.3/6.5.2; AMD IOMMU 3.10 sections 2.4/2.5).
// ---------------------------------------------------------------------------

/// Bits 51:12 of a table pointer (4 KiB-aligned host physical address).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;

/// VT-d legacy root entry, low qword: Present (bit 0), context-table
/// pointer 63:12, reserved 11:1 zero.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r & 1 == 1,
        r & 0xffe == 0,
        r & 0xffff_ffff_ffff_f000 == ctx & ADDR_MASK,
))]
pub const fn vtd_root_entry(ctx: u64) -> u64 {
    let r = (ctx & ADDR_MASK) | 1;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(r & 1 == 1 && r & 0xffe == 0
            && r & 0xffff_ffff_ffff_f000 == ctx & 0x000f_ffff_ffff_f000u64) by (bit_vector)
            requires r == (ctx & 0x000f_ffff_ffff_f000u64) | 1;
    }
    r
}

/// VT-d legacy context entry `(lo, hi)`: lo = Present (0), FPD (1) = 0,
/// TT (3:2) = 00 (untranslated only), reserved 11:4 zero, SLPTPTR 63:12;
/// hi = AW (2:0), reserved 7:3 zero, DID (23:8), reserved 63:24 zero.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 & 1 == 1,
        r.0 & 0xffe == 0,
        r.0 & 0xffff_ffff_ffff_f000 == slpt & ADDR_MASK,
        r.1 & 7 == aw as u64 & 7,
        r.1 & 0xf8 == 0,
        (r.1 >> 8) & 0xffff == did as u64,
        r.1 >> 24 == 0,
))]
pub const fn vtd_context_entry(slpt: u64, did: u16, aw: u8) -> (u64, u64) {
    let lo = (slpt & ADDR_MASK) | 1;
    let x = aw as u64;
    let a = x & 7;
    let d = did as u64;
    let hi = a | (d << 8);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(a <= 7) by (bit_vector) requires a == x & 7u64;
        assert(lo & 1 == 1 && lo & 0xffe == 0
            && lo & 0xffff_ffff_ffff_f000 == slpt & 0x000f_ffff_ffff_f000u64) by (bit_vector)
            requires lo == (slpt & 0x000f_ffff_ffff_f000u64) | 1;
        assert(hi & 7 == a && hi & 0xf8 == 0 && (hi >> 8) & 0xffff == d && hi >> 24 == 0)
            by (bit_vector) requires hi == a | (d << 8), a <= 7, d <= 0xffff;
    }
    (lo, hi)
}

/// VT-d context-cache invalidate descriptor, global granularity: type
/// 3:0 = 1, G 5:4 = 01, everything else zero.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r & 0xf == 1, (r >> 4) & 3 == 1, r >> 6 == 0,
))]
pub const fn qi_cc_global() -> u64 {
    let r: u64 = 0x11; // type 1, G = 01
    #[cfg(verus_keep_ghost)]
    proof! { assert(r & 0xf == 1 && (r >> 4) & 3 == 1 && r >> 6 == 0) by (bit_vector) requires r == 0x11u64; }
    r
}

/// VT-d IOTLB invalidate descriptor, global granularity with read and
/// write drain: type 3:0 = 2, G 5:4 = 01, DW 6, DR 7, DID/addr zero.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r & 0xf == 2, (r >> 4) & 3 == 1, (r >> 6) & 1 == 1, (r >> 7) & 1 == 1, r >> 8 == 0,
))]
pub const fn qi_iotlb_global() -> u64 {
    let r: u64 = 0x2 | (1 << 4) | (1 << 6) | (1 << 7);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(r == 0xd2u64) by (bit_vector) requires r == 0x2u64 | (1u64 << 4) | (1u64 << 6) | (1u64 << 7);
        assert(r & 0xf == 2 && (r >> 4) & 3 == 1 && (r >> 6) & 1 == 1
            && (r >> 7) & 1 == 1 && r >> 8 == 0) by (bit_vector) requires r == 0xd2u64;
    }
    r
}

/// VT-d interrupt-entry-cache invalidate, global: type 3:0 = 4, G (bit 4) = 0.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r & 0xf == 4, r >> 4 == 0,
))]
pub const fn qi_iec_global() -> u64 {
    let r: u64 = 0x4;
    #[cfg(verus_keep_ghost)]
    proof! { assert(r & 0xf == 4 && r >> 4 == 0) by (bit_vector) requires r == 4u64; }
    r
}

/// VT-d invalidation-wait descriptor: type 3:0 = 5, IF (4) = 0, SW (5) = 1,
/// FN (6) = 0, reserved 31:7 zero, status data 63:32; hi = status address
/// 63:2 (dword aligned).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 & 0xf == 5,
        (r.0 >> 4) & 1 == 0,
        (r.0 >> 5) & 1 == 1,
        (r.0 >> 6) & 1 == 0,
        (r.0 >> 7) & 0x1ff_ffff == 0,
        r.0 >> 32 == status as u64,
        r.1 & 3 == 0,
        r.1 >> 2 == addr >> 2,
))]
pub const fn qi_wait(status: u32, addr: u64) -> (u64, u64) {
    let s = status as u64;
    let lo = 0x25 | (s << 32); // type 5, SW (bit 5)
    let hi = addr & !3;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(lo & 0xf == 5 && (lo >> 4) & 1 == 0 && (lo >> 5) & 1 == 1 && (lo >> 6) & 1 == 0
            && (lo >> 7) & 0x1ff_ffff == 0 && lo >> 32 == s) by (bit_vector)
            requires lo == 0x25u64 | (s << 32), s <= 0xffff_ffff;
        assert(hi & 3 == 0 && hi >> 2 == addr >> 2) by (bit_vector) requires hi == addr & !3u64;
    }
    (lo, hi)
}

/// Next invalidation-queue tail (byte offset in a 4 KiB, 256 x 16-byte
/// queue): always a 16-byte aligned in-queue slot, the successor of `tail`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r & 0xf == 0,
        r < 4096,
        (tail & 0xff0) < 0xff0 ==> r == (tail & 0xff0) + 16,
        (tail & 0xff0) == 0xff0 ==> r == 0,
))]
pub const fn qi_next_tail(tail: u64) -> u64 {
    let t = tail & 0xff0;
    #[cfg(verus_keep_ghost)]
    proof! { assert(t <= 0xff0 && t & 0xf == 0) by (bit_vector) requires t == tail & 0xff0u64; }
    let r = (t + 16) & 0xff0;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(r & 0xf == 0 && r < 4096
            && (t < 0xff0 ==> r == t + 16)
            && (t == 0xff0 ==> r == 0)) by (bit_vector)
            requires r == ((t + 16) as u64) & 0xff0u64, t <= 0xff0, t & 0xf == 0;
    }
    r
}

/// AMD-Vi command: INVALIDATE_DEVTAB_ENTRY (opcode 02h in 63:60 of qword
/// 0, DeviceID 15:0, everything else zero). Returned as two qwords.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.0 >> 60 == 2, r.0 & 0xffff == devid as u64,
        (r.0 >> 16) & 0xfff_ffff_ffff == 0, r.1 == 0,
))]
pub const fn amd_cmd_inv_dte(devid: u16) -> (u64, u64) {
    let d = devid as u64;
    let q = d | (2 << 60);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(q >> 60 == 2 && q & 0xffff == d && (q >> 16) & 0xfff_ffff_ffff == 0) by (bit_vector)
            requires q == d | (2u64 << 60), d <= 0xffff;
    }
    (q, 0)
}

/// AMD-Vi command: INVALIDATE_IOMMU_PAGES for a whole domain: opcode 03h,
/// PASID 0, DomainID 47:32, S=1 (bit 0) and PDE=1 (bit 1) of qword 1, address
/// 63:12 = 7FFF_FFFF_FFFF_F (all ones: entire address space), GN=0.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.0 >> 60 == 3, (r.0 >> 32) & 0xffff == did as u64,
        (r.0 >> 48) & 0xfff == 0, r.0 & 0xffff_ffff == 0,
        r.1 & 1 == 1, (r.1 >> 1) & 1 == 1, (r.1 >> 2) & 0x3ff == 0,
        r.1 >> 12 == 0x7_ffff_ffff_ffff,
))]
pub const fn amd_cmd_inv_pages_all(did: u16) -> (u64, u64) {
    let d = did as u64;
    let q0 = (d | (3 << 28)) << 32;
    let q1 = 0x7fff_ffff_ffff_f003;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(q0 >> 60 == 3 && (q0 >> 32) & 0xffff == d && (q0 >> 48) & 0xfff == 0
            && q0 & 0xffff_ffff == 0) by (bit_vector) requires q0 == (d | (3u64 << 28)) << 32, d <= 0xffff;
        assert(0x7fff_ffff_ffff_f003u64 & 1 == 1 && (0x7fff_ffff_ffff_f003u64 >> 1) & 1 == 1
            && (0x7fff_ffff_ffff_f003u64 >> 2) & 0x3ff == 0
            && 0x7fff_ffff_ffff_f003u64 >> 12 == 0x7_ffff_ffff_ffffu64) by (bit_vector);
    }
    (q0, q1)
}

/// AMD-Vi command: COMPLETION_WAIT with store: opcode 01h, S=1 (bit 0),
/// I=0 (no interrupt), F=0, store address 51:3 (qword aligned, taken from
/// `sem`), store data = qword 1.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.0 >> 60 == 1, r.0 & 1 == 1, (r.0 >> 1) & 3 == 0,
        r.0 & 0x000f_ffff_ffff_fff8 == sem & 0x000f_ffff_ffff_fff8,
        (r.0 >> 52) & 0xff == 0,
        r.1 == data,
))]
pub const fn amd_cmd_completion_wait(sem: u64, data: u64) -> (u64, u64) {
    let q0 = (sem & 0x000f_ffff_ffff_fff8) | 1 | (1 << 60);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(q0 >> 60 == 1 && q0 & 1 == 1 && (q0 >> 1) & 3 == 0
            && q0 & 0x000f_ffff_ffff_fff8 == sem & 0x000f_ffff_ffff_fff8u64
            && (q0 >> 52) & 0xff == 0) by (bit_vector)
            requires q0 == (sem & 0x000f_ffff_ffff_fff8u64) | 1 | (1u64 << 60);
    }
    (q0, data)
}

/// AMD-Vi event log entry, first qword: `(DeviceID 15:0, write = RW flag
/// (bit 53 = flags bit 5 of dword 1), EventCode 63:60)`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.0 as u64 == lo & 0xffff, r.1 == ((lo >> 53) & 1 == 1), r.2 == lo >> 60,
))]
pub const fn amd_event_decode(lo: u64) -> (u16, bool, u64) {
    let d = lo & 0xffff;
    #[cfg(verus_keep_ghost)]
    proof! { assert(d <= 0xffff) by (bit_vector) requires d == lo & 0xffffu64; }
    (d as u16, (lo >> 53) & 1 == 1, lo >> 60)
}

// ---------------------------------------------------------------------------
// IO-3: invalidation + completion-wait ordering as a step machine driven by
// `iommu::inv_sync` (VT-d QI and AMD-Vi command buffer). Proved for any
// number of descriptors and any spin budget.
// ---------------------------------------------------------------------------

/// One poll of an invalidation completion: the wait descriptor's status
/// store landed, still pending, or the hardware reported a queue error.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvPoll {
    Pending,
    Done,
    Error,
}

/// Why an invalidation did not complete.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvFail {
    /// A descriptor (or the wait descriptor) could not be queued.
    Submit,
    /// The hardware reported a queue error.
    Queue,
    /// The spin budget ran out before the status store landed.
    Timeout,
}

/// Next action of [`crate::iommu::inv_sync`].
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvStep {
    /// Reset the completion status word.
    Arm,
    /// Queue descriptor `i`.
    Push(usize),
    /// Queue the completion-wait descriptor (after every descriptor).
    PushWait,
    /// Hand the queue to hardware (after the wait descriptor).
    Ring,
    /// Poll number `n` of the status word (after ringing).
    Poll(u32),
    /// The status store landed after ringing: every invalidation completed.
    Done,
    Fail(InvFail),
}

/// Result of performing an [`InvStep`] action.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvEv {
    /// Arm/ring performed, or a push succeeded.
    Ok,
    /// A push failed.
    Rejected,
    Polled(InvPoll),
}

/// Transition of the invalidation step machine. Every non-terminal step
/// has exactly one predecessor shape, so any run that reaches `Done` armed
/// first, pushed descriptors `0..ndesc` in order, pushed the wait, rang,
/// and then observed `Done` on a poll: no descriptor is skipped, nothing
/// is queued after the doorbell, and completion is never assumed without
/// the hardware status store. A queue error never yields `Done`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == InvStep::Arm ==> false,
        (r matches InvStep::Push(j) ==> j < ndesc && (
            (j == 0 && s == InvStep::Arm)
            || (j > 0 && s == InvStep::Push((j - 1) as usize) && ev == InvEv::Ok))),
        r == InvStep::PushWait ==> (
            (ndesc == 0 && s == InvStep::Arm)
            || (ndesc > 0 && s == InvStep::Push((ndesc - 1) as usize) && ev == InvEv::Ok)),
        r == InvStep::Ring ==> s == InvStep::PushWait && ev == InvEv::Ok,
        (r matches InvStep::Poll(n) ==> n < spins && (
            (n == 0 && s == InvStep::Ring)
            || (n > 0 && s == InvStep::Poll((n - 1) as u32) && ev == InvEv::Polled(InvPoll::Pending)))),
        r == InvStep::Done ==> s == InvStep::Done
            || ((s matches InvStep::Poll(_)) && ev == InvEv::Polled(InvPoll::Done)),
        ev == InvEv::Polled(InvPoll::Error) && (s matches InvStep::Poll(_))
            ==> r == InvStep::Fail(InvFail::Queue),
        (s == InvStep::Done || s matches InvStep::Fail(_)) ==> r == s,
))]
pub const fn inv_next(s: InvStep, ndesc: usize, spins: u32, ev: InvEv) -> InvStep {
    match s {
        InvStep::Arm => {
            if ndesc > 0 {
                InvStep::Push(0)
            } else {
                InvStep::PushWait
            }
        }
        InvStep::Push(i) => match ev {
            InvEv::Ok => {
                if i >= ndesc {
                    InvStep::Fail(InvFail::Submit)
                } else if i + 1 < ndesc {
                    InvStep::Push(i + 1)
                } else {
                    InvStep::PushWait
                }
            }
            _ => InvStep::Fail(InvFail::Submit),
        },
        InvStep::PushWait => match ev {
            InvEv::Ok => InvStep::Ring,
            _ => InvStep::Fail(InvFail::Submit),
        },
        InvStep::Ring => {
            if spins > 0 {
                InvStep::Poll(0)
            } else {
                InvStep::Fail(InvFail::Timeout)
            }
        }
        InvStep::Poll(n) => match ev {
            InvEv::Polled(InvPoll::Done) => InvStep::Done,
            InvEv::Polled(InvPoll::Error) => InvStep::Fail(InvFail::Queue),
            InvEv::Polled(InvPoll::Pending) => {
                if n < spins && n + 1 < spins {
                    InvStep::Poll(n + 1)
                } else {
                    InvStep::Fail(InvFail::Timeout)
                }
            }
            _ => InvStep::Fail(InvFail::Queue),
        },
        InvStep::Done => InvStep::Done,
        InvStep::Fail(f) => InvStep::Fail(f),
    }
}

// ---- IO-2: DMA page-table entry encoders and IOVA indexing ----------------

/// VT-d second-level PTE: read (bit 0), write (bit 1).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PTE_R: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PTE_W: u64 = 1 << 1;
/// Physical address bits 51:12 of a table/leaf entry (both formats).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PTE_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
/// AMD-Vi v1 PTE: PR (bit 0), IR (bit 61), IW (bit 62), NextLevel 11:9.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const AMD_PR: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const AMD_IR: u64 = 1 << 61;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const AMD_IW: u64 = 1 << 62;

/// Hardware rule: entry `e` is followed / translates.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == present_s(amd, e)))]
pub const fn pte_present(amd: bool, e: u64) -> bool {
    if amd { e & 1 != 0 } else { e & 3 != 0 }
}

/// Hardware rule: leaf `e` permits DMA writes.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const fn pte_writable(amd: bool, e: u64) -> bool {
    if amd {
        e & 0x4000_0000_0000_0000 != 0
    } else {
        e & 2 != 0
    }
}

/// Table index of `iova` at `level` (1 = leaf table): always in 0..512.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 1 <= level <= 6,
    ensures r < 512, r as u64 == (iova >> ((12 + 9 * (level - 1)) as u64)) & 0x1ff,
))]
pub const fn level_index(iova: u64, level: u8) -> usize {
    let sh: u64 = 12 + 9 * (level as u64 - 1);
    let x = (iova >> sh) & 0x1ff;
    #[cfg(verus_keep_ghost)]
    proof! { assert(x < 512) by (bit_vector) requires x == (iova >> sh) & 0x1ffu64; }
    x as usize
}

/// Non-leaf entry at `level` (> 1) pointing at table `next`: present and
/// decodes back to exactly `next`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires next & !0x000f_ffff_ffff_f000u64 == 0, 2 <= level <= 6,
    ensures (if amd { r & 1 != 0 } else { r & 3 != 0 }), r & 0x000f_ffff_ffff_f000u64 == next,
))]
pub const fn pte_table(amd: bool, next: u64, level: u8) -> u64 {
    let lv = level as u64 - 1;
    let r = if amd {
        next | 1 | (1 << 61) | (1 << 62) | ((lv & 7) << 9) // PR, IR, IW, NextLevel
    } else {
        next | 1 | 2 // R, W
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        if amd {
            assert(r & 1 != 0 && r & 0x000f_ffff_ffff_f000u64 == next) by (bit_vector)
                requires r == next | 1u64 | (1u64 << 61) | (1u64 << 62) | ((lv & 7) << 9),
                    next & !0x000f_ffff_ffff_f000u64 == 0;
        } else {
            assert(r & 3 != 0 && r & 0x000f_ffff_ffff_f000u64 == next) by (bit_vector)
                requires r == next | 1u64 | 2u64, next & !0x000f_ffff_ffff_f000u64 == 0;
        }
    }
    r
}

/// Leaf entry for `frame`: present, translates to exactly `frame`, and
/// writable iff `write` (a read-only grant is never DMA-writable).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires frame & !0x000f_ffff_ffff_f000u64 == 0,
    ensures
        (if amd { r & 1 != 0 } else { r & 3 != 0 }),
        r & 0x000f_ffff_ffff_f000u64 == frame,
        (if amd { r & 0x4000_0000_0000_0000u64 != 0 } else { r & 2 != 0 }) == write,
))]
pub const fn pte_leaf(amd: bool, frame: u64, write: bool) -> u64 {
    let w: u64 = if write { 1 } else { 0 };
    let r = if amd {
        frame | 1 | (1 << 61) | (w << 62) // PR, IR, IW iff write
    } else {
        frame | 1 | (w << 1) // R, W iff write
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        if amd {
            assert(r & 1 != 0 && r & 0x000f_ffff_ffff_f000u64 == frame
                && ((r & 0x4000_0000_0000_0000u64 != 0) == (w == 1))) by (bit_vector)
                requires r == frame | 1u64 | (1u64 << 61) | (w << 62), w <= 1,
                    frame & !0x000f_ffff_ffff_f000u64 == 0;
        } else {
            assert(r & 3 != 0 && r & 0x000f_ffff_ffff_f000u64 == frame
                && ((r & 2 != 0) == (w == 1))) by (bit_vector)
                requires r == frame | 1u64 | (w << 1), w <= 1,
                    frame & !0x000f_ffff_ffff_f000u64 == 0;
        }
    }
    r
}

#[cfg(verus_keep_ghost)]
verus! {

/// A cleared leaf (0) never translates, in either format.
pub proof fn lemma_cleared_not_present()
    ensures 0u64 & 1 == 0, 0u64 & 3 == 0,
{
    assert(0u64 & 1 == 0 && 0u64 & 3 == 0) by (bit_vector);
}

/// IO-2 aliasing: two page-aligned IOVAs inside a 4-level (48-bit) domain
/// that select the same entry at every level are the same page, so one
/// leaf slot never serves two frames.
pub proof fn lemma_walk_injective_4(a: u64, b: u64)
    requires
        a & 0xfff == 0, b & 0xfff == 0, a >> 48 == 0, b >> 48 == 0,
        (a >> 12) & 0x1ff == (b >> 12) & 0x1ff,
        (a >> 21) & 0x1ff == (b >> 21) & 0x1ff,
        (a >> 30) & 0x1ff == (b >> 30) & 0x1ff,
        (a >> 39) & 0x1ff == (b >> 39) & 0x1ff,
    ensures a == b,
{
    assert(a == b) by (bit_vector)
        requires
            a & 0xfff == 0, b & 0xfff == 0, a >> 48 == 0, b >> 48 == 0,
            (a >> 12) & 0x1ff == (b >> 12) & 0x1ff,
            (a >> 21) & 0x1ff == (b >> 21) & 0x1ff,
            (a >> 30) & 0x1ff == (b >> 30) & 0x1ff,
            (a >> 39) & 0x1ff == (b >> 39) & 0x1ff;
}

/// Same for a 3-level (39-bit) domain.
pub proof fn lemma_walk_injective_3(a: u64, b: u64)
    requires
        a & 0xfff == 0, b & 0xfff == 0, a >> 39 == 0, b >> 39 == 0,
        (a >> 12) & 0x1ff == (b >> 12) & 0x1ff,
        (a >> 21) & 0x1ff == (b >> 21) & 0x1ff,
        (a >> 30) & 0x1ff == (b >> 30) & 0x1ff,
    ensures a == b,
{
    assert(a == b) by (bit_vector)
        requires
            a & 0xfff == 0, b & 0xfff == 0, a >> 39 == 0, b >> 39 == 0,
            (a >> 12) & 0x1ff == (b >> 12) & 0x1ff,
            (a >> 21) & 0x1ff == (b >> 21) & 0x1ff,
            (a >> 30) & 0x1ff == (b >> 30) & 0x1ff;
}

} // verus!

// ---- IO-2: the DMA page-table walk over abstract table memory ------------
//
// Unbounded proof (every table memory, every IOVA, 3- and 4-level domains,
// both PTE formats): the production map/clear/translate walk keeps the
// domain invariant [`io_inv`], and under it the hardware walk of any IOVA
// `v` that translates reaches a leaf whose frame is exactly `v`'s page
// (identity map). Since `map` grants the page in the ledger before writing
// and `release` refuses while the page still translates, the domain can
// only DMA to frames it owns.
//
// Ghost state: `s` maps every table frame of the domain to `(level k,
// prefix p)`: the table is only ever read at walk level `k` (0 = root) by
// IOVAs `v` with `v >> sh(L, k) == p`. Distinct levels give distinct tables
// for free, so no tree-shape quantifier is needed.

/// Read access to the table memory of a DMA domain.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait IoRead {
    #[cfg(verus_keep_ghost)]
    verus! {
    /// Content of entry `i` of table frame `t`.
    uninterp spec fn entry(&self, t: u64, i: usize) -> u64;
    /// `t` is a table frame owned by the IOMMU.
    uninterp spec fn allocated(&self, t: u64) -> bool;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.allocated(table), index < 512,
        ensures r == self.entry(table, index)))]
    fn io_read(&self, table: u64, index: usize) -> u64;
}

/// Mutable table memory of a DMA domain (implemented over `iommu::IommuSpace`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait IoMem: IoRead {
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).allocated(table), index < 512,
        ensures
            final(self).entry(table, index) == entry,
            forall|t: u64, i: usize| !(t == table && i == index)
                ==> #[trigger] final(self).entry(t, i) == old(self).entry(t, i),
            forall|t: u64| #[trigger] final(self).allocated(t) == old(self).allocated(t)))]
    fn io_write(&mut self, table: u64, index: usize, entry: u64);

    /// A fresh, exclusively owned, zero-filled, 4 KiB aligned table frame.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            match r {
                Some(t) => !old(self).allocated(t) && final(self).allocated(t)
                    && t & !0x000f_ffff_ffff_f000u64 == 0
                    && (forall|i: usize| #[trigger] final(self).entry(t, i) == 0)
                    && (forall|t2: u64, i: usize| t2 != t ==> #[trigger] final(self).entry(t2, i) == old(self).entry(t2, i))
                    && (forall|t2: u64| t2 != t ==> #[trigger] final(self).allocated(t2) == old(self).allocated(t2)),
                None => (forall|t2: u64, i: usize| #[trigger] final(self).entry(t2, i) == old(self).entry(t2, i))
                    && (forall|t2: u64| #[trigger] final(self).allocated(t2) == old(self).allocated(t2)),
            }))]
    fn io_alloc(&mut self) -> Option<u64>;
}

#[cfg(verus_keep_ghost)]
verus! {

/// Bits of an IOVA consumed above walk level `k` of an `l`-level domain.
pub open spec fn sh(l: int, k: int) -> u64 {
    (12 + 9 * (l - k)) as u64
}

/// Index the walk of `v` reads at level `k` (0 = root table).
pub open spec fn sidx(v: u64, l: int, k: int) -> usize {
    ((v >> sh(l, k + 1)) & 0x1ff) as usize
}

pub open spec fn present_s(amd: bool, e: u64) -> bool {
    if amd { e & 1 != 0 } else { e & 3 != 0 }
}

pub open spec fn next_s(amd: bool, e: u64) -> Option<u64> {
    if present_s(amd, e) { Some(e & 0x000f_ffff_ffff_f000u64) } else { None }
}

/// The table the IOMMU reads at level `k` when translating `v`.
pub open spec fn tbl<M: IoRead>(m: M, root: u64, amd: bool, l: int, v: u64, k: int) -> Option<u64>
    decreases k,
{
    if k <= 0 {
        Some(root)
    } else {
        match tbl(m, root, amd, l, v, k - 1) {
            Some(t) => next_s(amd, m.entry(t, sidx(v, l, k - 1))),
            None => None,
        }
    }
}

/// What the IOMMU uses for a DMA to `v`: the present leaf entry, if any.
/// IOVAs beyond the domain's address width fault.
pub open spec fn xlate<M: IoRead>(m: M, root: u64, amd: bool, l: int, v: u64) -> Option<u64> {
    if v >> sh(l, 0) != 0 {
        None
    } else {
        match tbl(m, root, amd, l, v, l - 1) {
            Some(t) => if present_s(amd, m.entry(t, sidx(v, l, l - 1))) {
                Some(m.entry(t, sidx(v, l, l - 1)))
            } else {
                None
            },
            None => None,
        }
    }
}

/// Cell condition of entry `i` of a table at `(k, p)`.
pub open spec fn cell_ok(s: Map<u64, (int, u64)>, amd: bool, l: int, k: int, p: u64, i: usize, e: u64) -> bool {
    present_s(amd, e) ==> if k < l - 1 {
        s.contains_key(e & 0x000f_ffff_ffff_f000u64)
            && s[e & 0x000f_ffff_ffff_f000u64].0 == k + 1
            && s[e & 0x000f_ffff_ffff_f000u64].1 >> 9u64 == p
            && s[e & 0x000f_ffff_ffff_f000u64].1 & 0x1ff == i as u64
    } else {
        ((e & 0x000f_ffff_ffff_f000u64) >> 12u64) >> 9u64 == p
            && ((e & 0x000f_ffff_ffff_f000u64) >> 12u64) & 0x1ff == i as u64
    }
}

/// Domain invariant.
pub open spec fn io_inv<M: IoRead>(m: M, root: u64, amd: bool, l: int, s: Map<u64, (int, u64)>) -> bool {
    &&& l == 3 || l == 4
    &&& s.contains_key(root) && s[root] == (0int, 0u64)
    &&& forall|t: u64| #[trigger] s.contains_key(t) ==> m.allocated(t) && 0 <= s[t].0 <= l - 1
    &&& forall|t: u64, i: usize| s.contains_key(t) && i < 512
        ==> cell_ok(s, amd, l, s[t].0, s[t].1, i, #[trigger] m.entry(t, i))
}

pub open spec fn io_wf<M: IoRead>(m: M, root: u64, amd: bool, l: int) -> bool {
    exists|s: Map<u64, (int, u64)>| #[trigger] io_inv(m, root, amd, l, s)
}

pub proof fn lemma_split(x: u64, y: u64)
    requires x >> 9u64 == y >> 9u64, x & 0x1ff == y & 0x1ff,
    ensures x == y,
{
    assert(x == y) by (bit_vector) requires x >> 9u64 == y >> 9u64, x & 0x1ff == y & 0x1ff;
}

/// Prefix at level `k+1` = prefix at `k`, then index `k`.
pub proof fn lemma_pfx_step(v: u64, l: int, k: int)
    requires l == 3 || l == 4, 0 <= k < l,
    ensures
        (v >> sh(l, k + 1)) >> 9u64 == v >> sh(l, k),
        (v >> sh(l, k + 1)) & 0x1ff == sidx(v, l, k) as u64,
        sidx(v, l, k) < 512,
{
    let a = sh(l, k + 1);
    let b = sh(l, k);
    assert(b == a + 9 && a <= 48);
    assert((v >> a) >> 9u64 == v >> b) by (bit_vector) requires b == a + 9, a <= 48;
    assert(((v >> a) & 0x1ff) < 512) by (bit_vector);
}

/// Under the invariant the walk of an in-width `v` only meets tables of `s`
/// at their own level and prefix.
pub proof fn lemma_walk<M: IoRead>(m: M, root: u64, amd: bool, l: int, s: Map<u64, (int, u64)>, v: u64, k: int)
    requires io_inv(m, root, amd, l, s), v >> sh(l, 0) == 0, 0 <= k <= l - 1,
    ensures
        tbl(m, root, amd, l, v, k) is Some ==> ({
            let t = tbl(m, root, amd, l, v, k).unwrap();
            s.contains_key(t) && s[t].0 == k && s[t].1 == v >> sh(l, k)
        }),
    decreases k,
{
    if k > 0 {
        lemma_walk(m, root, amd, l, s, v, k - 1);
        lemma_pfx_step(v, l, k - 1);
        if let Some(t) = tbl(m, root, amd, l, v, k - 1) {
            let i = sidx(v, l, k - 1);
            assert(cell_ok(s, amd, l, s[t].0, s[t].1, i, m.entry(t, i)));
            if let Some(c) = tbl(m, root, amd, l, v, k) {
                lemma_split(s[c].1, v >> sh(l, k));
            }
        }
    }
}

/// IO-2 identity: whatever the IOMMU translates `v` to is `v`'s own page.
pub proof fn lemma_xlate_identity<M: IoRead>(m: M, root: u64, amd: bool, l: int, v: u64)
    requires io_wf(m, root, amd, l),
    ensures
        xlate(m, root, amd, l, v) is Some
            ==> xlate(m, root, amd, l, v).unwrap() & 0x000f_ffff_ffff_f000u64 == v & 0xffff_ffff_ffff_f000u64,
{
    let s = choose|s: Map<u64, (int, u64)>| #[trigger] io_inv(m, root, amd, l, s);
    if let Some(e) = xlate(m, root, amd, l, v) {
        lemma_walk(m, root, amd, l, s, v, l - 1);
        lemma_pfx_step(v, l, l - 1);
        let t = tbl(m, root, amd, l, v, l - 1).unwrap();
        let i = sidx(v, l, l - 1);
        assert(cell_ok(s, amd, l, s[t].0, s[t].1, i, m.entry(t, i)));
        let a = (e & 0x000f_ffff_ffff_f000u64) >> 12u64;
        lemma_split(a, v >> 12u64);
        assert(sh(l, l) == 12);
        assert(a == v >> 12u64 ==> e & 0x000f_ffff_ffff_f000u64 == v & 0xffff_ffff_ffff_f000u64) by (bit_vector)
            requires a == (e & 0x000f_ffff_ffff_f000u64) >> 12u64;
    }
}

/// A single cell write that satisfies the cell condition keeps the invariant.
pub proof fn lemma_write_keeps<M: IoRead>(m: M, m2: M, root: u64, amd: bool, l: int, s: Map<u64, (int, u64)>, t: u64, i: usize)
    requires
        io_inv(m, root, amd, l, s), s.contains_key(t), i < 512,
        cell_ok(s, amd, l, s[t].0, s[t].1, i, m2.entry(t, i)),
        forall|t2: u64, i2: usize| !(t2 == t && i2 == i) ==> #[trigger] m2.entry(t2, i2) == m.entry(t2, i2),
        forall|t2: u64| #[trigger] m2.allocated(t2) == m.allocated(t2),
    ensures io_inv(m2, root, amd, l, s),
{
    assert forall|t2: u64, i2: usize| s.contains_key(t2) && i2 < 512
        implies cell_ok(s, amd, l, s[t2].0, s[t2].1, i2, #[trigger] m2.entry(t2, i2)) by {
        if !(t2 == t && i2 == i) {
            assert(m2.entry(t2, i2) == m.entry(t2, i2));
        }
    }
}

/// Adding a fresh zero table at `(k, p)` keeps the invariant.
pub proof fn lemma_alloc_keeps<M: IoRead>(m: M, m2: M, root: u64, amd: bool, l: int, s: Map<u64, (int, u64)>, c: u64, k: int, p: u64)
    requires
        io_inv(m, root, amd, l, s), !m.allocated(c), m2.allocated(c), 0 <= k <= l - 1,
        forall|i: usize| #[trigger] m2.entry(c, i) == 0,
        forall|t2: u64, i: usize| t2 != c ==> #[trigger] m2.entry(t2, i) == m.entry(t2, i),
        forall|t2: u64| t2 != c ==> #[trigger] m2.allocated(t2) == m.allocated(t2),
    ensures io_inv(m2, root, amd, l, s.insert(c, (k, p))), !s.contains_key(c),
{
    let s2 = s.insert(c, (k, p));
    assert(0u64 & 1 == 0 && 0u64 & 3 == 0) by (bit_vector);
    assert forall|t2: u64, i2: usize| s2.contains_key(t2) && i2 < 512
        implies cell_ok(s2, amd, l, s2[t2].0, s2[t2].1, i2, #[trigger] m2.entry(t2, i2)) by {
        if t2 != c {
            assert(cell_ok(s, amd, l, s[t2].0, s[t2].1, i2, m.entry(t2, i2)));
            let e = m.entry(t2, i2);
            if present_s(amd, e) && s[t2].0 < l - 1 {
                assert((e & 0x000f_ffff_ffff_f000u64) != c);
            }
        }
    }
}

/// Writing a cell of a level-`k` table leaves the walk of every IOVA
/// unchanged up to level `k`.
pub proof fn lemma_walk_stable<M: IoRead>(m: M, m2: M, root: u64, amd: bool, l: int, s: Map<u64, (int, u64)>, v: u64, t: u64, i: usize, j: int)
    requires
        io_inv(m, root, amd, l, s), v >> sh(l, 0) == 0, s.contains_key(t), 0 <= j <= s[t].0,
        forall|t2: u64, i2: usize| !(t2 == t && i2 == i) ==> #[trigger] m2.entry(t2, i2) == m.entry(t2, i2),
    ensures tbl(m2, root, amd, l, v, j) == tbl(m, root, amd, l, v, j),
    decreases j,
{
    if j > 0 {
        lemma_walk_stable(m, m2, root, amd, l, s, v, t, i, j - 1);
        lemma_walk(m, root, amd, l, s, v, j - 1);
    }
}

/// A new domain (one allocated, zero-filled root table) satisfies the invariant.
pub proof fn lemma_fresh_root<M: IoRead>(m: M, root: u64, amd: bool, l: int)
    requires l == 3 || l == 4, m.allocated(root), forall|i: usize| #[trigger] m.entry(root, i) == 0,
    ensures io_wf(m, root, amd, l),
{
    let s = Map::<u64, (int, u64)>::empty().insert(root, (0int, 0u64));
    assert(0u64 & 1 == 0 && 0u64 & 3 == 0) by (bit_vector);
    assert forall|t: u64, i: usize| s.contains_key(t) && i < 512
        implies cell_ok(s, amd, l, s[t].0, s[t].1, i, #[trigger] m.entry(t, i)) by {
        assert(t == root);
    }
    assert(io_inv(m, root, amd, l, s));
}

pub proof fn lemma_none_up<M: IoRead>(m: M, root: u64, amd: bool, l: int, v: u64, j: int, j2: int)
    requires 0 <= j <= j2, tbl(m, root, amd, l, v, j) is None,
    ensures tbl(m, root, amd, l, v, j2) is None,
    decreases j2 - j,
{
    if j2 > j { lemma_none_up(m, root, amd, l, v, j, j2 - 1); }
}

/// An allocation leaves every walk of `s`-tables unchanged.
pub proof fn lemma_walk_alloc<M: IoRead>(m: M, m2: M, root: u64, amd: bool, l: int, s: Map<u64, (int, u64)>, v: u64, c: u64, j: int)
    requires
        io_inv(m, root, amd, l, s), v >> sh(l, 0) == 0, !m.allocated(c), 0 <= j <= l - 1,
        forall|t2: u64, i: usize| t2 != c ==> #[trigger] m2.entry(t2, i) == m.entry(t2, i),
    ensures tbl(m2, root, amd, l, v, j) == tbl(m, root, amd, l, v, j),
    decreases j,
{
    if j > 0 {
        lemma_walk_alloc(m, m2, root, amd, l, s, v, c, j - 1);
        lemma_walk(m, root, amd, l, s, v, j - 1);
    }
}

} // verus!

/// Why [`io_map`] failed (nothing was granted to the device on failure:
/// at most empty, zero-filled tables were linked).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoMapErr {
    BadAddress,
    NoMemory,
}

/// Identity-map `frame` into the `levels`-level domain at `root`: walk,
/// linking fresh zero tables where missing, then write the leaf. Proved:
/// the domain invariant is kept (so every translation stays the identity),
/// and on success the IOMMU translates `frame` to exactly the new leaf.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        levels == 3 || levels == 4,
        io_wf(*old(m), root, amd, levels as int),
    ensures
        io_wf(*final(m), root, amd, levels as int),
        r is Ok ==> frame & 0xfff == 0 && frame & !0x000f_ffff_ffff_f000u64 == 0
            && xlate(*final(m), root, amd, levels as int, frame) is Some
            && xlate(*final(m), root, amd, levels as int, frame).unwrap() & 0x000f_ffff_ffff_f000u64 == frame
            && (if amd { xlate(*final(m), root, amd, levels as int, frame).unwrap() & 0x4000_0000_0000_0000u64 != 0 }
                else { xlate(*final(m), root, amd, levels as int, frame).unwrap() & 2 != 0 }) == write,
))]
pub fn io_map<M: IoMem>(
    m: &mut M,
    root: u64,
    levels: u8,
    amd: bool,
    frame: u64,
    write: bool,
) -> Result<(), IoMapErr> {
    if frame & !PTE_ADDR_MASK != 0 || frame >> (12 + 9 * levels as u64) != 0 {
        return Err(IoMapErr::BadAddress);
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost l = levels as int;
        let ghost mut s = choose|s: Map<u64, (int, u64)>| #[trigger] io_inv(*m, root, amd, l, s);
        assert(sh(l, 0) == 12 + 9 * levels as u64);
    }
    let mut table = root;
    let mut level = levels;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            1 <= level <= levels,
            levels == 3 || levels == 4,
            l == levels as int,
            frame >> sh(l, 0) == 0,
            frame & !0x000f_ffff_ffff_f000u64 == 0,
            io_inv(*m, root, amd, l, s),
            s.contains_key(table),
            s[table].0 == l - level as int,
            s[table].1 == frame >> sh(l, l - level as int),
            tbl(*m, root, amd, l, frame, l - level as int) == Some(table),
        decreases level,
    ))]
    while level > 1 {
        let idx = level_index(frame, level);
        #[cfg(verus_keep_ghost)]
        proof! {
            let k = l - level as int;
            lemma_pfx_step(frame, l, k);
            assert(sh(l, k + 1) == 12 + 9 * (level as u64 - 1));
            assert(idx == sidx(frame, l, k));
        }
        let e = m.io_read(table, idx);
        if pte_present(amd, e) {
            #[cfg(verus_keep_ghost)]
            proof! {
                let k = l - level as int;
                assert(present_s(amd, e));
                assert(cell_ok(s, amd, l, s[table].0, s[table].1, idx, m.entry(table, idx)));
                lemma_split(s[e & 0x000f_ffff_ffff_f000u64].1, frame >> sh(l, k + 1));
            }
            table = e & PTE_ADDR_MASK;
        } else {
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost m0 = *m; }
            let next = match m.io_alloc() {
                Some(t) => t,
                None => {
                    #[cfg(verus_keep_ghost)]
                    proof! { lemma_write_keeps(m0, *m, root, amd, l, s, table, idx); }
                    return Err(IoMapErr::NoMemory);
                }
            };
            #[cfg(verus_keep_ghost)]
            proof_decl! {
                let ghost k = l - level as int;
                let ghost m1 = *m;
                let ghost q = frame >> sh(l, k + 1);
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_alloc_keeps(m0, m1, root, amd, l, s, next, k + 1, q);
                lemma_walk_alloc(m0, m1, root, amd, l, s, frame, next, k);
                s = s.insert(next, (k + 1, q));
            }
            let link = pte_table(amd, next, level);
            m.io_write(table, idx, link);
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_pfx_step(frame, l, k);
                assert(present_s(amd, link));
                assert(cell_ok(s, amd, l, s[table].0, s[table].1, idx, link));
                lemma_write_keeps(m1, *m, root, amd, l, s, table, idx);
                lemma_walk_stable(m1, *m, root, amd, l, s, frame, table, idx, k);
            }
            table = next;
        }
        level -= 1;
    }
    let idx = level_index(frame, 1);
    let leaf = pte_leaf(amd, frame, write);
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost m1 = *m;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_pfx_step(frame, l, l - 1);
        assert(sh(l, l) == 12);
        assert(sh(l, 1) == 12 + 9 * (l - 1));
        assert(idx == sidx(frame, l, l - 1));
    }
    m.io_write(table, idx, leaf);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(cell_ok(s, amd, l, s[table].0, s[table].1, idx, leaf));
        lemma_write_keeps(m1, *m, root, amd, l, s, table, idx);
        lemma_walk_stable(m1, *m, root, amd, l, s, frame, table, idx, l - 1);
        assert(frame & 0xfff == 0) by (bit_vector) requires frame & !0x000f_ffff_ffff_f000u64 == 0;
    }
    Ok(())
}

/// The leaf table the walk of `iova` reaches, if every upper entry is
/// present (read-only). Proved equal to the IOMMU's walk.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        levels == 3 || levels == 4,
        io_wf(*m, root, amd, levels as int),
    ensures
        iova >> sh(levels as int, 0) != 0 ==> r is None,
        iova >> sh(levels as int, 0) == 0 ==> r == tbl(*m, root, amd, levels as int, iova, levels as int - 1),
        r is Some ==> m.allocated(r.unwrap()),
))]
pub fn io_leaf_table<M: IoRead>(m: &M, root: u64, levels: u8, amd: bool, iova: u64) -> Option<u64> {
    #[cfg(verus_keep_ghost)]
    proof! { assert(sh(levels as int, 0) == 12 + 9 * levels as u64); }
    if iova >> (12 + 9 * levels as u64) != 0 {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost l = levels as int;
        let ghost s = choose|s: Map<u64, (int, u64)>| #[trigger] io_inv(*m, root, amd, l, s);
    }
    let mut table = root;
    let mut level = levels;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            1 <= level <= levels,
            levels == 3 || levels == 4,
            l == levels as int,
            iova >> sh(l, 0) == 0,
            io_inv(*m, root, amd, l, s),
            tbl(*m, root, amd, l, iova, l - level as int) == Some(table),
        decreases level,
    ))]
    while level > 1 {
        let idx = level_index(iova, level);
        #[cfg(verus_keep_ghost)]
        proof! {
            let k = l - level as int;
            lemma_pfx_step(iova, l, k);
            lemma_walk(*m, root, amd, l, s, iova, k);
            assert(sh(l, k + 1) == 12 + 9 * (level as u64 - 1));
            assert(idx == sidx(iova, l, k));
        }
        let e = m.io_read(table, idx);
        if !pte_present(amd, e) {
            #[cfg(verus_keep_ghost)]
            proof! { lemma_none_up(*m, root, amd, l, iova, l - level as int + 1, l - 1); }
            return None;
        }
        table = e & PTE_ADDR_MASK;
        level -= 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! { lemma_walk(*m, root, amd, l, s, iova, l - 1); }
    Some(table)
}

/// The leaf entry the IOMMU uses for a DMA to `iova` (exactly [`xlate`]).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        levels == 3 || levels == 4,
        io_wf(*m, root, amd, levels as int),
    ensures r == xlate(*m, root, amd, levels as int, iova),
))]
pub fn io_translate<M: IoRead>(m: &M, root: u64, levels: u8, amd: bool, iova: u64) -> Option<u64> {
    let table = io_leaf_table(m, root, levels, amd, iova)?;
    let idx = level_index(iova, 1);
    #[cfg(verus_keep_ghost)]
    proof! {
        let l = levels as int;
        lemma_pfx_step(iova, l, l - 1);
        assert(sh(l, l) == 12);
        assert(idx == sidx(iova, l, l - 1));
    }
    let e = m.io_read(table, idx);
    if pte_present(amd, e) { Some(e) } else { None }
}

/// Clear the leaf for `iova` (step 1 of revocation). Returns whether a
/// present leaf was cleared; afterwards the IOMMU no longer translates
/// `iova`, and the invariant is kept. On `false` memory is unchanged.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        levels == 3 || levels == 4,
        io_wf(*old(m), root, amd, levels as int),
    ensures
        io_wf(*final(m), root, amd, levels as int),
        xlate(*final(m), root, amd, levels as int, iova) is None,
        r == (xlate(*old(m), root, amd, levels as int, iova) is Some),
        !r ==> *final(m) == *old(m),
))]
pub fn io_clear<M: IoMem>(m: &mut M, root: u64, levels: u8, amd: bool, iova: u64) -> bool {
    let table = match io_leaf_table(m, root, levels, amd, iova) {
        Some(t) => t,
        None => return false,
    };
    let idx = level_index(iova, 1);
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost l = levels as int;
        let ghost s = choose|s: Map<u64, (int, u64)>| #[trigger] io_inv(*m, root, amd, l, s);
        let ghost m0 = *m;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_pfx_step(iova, l, l - 1);
        assert(sh(l, l) == 12);
        assert(idx == sidx(iova, l, l - 1));
        lemma_walk(*m, root, amd, l, s, iova, l - 1);
    }
    if !pte_present(amd, m.io_read(table, idx)) {
        return false;
    }
    m.io_write(table, idx, 0);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(0u64 & 1 == 0 && 0u64 & 3 == 0) by (bit_vector);
        assert(cell_ok(s, amd, l, s[table].0, s[table].1, idx, 0u64));
        lemma_write_keeps(m0, *m, root, amd, l, s, table, idx);
        lemma_walk_stable(m0, *m, root, amd, l, s, iova, table, idx, l - 1);
    }
    true
}
