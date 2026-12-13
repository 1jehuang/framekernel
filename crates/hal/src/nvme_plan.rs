//! NVMe doorbell, queue-slot and PRP-plan geometry for `nvme.rs`.
//!
//! Verus (root `crates/hal/verus/nvme_plan.rs`, every input): any doorbell
//! offset returned is a 4-byte register inside `0x1000..NVME_DOORBELL_WINDOW`
//! and the arithmetic never overflows, an invalid CAP.DSTRD (> 15) is refused;
//! SQ/CQ slots are entry-aligned inside their 4 KiB frames; `nvme_prp_plan`
//! accepts exactly `1 <= pages <= min(bulk_len, 512)`, then names only the
//! first `pages` bounce frames, keeps the PRP list inside its 4 KiB frame, and
//! its 16-bit NLB covers exactly `pages` * 4 KiB.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

/// One bit per segment-zero requester. Reject malformed fields before packing.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() == (dev < 32 && func < 8),
    match r {
        Some(p) => p.0 < 1024 && p.1 != 0
            && p.0 == (bus * 256 + dev * 8 + func) / 64
            && p.1 == (1u64 << (((bus * 256 + dev * 8 + func) % 64) as u64)),
        None => true,
    },
))]
pub(crate) fn claim_slot(bus: u8, dev: u8, func: u8) -> Option<(usize, u64)> {
    if dev >= 32 || func >= 8 {
        return None;
    }
    let id = bus as usize * 256 + dev as usize * 8 + func as usize;
    let shift = (id % 64) as u64;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((1u64 << shift) != 0) by (bit_vector) requires shift < 64;
    }
    Some((id / 64, 1u64 << shift))
}

/// The adapter supplies ordered CSTS samples, without a liveness assumption.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait EnableStatus {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn calls(&self) -> nat;
        uninterp spec fn stream(&self) -> spec_fn(int) -> u32;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        final(self).calls() == old(self).calls() + 1,
        final(self).stream() == old(self).stream(),
        r == (old(self).stream())(old(self).calls() as int),
    ))]
    fn sample(&mut self) -> u32;
}

/// During enable, CSTS.CFS takes precedence over RDY (including all ones).
/// Stop at the first nonpending sample. Never use this to infer DMA drain.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    old(s).calls() <= final(s).calls() <= old(s).calls() + limit,
    forall|i:int| old(s).calls() <= i < final(s).calls()-1 ==>
        (#[trigger] (old(s).stream())(i) & 3u32) == 0,
    if final(s).calls() > old(s).calls() && ((old(s).stream())(final(s).calls()-1) & 3u32) != 0 {
        r == (((old(s).stream())(final(s).calls()-1) & 3u32) == 1)
    } else {
        final(s).calls() == old(s).calls() + limit && !r
    },
))]
pub(crate) fn wait_enabled<S: EnableStatus>(s: &mut S, limit: u32) -> bool {
    wait_transition(s, limit, 0)
}

/// Disable requires both RDY and CFS clear. A fatal status is not evidence
/// of DMA quiescence, even if a subsequent sample would look healthy.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    old(s).calls() <= final(s).calls() <= old(s).calls() + limit,
    forall|i:int| old(s).calls() <= i < final(s).calls()-1 ==>
        (#[trigger] (old(s).stream())(i) & 3u32) == 1,
    if final(s).calls() > old(s).calls() && ((old(s).stream())(final(s).calls()-1) & 3u32) != 1 {
        r == (((old(s).stream())(final(s).calls()-1) & 3u32) == 0)
    } else {
        final(s).calls() == old(s).calls() + limit && !r
    },
))]
pub(crate) fn wait_disabled<S: EnableStatus>(s: &mut S, limit: u32) -> bool {
    wait_transition(s, limit, 1)
}

/// Pending is the old RDY value. Either fatal combination is terminal.
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires pending <= 1, ensures
    old(s).calls() <= final(s).calls() <= old(s).calls() + limit,
    forall|i:int| old(s).calls() <= i < final(s).calls()-1 ==>
        (#[trigger] (old(s).stream())(i) & 3u32) == pending,
    if final(s).calls() > old(s).calls() && ((old(s).stream())(final(s).calls()-1) & 3u32) != pending {
        r == (((old(s).stream())(final(s).calls()-1) & 3u32) == (1u32 - pending))
    } else {
        final(s).calls() == old(s).calls() + limit && !r
    },
))]
fn wait_transition<S: EnableStatus>(s: &mut S, limit: u32, pending: u32) -> bool {
    let mut n = 0u32;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        pending <= 1, n <= limit, s.calls() == old(s).calls() + n,
        s.stream() == old(s).stream(),
        forall|i:int| old(s).calls() <= i < s.calls() ==>
            (#[trigger] (old(s).stream())(i) & 3u32) == pending,
        decreases limit - n,
    ))]
    while n < limit {
        let bits = s.sample() & 3;
        if bits != pending {
            return bits == 1 - pending;
        }
        n += 1;
        #[cfg(not(verus_keep_ghost))]
        core::hint::spin_loop();
    }
    false
}

/// NVMe queue depth used by the HAL driver (entries per queue).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NVME_QUEUE_DEPTH: u16 = 16;
/// BAR0 window the HAL will write doorbells into. Device-reported CAP.DSTRD
/// values that would place a used doorbell outside it are rejected at init.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NVME_DOORBELL_WINDOW: u64 = 0x4000;

/// BAR0 offset of the SQ-tail (`completion == false`) or CQ-head doorbell of
/// `qid` for doorbell stride `dstrd`, or `None` if `dstrd` is not a valid
/// 4-bit CAP field or the register would leave `NVME_DOORBELL_WINDOW`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        dstrd > 15 ==> r.is_none(),
        dstrd <= 15 ==> ({
            let expected = 0x1000 + (2 * (qid as int) + (completion as int)) * ((4u64 << dstrd) as int);
            match r { Some(off) => off == expected, None => expected + 4 > NVME_DOORBELL_WINDOW }
        }),
        match r {
            Some(off) => off >= 0x1000 && off % 4 == 0 && off + 4 <= NVME_DOORBELL_WINDOW,
            None => true,
        },
))]
pub const fn nvme_doorbell_offset(qid: u16, completion: bool, dstrd: u64) -> Option<u64> {
    if dstrd > 15 {
        return None;
    }
    let idx = 2 * qid as u64 + completion as u64;
    #[cfg(verus_keep_ghost)]
    proof! {
        let st = 4u64 << dstrd;
        assert(st % 4 == 0 && 4 <= st <= 0x20000) by (bit_vector)
            requires dstrd <= 15, st == 4u64 << dstrd;
        let (i, s) = (idx as int, st as int);
        assert(0 <= i * s <= 131071 * 0x20000) by (nonlinear_arith)
            requires 0 <= i <= 131071, 4 <= s <= 0x20000;
        let k = s / 4;
        assert(i * s == (i * k) * 4) by (nonlinear_arith) requires s == k * 4;
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(i * k, 4);
    }
    let off = 0x1000 + idx * (4u64 << dstrd);
    if off + 4 <= NVME_DOORBELL_WINDOW {
        Some(off)
    } else {
        None
    }
}

/// Byte offset of SQ slot `tail` (64-byte entries) inside the owned 4 KiB SQ frame.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    ensures off == (tail % NVME_QUEUE_DEPTH) * 64, off % 64 == 0, off + 64 <= 4096,
))]
pub const fn nvme_sq_slot_offset(tail: u16) -> usize {
    (tail % NVME_QUEUE_DEPTH) as usize * 64
}

/// Byte offset of CQ slot `head` (16-byte entries) inside the owned 4 KiB CQ frame.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    ensures off == (head % NVME_QUEUE_DEPTH) * 16, off % 16 == 0, off + 16 <= 4096,
))]
pub const fn nvme_cq_slot_offset(head: u16) -> usize {
    (head % NVME_QUEUE_DEPTH) as usize * 16
}

/// PRP2 field of a multi-page read over the pre-mapped bounce frames.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prp2 {
    /// One page: PRP2 unused.
    None,
    /// Two pages: PRP2 is bounce frame `.0`.
    Direct(usize),
    /// More: PRP2 is the PRP-list frame holding bounce frames `1..=n`.
    List(usize),
}

/// Plan for `read_pages`: PRP1 is always bounce frame 0.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrpPlan {
    pub prp2: Prp2,
    /// 0-based 512-byte block count (CDW12 NLB, 16 bits).
    pub nlb: u16,
}

/// Bounce-frame layout for a `pages`-page read with `bulk_len` mapped frames.
/// `None` if the request is empty, exceeds the mapped frames, or would not fit
/// one 4 KiB PRP list / the 16-bit NLB field.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (1 <= pages && pages <= bulk_len && pages <= 512),
        match r {
            Some(p) => (p.nlb + 1) * 512 == pages * 4096
                && match p.prp2 {
                    Prp2::None => pages == 1,
                    Prp2::Direct(j) => pages == 2 && j == 1 && j < bulk_len,
                    Prp2::List(n) => pages > 2 && n == pages - 1
                        && n * 8 <= 4096 && 1 + n <= bulk_len,
                },
            None => true,
        },
))]
pub const fn nvme_prp_plan(pages: usize, bulk_len: usize) -> Option<PrpPlan> {
    if pages == 0 || pages > bulk_len || pages > 512 {
        return None;
    }
    let prp2 = match pages {
        1 => Prp2::None,
        2 => Prp2::Direct(1),
        n => Prp2::List(n - 1),
    };
    Some(PrpPlan {
        prp2,
        nlb: (pages * 8 - 1) as u16,
    })
}

/// Page a PRP1/PRP2 data pointer lets the device touch, or `None` for a zero
/// field ("no data pointer"). The page is 4 KiB-aligned and contains `a`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(p) => a != 0 && p % 4096 == 0 && p <= a && a - p < 4096,
            None => a == 0,
        },
))]
pub const fn prp_page(a: u64) -> Option<u64> {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((a & !0xfffu64) % 4096 == 0 && a & !0xfffu64 <= a && a - (a & !0xfffu64) < 4096)
            by (bit_vector);
    }
    if a == 0 { None } else { Some(a & !0xfff) }
}

/// PRP-list entry format: non-zero and 4 KiB-aligned (a whole granted page).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (a != 0 && a % 4096 == 0),
))]
pub const fn prp_list_entry_ok(a: u64) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((a & 0xfffu64 == 0) == (a % 4096 == 0)) by (bit_vector);
    }
    a != 0 && a & 0xfff == 0
}

/// Verdict on one completion-queue entry read from device-written DMA memory.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CqeVerdict {
    /// Phase bit not yet flipped: the slot still holds a consumed entry.
    NotReady,
    /// A new entry, but not for the single outstanding command (wrong CID or
    /// SQ id): consume it and keep waiting; never complete the command.
    Stray,
    /// The outstanding command's completion with its 15-bit status field.
    Done(u16),
}

/// Decode CQE dwords 2 (`SQ head | SQID << 16`) and 3 (`CID | phase << 16 |
/// status << 17`) against the expected command id, queue id and phase.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            CqeVerdict::Done(st) => (dw3 >> 16) & 1 == phase as u32
                && dw3 & 0xffff == cid as u32 && dw2 >> 16 == sqid as u32
                && st as u32 == dw3 >> 17 && st < 0x8000,
            CqeVerdict::Stray => (dw3 >> 16) & 1 == phase as u32
                && (dw3 & 0xffff != cid as u32 || dw2 >> 16 != sqid as u32),
            CqeVerdict::NotReady => (dw3 >> 16) & 1 != phase as u32,
        },
))]
pub const fn nvme_cqe_decode(dw2: u32, dw3: u32, cid: u16, sqid: u16, phase: bool) -> CqeVerdict {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((dw3 >> 16u32) & 1u32 <= 1u32 && dw3 >> 17u32 < 0x8000u32 && dw3 & 0xffffu32 <= 0xffffu32
            && dw2 >> 16u32 <= 0xffffu32) by (bit_vector);
    }
    if ((dw3 >> 16) & 1) != phase as u32 {
        CqeVerdict::NotReady
    } else if (dw3 & 0xffff) as u16 != cid || (dw2 >> 16) as u16 != sqid {
        CqeVerdict::Stray
    } else {
        CqeVerdict::Done((dw3 >> 17) as u16)
    }
}

/// Consume one CQ slot: next head, flipping the expected phase on wrap.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires head < NVME_QUEUE_DEPTH,
    ensures
        r.0 < NVME_QUEUE_DEPTH,
        r.0 == (head + 1) % (NVME_QUEUE_DEPTH as int),
        r.1 == (if head + 1 == NVME_QUEUE_DEPTH { !phase } else { phase }),
))]
pub const fn nvme_cq_advance(head: u16, phase: bool) -> (u16, bool) {
    if head + 1 == NVME_QUEUE_DEPTH {
        (0, !phase)
    } else {
        (head + 1, phase)
    }
}

// ---------------------------------------------------------------------------
// Controller retirement (IO-5): `NvmeController::drop` drives these decision
// functions, which are built only from the Verus-proved `dev_retire` machine.

use crate::dev_retire::{Ev, Phase, Retire, may_invalidate, step};
#[cfg(verus_keep_ghost)]
use crate::dev_retire::{device_may_dma, unpin_safe};

/// Retirement state after `Drop` closed submission (`&mut self`) and ran the
/// reset handshake. `outstanding`: the `CommandGuard` still holds a command
/// whose completion was never consumed (timeout / ambiguous return); it is
/// accounted, and only an acknowledged reset (H1) voids it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r.phase == Phase::Reset) <==> reset_ok,
        reset_ok ==> r.phase == Phase::Reset && r.outstanding == 0,
        !reset_ok ==> r.phase == Phase::Stuck && r.outstanding == outstanding as u32,
))]
pub const fn nvme_retire_reset(outstanding: bool, reset_ok: bool) -> Retire {
    let live = Retire {
        phase: Phase::Live,
        outstanding: 0,
    };
    let live = if outstanding {
        step(live, Ev::Submit)
    } else {
        live
    };
    step(step(live, Ev::Stop), Ev::ResetAck { ok: reset_ok })
}

/// May one controller frame return to the allocator? `pinned`: the frame is
/// device-reachable (IOMMU-mapped DMA pin); `revoked`: its `unmap_dma`
/// observed invalidation completion (H2). A pinned frame is freed only via
/// the machine's `Invalidate { ok } -> Unpin` path, never while a command is
/// outstanding or before the reset ack.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ok =>
    ensures
        ok == (s.phase == Phase::Reset && (!pinned || (revoked && s.outstanding == 0))),
        ok ==> s.phase == Phase::Reset && !device_may_dma(s),
        ok && pinned ==> revoked && s.outstanding == 0
            && unpin_safe(Retire { phase: Phase::Invalidated, ..s }),
))]
pub const fn nvme_frame_reclaim(s: Retire, pinned: bool, revoked: bool) -> bool {
    if !may_invalidate(s) {
        return false;
    }
    if !pinned {
        return true;
    }
    let n = step(step(s, Ev::Invalidate { ok: revoked }), Ev::Unpin);
    matches!(n.phase, Phase::Unpinned)
}

#[cfg(test)]
mod retire_tests {
    use super::*;

    #[test]
    fn nvme_retirement_gates() {
        for outstanding in [false, true] {
            let stuck = nvme_retire_reset(outstanding, false);
            assert_eq!(stuck.phase, Phase::Stuck);
            assert!(!nvme_frame_reclaim(stuck, false, true));
            assert!(!nvme_frame_reclaim(stuck, true, true));
            let r = nvme_retire_reset(outstanding, true);
            assert_eq!((r.phase, r.outstanding), (Phase::Reset, 0));
            assert!(nvme_frame_reclaim(r, false, false));
            assert!(nvme_frame_reclaim(r, true, true));
            assert!(!nvme_frame_reclaim(r, true, false), "unrevoked pin kept");
        }
        // A live state with an outstanding command never reclaims.
        let live = step(Retire::LIVE, Ev::Submit);
        assert!(!nvme_frame_reclaim(live, true, true));
        assert!(!nvme_frame_reclaim(step(live, Ev::Stop), false, true));
    }
}
