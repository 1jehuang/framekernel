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
    ensures off % 64 == 0, off + 64 <= 4096,
))]
pub const fn nvme_sq_slot_offset(tail: u16) -> usize {
    (tail % NVME_QUEUE_DEPTH) as usize * 64
}

/// Byte offset of CQ slot `head` (16-byte entries) inside the owned 4 KiB CQ frame.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    ensures off % 16 == 0, off + 16 <= 4096,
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
