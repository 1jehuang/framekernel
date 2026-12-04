//! Pure page-selection core of the KPTI template build
//! ([`crate::paging`] `kpti::{allowed, map_span}`): which 4 KiB kernel pages
//! a span of the allowlist (`.kentry`, `.kdata`, TSS stack tops) contributes
//! to every user page table.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/kpti_plan.rs`).
//!
//! Proved for any span (KP-1, refinement of `kpti_spec` span coverage):
//! - [`span_bounds`] yields exactly the pages [`in_span`] accepts: a
//!   page-aligned `va` lies in `[first, end)` iff it overlaps the span, so
//!   `map_span` never maps a page outside the allowlist span and never
//!   misses one that the boot self-check (`allowed`) would accept;
//! - spans whose page-rounded end would wrap past 2^64 are refused instead
//!   of silently mapping from the bottom of the address space;

// Only the bare-metal `paging::kpti` build calls these.
#![cfg_attr(not(any(target_os = "uefi", target_os = "none")), allow(dead_code))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
const OFF: u64 = 0xfff;

#[cfg(verus_keep_ghost)]
verus! {

/// `va` is a 4 KiB page base.
pub open spec fn aligned(va: u64) -> bool {
    va & 0xfff == 0
}

/// The page at `va` overlaps the span `[start, start + len)` (spec of
/// [`in_span`] for aligned `va`): its first page base up to the span end.
pub open spec fn overlaps(va: u64, start: u64, len: u64) -> bool {
    &&& (start & !0xfffu64) <= va
    &&& (va as int) < start + len
}

proof fn lemma_round_down(x: u64)
    ensures (x & !0xfffu64) <= x, x - (x & !0xfffu64) < 4096, (x & !0xfffu64) & 0xfff == 0,
{
    assert((x & !0xfffu64) <= x) by (bit_vector);
    assert(x - (x & !0xfffu64) < 4096) by (bit_vector);
    assert((x & !0xfffu64) & 0xfff == 0) by (bit_vector);
}

proof fn lemma_aligned_lt(va: u64, x: u64)
    requires va & 0xfff == 0, x <= 0xffff_ffff_ffff_f000u64,
    ensures (va < (((x + 0xfff) as u64) & !0xfffu64)) <==> va < x,
{
    assert(va & 0xfff == 0 && x <= 0xffff_ffff_ffff_f000u64 ==>
        ((va < (((x + 0xfff) as u64) & !0xfffu64)) <==> va < x)) by (bit_vector);
}

} // verus!

/// Whether the page at `va` overlaps `[start, start + len)` (the check
/// `kpti::allowed` and the boot self-test apply).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == overlaps(va, start, len),
))]
#[inline]
pub fn in_span(va: u64, start: u64, len: u64) -> bool {
    let first = start & !OFF;
    #[cfg(verus_keep_ghost)]
    proof! { assert(!OFF == !0xfffu64); }
    va >= first && (va as u128) < start as u128 + len as u128
}

/// Page range `[first, end)` (`first`, `end` page aligned) that `map_span`
/// maps for the span `[start, start + len)`. `None` if rounding the end up
/// would wrap past 2^64.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some((first, end)) =>
                aligned(first) && aligned(end) && first <= end
                && first == (start & !0xfffu64)
                && forall|va: u64| aligned(va) ==> ((first <= va && va < end) <==> overlaps(va, start, len)),
            None => start + len > 0xffff_ffff_ffff_f000u64,
        },
))]
pub fn span_bounds(start: u64, len: u64) -> Option<(u64, u64)> {
    let Some(stop) = start.checked_add(len) else {
        return None;
    };
    if stop > u64::MAX - OFF {
        return None;
    }
    let first = start & !OFF;
    let end = (stop + OFF) & !OFF;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(!OFF == !0xfffu64);
        lemma_round_down(start);
        assert(end & 0xfff == 0) by (bit_vector) requires end == ((stop + 0xfff) as u64) & !0xfffu64;
        assert(first <= end) by (bit_vector)
            requires first == start & !0xfffu64, end == ((stop + 0xfff) as u64) & !0xfffu64,
                     start <= stop, stop <= 0xffff_ffff_ffff_f000u64;
        assert forall|va: u64| aligned(va) implies ((first <= va && va < end) <==> overlaps(va, start, len)) by {
            lemma_aligned_lt(va, stop);
        }
    }
    Some((first, end))
}

/// Bytes below a TSS stack top that run under the user CR3 before an entry
/// stub switches to the kernel root (hardware frame with error code: 48
/// bytes, plus the stub's own pushes), with margin.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ENTRY_FRAME_MAX: u64 = 256;

/// The single page of an entry stack (RSP0 / #DF IST / NMI IST `top`) that
/// the shadow root must map: it holds the interrupt frame below `top`
/// (`[top - ENTRY_FRAME_MAX, top)`) and the KPTI slot block above it
/// (`[top, top + slot)`). `None` when they straddle a page boundary (the
/// stack layout is then wrong and the template build fails).
///
/// Proved (Verus): the result is one page base and that page contains both
/// ranges. KP-1 then maps exactly that one page per stack: the previous
/// span `[top - 4096, 4096)` with `top = end - 32` overlapped two pages and
/// exposed 8 KiB of every kernel entry stack in every user address space.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(p) => aligned(p) && top >= ENTRY_FRAME_MAX
                && p <= top - ENTRY_FRAME_MAX
                && (top as int) + (slot as int) <= (p as int) + 4096,
            None => true,
        },
))]
pub fn stack_top_page(top: u64, slot: u64) -> Option<u64> {
    if top < ENTRY_FRAME_MAX || slot > 4096 {
        return None;
    }
    let low = top - ENTRY_FRAME_MAX;
    let p = low & !OFF;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(!OFF == !0xfffu64);
        lemma_round_down(low);
    }
    if top - p > 4096 - slot {
        return None;
    }
    Some(p)
}
