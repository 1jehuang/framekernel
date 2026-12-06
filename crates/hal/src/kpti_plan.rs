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
    &&& len != 0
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
    len != 0 && va >= first && (va as u128) < start as u128 + len as u128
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
    if len == 0 {
        let first = start & !OFF;
        #[cfg(verus_keep_ghost)]
        proof! { assert(!OFF == !0xfffu64); lemma_round_down(start); }
        return Some((first, first));
    }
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

/// TSS stack value (RSP0 / IST) for an entry stack occupying
/// `[start, start + bytes)`: `top - slot`, the KPTI slot block sitting in the
/// stack's last `slot` bytes. `None` for a stack that wraps, is under one
/// page, does not end on a page boundary, or whose slot block leaves no room
/// for the interrupt frame in the top page, or whose slot block is not a
/// whole number of 16-byte units holding at least the (kernel, user) CR3 pair.
///
/// Proved (Verus): the value is `end - slot` with `end` page-aligned and at
/// least a page above `start`, and the interrupt frame below it
/// (`ENTRY_FRAME_MAX` bytes) stays inside the stack, so `stack_top_page`
/// of it is the stack's own last page. It is 16-byte aligned, so the CPU's
/// 64-bit stack switch (`RSP = TSS value & !0xf`, SDM 6.14.2) uses it
/// unchanged: this is the `TS` base `scripts/verify-entry-asm.py` assumes
/// (frame at `TS - 40/48`, CR3 pair at `[TS]`, `[TS + 8]`).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(v) => (v as int) + (slot as int) == (start as int) + (bytes as int)
                && v & 0xf == 0 && slot >= 16
                && (start as int) + 4096 <= (start as int) + (bytes as int)
                && aligned((start + bytes) as u64)
                && (start as int) + (ENTRY_FRAME_MAX as int) <= (v as int),
            None => true,
        },
))]
pub fn tss_slot(start: u64, bytes: u64, slot: u64) -> Option<u64> {
    if slot > 4096 - ENTRY_FRAME_MAX
        || slot < 16
        || slot & 0xf != 0
        || bytes < 4096
        || start > u64::MAX - bytes
    {
        return None;
    }
    let end = start + bytes;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(OFF == 0xfffu64);
    }
    if end & OFF != 0 {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(end & 0xfff == 0 && slot & 0xf == 0 && slot <= end ==> (end - slot) as u64 & 0xf == 0)
            by (bit_vector);
    }
    Some(end - slot)
}

/// AP bring-up: `[#DF IST, RSP0, NMI IST]` slots for three `bytes`-sized
/// stacks carved in order from one contiguous region at `base`.
///
/// Proved (Verus): slot `k` is `tss_slot` of region `k`, so the three stacks
/// are pairwise disjoint and each slot lies in its own region.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some((a, b, c)) => (a as int) + (slot as int) == (base as int) + (bytes as int)
                && (b as int) + (slot as int) == (base as int) + 2 * (bytes as int)
                && (c as int) + (slot as int) == (base as int) + 3 * (bytes as int)
                && (base as int) + (ENTRY_FRAME_MAX as int) <= (a as int)
                && (base as int) + (bytes as int) + (ENTRY_FRAME_MAX as int) <= (b as int)
                && (base as int) + 2 * (bytes as int) + (ENTRY_FRAME_MAX as int) <= (c as int),
            None => true,
        },
))]
pub fn ap_stack_slots(base: u64, bytes: u64, slot: u64) -> Option<(u64, u64, u64)> {
    if bytes > u64::MAX / 4 || base > u64::MAX - 3 * bytes {
        return None;
    }
    let a = match tss_slot(base, bytes, slot) {
        Some(v) => v,
        None => return None,
    };
    let b = match tss_slot(base + bytes, bytes, slot) {
        Some(v) => v,
        None => return None,
    };
    let c = match tss_slot(base + 2 * bytes, bytes, slot) {
        Some(v) => v,
        None => return None,
    };
    Some((a, b, c))
}

/// The `.kentry` and `.kdata` spans the KPTI template maps, as found in the
/// running image, are well formed: each starts on a page, is non-empty, does
/// not wrap, and their page-rounded spans are disjoint (neither section's
/// pages pull in the other's, or anything between them, with the wrong
/// permissions).
///
/// Proved (Verus): no page base can be accepted by both section allowlists.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r ==> aligned(ts) && aligned(ds) && tl > 0 && dl > 0
            && (ts as int) + (tl as int) <= 0xffff_ffff_ffff_f000
            && (ds as int) + (dl as int) <= 0xffff_ffff_ffff_f000
            && ((ts as int) + (tl as int) <= (ds as int) || (ds as int) + (dl as int) <= (ts as int))
            && (forall|va: u64| !(#[trigger] overlaps(va, ts, tl) && overlaps(va, ds, dl))),
))]
pub fn entry_sections_ok(ts: u64, tl: u64, ds: u64, dl: u64) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(OFF == 0xfffu64);
    }
    let lim = 0xffff_ffff_ffff_f000u64;
    if ts & OFF != 0 || ds & OFF != 0 || tl == 0 || dl == 0 {
        return false;
    }
    if tl > lim || ts > lim - tl || dl > lim || ds > lim - dl {
        return false;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(ts & 0xfff == 0 ==> ts & !0xfffu64 == ts) by (bit_vector);
        assert(ds & 0xfff == 0 ==> ds & !0xfffu64 == ds) by (bit_vector);
    }
    ts + tl <= ds || ds + dl <= ts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_spans_do_not_authorize_their_containing_page() {
        for start in [0, 1, 0x1234, u64::MAX] {
            let page = start & !OFF;
            assert_eq!(span_bounds(start, 0), Some((page, page)));
            assert!(!in_span(page, start, 0));
        }
        assert_eq!(span_bounds(0x1fff, 2), Some((0x1000, 0x3000)));
        assert!(!entry_sections_ok(0x1000, 0x1001, 0x2000, 1));
        assert!(entry_sections_ok(0x1000, 0x1000, 0x2000, 1));
    }
}

/// Physical mapper boundary: each call attempts one mapping, never another VA.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait SpanMapper {
    #[cfg(verus_keep_ghost)]
    verus! { uninterp spec fn requests(&self) -> Seq<u64>; uninterp spec fn failures(&self) -> nat; }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures final(self).requests() == old(self).requests().push(va), final(self).failures() == old(self).failures() + if r is Err {1nat} else {0nat}))]
    fn map_page(&mut self, va: u64) -> Result<(), &'static str>;
}

/// Apply the allowlist in ascending order. Even on a failed mapping, no
/// attempt outside the span or the canonical kernel half has been made.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures ({
    let before = old(m).requests(); let after = final(m).requests();
    &&& before.is_prefix_of(after)
    &&& (r is Ok ==> final(m).failures() == old(m).failures())
    &&& (r is Err && after.len() > before.len() ==> final(m).failures() == old(m).failures()+1)
    &&& forall|j: int| before.len() <= j < after.len() ==> ({ let va = #[trigger] after[j];
        va >= 0xffff_8000_0000_0000u64 && aligned(va) && overlaps(va,start,len)
        && va as int == (start & !0xfffu64) as int + 4096*(j-before.len()) })
    &&& match r { Ok(n) => after.len() == before.len() + n && forall|va:u64| aligned(va) && overlaps(va,start,len) ==>
        after.contains(va) && before.len() <= before.len() + (va as int - (start & !0xfffu64) as int)/4096 < after.len(), _ => true }
})))]
pub(crate) fn map_span_in<M: SpanMapper>(
    m: &mut M,
    start: u64,
    len: u64,
) -> Result<u64, &'static str> {
    let Some((first, end)) = span_bounds(start, len) else {
        return Err("KPTI span wraps");
    };
    #[cfg(verus_keep_ghost)]
    proof! { assert(first % 4096 == 0 && end % 4096 == 0) by(bit_vector) requires aligned(first), aligned(end); }
    let mut va = first;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        first <= va <= end, va % 4096 == 0, first % 4096 == 0, end % 4096 == 0,
        first == start & !0xfffu64,
        forall|p:u64| aligned(p) ==> ((first<=p<end) <==> overlaps(p,start,len)),
        old(m).requests().is_prefix_of(m.requests()), m.failures() == old(m).failures(),
        4096*(m.requests().len()-old(m).requests().len()) == va-first,
        forall|j:int| old(m).requests().len()<=j<m.requests().len() ==> ({let p=#[trigger] m.requests()[j]; aligned(p) && p >= 0xffff_8000_0000_0000u64 && overlaps(p,start,len) && p as int == first as int + 4096*(j-old(m).requests().len())}),
        decreases end-va,
    ))]
    while va < end {
        if va < 0xffff_8000_0000_0000 {
            #[cfg(verus_keep_ghost)]
            proof! { if m.requests().len() > old(m).requests().len() { assert(m.requests()[old(m).requests().len() as int] == first); } }
            return Err("KPTI span outside the kernel half");
        }
        #[cfg(verus_keep_ghost)]
        proof! {assert(aligned(va)) by(bit_vector) requires va % 4096 == 0;}
        m.map_page(va)?;
        va += 4096;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|p:u64| aligned(p) && overlaps(p,start,len) implies m.requests().contains(p) && old(m).requests().len() <= old(m).requests().len() + (p as int - first as int)/4096 < m.requests().len() by {
            assert(p % 4096 == 0) by(bit_vector) requires aligned(p);
            let j = old(m).requests().len() + (p as int-first as int)/4096;
            assert(m.requests()[j] == p);
        }
    }
    Ok((end - first) / 4096)
}

#[cfg(test)]
mod mapping_trace_tests {
    use super::*;
    #[test]
    fn span_attempts_only_the_allowed_prefix() {
        let k = 0xffff_8000_0000_0000u64;
        struct Recorder {
            calls: std::vec::Vec<u64>,
            fail_at: Option<usize>,
        }
        impl SpanMapper for Recorder {
            fn map_page(&mut self, va: u64) -> Result<(), &'static str> {
                self.calls.push(va);
                if self.fail_at == Some(self.calls.len()) {
                    Err("injected")
                } else {
                    Ok(())
                }
            }
        }
        for fail in [None, Some(1), Some(2), Some(3)] {
            let mut m = Recorder {
                calls: std::vec::Vec::new(),
                fail_at: fail,
            };
            assert_eq!(
                map_span_in(&mut m, k + 4095, 4098),
                fail.map_or(Ok(3), |_| Err("injected"))
            );
            assert_eq!(m.calls, [k, k + 4096, k + 8192][..fail.unwrap_or(3)]);
            m.calls.clear();
            assert_eq!(map_span_in(&mut m, k + 3, 0), Ok(0));
            assert!(map_span_in(&mut m, k - 1, 2).is_err());
            assert!(map_span_in(&mut m, u64::MAX, 2).is_err());
            assert!(m.calls.is_empty());
        }
    }
}
