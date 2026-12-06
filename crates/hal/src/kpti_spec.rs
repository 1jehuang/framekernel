//! Verus specification of the KPTI user page tables (`paging::kpti`).
//!
//! KP-1: the kernel half of every shadow (user) root maps only allowlisted
//! pages: `.kentry`, `.kdata` and the top page of each TSS stack.
//! The template is built by `map_span` over exactly those spans; shadows copy
//! the template's kernel half and only mirror PML4 slots 0..256 (user half).
//! The allowlist is a finite set, so the lemma holds for any number of spans,
//! any section sizes and any number of CPUs.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub const PAGE: u64 = 4096;
pub const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;

pub struct Span { pub start: u64, pub len: u64 }

pub open spec fn in_span(va: u64, s: Span) -> bool {
    let first = (s.start - s.start % PAGE) as u64;
    s.len != 0 && first <= va && (va as int) < s.start as int + s.len as int
}

/// The exact predicate established for the executable `kpti_plan::in_span`
/// agrees with the modulo-based span model used by the shadow theorem.
/// Empty spans authorize no pages, even when their start is not aligned.
pub proof fn lemma_exec_span_refines_model(va: u64, s: Span)
    ensures crate::kpti_plan::overlaps(va, s.start, s.len) == in_span(va, s),
{
    let x = s.start;
    assert(x & !0xfffu64 == x - x % 4096u64) by (bit_vector);
}

/// A page is selected precisely when its 4096-byte interval and the
/// nonempty span intersect. Integer ends do not wrap at the address limit.
pub proof fn lemma_exec_page_intersection(va: u64, s: Span)
    requires crate::kpti_plan::aligned(va),
    ensures crate::kpti_plan::overlaps(va, s.start, s.len) == (
        s.len != 0 && (va as int) < s.start + s.len && (s.start as int) < va + 4096),
{
    let x = s.start;
    assert((va & 0xfff == 0) ==> (((x & !0xfffu64) <= va) ==
        ((x as u128) < (va as u128) + 4096u128))) by (bit_vector);
}

/// `paging::kpti::allowed`: the allowlist as a predicate over spans.
pub open spec fn allowed(spans: Seq<Span>, va: u64) -> bool {
    exists|i: int| 0 <= i < spans.len() && in_span(va, spans[i])
}

/// `map_span` maps page-aligned va in `[first, end)` and nothing else.
pub open spec fn span_page(s: Span, va: u64) -> bool {
    va % PAGE == 0 && in_span(va, s)
}

/// Whether the template maps `va` after `build` mapped `spans[..n]`.
pub open spec fn template(spans: Seq<Span>, n: nat, va: u64) -> bool
    decreases n,
{
    if n == 0 || n > spans.len() { false }
    else { template(spans, (n - 1) as nat, va) || span_page(spans[n - 1], va) }
}

pub proof fn lemma_template_allowed(spans: Seq<Span>, n: nat, va: u64)
    requires n <= spans.len(), template(spans, n, va),
    ensures allowed(spans, va),
    decreases n,
{
    if n > 0 {
        if template(spans, (n - 1) as nat, va) {
            lemma_template_allowed(spans, (n - 1) as nat, va);
        } else {
            assert(in_span(va, spans[n - 1]));
        }
    }
}

/// A shadow root: user half mirrored from the full root, kernel half copied
/// from the template (`paging::user_root_entry`).
pub open spec fn shadow(user: spec_fn(u64) -> bool, spans: Seq<Span>, va: u64) -> bool {
    (va < KERNEL_HALF && user(va)) || (va >= KERNEL_HALF && template(spans, spans.len(), va))
}

/// KP-1.
pub proof fn lemma_shadow_kernel_half_allowlisted(user: spec_fn(u64) -> bool, spans: Seq<Span>, va: u64)
    requires shadow(user, spans, va), va >= KERNEL_HALF,
    ensures allowed(spans, va),
{
    lemma_template_allowed(spans, spans.len(), va);
}

} // verus!
