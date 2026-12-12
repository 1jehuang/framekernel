//! Pure core of the frame allocator's recycling bitmap
//! ([`crate::mm::FrameAllocator`]): one bit per frame, set = free.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/frame_bitmap.rs`).
//! Specs are attached with `cfg_attr(verus_keep_ghost, ...)`; a normal build
//! sees plain Rust.
//!
//! Proved for any bitmap length (FA-1, refinement of
//! `frame_spec::{alloc, free_private}`):
//! - [`take_free`] returns the first free frame from the requested word and clears
//!   exactly that bit: the free set loses exactly the issued frame, so a
//!   frame is never issued twice without an intervening free.
//! - [`release`] sets a bit only if it was clear (issued): a double free is
//!   refused without changing any state, and the free set gains exactly the
//!   released frame.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Frame `(w, b)` (word `w`, bit `b`) is free in bitmap `s`.
pub open spec fn is_free(s: Seq<u64>, w: int, b: u64) -> bool {
    0 <= w < s.len() && b < 64 && (s[w] >> b) & 1 == 1
}

/// Physical address of frame `(w, b)` for a bitmap based at `base`.
pub open spec fn bit_frame(base: u64, w: int, b: u64) -> int {
    base + (w * 64 + b) * 4096
}

pub proof fn lemma_clear_bit(x: u64, b: u64, c: u64)
    requires b < 64, c < 64,
    ensures
        ((x & !(1u64 << b)) >> b) & 1 == 0,
        c != b ==> ((x & !(1u64 << b)) >> c) & 1 == (x >> c) & 1,
{
    assert(((x & !(1u64 << b)) >> b) & 1 == 0) by (bit_vector) requires b < 64;
    assert(c != b ==> ((x & !(1u64 << b)) >> c) & 1 == (x >> c) & 1) by (bit_vector)
        requires b < 64, c < 64;
}

pub proof fn lemma_set_bit(x: u64, b: u64, c: u64)
    requires b < 64, c < 64,
    ensures
        ((x | (1u64 << b)) >> b) & 1 == 1,
        c != b ==> ((x | (1u64 << b)) >> c) & 1 == (x >> c) & 1,
{
    assert(((x | (1u64 << b)) >> b) & 1 == 1) by (bit_vector) requires b < 64;
    assert(c != b ==> ((x | (1u64 << b)) >> c) & 1 == (x >> c) & 1) by (bit_vector)
        requires b < 64, c < 64;
}

pub proof fn lemma_zero_word(b: u64)
    requires b < 64,
    ensures (0u64 >> b) & 1 == 0,
{
    assert((0u64 >> b) & 1 == 0) by (bit_vector);
}

} // verus!

/// Issue the first free frame at word index `>= from`: clear its bit and
/// return `(word, bit)`. `None` (bitmap untouched) if no word from `from`
/// on has a free bit.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some((w, b)) => {
                &&& from <= w
                // FA-1: the issued frame was free ...
                &&& is_free(old(bm)@, w as int, b)
                // First fit: no earlier eligible frame was skipped.
                &&& forall|v: int, c: u64| from <= v && #[trigger] is_free(old(bm)@, v, c)
                        ==> w < v || (w == v && b <= c)
                // ... and is the only one that changes state.
                &&& !is_free(final(bm)@, w as int, b)
                &&& forall|v: int, c: u64| (v != w || c != b) ==>
                        (is_free(final(bm)@, v, c) <==> #[trigger] is_free(old(bm)@, v, c))
            },
            None => {
                &&& final(bm)@ == old(bm)@
                &&& forall|v: int, c: u64| from <= v ==> !#[trigger] is_free(old(bm)@, v, c)
            },
        }
))]
#[inline]
pub fn take_free(bm: &mut [u64], from: usize) -> Option<(usize, u64)> {
    let mut i = from;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            from <= i,
            bm@ == old(bm)@,
            forall|v: int| from <= v < i && v < bm@.len() ==> #[trigger] bm@[v] == 0,
        decreases bm@.len() - i,
    ))]
    while i < bm.len() && bm[i] == 0 {
        i += 1;
    }
    if i >= bm.len() {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|v: int, c: u64| from <= v implies !#[trigger] is_free(old(bm)@, v, c) by {
                if 0 <= v < bm@.len() && c < 64 { lemma_zero_word(c); }
            }
        }
        return None;
    }
    let w = bm[i];
    let bit = w.trailing_zeros() as u64;
    let n = w & !(1u64 << bit);
    bm[i] = n;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((w >> bit) & 1 == 1);
        assert forall|v: int, c: u64| from <= v && #[trigger] is_free(old(bm)@, v, c)
            implies i < v || (i == v && bit <= c) by {
            if v < i { lemma_zero_word(c); }
        }
        lemma_clear_bit(w, bit, bit);
        assert forall|v: int, c: u64| (v != i || c != bit) implies
            (is_free(bm@, v, c) <==> #[trigger] is_free(old(bm)@, v, c)) by {
            if v == i && c < 64 { lemma_clear_bit(w, bit, c); }
        }
    }
    Some((i, bit))
}

/// Return frame `(word, bit)` to the free set. Returns whether it was
/// accepted: `false` (bitmap untouched) for an out-of-range word or a frame
/// that is already free (double free).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires bit < 64,
    ensures
        r == (word < old(bm)@.len() && !is_free(old(bm)@, word as int, bit)),
        r ==> is_free(final(bm)@, word as int, bit),
        r ==> forall|v: int, c: u64| (v != word || c != bit) ==>
            (is_free(final(bm)@, v, c) <==> #[trigger] is_free(old(bm)@, v, c)),
        !r ==> final(bm)@ == old(bm)@,
))]
#[inline]
pub fn release(bm: &mut [u64], word: usize, bit: u64) -> bool {
    if word >= bm.len() || (bm[word] >> bit) & 1 == 1 {
        return false;
    }
    let w = bm[word];
    bm[word] = w | (1u64 << bit);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_set_bit(w, bit, bit);
        assert forall|v: int, c: u64| (v != word || c != bit) implies
            (is_free(bm@, v, c) <==> #[trigger] is_free(old(bm)@, v, c)) by {
            if v == word && c < 64 { lemma_set_bit(w, bit, c); }
        }
    }
    true
}

/// Physical address of frame `(w, b)` of a bitmap based at `base` (the
/// address `mm::FrameAllocator::alloc_frame` issues for a taken bit).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires b < 64, base + (w * 64 + 64) * 4096 <= u64::MAX,
    ensures r == bit_frame(base, w as int, b),
))]
#[inline]
pub fn frame_addr(base: u64, w: usize, b: u64) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((w * 64 + b) * 4096 <= (w * 64 + 64) * 4096) by (nonlinear_arith)
            requires b < 64;
    }
    base + (w as u64 * 64 + b) * 4096
}
