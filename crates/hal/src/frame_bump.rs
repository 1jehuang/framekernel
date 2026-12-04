//! Pure core of the frame allocator's bump ranges
//! ([`crate::mm::FrameAllocator::alloc_contiguous`] and the stack-full
//! coalescing path of `dealloc_frame`). A region `[lo, end)` is split at its
//! bump pointer `start`: `[lo, start)` has been issued (or recycled),
//! `[start, end)` has never been issued.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/frame_bump.rs`).
//!
//! Proved for any region, stack capacity and history (FA-1):
//! - [`carve`] issues `[start, start + needed)`: the bump pointer moves past
//!   it and the region end is preserved, so a later carve never reissues it;
//!   a recycled frame (always `< start`, [`below`]) is never carved.
//! - [`extend_down`] takes back only the frame directly below the bump pointer.
//! - [`coalesce`] moves recycled frames into the never-issued range by
//!   swap-remove: every aligned frame in `[start', start)` left the stack,
//!   every frame that left the stack is in `[start', start)`, nothing else
//!   changes, the stack stays duplicate-free and [`below`] (no recycled frame
//!   is also above the bump pointer) is preserved. So each frame is in
//!   exactly one place: recycled XOR never-issued.

#[cfg(verus_keep_ghost)]
use crate::frame_stack::{distinct, holds};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Frame size (must equal `mm::PAGE_SIZE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE: u64 = 4096;

#[cfg(verus_keep_ghost)]
verus! {

/// Every recycled frame inside region `[lo, end)` is below its bump pointer.
pub open spec fn below(s: Seq<u64>, len: int, lo: u64, end: u64, start: u64) -> bool {
    forall|i: int| 0 <= i < len && lo <= #[trigger] s[i] < end ==> s[i] < start
}

/// Every recycled frame is page aligned.
pub open spec fn aligned(s: Seq<u64>, len: int) -> bool {
    forall|i: int| 0 <= i < len ==> #[trigger] s[i] % PAGE == 0
}

} // verus!

/// Issue `needed` bytes from the bump range `[start, start + len)`.
/// `None` (nothing changed) if the range is too small.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires *old(start) + *old(len) <= u64::MAX,
    ensures
        *final(start) + *final(len) == *old(start) + *old(len),
        match r {
            None => *old(len) < needed && *final(start) == *old(start) && *final(len) == *old(len),
            Some(a) => a == *old(start) && needed <= *old(len) && *final(start) == a + needed,
        },
))]
#[inline]
pub fn carve(start: &mut u64, len: &mut u64, needed: u64) -> Option<u64> {
    if *len < needed {
        return None;
    }
    let a = *start;
    *start = a + needed;
    *len -= needed;
    Some(a)
}

/// Give `addr` back to the bump range if it is the frame directly below the
/// bump pointer and inside the region (`addr >= lo`). `false`: no change.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires *old(start) + *old(len) <= u64::MAX,
    ensures
        r == (lo <= addr && addr < *old(start) && *old(start) - addr == PAGE),
        *final(start) + *final(len) == *old(start) + *old(len),
        r ==> *final(start) == addr,
        !r ==> *final(start) == *old(start) && *final(len) == *old(len),
))]
#[inline]
pub fn extend_down(start: &mut u64, len: &mut u64, lo: u64, addr: u64) -> bool {
    if lo <= addr && addr < *start && *start - addr == PAGE {
        *start = addr;
        *len += PAGE;
        true
    } else {
        false
    }
}

/// Move recycled frames (`stack[..len]`) directly below the bump pointer of
/// region `[lo, start + size)` back into the never-issued range, skipping
/// `pinned` frames (a device may still write them).
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        *old(len) <= old(stack)@.len(),
        distinct(old(stack)@, *old(len) as int),
        aligned(old(stack)@, *old(len) as int),
        *old(start) + *old(size) <= u64::MAX,
        *old(start) % PAGE == 0,
        lo <= *old(start),
        below(old(stack)@, *old(len) as int, lo, (*old(start) + *old(size)) as u64, *old(start)),
        forall|a: u64| pinned.requires((a,)),
    ensures
        *final(len) <= *old(len),
        final(stack)@.len() == old(stack)@.len(),
        distinct(final(stack)@, *final(len) as int),
        aligned(final(stack)@, *final(len) as int),
        *final(start) + *final(size) == *old(start) + *old(size),
        lo <= *final(start) <= *old(start),
        *final(start) % PAGE == 0,
        below(final(stack)@, *final(len) as int, lo, (*old(start) + *old(size)) as u64, *final(start)),
        forall|a: u64| holds(final(stack)@, *final(len) as int, a)
            ==> holds(old(stack)@, *old(len) as int, a),
        forall|a: u64| holds(old(stack)@, *old(len) as int, a)
            && !holds(final(stack)@, *final(len) as int, a)
            ==> *final(start) <= a < *old(start),
        forall|a: u64| *final(start) <= a < *old(start) && a % PAGE == 0
            ==> holds(old(stack)@, *old(len) as int, a)
                && !holds(final(stack)@, *final(len) as int, a),
))]
pub fn coalesce<F: Fn(u64) -> bool>(
    stack: &mut [u64],
    len: &mut usize,
    lo: u64,
    start: &mut u64,
    size: &mut u64,
    pinned: F,
) {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= *len, *len <= *old(len), *old(len) <= stack@.len(),
            stack@.len() == old(stack)@.len(),
            distinct(stack@, *len as int),
            aligned(stack@, *len as int),
            *start + *size == *old(start) + *old(size),
            lo <= *start <= *old(start),
            *start % PAGE == 0,
            *old(start) + *old(size) <= u64::MAX,
            below(stack@, *len as int, lo, (*old(start) + *old(size)) as u64, *start),
            forall|a: u64| pinned.requires((a,)),
            forall|a: u64| holds(stack@, *len as int, a) ==> holds(old(stack)@, *old(len) as int, a),
            forall|a: u64| holds(old(stack)@, *old(len) as int, a) && !holds(stack@, *len as int, a)
                ==> *start <= a < *old(start),
            forall|a: u64| *start <= a < *old(start) && a % PAGE == 0
                ==> holds(old(stack)@, *old(len) as int, a) && !holds(stack@, *len as int, a),
        decreases *len, *len - i,
    ))]
    while i < *len {
        let addr = stack[i];
        if !pinned(addr) && extend_down(start, size, lo, addr) {
            swap_remove(stack, len, i);
            #[cfg(verus_keep_ghost)]
            proof! {
                assert forall|k: int| 0 <= k < *len && lo <= #[trigger] stack@[k] < (*old(start) + *old(size)) as u64
                    implies stack@[k] < *start by {
                    assert(holds(stack@, *len as int, stack@[k]));
                }
            }
            i = 0;
        } else {
            i += 1;
        }
    }
}

/// Remove `stack[i]` from `stack[..len]` (swap with the last entry).
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        i < *old(len), *old(len) <= old(stack)@.len(),
        distinct(old(stack)@, *old(len) as int),
        aligned(old(stack)@, *old(len) as int),
    ensures
        *final(len) + 1 == *old(len),
        final(stack)@.len() == old(stack)@.len(),
        distinct(final(stack)@, *final(len) as int),
        aligned(final(stack)@, *final(len) as int),
        forall|b: u64| holds(final(stack)@, *final(len) as int, b)
            <==> (holds(old(stack)@, *old(len) as int, b) && b != old(stack)@[i as int]),
        holds(old(stack)@, *old(len) as int, old(stack)@[i as int]),
))]
#[inline]
fn swap_remove(stack: &mut [u64], len: &mut usize, i: usize) {
    let n = *len - 1;
    *len = n;
    stack[i] = stack[n];
    #[cfg(verus_keep_ghost)]
    proof! {
        let s0 = old(stack)@;
        let x = s0[i as int];
        assert(s0[i as int] == x);
        assert forall|b: u64| holds(stack@, n as int, b)
            <==> (holds(s0, n as int + 1, b) && b != x) by {
            if holds(stack@, n as int, b) {
                let k = choose|k: int| 0 <= k < n && stack@[k] == b;
                if k == i as int { assert(s0[n as int] == b); assert(s0[n as int] != s0[i as int]); }
                else { assert(s0[k] == b); assert(s0[k] != s0[i as int]); }
            }
            if holds(s0, n as int + 1, b) && b != x {
                let k = choose|k: int| 0 <= k < n + 1 && s0[k] == b;
                if k == n as int { assert(stack@[i as int] == b); } else { assert(stack@[k] == b); }
            }
        }
        assert forall|p: int, q: int| 0 <= p < q < n implies stack@[p] != stack@[q] by {
            if p == i as int { assert(s0[n as int] != s0[q]); }
            else if q == i as int { assert(s0[p] != s0[n as int]); }
            else { assert(s0[p] != s0[q]); }
        }
        assert forall|k: int| 0 <= k < n implies #[trigger] stack@[k] % PAGE == 0 by {
            if k == i as int { assert(stack@[k] == s0[n as int]); } else { assert(stack@[k] == s0[k]); }
        }
    }
}
