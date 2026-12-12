//! Pure core of "zeroed before exposure" (FA-2): the loop of
//! [`crate::mm::scrub_before_exposure`], which every public allocation entry
//! (`mm::alloc_frame`, `mm::alloc_frame_charged`, `mm::alloc_contiguous`)
//! runs on the issued frames after the allocator lock is dropped and before
//! the owner token is returned.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/frame_scrub.rs`).
//!
//! Proved for any `count` (unbounded): after [`scrub_span`] every frame
//! `head + i * PAGE`, `i < count`, is zeroed, the scrubber ran exactly
//! `count` times, and zeroed-ness of any frame outside the span is
//! unchanged. Trusted: the `Scrubber` implementation (`mm::zero_frame`, an
//! unsafe 4 KiB `write_bytes` through the direct map) meets its contract.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Frame size (must equal `mm::PAGE_SIZE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE: u64 = 4096;

/// Zeroes one 4 KiB frame.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Scrubber {
    #[cfg(verus_keep_ghost)]
    verus! {
    /// Frame `a` currently holds only zero bytes.
    uninterp spec fn zeroed(&self, a: u64) -> bool;
    /// Ghost observation log, indexed independently of initial page contents.
    uninterp spec fn calls(&self) -> Seq<u64>;
    /// Number of scrubs performed so far.
    uninterp spec fn scrubs(&self) -> nat;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        ensures
            final(self).calls() == old(self).calls().push(addr),
            final(self).zeroed(addr),
            final(self).scrubs() == old(self).scrubs() + 1,
            forall|b: u64| b != addr ==> #[trigger] final(self).zeroed(b) == old(self).zeroed(b),
    ))]
    fn scrub(&mut self, addr: u64);
}

/// Zero the `count` frames starting at `head`, in order.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires head + count * PAGE <= u64::MAX,
    ensures
        final(s).calls().len() == old(s).calls().len() + count,
        forall|j: int| 0 <= j < old(s).calls().len() ==>
            #[trigger] final(s).calls()[j] == old(s).calls()[j],
        forall|j: int| 0 <= j < count ==>
            #[trigger] final(s).calls()[old(s).calls().len() + j] == head + j * PAGE,
        final(s).scrubs() == old(s).scrubs() + count,
        forall|i: u64| i < count ==> #[trigger] final(s).zeroed((head + i * PAGE) as u64),
        forall|b: u64| (b < head || b >= head + count * PAGE)
            ==> #[trigger] final(s).zeroed(b) == old(s).zeroed(b),
))]
pub(crate) fn scrub_span<S: Scrubber>(s: &mut S, head: u64, count: u64) {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= count,
            head + count * PAGE <= u64::MAX,
            s.calls().len() == old(s).calls().len() + i,
            forall|j: int| 0 <= j < old(s).calls().len() ==>
                #[trigger] s.calls()[j] == old(s).calls()[j],
            forall|j: int| 0 <= j < i ==>
                #[trigger] s.calls()[old(s).calls().len() + j] == head + j * PAGE,
            s.scrubs() == old(s).scrubs() + i,
            forall|j: u64| j < i ==> #[trigger] s.zeroed((head + j * PAGE) as u64),
            forall|b: u64| (b < head || b >= head + i * PAGE)
                ==> #[trigger] s.zeroed(b) == old(s).zeroed(b),
        decreases count - i,
    ))]
    while i < count {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(i * PAGE + PAGE <= count * PAGE) by (nonlinear_arith) requires i < count;
        }
        let a = head + i * PAGE;
        s.scrub(a);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|j: u64| j < i implies #[trigger] s.zeroed((head + j * PAGE) as u64) by {
                assert(j * PAGE < i * PAGE) by (nonlinear_arith) requires j < i;
            }
            assert((i + 1) * PAGE == i * PAGE + PAGE) by (nonlinear_arith);
        }
        i += 1;
    }
}
