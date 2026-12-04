//! Verus specification of the physical frame allocator (`mm::FrameAllocator`)
//! and the shared-frame reference table (`shared_refs`).
//!
//! Unbounded (any number of frames, any operation sequence) safety lemmas:
//! - FA-1 no double allocation: `free` and `live` are disjoint, so `alloc`
//!   never returns a frame some owner still holds.
//! - FA-2 zeroed before exposure: every frame an owner holds was scrubbed
//!   after its last free (`exposed ⊆ zeroed`).
//! - FA-3 freed only after unmap + TLB ack: a frame enters `free` only with no
//!   PTE mapping it, no unacknowledged TLB shootdown and no DMA pin.
//! - FA-4 refcount conservation: for every shared frame,
//!   `refs[f] == owner(f) + mapped_ptes(f)`; the frame is freed exactly when
//!   the count reaches zero.
//!
//! The ghost model abstracts the bitmap/stack representation; `mm_proofs.rs`
//! (Kani) ties the concrete representation to this model on bounded states.
//! Compiled only under `cfg(verus_keep_ghost)` (Verus); production builds never see it.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

pub struct FrameModel {
    /// Frames in the free pool.
    pub free: Set<u64>,
    /// Frames issued to an owner (private token, shared, or deferred-free).
    pub live: Set<u64>,
    /// Frames scrubbed since they were last free.
    pub zeroed: Set<u64>,
    /// Frames an owner can read (handed out).
    pub exposed: Set<u64>,
    /// Present PTEs mapping each frame (all address spaces).
    pub ptes: Map<u64, nat>,
    /// Frames with an unacknowledged TLB shootdown.
    pub tlb_pending: Set<u64>,
    /// Outstanding device mappings per frame.
    pub pins: Map<u64, nat>,
    /// Owner asked to free while pinned/mapped.
    pub deferred: Set<u64>,
    /// Shared frames: reference count and whether the owner ref is held.
    pub refs: Map<u64, nat>,
    pub owner: Set<u64>,
}

pub open spec fn cnt(m: Map<u64, nat>, f: u64) -> nat {
    if m.dom().contains(f) { m[f] } else { 0 }
}

pub open spec fn quiescent(s: FrameModel, f: u64) -> bool {
    cnt(s.ptes, f) == 0 && !s.tlb_pending.contains(f) && cnt(s.pins, f) == 0
}

pub open spec fn inv(s: FrameModel) -> bool {
    // FA-1
    &&& forall|f: u64| #[trigger] s.free.contains(f) ==> !s.live.contains(f)
    // FA-2
    &&& forall|f: u64| #[trigger] s.exposed.contains(f) ==> s.live.contains(f) && s.zeroed.contains(f)
    // FA-3: nothing free can be reached by a PTE, a stale TLB or a device.
    &&& forall|f: u64| #[trigger] s.free.contains(f) ==> quiescent(s, f)
    &&& forall|f: u64| #[trigger] s.deferred.contains(f) ==> s.live.contains(f)
    // FA-4
    &&& forall|f: u64| #[trigger] s.refs.dom().contains(f) ==> {
            &&& s.live.contains(f)
            &&& s.refs[f] == (if s.owner.contains(f) { 1nat } else { 0nat }) + cnt(s.ptes, f)
            &&& s.refs[f] > 0
        }
    &&& forall|f: u64| #[trigger] s.owner.contains(f) ==> s.refs.dom().contains(f)
}

// ---- alloc: take any free frame, scrub, expose ----
pub open spec fn alloc(s: FrameModel, f: u64) -> FrameModel {
    FrameModel {
        free: s.free.remove(f),
        live: s.live.insert(f),
        zeroed: s.zeroed.insert(f),
        exposed: s.exposed.insert(f),
        ..s
    }
}

pub proof fn lemma_alloc(s: FrameModel, f: u64)
    requires inv(s), s.free.contains(f),
    ensures inv(alloc(s, f)), !s.live.contains(f),
{
    let t = alloc(s, f);
}

// ---- free of a private frame: only when quiescent, else deferred ----
pub open spec fn free_private(s: FrameModel, f: u64) -> FrameModel {
    if quiescent(s, f) {
        FrameModel {
            free: s.free.insert(f),
            live: s.live.remove(f),
            zeroed: s.zeroed.remove(f),
            exposed: s.exposed.remove(f),
            deferred: s.deferred.remove(f),
            ..s
        }
    } else {
        FrameModel { deferred: s.deferred.insert(f), ..s }
    }
}

pub proof fn lemma_free_private(s: FrameModel, f: u64)
    requires inv(s), s.live.contains(f), !s.refs.dom().contains(f),
    ensures inv(free_private(s, f)),
{
    let t = free_private(s, f);
    assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
        if g != f { assert(s.free.contains(g)); }
    };
}

// ---- PTE map / unmap + shootdown ack ----
pub open spec fn map_pte(s: FrameModel, f: u64) -> FrameModel {
    FrameModel {
        ptes: s.ptes.insert(f, cnt(s.ptes, f) + 1),
        refs: if s.refs.dom().contains(f) { s.refs.insert(f, s.refs[f] + 1) } else { s.refs },
        ..s
    }
}

pub proof fn lemma_map_pte(s: FrameModel, f: u64)
    requires inv(s), s.live.contains(f),
    ensures inv(map_pte(s, f)),
{
    let t = map_pte(s, f);
    assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
        assert(s.free.contains(g));
        assert(g != f);
    };
}

/// Clearing a leaf leaves the frame TLB-pending until every CPU acks.
pub open spec fn unmap_pte(s: FrameModel, f: u64) -> FrameModel {
    FrameModel {
        ptes: s.ptes.insert(f, (cnt(s.ptes, f) - 1) as nat),
        tlb_pending: s.tlb_pending.insert(f),
        ..s
    }
}

pub proof fn lemma_unmap_pte(s: FrameModel, f: u64)
    requires inv(s), cnt(s.ptes, f) > 0, !s.refs.dom().contains(f),
    ensures inv(unmap_pte(s, f)),
{
    let t = unmap_pte(s, f);
    assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
        assert(s.free.contains(g));
        assert(g != f);
    };
}

pub open spec fn tlb_ack(s: FrameModel, f: u64) -> FrameModel {
    FrameModel { tlb_pending: s.tlb_pending.remove(f), ..s }
}

pub proof fn lemma_tlb_ack(s: FrameModel, f: u64)
    requires inv(s),
    ensures inv(tlb_ack(s, f)),
{
    let t = tlb_ack(s, f);
    assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
        assert(s.free.contains(g));
    };
}

// ---- shared frames: register, unref of a PTE (after ack), owner release ----
pub open spec fn share(s: FrameModel, f: u64) -> FrameModel {
    FrameModel {
        refs: s.refs.insert(f, 1 + cnt(s.ptes, f)),
        owner: s.owner.insert(f),
        ..s
    }
}

/// Promotion to shared happens only through `PhysFrame::into_shared` /
/// `into_shm` / `PublishedFrame::new`, which consume the exclusive owner
/// token. Every private mapper (`paging::map_4k`) also consumes that token,
/// so a frame still held as a token has no PTE: `cnt(s.ptes, f) == 0`. A live
/// private frame that some tenant maps is therefore never promoted to shared,
/// and the new shared frame starts with only the owner reference.
/// By-value receivers at every `SHARED_REFS.register` site are enforced by
/// `scripts/check-frame-mints.sh`.
pub proof fn lemma_share(s: FrameModel, f: u64)
    requires inv(s), s.live.contains(f), !s.refs.dom().contains(f), cnt(s.ptes, f) == 0,
    ensures inv(share(s, f)), share(s, f).refs[f] == 1,
{
}

/// A live private frame that some PTE maps can never meet `lemma_share`'s
/// precondition, and mapping it again keeps it private and mapped: it stays
/// unshareable until every leaf mapping it is cleared.
pub proof fn lemma_mapped_private_not_shareable(s: FrameModel, f: u64)
    requires inv(s), s.live.contains(f), !s.refs.dom().contains(f), cnt(s.ptes, f) > 0,
    ensures
        !(s.live.contains(f) && !s.refs.dom().contains(f) && cnt(s.ptes, f) == 0),
        !map_pte(s, f).refs.dom().contains(f),
        cnt(map_pte(s, f).ptes, f) > 0,
{
}

/// The CAS cache's path: a free frame, allocated (scrubbed) and registered
/// at once, satisfies `lemma_share` and ends with exactly one reference.
pub proof fn lemma_alloc_then_share(s: FrameModel, f: u64)
    requires inv(s), s.free.contains(f),
    ensures inv(share(alloc(s, f), f)), share(alloc(s, f), f).refs[f] == 1,
{
    lemma_alloc(s, f);
    assert(quiescent(s, f));
    lemma_share(alloc(s, f), f);
}

/// Drop one reference (`shared_refs::step(_, Dec)`); free on the last one.
pub open spec fn shared_dec(s: FrameModel, f: u64, is_owner: bool) -> FrameModel {
    let s1 = if is_owner {
        FrameModel { owner: s.owner.remove(f), ..s }
    } else {
        FrameModel { ptes: s.ptes.insert(f, (cnt(s.ptes, f) - 1) as nat), ..s }
    };
    if s.refs[f] == 1 {
        let s2 = FrameModel { refs: s1.refs.remove(f), ..s1 };
        free_private(s2, f)
    } else {
        FrameModel { refs: s1.refs.insert(f, (s.refs[f] - 1) as nat), ..s1 }
    }
}

pub proof fn lemma_shared_dec(s: FrameModel, f: u64, is_owner: bool)
    requires
        inv(s),
        s.refs.dom().contains(f),
        is_owner ==> s.owner.contains(f),
        !is_owner ==> cnt(s.ptes, f) > 0,
        // A PTE reference is dropped only after its shootdown completed.
        !is_owner ==> !s.tlb_pending.contains(f),
    ensures inv(shared_dec(s, f, is_owner)),
{
    let s1 = if is_owner {
        FrameModel { owner: s.owner.remove(f), ..s }
    } else {
        FrameModel { ptes: s.ptes.insert(f, (cnt(s.ptes, f) - 1) as nat), ..s }
    };
    if s.refs[f] == 1 {
        let s2 = FrameModel { refs: s1.refs.remove(f), ..s1 };
        assert(cnt(s2.ptes, f) == 0);
        let t = free_private(s2, f);
        assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
            if g != f { assert(s.free.contains(g)); }
        };
    } else {
        let t = shared_dec(s, f, is_owner);
        assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
            assert(s.free.contains(g));
            assert(g != f);
        };
    }
}

// ---- DMA pin / unpin (unpin only after IOTLB invalidation completed) ----
pub open spec fn dma_pin(s: FrameModel, f: u64) -> FrameModel {
    FrameModel { pins: s.pins.insert(f, cnt(s.pins, f) + 1), ..s }
}

pub proof fn lemma_dma_pin(s: FrameModel, f: u64)
    requires inv(s), s.live.contains(f),
    ensures inv(dma_pin(s, f)),
{
    let t = dma_pin(s, f);
    assert forall|g: u64| t.free.contains(g) implies quiescent(t, g) by {
        assert(s.free.contains(g));
        assert(g != f);
    };
}

pub open spec fn dma_unpin(s: FrameModel, f: u64) -> FrameModel {
    let s1 = FrameModel { pins: s.pins.insert(f, (cnt(s.pins, f) - 1) as nat), ..s };
    if cnt(s1.pins, f) == 0 && s.deferred.contains(f) { free_private(s1, f) } else { s1 }
}

pub proof fn lemma_dma_unpin(s: FrameModel, f: u64)
    requires inv(s), cnt(s.pins, f) > 0, s.live.contains(f), !s.refs.dom().contains(f),
    ensures inv(dma_unpin(s, f)),
{
    let s1 = FrameModel { pins: s.pins.insert(f, (cnt(s.pins, f) - 1) as nat), ..s };
    assert forall|g: u64| s1.free.contains(g) implies quiescent(s1, g) by {
        assert(s.free.contains(g));
        assert(g != f);
    };
    if cnt(s1.pins, f) == 0 && s.deferred.contains(f) {
        lemma_free_private(s1, f);
    }
}

} // verus!
