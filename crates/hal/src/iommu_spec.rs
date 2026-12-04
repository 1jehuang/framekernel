//! Verus specification of the IOMMU (VT-d and AMD-Vi share the domain /
//! ledger layer in `iommu.rs`; only entry encodings differ).
//!
//! - IO-1 fail-closed: `admit` grants bus mastering only with active
//!   remapping, or with no IOMMU when enforcement was explicitly disabled;
//!   never after a remapping init failure. Unattached devices have no
//!   context entry / a blocked DTE (`amd_blocked_dte`), i.e. translate
//!   nothing.
//! - IO-2 DMA only to granted frames: every translation a device can use
//!   (page tables or cached IOTLB) targets a frame the ledger grants to that
//!   domain, and that frame is DMA-pinned in the frame allocator.
//! - IO-3 revocation before reuse: `unmap` clears the PTE and leaves the
//!   frame IOTLB-stale; `dma_unpin` (the only path back to the allocator)
//!   requires the invalidation to have completed for every domain.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use vstd::prelude::*;

verus! {

// ---- IO-1: verified copy of the production policy ----
// Model of `iommu::admit` (same branch structure, error text elided). The
// production fn gets the spec in place once the policy is split out of the
// unsafe `iommu.rs` (refinement step, see docs/PROOF-COVERAGE.md IO rows).
pub fn admit(phase_active: bool, phase_failed: bool, require: bool) -> (r: Result<bool, ()>)
    ensures
        phase_failed ==> r.is_err(),
        r == Ok::<bool, ()>(true) ==> phase_active && !phase_failed,
        r == Ok::<bool, ()>(false) ==> !phase_active && !phase_failed && !require,
{
    if phase_failed {
        return Err(());
    }
    if phase_active {
        return Ok(true);
    }
    if require {
        return Err(());
    }
    Ok(false)
}

pub struct IommuModel {
    /// Ledger: frame -> owning domain (exclusive).
    pub ledger: Map<u64, u16>,
    /// Page-table translations per (domain, iova) (identity mapped).
    pub pt: Set<(u16, u64)>,
    /// Translations a device may still use from its IOTLB.
    pub iotlb: Set<(u16, u64)>,
    /// Frame allocator DMA pins (count > 0 = pinned).
    pub pinned: Set<u64>,
    /// Attached devices (have a context entry / translated DTE) -> domain.
    pub attached: Map<u16, u16>,
}

pub open spec fn reachable(s: IommuModel, did: u16, f: u64) -> bool {
    s.pt.contains((did, f)) || s.iotlb.contains((did, f))
}

pub open spec fn inv(s: IommuModel) -> bool {
    // IO-2
    &&& forall|d: u16, f: u64| #[trigger] s.pt.contains((d, f)) ==>
            s.ledger.dom().contains(f) && s.ledger[f] == d && s.pinned.contains(f)
    // IOTLB only caches pinned frames, of live or not-yet-invalidated
    // entries of the same owner.
    &&& forall|d: u16, f: u64| #[trigger] s.iotlb.contains((d, f)) ==>
            s.pinned.contains(f) && (!s.ledger.dom().contains(f) || s.ledger[f] == d)
}

/// DMA from device `sid` to frame `f` succeeds only through a translation.
pub open spec fn dma_ok(s: IommuModel, sid: u16, f: u64) -> bool {
    s.attached.dom().contains(sid) && reachable(s, s.attached[sid], f)
}

/// IO-1 + IO-2: any successful DMA hits a pinned frame owned by (or just
/// revoked from, still pinned) the device's own domain; unattached devices
/// reach nothing.
pub proof fn lemma_dma_only_granted(s: IommuModel, sid: u16, f: u64)
    requires inv(s), dma_ok(s, sid, f),
    ensures
        s.attached.dom().contains(sid),
        s.pinned.contains(f),
        !s.ledger.dom().contains(f) || s.ledger[f] == s.attached[sid],
{
}

// `IommuState::map` after `dma_pin` succeeded.
pub open spec fn map(s: IommuModel, d: u16, f: u64) -> IommuModel {
    IommuModel { ledger: s.ledger.insert(f, d), pt: s.pt.insert((d, f)), ..s }
}

pub proof fn lemma_map(s: IommuModel, d: u16, f: u64)
    requires
        inv(s), s.pinned.contains(f),
        // DmaLedger::grant refuses a frame another domain owns.
        !s.ledger.dom().contains(f) || s.ledger[f] == d,
        // A frame newly granted has no stale IOTLB entry of another domain
        // (every revocation was invalidated before the unpin that preceded
        // any reuse; see `lemma_unpin_requires_invalidation`).
        forall|e: u16| s.iotlb.contains((e, f)) ==> e == d,
    ensures inv(map(s, d, f)),
{
}

/// Hardware may cache any present translation.
pub open spec fn iotlb_fill(s: IommuModel, d: u16, f: u64) -> IommuModel {
    IommuModel { iotlb: s.iotlb.insert((d, f)), ..s }
}

pub proof fn lemma_iotlb_fill(s: IommuModel, d: u16, f: u64)
    requires inv(s), s.pt.contains((d, f)),
    ensures inv(iotlb_fill(s, d, f)),
{
}

// `IommuState::unmap`: clear PTE and revoke ledger; IOTLB still stale.
pub open spec fn unmap(s: IommuModel, d: u16, f: u64) -> IommuModel {
    IommuModel { ledger: s.ledger.remove(f), pt: s.pt.remove((d, f)), ..s }
}

pub proof fn lemma_unmap(s: IommuModel, d: u16, f: u64)
    requires inv(s), s.ledger.dom().contains(f), s.ledger[f] == d,
    ensures inv(unmap(s, d, f)),
{
    let t = unmap(s, d, f);
    assert forall|e: u16, g: u64| t.pt.contains((e, g)) implies
        t.ledger.dom().contains(g) && t.ledger[g] == e by {
        assert(s.pt.contains((e, g)));
        if g == f { assert(s.ledger[f] == e); assert(e == d); }
    };
}

/// Completed invalidation wait (VT-d QI wait descriptor / AMD-Vi
/// COMPLETION_WAIT) for domain `d`: drops every IOTLB entry not backed by a PTE.
pub open spec fn invalidate(s: IommuModel, d: u16) -> IommuModel {
    IommuModel { iotlb: s.iotlb.filter(|e: (u16, u64)| e.0 != d || s.pt.contains(e)), ..s }
}

pub proof fn lemma_invalidate(s: IommuModel, d: u16)
    requires inv(s),
    ensures inv(invalidate(s, d)),
{
}

// IO-3: `FrameAllocator::dma_unpin` may only run once no domain can reach `f`.
pub open spec fn unpin(s: IommuModel, f: u64) -> IommuModel {
    IommuModel { pinned: s.pinned.remove(f), ..s }
}

pub proof fn lemma_unpin_requires_invalidation(s: IommuModel, f: u64)
    requires inv(s), forall|d: u16| !reachable(s, d, f),
    ensures
        inv(unpin(s, f)),
        forall|sid: u16| !dma_ok(unpin(s, f), sid, f),
{
    let t = unpin(s, f);
    assert forall|d: u16, g: u64| #[trigger] t.pt.contains((d, g)) implies t.pinned.contains(g) by {
        assert(!reachable(s, d, f));
    };
    assert forall|d: u16, g: u64| #[trigger] t.iotlb.contains((d, g)) implies t.pinned.contains(g) by {
        assert(!reachable(s, d, f));
    };
    assert forall|sid: u16| !dma_ok(t, sid, f) by {
        if t.attached.dom().contains(sid) { assert(!reachable(s, t.attached[sid], f)); }
    };
}

/// After unmap + completed invalidation of `d`, nothing reaches `f`
/// (ledger exclusivity means no other domain mapped it).
pub proof fn lemma_unmap_invalidate_unreachable(s: IommuModel, d: u16, f: u64)
    requires inv(s), s.ledger.dom().contains(f), s.ledger[f] == d,
        forall|e: u16| e != d ==> !s.iotlb.contains((e, f)),
    ensures forall|e: u16| !reachable(invalidate(unmap(s, d, f), d), e, f),
{
    let t = invalidate(unmap(s, d, f), d);
    assert forall|e: u16| !reachable(t, e, f) by {
        if s.pt.contains((e, f)) { assert(s.ledger[f] == e); }
    };
}

} // verus!
