//! DMA isolation and revocation (IO-2/IO-3 composed with DMA-1): the decision
//! points of [`crate::iommu::map_dma`] / [`crate::iommu::unmap_dma`] and a
//! ghost model of the per-device IOMMU domains, pin table and ledger.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/dma_isolation.rs`).
//!
//! Proved, for every device, frame, history and hardware outcome, that the
//! invariant [`iso`] holds: every (domain, frame) pair a device can reach
//! (a live PTE, or a cached IOTLB translation not yet invalidated) names a
//! frame that is DMA-pinned and owned in the ledger by exactly that domain.
//! So no domain ever reaches a tenant or kernel frame that is not pinned to
//! that device, and a frame is never unpinned (and so never freed/reissued)
//! while any device can reach it. Steps ([`lemma_map`], [`lemma_unmap`]):
//! - map: pin first, then grant+install (the ledger refuses a frame owned by
//!   another domain, `dma_ledger` proof), and on failure unpin only per
//!   [`unpin_after_failed_map`] (never while still translated);
//! - unmap: revoke (clear PTE, invalidate, release grant) and unpin only per
//!   [`unpin_after_unmap`] (only after a completed revocation of the owner).
//!
//! Premises taken from other proofs or hardware (not re-proved here):
//! - the IOMMU is active (`iommu_plan::translation_gate`); in the explicit
//!   no-IOMMU opt-out the caller-quiesced premise of `unmap_dma` applies;
//! - H2 (dev_retire): a completed invalidation leaves no cached translation;
//! - `DmaLedger::grant` / `revoke` exclusivity (Verus, dma_ledger.rs).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// After a failed map: unpin iff the device's domain certainly no longer
/// translates the frame (`still_translated` from `hw::maps`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r ==> !still_translated,
))]
pub const fn unpin_after_failed_map(still_translated: bool) -> bool {
    !still_translated
}

/// After an unmap: unpin iff the revocation completed (PTE cleared,
/// invalidation completion observed, ledger grant of the owner released).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r ==> revoked,
))]
pub const fn unpin_after_unmap(revoked: bool) -> bool {
    revoked
}

#[cfg(verus_keep_ghost)]
verus! {

/// Ghost DMA state: reachable (domain, frame) pairs (PTEs plus not yet
/// invalidated IOTLB entries), ledger owner per frame, pin count per frame.
pub struct Dma {
    pub reach: Set<(u16, u64)>,
    pub owner: Map<u64, u16>,
    pub pins: Map<u64, nat>,
}

pub open spec fn pinned(g: Dma, p: u64) -> bool {
    g.pins.contains_key(p) && g.pins[p] > 0
}

pub open spec fn owns(g: Dma, d: u16, p: u64) -> bool {
    g.owner.contains_key(p) && g.owner[p] == d
}

/// Isolation invariant.
pub open spec fn iso(g: Dma) -> bool {
    forall|d: u16, p: u64| #[trigger] g.reach.contains((d, p)) ==> owns(g, d, p) && pinned(g, p)
}

pub open spec fn cnt(g: Dma, p: u64) -> nat {
    if g.pins.contains_key(p) { g.pins[p] } else { 0 }
}

/// `mm::dma_pin` (dma_pins proof: exactly one more mapping of `p`).
pub open spec fn pin(g: Dma, p: u64) -> Dma {
    Dma { pins: g.pins.insert(p, cnt(g, p) + 1), ..g }
}

/// `mm::dma_unpin` (dma_pins proof: exactly one fewer, if pinned).
pub open spec fn unpin(g: Dma, p: u64) -> Dma {
    if cnt(g, p) > 0 { Dma { pins: g.pins.insert(p, (cnt(g, p) - 1) as nat), ..g } } else { g }
}

/// Hardware map outcome `n` from `g` for `(d, p)` (IO-2 contract): the
/// ledger grant either conflicts (nothing changes) or makes `d` own `p`;
/// the leaf may or may not have been installed; nothing else changes.
pub open spec fn map_post(g: Dma, n: Dma, d: u16, p: u64) -> bool {
    &&& n.pins == g.pins
    &&& (n.owner == g.owner && n.reach == g.reach)
        || ((!g.owner.contains_key(p) || g.owner[p] == d)
            && n.owner == g.owner.insert(p, d)
            && (n.reach == g.reach || n.reach == g.reach.insert((d, p))))
}

/// Hardware revoke outcome (IO-3 contract): `revoked` only for the owning
/// domain after a completed invalidation (H2), which then removes the pair
/// and the grant; otherwise the PTE may be cleared but the IOTLB may still
/// translate, so reach and ownership are unchanged.
pub open spec fn unmap_post(g: Dma, n: Dma, d: u16, p: u64, revoked: bool) -> bool {
    &&& n.pins == g.pins
    &&& if revoked {
        owns(g, d, p) && n.reach == g.reach.remove((d, p)) && n.owner == g.owner.remove(p)
    } else {
        n.reach == g.reach && n.owner == g.owner
    }
}

/// `map_dma`: pin, map, and on failure unpin per the production decision.
pub proof fn lemma_map(g: Dma, h: Dma, d: u16, p: u64, ok: bool, unpin_it: bool)
    requires
        iso(g),
        map_post(pin(g, p), h, d, p),
        ok ==> h.reach.contains((d, p)),
        // `unpin_after_failed_map(hw::maps(dev, p))`, whose postcondition is
        // `r ==> !still_translated`.
        unpin_it ==> !h.reach.contains((d, p)),
    ensures
        iso(if !ok && unpin_it { unpin(h, p) } else { h }),
{
    let g1 = pin(g, p);
    assert forall|x: u16, q: u64| #[trigger] h.reach.contains((x, q)) implies owns(h, x, q) && pinned(h, q) by {
        if g.reach.contains((x, q)) {
            assert(owns(g, x, q) && pinned(g, q));
        }
    }
    if !ok && unpin_it {
        let f = unpin(h, p);
        assert(cnt(h, p) == cnt(g, p) + 1);
        assert forall|x: u16, q: u64| #[trigger] f.reach.contains((x, q)) implies owns(f, x, q) && pinned(f, q) by {
            if q == p {
                // Reached before this call: pinned then, and our extra pin is
                // the one released.
                assert(x != d || !h.reach.contains((d, p)));
                assert(g.reach.contains((x, q)));
                assert(pinned(g, q));
            }
        }
    }
}

/// `unmap_dma`: revoke, then unpin per the production decision.
pub proof fn lemma_unmap(g: Dma, h: Dma, d: u16, p: u64, revoked: bool, unpin_it: bool)
    requires
        iso(g),
        unmap_post(g, h, d, p, revoked),
        // `unpin_after_unmap(revoked)`: `r ==> revoked`.
        unpin_it ==> revoked,
    ensures
        iso(if unpin_it { unpin(h, p) } else { h }),
{
    assert forall|x: u16, q: u64| #[trigger] h.reach.contains((x, q)) implies owns(h, x, q) && pinned(h, q) by {
        assert(g.reach.contains((x, q)));
        if revoked && q == p {
            // Exclusive ownership: only `d` reached `p`, and that pair is gone.
            assert(owns(g, x, q));
            assert(x == d);
        }
    }
    if unpin_it {
        let f = unpin(h, p);
        assert forall|x: u16, q: u64| #[trigger] f.reach.contains((x, q)) implies owns(f, x, q) && pinned(f, q) by {
            assert(h.reach.contains((x, q)));
            assert(q != p);
        }
    }
}

/// Corollary: in any isolated state, a frame not pinned (free, kernel, or
/// another tenant's ordinary memory) is reachable by no device, and a frame
/// owned by domain `d` is reachable by no other domain.
pub proof fn lemma_no_foreign_reach(g: Dma, d: u16, e: u16, p: u64)
    requires iso(g),
    ensures
        !pinned(g, p) ==> !g.reach.contains((d, p)),
        owns(g, d, p) && e != d ==> !g.reach.contains((e, p)),
{
    if g.reach.contains((d, p)) { assert(owns(g, d, p) && pinned(g, p)); }
    if g.reach.contains((e, p)) { assert(owns(g, e, p)); }
}

} // verus!
