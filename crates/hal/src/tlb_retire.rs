//! Pure core of FA-3 (a frame is freed only after unmap and TLB ack): the
//! single decision every page-table path uses before releasing the frame a
//! cleared or replaced leaf pointed at.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/tlb_retire.rs`).
//!
//! Proved (refinement of `frame_spec::quiescent` for the TLB component):
//! - a leaf that was present (so may be cached in some CPU's TLB) is released
//!   only if the shootdown was acknowledged by every target CPU;
//! - an unacknowledged shootdown always leaks (never frees) the frame;
//! - a non-present leaf was never cached (SDM 4.10.2.3) and needs no ack.
//!
//! - [`reclaim_leaf`] hands back (owned or shared) only the frame of a
//!   live (present or PROT_NONE) leaf whose shootdown was acknowledged, else leaks;
//! - [`may_retire`] retires a stale (no-shootdown) leaf only on an
//!   acknowledged flush of the same root that began after the leaf was
//!   cleared.
//!
//! Every frame-releasing page-table path routes its ack through one of these:
//! `map_4k_borrowed`, `cow_break_commit`, `move_range`, `destroy_user_pml4`
//! (`may_release`), `unmap_4k_entry`, batched unmap, `retire_stale`
//! (`reclaim_leaf`/`may_retire`).
//! Not covered here: that `acked` truthfully reflects the IPI handshake
//! (`crate::tlb`, unsafe).

#![cfg_attr(not(any(target_os = "uefi", target_os = "none")), allow(dead_code))]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Whether the frame behind a cleared/replaced leaf may be released.
/// `was_present`: the old leaf was present (cacheable). `acked`: every CPU
/// acknowledged invalidating it.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (!was_present || acked),
        was_present && !acked ==> !r,
))]
#[inline]
pub fn may_release(was_present: bool, acked: bool) -> bool {
    !was_present || acked
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const FLAG_PRESENT: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const FLAG_SHARED: u64 = 1 << 9;
/// Software bit of a non-present PROT_NONE leaf that still owns its frame
/// (`pt_core::FLAG_PROT_NONE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const FLAG_PROT_NONE: u64 = 1 << 10;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const LEAF_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// What may happen to the frame of a cleared leaf (`entry`) once its TLB
/// shootdown finished (`acked`): nothing is reclaimed unless every CPU
/// acknowledged, so a frame that another CPU may still reach is leaked, never
/// reissued. Shared by every unmap path and the Kani lifecycle proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) enum Reclaim {
    Leak,
    Owned(u64),
    Shared(u64),
}

/// Reclaim decision for a cleared leaf.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Reclaim::Leak => !acked || entry & (FLAG_PRESENT | FLAG_PROT_NONE) == 0,
            Reclaim::Owned(a) => acked && entry & (FLAG_PRESENT | FLAG_PROT_NONE) != 0
                && entry & FLAG_SHARED == 0 && a == entry & LEAF_ADDR_MASK,
            Reclaim::Shared(a) => acked && entry & (FLAG_PRESENT | FLAG_PROT_NONE) != 0
                && entry & FLAG_SHARED != 0 && a == entry & LEAF_ADDR_MASK,
        },
))]
#[inline]
pub(crate) fn reclaim_leaf(entry: u64, acked: bool) -> Reclaim {
    // A PROT_NONE leaf still owns its frame: treating it as dead leaked
    // the frame (and its tenant charge) on munmap of a PROT_NONE page.
    if !acked || entry & (FLAG_PRESENT | FLAG_PROT_NONE) == 0 {
        Reclaim::Leak
    } else if entry & FLAG_SHARED != 0 {
        Reclaim::Shared(entry & LEAF_ADDR_MASK)
    } else {
        Reclaim::Owned(entry & LEAF_ADDR_MASK)
    }
}

/// A stale leaf cleared at `leaf_seq` in `leaf_root` may be retired by the
/// flush `(ack_seq, ack_root, ok)` only if that flush was acknowledged,
/// covered the same root and began after the leaf was cleared.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (ok && leaf_root == ack_root && leaf_seq < ack_seq),
))]
#[inline]
pub(crate) fn may_retire(
    leaf_seq: u64,
    leaf_root: u64,
    ack_seq: u64,
    ack_root: u64,
    ok: bool,
) -> bool {
    ok && leaf_root == ack_root && leaf_seq < ack_seq
}

/// Keep the ticket check and the disposition of the original PTE together.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures ({
        let covered = ok && leaf_root == ack_root && leaf_seq < ack_seq
            && entry & (FLAG_PRESENT | FLAG_PROT_NONE) != 0;
        match r {
            Reclaim::Leak => !covered,
            Reclaim::Owned(a) => covered && entry & FLAG_SHARED == 0 && a == entry & LEAF_ADDR_MASK,
            Reclaim::Shared(a) => covered && entry & FLAG_SHARED != 0 && a == entry & LEAF_ADDR_MASK,
        }
    }),
))]
#[inline]
pub(crate) fn reclaim_stale(
    entry: u64,
    leaf_seq: u64,
    leaf_root: u64,
    ack_seq: u64,
    ack_root: u64,
    ok: bool,
) -> Reclaim {
    let covered = may_retire(leaf_seq, leaf_root, ack_seq, ack_root, ok);
    reclaim_leaf(entry, covered)
}

/// One single-leaf retirement in production order (`paging.rs`
/// `map_4k_borrowed`, `map_4k_shared`, `map_4k_shm`, `unmap_4k_entry`):
/// `clear` writes the page table (clear or replace the leaf), `shootdown`
/// is the `flush_tlb` of that leaf's address.
///
/// Ghost view: `published` is a logical flush epoch, not the raw GEN word
/// (a local-only flush needs no remote generation); `cleared_at` the generation current when the
/// leaf stopped being reachable through the page table; `acked_through` the
/// generation every target CPU acknowledged (`scan_acked`). Trusted: the
/// `paging.rs` adapter's `clear` is the walk write and its `shootdown` is
/// `tlb_ack::shootdown` (fresh generation for remote success, Verus
/// `tlb_ack`), checked syntactically by `scripts/verify-frame-release-sites.py`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait LeafRetire {
    #[cfg(verus_keep_ghost)]
    verus! {
    uninterp spec fn published(&self) -> nat;
    uninterp spec fn cleared_at(&self) -> Option<nat>;
    uninterp spec fn acked_through(&self) -> nat;
    }

    /// Clear or replace the leaf; the previous entry.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).published() >= old(self).published(),
            final(self).acked_through() == old(self).acked_through(),
            r is Ok ==> final(self).cleared_at() is Some
                && final(self).cleared_at()->Some_0 <= final(self).published(),
            r is Err ==> final(self).cleared_at() == old(self).cleared_at(),
    ))]
    fn clear(&mut self) -> Result<u64, &'static str>;

    /// A failed flush can leave the epoch unchanged (e.g. GEN exhausted).
    /// Success requires a fresh flush and acknowledgement by every target.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).published() >= old(self).published(),
            r ==> final(self).published() > old(self).published(),
            final(self).cleared_at() == old(self).cleared_at(),
            r ==> final(self).acked_through() >= final(self).published(),
    ))]
    fn shootdown(&mut self) -> bool;
}

#[cfg(verus_keep_ghost)]
verus! {
/// The FA-3 premise of the gates above, for one leaf: the gate saw an ack
/// of a generation published after the PTE was cleared.
pub(crate) open spec fn acked_after_clear<L: LeafRetire>(l: L) -> bool {
    &&& l.cleared_at() is Some
    &&& l.cleared_at()->Some_0 < l.published()
    &&& l.acked_through() >= l.published()
}
}

/// Replace path: clear the leaf, shoot it down only if it was present
/// (a non-present leaf is never cached, SDM 4.10.2.3), then decide with
/// [`may_release`]. `Ok((old, release))`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Ok((e, rel)) => final(l).cleared_at() is Some
                && (rel && e & FLAG_PRESENT != 0 ==> acked_after_clear(*final(l))),
            Err(_) => true,
        },
))]
pub(crate) fn retire_replaced<L: LeafRetire>(l: &mut L) -> Result<(u64, bool), &'static str> {
    let e = match l.clear() {
        Ok(e) => e,
        Err(x) => return Err(x),
    };
    let present = e & FLAG_PRESENT != 0;
    let acked = !present || l.shootdown();
    Ok((e, may_release(present, acked)))
}

/// Unmap path: clear the leaf, always shoot down (PROT_NONE leaves own
/// frames too), then decide with [`reclaim_leaf`]. A frame is handed back
/// only under [`acked_after_clear`].
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Ok((e, rc)) => final(l).cleared_at() is Some
                && (!(rc is Leak) ==> acked_after_clear(*final(l))
                    && e & (FLAG_PRESENT | FLAG_PROT_NONE) != 0),
            Err(_) => true,
        },
))]
pub(crate) fn retire_cleared<L: LeafRetire>(l: &mut L) -> Result<(u64, Reclaim), &'static str> {
    let e = match l.clear() {
        Ok(e) => e,
        Err(x) => return Err(x),
    };
    let acked = l.shootdown();
    Ok((e, reclaim_leaf(e, acked)))
}

/// Whole-tree path (`destroy_user_pml4`): establish that the root is
/// unloaded (`clear`: no CPU starts a new walk of it), always shoot down
/// every CPU (full flush, paging-structure caches included), then decide
/// with [`may_release`]. The tables and leaves of the tree are released
/// only under [`acked_after_clear`].
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Ok(rel) => final(l).cleared_at() is Some
                && (rel ==> acked_after_clear(*final(l))),
            Err(_) => true,
        },
))]
pub(crate) fn retire_tree<L: LeafRetire>(l: &mut L) -> Result<bool, &'static str> {
    match l.clear() {
        Ok(_) => {}
        Err(x) => return Err(x),
    }
    let acked = l.shootdown();
    Ok(may_release(true, acked))
}

/// Cross-CPU half of `destroy_user_pml4`'s `clear` ("no CPU starts a new walk
/// of the root"): `loaded[c]` is the root CPU `c` last recorded before its
/// CR3 write (`tlb::note_loaded`, under IF=0 together with the write). The
/// tree may be retired only if no CPU records `root`. A CPU that recorded
/// another root may still have `root` in CR3 until its write retires, but it
/// cannot acknowledge the following shootdown before that (IF=0), so
/// `retire_tree` still frees nothing a walker can reach.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (forall|c: int| 0 <= c < loaded@.len() ==> loaded@[c] != root),
))]
pub(crate) fn root_unloaded(root: u64, loaded: &[u64]) -> bool {
    let mut c = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            c <= loaded@.len(),
            forall|k: int| 0 <= k < c ==> loaded@[k] != root,
        decreases loaded@.len() - c,
    ))]
    while c < loaded.len() {
        if loaded[c] == root {
            return false;
        }
        c += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_unloaded_scans_every_cpu() {
        assert!(root_unloaded(0x5000, &[]));
        assert!(root_unloaded(0x5000, &[0x1000, 0, 0x2000]));
        assert!(!root_unloaded(0x5000, &[0x1000, 0, 0x5000]));
        assert!(!root_unloaded(0x5000, &[0x5000]));
    }

    /// Regression (domain-3 frame leak): munmap of a PROT_NONE leaf must
    /// release its frame after an acknowledged flush, never leak it.
    #[test]
    fn prot_none_leaf_is_reclaimed() {
        let e = 0x8000_0000_3492_6000 | FLAG_PROT_NONE | 0x4;
        assert_eq!(reclaim_leaf(e, true), Reclaim::Owned(0x3492_6000));
        assert_eq!(reclaim_leaf(e, false), Reclaim::Leak);
        assert_eq!(reclaim_leaf(0x3492_6004, true), Reclaim::Leak);
    }
}

/// A drain copies the live prefix and consumes its count under RETIRE.
/// Old array contents remain in the queue but are outside its live prefix.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const PENDING: usize = 16;
pub(crate) type Tables = [(u64, usize); PENDING];

#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures out == *old(queue), final(queue).1 == 0, final(queue).0 == old(queue).0,
))]
pub(crate) fn take_pending(queue: &mut (Tables, usize)) -> (Tables, usize) {
    let out = *queue;
    queue.1 = 0;
    out
}

/// Only a successful full shootdown releases the exact detached prefix.
/// A corrupt count must never expose stale entries or cause a bounds panic.
#[cfg_attr(verus_keep_ghost, verus_spec(out =>
    ensures
        out.is_some() == (acked && count <= PENDING),
        out.is_some() ==> out.unwrap()@ == tables@.take(count as int),
))]
pub(crate) fn release_batch(tables: &Tables, count: usize, acked: bool) -> Option<&[(u64, usize)]> {
    if count > PENDING || !may_release(true, acked) {
        return None;
    }
    Some(tables.split_at(count).0)
}

#[cfg_attr(verus_keep_ghost, verus_spec(ok =>
    ensures
        ok == (old(queue).1 < PENDING),
        !ok ==> *final(queue) == *old(queue),
        ok ==> final(queue).1 == old(queue).1 + 1,
        ok ==> final(queue).0@ == old(queue).0@.update(old(queue).1 as int, (table, level)),
))]
pub(crate) fn enqueue_table(queue: &mut (Tables, usize), table: u64, level: usize) -> bool {
    let n = queue.1;
    if n >= PENDING {
        return false;
    }
    queue.0[n] = (table, level);
    queue.1 = n + 1;
    true
}

#[cfg(test)]
#[test]
fn detached_tables_cannot_release_a_later_batch() {
    let mut q = ([(0, 0); PENDING], 0);
    for i in 0..PENDING {
        assert!(enqueue_table(&mut q, (i as u64 + 1) * 4096, 1 + i % 3));
    }
    let full = q;
    assert!(!enqueue_table(&mut q, 0, 0));
    assert_eq!(q, full);
    let (tables, n) = take_pending(&mut q);
    assert_eq!(n, PENDING);
    assert!(enqueue_table(&mut q, 0x20000, 2));
    assert_eq!(release_batch(&tables, n, false), None);
    assert_eq!(release_batch(&tables, n, true), Some(&full.0[..]));
    let (later, count) = take_pending(&mut q);
    assert_eq!(release_batch(&later, count, true), Some(&[(0x20000, 2)][..]));
    assert_eq!(release_batch(&later, usize::MAX, true), None);
    assert_eq!(take_pending(&mut q).1, 0);
}
