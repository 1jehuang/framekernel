//! The decisions behind O(dirty) `MAP_SHARED` file writeback, used in place
//! by production code (`shm_anon::ShmObject::fault`,
//! `shm_file::writeback_dirty`):
//! - [`fault_plan`]: how a fault maps a page and whether it records it dirty;
//! - [`keep_dirty`]: whether taken pages go back into the dirty set after
//!   the unmap pass (failed zap or unacknowledged shootdown).
//!
//! Verus (`crates/kernel/verus/shm_wb_plan.rs`) proves no lost write over
//! a per-page model of every step and race, for histories of any length
//! (invariant preserved by every step): a page whose memory differs from
//! the file, or that some PTE/TLB entry may still let a store reach, is
//! always in the dirty set or taken by an in-flight writeback, and a
//! writeback that copies it either unmapped it everywhere (acked) first or
//! put it back in the dirty set. Modeled steps, each atomic as in the code
//! (fault and take both run under the object's page lock):
//! - `fault(write, vma_writable)`: maps per `fault_plan`, marks per it;
//! - `store`: any store through a writable translation (PTE or a stale TLB
//!   entry, also between take and unmap), makes memory differ from the file;
//! - `take`: the dirty set moves to the writeback;
//! - `zap(ok, acked)`: unmap pass; the translation is gone only if both;
//!   re-mark per `keep_dirty`;
//! - `copy`: only after `zap` (the `WpAcked`/`Protected` order, Kani model
//!   in `shm_dirty`): the file equals memory.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn fault_plan_spec(file: bool, write: bool, writable: bool) -> (bool, bool) {
    if file { (write && writable, write && writable) } else { (writable, false) }
}

pub open spec fn keep_dirty_spec(zapped: bool, acked: bool) -> bool {
    !zapped || !acked
}

/// One page of a file object.
pub struct Pg {
    /// Some PTE or TLB entry may let a store reach the frame.
    pub w: bool,
    pub dirty: bool,
    /// Taken by an in-flight writeback (0 = no, 1 = taken, 2 = unmap pass done).
    pub wb: u8,
    /// Memory equals the file.
    pub clean: bool,
}

pub open spec fn inv(p: Pg) -> bool {
    p.wb <= 2
        && (p.w ==> p.dirty || p.wb == 1)
        && (!p.clean ==> p.dirty || p.wb != 0)
}

pub open spec fn fault(p: Pg, write: bool, writable: bool) -> Pg {
    let (mw, mark) = fault_plan_spec(true, write, writable);
    Pg { w: p.w || mw, dirty: p.dirty || mark, ..p }
}

pub open spec fn store(p: Pg) -> Pg {
    Pg { clean: false, ..p }
}

pub open spec fn take(p: Pg) -> Pg {
    if p.wb == 0 && p.dirty { Pg { wb: 1, dirty: false, ..p } } else { p }
}

pub open spec fn zap(p: Pg, ok: bool, acked: bool) -> Pg {
    if p.wb == 1 {
        Pg {
            w: p.w && !(ok && acked),
            dirty: p.dirty || keep_dirty_spec(ok, acked),
            wb: 2,
            ..p
        }
    } else {
        p
    }
}

pub open spec fn copy(p: Pg) -> Pg {
    if p.wb == 2 { Pg { clean: true, wb: 0, ..p } } else { p }
}

pub proof fn no_lost_write_fault(p: Pg, write: bool, writable: bool)
    requires inv(p),
    ensures inv(fault(p, write, writable)),
{}

pub proof fn no_lost_write_store(p: Pg)
    requires inv(p), p.w,
    ensures inv(store(p)),
{}

pub proof fn no_lost_write_take(p: Pg)
    requires inv(p),
    ensures inv(take(p)),
{}

pub proof fn no_lost_write_zap(p: Pg, ok: bool, acked: bool)
    requires inv(p),
    ensures inv(zap(p, ok, acked)),
{}

pub proof fn no_lost_write_copy(p: Pg)
    requires inv(p),
    ensures inv(copy(p)),
{}

/// The initial state (freshly filled from the file, read-mapped or not)
/// satisfies the invariant; with the step lemmas, so does every reachable
/// state: a non-clean page is always going to be copied.
pub proof fn no_lost_write_init()
    ensures inv(Pg { w: false, dirty: false, wb: 0, clean: true }),
{}

pub open spec fn peek_full_spec(inflight: bool) -> bool {
    inflight == true
}

/// Snapshot copy (`shm_file::writeback_snapshot`, the set is left as is):
/// the recorded pages, or every page while a writeback is in flight.
pub open spec fn peek(p: Pg, inflight: bool) -> Pg {
    if p.dirty || peek_full_spec(inflight) { Pg { clean: true, ..p } } else { p }
}

/// A snapshot copy leaves the file equal to memory for every page: the
/// pages it skips are clean (no write since the last copy is lost to the
/// snapshot), and the invariant holds after it.
pub proof fn snapshot_misses_no_write(p: Pg, inflight: bool)
    requires inv(p), p.wb != 0 ==> inflight,
    ensures peek(p, inflight).clean, inv(peek(p, inflight)),
{}

/// A completed writeback with nothing re-recorded leaves memory equal to
/// the file and no writable translation: nothing is pending, nothing lost.
pub proof fn writeback_done_is_clean(p: Pg)
    requires inv(p), p.wb == 0, !p.dirty,
    ensures p.clean, !p.w,
{}

} // verus!

/// How a fault on page of a shared object maps it: `(map writable, record
/// dirty)`. A file page is writable only for a write fault on a writable
/// mapping, and exactly then recorded; an anonymous object keeps no set.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == fault_plan_spec(file, write, writable),
))]
#[inline]
pub const fn fault_plan(file: bool, write: bool, writable: bool) -> (bool, bool) {
    if file {
        (write && writable, write && writable)
    } else {
        (writable, false)
    }
}

/// Do the taken pages go back into the dirty set after the unmap pass?
/// Yes unless every mapper unmapped them and every CPU acked the flush.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == keep_dirty_spec(zapped, acked),
))]
#[inline]
pub const fn keep_dirty(zapped: bool, acked: bool) -> bool {
    !(zapped && acked)
}

/// Must a snapshot copy every page (a writeback has taken pages it has not
/// copied yet), rather than only the recorded ones?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == peek_full_spec(inflight),
))]
#[inline]
pub const fn peek_full(inflight: bool) -> bool {
    inflight
}

/// Exactly the taken indices to re-record after a protected copy, without
/// allocating another vector. An unsuccessful batch may have failed late.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    committed ==> r@.len() == 0,
    !committed ==> r@ == pages@,
))]
#[inline]
pub fn retry_pages(pages: &[u64], committed: bool) -> &[u64] {
    if committed { &[] } else { pages }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn finish_batch(p: Pg, index: u64, retry: Seq<u64>, committed: bool) -> Pg {
        Pg { wb: 0, dirty: p.dirty || retry.contains(index), clean: p.clean || committed, ..p }
    }

    /// Lift the batch result to an arbitrary resident page: if this copy took
    /// it, failed publication cannot retire its outstanding obligation.
    pub proof fn no_lost_write_copy_outcome(p: Pg, index: u64, taken: Seq<u64>,
        retry: Seq<u64>, committed: bool)
        requires inv(p), p.wb == 2, taken.contains(index),
            !committed ==> retry == taken, committed ==> retry.len() == 0,
        ensures inv(finish_batch(p, index, retry, committed)),
    {}

    /// A new dirty mark belongs to the next batch even if the old batch
    /// revokes its translation and publishes successfully. Model one fault
    /// on either side of the unmap pass (a read represents no new mark).
    /// On failed protection zap already models re-recording the whole batch,
    /// so no additional retry slice is needed on that path.
    pub proof fn batch_retirement_exact(
        p: Pg, index: u64, taken: Seq<u64>, retry: Seq<u64>,
        before_write: bool, before_writable: bool, ok: bool, acked: bool,
        after_write: bool, after_writable: bool, committed: bool,
    )
        requires
            inv(p), p.wb == 0, p.dirty, taken.contains(index),
            if ok && acked && !committed { retry == taken } else { retry.len() == 0 },
        ensures ({
            let before = fault(take(p), before_write, before_writable);
            let after = fault(zap(before, ok, acked), after_write, after_writable);
            let done = finish_batch(after, index, retry, committed);
            &&& inv(done)
            &&& done.wb == 0
            &&& (!done.dirty <==> ok && acked && committed
                && !(before_write && before_writable) && !(after_write && after_writable))
            &&& (!done.dirty ==> done.clean && !done.w)
        }),
    {}

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shm_dirty::{DirtySet, WpAcked};

    #[test]
    fn failed_protected_batch_retries_every_index_without_losing_new_faults() {
        let mut dirty = DirtySet::new();
        dirty.mark(2);
        dirty.mark(17);
        let batch = dirty.take().protected(WpAcked::after_acked_flush());
        dirty.mark(3); // another write fault after take
        for &i in retry_pages(batch.pages(), false) {
            dirty.mark(i);
        }
        assert_eq!(dirty.indices(), [2, 3, 17]);
        let retry = dirty.take().protected(WpAcked::after_acked_flush());
        assert!(retry_pages(retry.pages(), true).is_empty());
    }
}
