//! Session scoping of live snapshots (`tasks::live_snapshot`).
//!
//! Snapshot owners are session pids and pids restart every session
//! (`pid_space`), so a snapshot that outlived its session could be resolved
//! by whichever next-tenant task drew the same pid. Every snapshot is tagged
//! with the session epoch it was taken in; `end_session` advances the epoch
//! and restarts the id counter, and every lookup (`thaw`, `rollback_files`,
//! `drop_snapshot`) goes through [`may_resolve`].
//!
//! Verus (`crates/kernel/verus/snap_scope.rs`) proves, for any history:
//! a snapshot resolves only for its owner within the session that took it,
//! never after that session ended (the epoch strictly increases), and the
//! k-th snapshot id of a session is `k` whatever earlier tenants did
//! (no freeze-count channel).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

pub closed spec fn fresh(scope: SnapScope) -> bool {
    scope.epoch == 0 && scope.next_id == 1
}

/// The resolution rule (`may_resolve`'s exact spec).
pub open spec fn resolves(owner: i64, epoch: u64, caller: i64, cur: u64) -> bool {
    owner == caller && epoch == cur
}

/// Counter after `k` successful allocations from `start`.
pub open spec fn after(start: int, k: nat) -> int
    decreases k,
{
    if k == 0 { start } else { after(start, (k - 1) as nat) + 1 }
}

/// The k-th id of a session is `1 + k`, whatever counter state earlier
/// tenants left (`prev_a`, `prev_b` arbitrary).
pub proof fn lemma_ids_independent_of_history(prev_a: u64, prev_b: u64, k: nat)
    ensures
        after(1, k) == 1 + k,
    decreases k,
{
    if k > 0 {
        lemma_ids_independent_of_history(prev_a, prev_b, (k - 1) as nat);
    }
}

} // verus!

/// Id counter and epoch of the current session.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct SnapScope {
    pub(crate) epoch: u64,
    pub(crate) next_id: u64,
}

/// May `caller` in session `cur_epoch` resolve a snapshot taken by `owner`
/// in session `epoch`? Only its owner, only in the same session.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == resolves(owner, epoch, caller, cur_epoch),
))]
pub fn may_resolve(owner: i64, epoch: u64, caller: i64, cur_epoch: u64) -> bool {
    owner == caller && epoch == cur_epoch
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SnapScope {
    /// Fresh tables start at the first usable handle in epoch zero.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures fresh(r),
    ))]
    pub const fn new() -> Self {
        SnapScope {
            epoch: 0,
            next_id: 1,
        }
    }

    /// End the session: later lookups never resolve its snapshots and the
    /// next session's ids restart at 1. `false` once epochs are exhausted
    /// (2^64 sessions; the caller then refuses further snapshots).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).next_id == 1,
            r == (old(self).epoch < u64::MAX),
            r ==> final(self).epoch == old(self).epoch + 1,
            !r ==> final(self).epoch == old(self).epoch,
    ))]
    pub(crate) fn end_session(&mut self) -> bool {
        self.next_id = 1;
        if self.epoch == u64::MAX {
            return false;
        }
        self.epoch = self.epoch + 1;
        true
    }

    /// Reserve a handle only for an active table with room. A stale importer
    /// can retain the table past teardown, even when the table is empty.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(self).epoch == old(self).epoch,
            r.is_some() <==> (!retired && count < limit && old(self).epoch < u64::MAX
                && old(self).next_id < u64::MAX),
            match r {
                Some((id, e)) => id == old(self).next_id && e == old(self).epoch
                    && final(self).next_id == id + 1,
                None => final(self).next_id == old(self).next_id,
            },
    ))]
    pub(crate) fn alloc(
        &mut self,
        retired: bool,
        count: usize,
        limit: usize,
    ) -> Option<(u64, u64)> {
        if retired || count >= limit {
            return None;
        }
        if self.next_id == u64::MAX || self.epoch == u64::MAX {
            return None;
        }
        let id = self.next_id;
        self.next_id = id + 1;
        Some((id, self.epoch))
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// A snapshot tagged in an ended session never resolves afterwards, for
/// any owner/caller pid (in particular a reused pid of the next tenant).
pub proof fn lemma_ended_session_never_resolves(
    owner: i64, tag: u64, caller: i64, cur: u64,
)
    requires tag < cur,
    ensures !resolves(owner, tag, caller, cur),
{
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_allocations_do_not_consume_the_last_id() {
        let mut s = SnapScope {
            epoch: 7,
            next_id: u64::MAX - 1,
        };
        assert_eq!(s.alloc(true, 0, 64), None);
        assert_eq!(s.alloc(false, 64, 64), None);
        assert_eq!(s.alloc(false, 63, 64), Some((u64::MAX - 1, 7)));
        assert_eq!(s.alloc(false, 0, 64), None);
    }

    #[test]
    fn ids_restart_and_old_snapshots_never_resolve() {
        let mut s = SnapScope::new();
        let (a, ea) = s.alloc(false, 0, 64).unwrap();
        let (b, _) = s.alloc(false, 1, 64).unwrap();
        assert_eq!((a, b), (1, 2));
        assert!(may_resolve(3000, ea, 3000, s.epoch));
        assert!(!may_resolve(3000, ea, 3001, s.epoch));
        assert!(s.end_session());
        assert!(!may_resolve(3000, ea, 3000, s.epoch));
        assert_eq!(s.alloc(false, 0, 64).unwrap().0, 1);
    }
}
