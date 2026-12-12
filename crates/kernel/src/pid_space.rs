//! Session-local process/thread id allocation (closes the NEXT_PID
//! cross-tenant covert channel).
//!
//! Tenants run as sequential host sessions under the one scheduler (one root
//! per session). A single global pid counter carried the previous tenants'
//! fork count into every pid the next tenant sees (`getpid`, `gettid`, fork
//! and clone results, `wait` status, `/proc/<pid>`, `cgroup.procs`), a
//! cross-tenant fork-rate channel. Instead every id handed out in a session
//! comes from [`PidSpace`], which is reset at session teardown (root exit,
//! after every task and zombie is gone, so no live process id is ever
//! reused).
//!
//! Verus (`crates/kernel/verus/pid_space.rs`) proves, for every counter
//! state left by earlier tenants: after `reset`, the k-th allocation is
//! exactly `PID_BASE + k`, so every id a tenant observes is a function of
//! its own allocations only (noninterference), and ids within a session are
//! strictly increasing (no collision) until the space is exhausted, where
//! allocation fails (`EAGAIN`) instead of wrapping.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// First id of every session (root processes use fixed ids below it).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PID_BASE: i64 = 3000;
/// Last allocatable id (Linux `pid_max` limit 2^22).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PID_LAST: i64 = 4_194_304;

#[cfg(verus_keep_ghost)]
verus! {

pub closed spec fn fresh(ids: PidSpace) -> bool { ids.next == PID_BASE }

pub open spec fn reset_spec(_prev: i64) -> i64 { PID_BASE }

/// Counter after `k` successful allocations from `start` (`alloc`'s
/// ensures: each one returns `next` and advances it by one).
pub open spec fn after(start: int, k: nat) -> int
    decreases k,
{
    if k == 0 { start } else { after(start, (k - 1) as nat) + 1 }
}

/// The id of a session's k-th allocation is `PID_BASE + k` whatever counter
/// state any earlier tenant left (`prev_a`, `prev_b` arbitrary): a tenant's
/// observed ids depend only on its own allocation count.
pub proof fn lemma_view_independent_of_history(prev_a: i64, prev_b: i64, k: nat)
    ensures
        after(reset_spec(prev_a) as int, k) == PID_BASE + k,
        after(reset_spec(prev_a) as int, k) == after(reset_spec(prev_b) as int, k),
    decreases k,
{
    if k > 0 {
        lemma_view_independent_of_history(prev_a, prev_b, (k - 1) as nat);
    }
}

} // verus!

/// One session's id counter (`next` = next id to hand out).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct PidSpace {
    pub(crate) next: i64,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl PidSpace {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures fresh(r),))]
    pub const fn new() -> Self {
        PidSpace { next: PID_BASE }
    }

    /// Start a new session: forget every earlier tenant's allocations.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        ensures final(self).next == reset_spec(old(self).next),
    ))]
    pub(crate) fn reset(&mut self) {
        self.next = PID_BASE;
    }

    /// Next id, or `None` when the session's id space is exhausted.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            match r {
                Some(p) => p == old(self).next && final(self).next == p + 1 && p <= PID_LAST,
                None => old(self).next > PID_LAST && final(self).next == old(self).next,
            },
    ))]
    pub(crate) fn alloc(&mut self) -> Option<i64> {
        if self.next > PID_LAST {
            return None;
        }
        let p = self.next;
        self.next = p + 1;
        Some(p)
    }

    /// `n` consecutive ids `p..p + n` (all or nothing), for a thawed tree.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            match r {
                Some(p) => p == old(self).next && final(self).next == p + n
                    && n >= 1 && p + n - 1 <= PID_LAST,
                None => final(self).next == old(self).next && (n == 0 || n > PID_LAST
                    || old(self).next as int + n as int - 1 > PID_LAST),
            },
    ))]
    pub(crate) fn alloc_n(&mut self, n: u64) -> Option<i64> {
        if n == 0 || n > PID_LAST as u64 || self.next > PID_LAST - (n as i64) + 1 {
            return None;
        }
        let p = self.next;
        self.next = p + n as i64;
        Some(p)
    }
}

#[cfg(verus_keep_ghost)]
verus! {

// Inductive step for mixed fork/thaw histories. The occupied prefix counts
// ids, not calls. A rejected request leaves that entire prefix unchanged.
// `new` and `reset` establish the base case (used == 0).
fn verify_session_step(ids: &mut PidSpace, Ghost(used): Ghost<nat>, batch: Option<u64>)
    -> (r: Option<i64>)
    requires
        old(ids).next == PID_BASE + used,
        old(ids).next <= PID_LAST + 1,
    ensures
        ({
            let count = match batch { Some(n) => n as int, None => 1int };
            let first = PID_BASE + used;
            if count > 0 && first + count <= PID_LAST + 1 {
                r == Some(first as i64) && final(ids).next == first + count
            } else {
                r == None && final(ids).next == first
            }
        }),
        PID_BASE + used <= final(ids).next <= PID_LAST + 1,
{
    match batch {
        Some(n) => ids.alloc_n(n),
        None => ids.alloc(),
    }
}

} // verus!

/// Compare successive thaw reservations with a wider, nonwrapping cursor.
#[cfg(kani)]
#[kani::proof]
fn prove_restore_batch_pair_disjoint_and_exact() {
    let start: i64 = kani::any();
    kani::assume((PID_BASE..=PID_LAST + 1).contains(&start));
    let a: u64 = kani::any();
    let b: u64 = kani::any();
    let mut ids = PidSpace { next: start };
    let mut cursor = start as u128;
    for count in [a, b] {
        let end = cursor + u128::from(count);
        let expected = if count != 0 && end <= PID_LAST as u128 + 1 {
            let first = cursor;
            cursor = end;
            Some(first as i64)
        } else {
            None
        };
        assert_eq!(ids.alloc_n(count), expected);
        assert_eq!(ids.next as u128, cursor);
    }
}

/// Ghost-counted check of the noninterference claim on the production
/// type: whatever an earlier tenant allocated, the next tenant's ids after
/// `reset` are exactly `PID_BASE, PID_BASE + 1, ...`.
#[cfg(test)]
mod tests {
    use super::*;

    fn view(prior: usize, mine: usize) -> alloc::vec::Vec<i64> {
        let mut s = PidSpace::new();
        for _ in 0..prior {
            s.alloc();
        }
        s.reset();
        (0..mine).filter_map(|_| s.alloc()).collect()
    }

    #[test]
    fn tenant_view_independent_of_prior_forks() {
        for prior in [0, 1, 7, 4096, (PID_LAST - PID_BASE + 5) as usize] {
            let v = view(prior, 64);
            assert_eq!(v, view(0, 64), "prior={prior}");
            assert!(v.iter().enumerate().all(|(k, &p)| p == PID_BASE + k as i64));
        }
    }

    #[test]
    fn thaw_batch_failure_preserves_last_available_ids() {
        let mut s = PidSpace { next: PID_LAST - 1 };
        for n in [0, 3, u64::MAX] {
            assert_eq!(s.alloc_n(n), None);
        }
        assert_eq!(s.alloc_n(2), Some(PID_LAST - 1));
        assert_eq!(s.alloc_n(1), None);
        assert_eq!(s.alloc(), None);
    }

    #[test]
    fn exhaustion_fails_instead_of_wrapping() {
        let mut s = PidSpace::new();
        let n = (PID_LAST - PID_BASE + 1) as usize;
        let mut last = 0;
        for _ in 0..n {
            let p = s.alloc().unwrap();
            assert!(p > last);
            last = p;
        }
        assert_eq!(s.alloc(), None);
    }
}
