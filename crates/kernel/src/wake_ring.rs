//! The run queue's wake log (no lost wakeup, C11): every wake event gets a
//! sequence number, the last [`WAKE_RING`] keys are remembered, and a task
//! that is about to block asks [`WakeRing::woken_since`] whether any of its
//! keys was woken after the wake sequence it snapshot when its syscall
//! started (`runq::WAKE_SEQ`, read lock-free at syscall entry). If so it
//! re-checks instead of sleeping: the wake ran on another CPU after its
//! readiness check but before it was on the blocked list.
//!
//! Used in place by `runq::RunQueue` (under the scheduler lock).
//!
//! Verus (`crates/kernel/verus/wake_ring.rs`, this exact file):
//! * [`WakeRing::woken_since`] is sound for ANY history: with `log` the
//!   whole sequence of wake events so far (ghost), it returns true whenever
//!   some event after `since` was a wake-all or a wake of a key the caller
//!   waits on (ring overflow and [`WakeRing::reset`] answer true);
//!   [`WakeRing::new`] establishes the empty history and [`WakeRing::note`]
//!   appends one event, preserving the wake-all watermark for keyed wakes.
//! * protocol ([`wake_sm`], VerusSync, any number of CPUs, tasks and keys):
//!   syscall entry snapshots the wake sequence (possibly stale), the task
//!   checks readiness of its keys, any CPU mutates a pipe/eventfd/socket and
//!   queues its key on its own pending list (`pipe_wake::note`), any CPU
//!   drains one of its pending keys into a wake (`drain_pipe_wakes`) or
//!   wakes any key or all, and a task blocks only if `woken_since` is false.
//!   Invariant: every blocked task's keys are unchanged since its readiness
//!   check, or queued on some CPU's pending list, whose drain wakes it
//!   (`wake_sm::lemma_no_lost_wakeup`: once no key is pending, every blocked
//!   task's keys are exactly as it last checked them).
//!
//! Trusted: every pending list is eventually drained (syscall exit,
//! `switch_out`, `pick`), the readiness check reads under the object's lock,
//! the mutation queues its key before that lock is released (`PipeGuard`
//! drop), and the `runq::WAKE_SEQ` mirror never runs ahead of `seq` (Release
//! store under the scheduler lock, Acquire load at syscall entry; plain
//! MOVs on x86-TSO, which orders the load before the later check).

#[cfg(verus_keep_ghost)]
use verus_state_machines_macros::tokenized_state_machine;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Remembered wake keys.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WAKE_RING: usize = 64;

#[cfg(verus_keep_ghost)]
verus! {

/// Wake event `q` (1-based) of `log` is a wake-all or a wake of a key `hit`
/// accepts.
pub open spec fn hits_at<K>(log: Seq<Option<K>>, q: int, hit: spec_fn(K) -> bool) -> bool {
    match log[q - 1] {
        None => true,
        Some(k) => hit(k),
    }
}

pub type Hit<K> = spec_fn(K) -> bool;

/// Some wake event after `since` concerns `hit`.
pub open spec fn hits<K>(log: Seq<Option<K>>, since: int, hit: spec_fn(K) -> bool) -> bool {
    exists|q: int| since < q <= log.len() && #[trigger] hits_at(log, q, hit)
}

} // verus!

/// Wake events so far and the last [`WAKE_RING`] keys.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct WakeRing<K> {
    /// Wake events so far.
    seq: u64,
    /// `seq` at the last wake-all (or reset): events up to it are unknown.
    all: u64,
    recent: [Option<K>; WAKE_RING],
}

#[cfg(verus_keep_ghost)]
verus! {

impl<K> WakeRing<K> {
    /// `log` is the whole wake history this ring summarizes.
    pub closed spec fn inv(&self, log: Seq<Option<K>>) -> bool {
        &&& self.seq == log.len()
        &&& self.all <= self.seq
        &&& forall|q: int| 0 < q <= self.seq && #[trigger] log[q - 1] is None ==> q <= self.all
        &&& forall|q: int| self.all < q <= self.seq && self.seq - WAKE_RING < q
            ==> #[trigger] self.recent[q % (WAKE_RING as int)] == log[q - 1]
    }

    pub closed spec fn seq_spec(&self) -> u64 {
        self.seq
    }

    /// Wake events up to here are forgotten (wake-all or reset).
    pub closed spec fn all_spec(&self) -> u64 {
        self.all
    }
}

} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<K: Copy> WakeRing<K> {
    /// Empty (`inv(Seq::empty())`: all slots past `all == seq == 0` vacuous).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r.inv(Seq::empty()),
    ))]
    pub const fn new() -> Self {
        Self {
            seq: 0,
            all: 0,
            recent: [None; WAKE_RING],
        }
    }

    /// Wake events so far.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == self.seq_spec(),
    ))]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Forget the remembered keys: every task blocking with an older
    /// snapshot re-checks.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(
        with Ghost(log): Ghost<Seq<Option<K>>>
        requires old(self).inv(log),
        ensures
            final(self).inv(log),
            final(self).seq_spec() == old(self).seq_spec(),
            final(self).all_spec() == old(self).seq_spec(),
    ))]
    pub fn reset(&mut self) {
        // The slots need no clearing: events up to `all` are never read.
        let now = self.seq;
        self.all = now;
    }

    /// Record one wake event (`None`: wake-all).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(
        with Ghost(log): Ghost<Seq<Option<K>>>
        requires old(self).inv(log), old(self).seq_spec() < u64::MAX,
        ensures final(self).inv(log.push(key)), final(self).seq_spec() == old(self).seq_spec() + 1,
            final(self).all_spec() == if key is None { final(self).seq_spec() }
                else { old(self).all_spec() },
    ))]
    pub fn note(&mut self, key: Option<K>) {
        self.seq = self.seq + 1;
        self.recent[(self.seq % WAKE_RING as u64) as usize] = key;
        if key.is_none() {
            self.all = self.seq;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let nl = log.push(key);
            let n = WAKE_RING as int;
            assert forall|q: int| self.all < q <= self.seq && self.seq - n < q
                implies #[trigger] self.recent[q % n] == nl[q - 1] by {
                if q < self.seq {
                    assert(q % n != (self.seq as int) % n) by (nonlinear_arith)
                        requires self.seq - n < q < self.seq, n == 64, 0 <= q;
                }
            }
            assert forall|q: int| 0 < q <= self.seq && #[trigger] nl[q - 1] is None
                implies q <= self.all by {
                if q < self.seq {
                    assert(nl[q - 1] == log[q - 1]);
                }
            }
        }
    }

    /// Whether a wake event after `since` was a wake-all or woke a key `hit`
    /// accepts (or the ring no longer reaches back that far).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        with Ghost(log): Ghost<Seq<Option<K>>>, Ghost(hs): Ghost<Hit<K>>
        requires
            self.inv(log),
            forall|k: K| hit.requires((k,)),
            forall|k: K, b: bool| hit.ensures((k,), b) ==> b == hs(k),
        ensures
            hits(log, since as int, hs) ==> r,
            since < self.all_spec() ==> r,
            // Exact otherwise: a true answer for a snapshot at or after the
            // last reset/wake-all, within the ring, comes only from an event
            // after `since`; slots written before a reset are never read.
            r ==> since < self.all_spec() || self.seq_spec() - since >= WAKE_RING
                || hits(log, since as int, hs),
    ))]
    pub fn woken_since<F: Fn(K) -> bool>(&self, hit: F, since: u64) -> bool {
        if self.seq <= since {
            return false;
        }
        if self.all > since || self.seq - since >= WAKE_RING as u64 {
            return true;
        }
        let n = self.seq - since;
        let mut d: u64 = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.inv(log),
                d <= n, n == self.seq - since, n < WAKE_RING,
                self.all <= since,
                self.seq - since < WAKE_RING,
                forall|k: K| hit.requires((k,)),
                forall|k: K, b: bool| hit.ensures((k,), b) ==> b == hs(k),
                forall|p: int| since < p <= since + d ==> !#[trigger] hits_at(log, p, hs),
            decreases n - d,
        ))]
        while d < n {
            let q = since + d + 1;
            #[cfg(verus_keep_ghost)]
            proof! {
                let qi = q as int;
                assert(log[qi - 1] is Some);
                assert(self.recent[qi % (WAKE_RING as int)] == log[qi - 1]);
            }
            if let Some(k) = self.recent[(q % WAKE_RING as u64) as usize] {
                if hit(k) {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(hits_at(log, q as int, hs)); }
                    return true;
                }
            }
            d += 1;
        }
        false
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// A task's place in the block protocol (keys are wait keys, as ints).
pub enum Task {
    /// Not in a blocking syscall.
    Running,
    /// Syscall entered with wake-sequence snapshot `since`.
    Entered { since: nat },
    /// Readiness of `keys` checked (versions `seen`), not yet blocked.
    Checked { since: nat, keys: Set<int>, seen: Map<int, nat> },
    /// On the blocked list.
    Blocked { keys: Set<int>, seen: Map<int, nat> },
}

pub open spec fn ver_of(ver: Map<int, nat>, k: int) -> nat {
    if ver.dom().contains(k) { ver[k] } else { 0 }
}

pub open spec fn pend_of(pending: Map<int, Set<int>>, c: int) -> Set<int> {
    if pending.dom().contains(c) { pending[c] } else { Set::empty() }
}

/// Key `k` is queued on some CPU's pending list.
pub open spec fn queued(pending: Map<int, Set<int>>, k: int) -> bool {
    exists|c: int| #[trigger] pend_of(pending, c).contains(k)
}

pub open spec fn key_or_all(k: int) -> spec_fn(int) -> bool {
    |x: int| x == k
}

pub open spec fn task_of(task: Map<int, Task>, t: int) -> Task {
    if task.dom().contains(t) { task[t] } else { Task::Running }
}


pub open spec fn blocked_ok(task: Map<int, Task>, ver: Map<int, nat>, pending: Map<int, Set<int>>, t: int, k: int) -> bool {
    match task_of(task, t) {
        Task::Blocked { keys, seen } => keys.contains(k) ==> (ver_of(ver, k) == seen[k] || queued(pending, k)),
        _ => true,
    }
}

pub open spec fn checked_ok(
    task: Map<int, Task>, ver: Map<int, nat>, pending: Map<int, Set<int>>, log: Seq<Option<int>>, t: int, k: int,
) -> bool {
    match task_of(task, t) {
        Task::Checked { since, keys, seen } => since <= log.len() && (keys.contains(k) ==>
            (ver_of(ver, k) == seen[k] || queued(pending, k) || hits(log, since as int, key_or_all(k)))),
        Task::Entered { since } => since <= log.len(),
        _ => true,
    }
}

/// The waiters a wake of `k` (`None`: all) moves off the blocked list.
pub open spec fn after_wake(task: Map<int, Task>, k: Option<int>) -> Map<int, Task> {
    Map::new(task.dom(), |t: int| match task[t] {
        Task::Blocked { keys, seen } => match k {
            None => Task::Running,
            Some(k) => if keys.contains(k) { Task::Running } else { task[t] },
        },
        _ => task[t],
    })
}

} // verus!

#[cfg(verus_keep_ghost)]
tokenized_state_machine! { wake_sm {
    fields {
        /// Every wake event so far (the ring summarizes it).
        #[sharding(variable)]
        pub log: Seq<Option<int>>,
        /// Per key: readiness-state version (bumped by every mutation).
        #[sharding(variable)]
        pub ver: Map<int, nat>,
        /// Per CPU: keys queued by `pipe_wake::note`, not yet drained.
        #[sharding(variable)]
        pub pending: Map<int, Set<int>>,
        #[sharding(variable)]
        pub task: Map<int, Task>,
    }

    /// Per blocked task: each key unchanged since the check, or queued.
    #[invariant]
    pub fn blocked_covered(&self) -> bool {
        forall|t: int, k: int| #[trigger] blocked_ok(self.task, self.ver, self.pending, t, k)
    }

    /// Per checked task: each key unchanged, queued, or woken since its
    /// snapshot (so `woken_since` answers true).
    #[invariant]
    pub fn checked_covered(&self) -> bool {
        forall|t: int, k: int| #[trigger] checked_ok(self.task, self.ver, self.pending, self.log, t, k)
    }

    init! {
        initialize() {
            init log = Seq::empty();
            init ver = Map::empty();
            init pending = Map::empty();
            init task = Map::empty();
        }
    }

    /// Syscall entry: `since` is the (possibly stale) `WAKE_SEQ` load.
    transition! {
        enter(t: int, since: nat) {
            require task_of(pre.task, t) is Running;
            require since <= pre.log.len();
            update task = pre.task.insert(t, Task::Entered { since });
        }
    }

    /// Readiness check of `keys` (under each object's lock).
    transition! {
        check(t: int, keys: Set<int>) {
            require task_of(pre.task, t) is Entered;
            let since = task_of(pre.task, t)->Entered_since;
            let seen = Map::new(keys, |k: int| ver_of(pre.ver, k));
            update task = pre.task.insert(t, Task::Checked { since, keys, seen });
        }
    }

    /// CPU `c` mutates object `k` and queues its key (`PipeGuard` drop).
    transition! {
        mutate(c: int, k: int) {
            update ver = pre.ver.insert(k, ver_of(pre.ver, k) + 1);
            update pending = pre.pending.insert(c, pend_of(pre.pending, c).insert(k));
        }
    }

    /// CPU `c` drains queued key `k` into a wake (`drain_pipe_wakes`).
    transition! {
        drain(c: int, k: int) {
            require pend_of(pre.pending, c).contains(k);
            update pending = pre.pending.insert(c, pend_of(pre.pending, c).remove(k));
            update log = pre.log.push(Some(k));
            update task = after_wake(pre.task, Some(k));
        }
    }

    /// Any other wake (`RunQueue::wake(k)` or `wake_all`).
    transition! {
        wake(k: Option<int>) {
            update log = pre.log.push(k);
            update task = after_wake(pre.task, k);
        }
    }

    /// `switch_out`: block only if `woken_since` is false.
    transition! {
        block(t: int) {
            require task_of(pre.task, t) is Checked;
            let since = task_of(pre.task, t)->Checked_since;
            let keys = task_of(pre.task, t)->Checked_keys;
            let seen = task_of(pre.task, t)->Checked_seen;
            require !hits(pre.log, since as int, |x: int| keys.contains(x));
            update task = pre.task.insert(t, Task::Blocked { keys, seen });
        }
    }

    /// `woken_since` true (or ready): re-issue the call.
    transition! {
        retry(t: int) {
            require task_of(pre.task, t) is Checked;
            update task = pre.task.insert(t, Task::Running);
        }
    }

    #[inductive(initialize)]
    fn initialize_inductive(post: Self) {}

    #[inductive(enter)]
    fn enter_inductive(pre: Self, post: Self, t: int, since: nat) {
        assert forall|u: int, k: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, k) by {
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
                assert(blocked_ok(pre.task, pre.ver, pre.pending, u, k) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, k));
            }
        }
        assert forall|u: int, k: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, k) by {
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
                assert(blocked_ok(pre.task, pre.ver, pre.pending, u, k) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, k));
            }
        }
    }

    #[inductive(check)]
    fn check_inductive(pre: Self, post: Self, t: int, keys: Set<int>) {
        assert forall|u: int, k: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, k) by {
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
                assert(blocked_ok(pre.task, pre.ver, pre.pending, u, k) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, k));
            } else {
                assert(blocked_ok(pre.task, pre.ver, pre.pending, u, k) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, k));
                assert(task_of(pre.task, t) is Entered);
            }
        }
        assert forall|u: int, k: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, k) by {
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
                assert(blocked_ok(pre.task, pre.ver, pre.pending, u, k) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, k));
            }
        }
    }

    #[inductive(mutate)]
    fn mutate_inductive(pre: Self, post: Self, c: int, k: int) {
        assert(pend_of(post.pending, c).contains(k));
        assert forall|j: int| queued(pre.pending, j) implies queued(post.pending, j) by {
            let d = choose|d: int| #[trigger] pend_of(pre.pending, d).contains(j);
            assert(pend_of(post.pending, d).contains(j));
        }
        assert forall|u: int, j: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if j == k {
                assert(queued(post.pending, k));
            }
        }
        assert forall|u: int, j: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if j == k {
                assert(queued(post.pending, k));
            }
        }
    }

    #[inductive(drain)]
    fn drain_inductive(pre: Self, post: Self, c: int, k: int) {
        let n = post.log.len() as int;
        assert(post.log[n - 1] == Some(k));
        assert forall|j: int| j != k && queued(pre.pending, j) implies queued(post.pending, j) by {
            let d = choose|d: int| #[trigger] pend_of(pre.pending, d).contains(j);
            assert(pend_of(post.pending, d).contains(j));
        }
        assert forall|u: int, j: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            assert(task_of(post.task, u) == task_of(pre.task, u) || task_of(post.task, u) is Running);
            if let Task::Checked { since, keys, seen } = task_of(post.task, u) {
                if keys.contains(j) {
                    if hits(pre.log, since as int, key_or_all(j)) {
                        let q = choose|q: int| since < q <= pre.log.len()
                            && #[trigger] hits_at(pre.log, q, key_or_all(j));
                        assert(post.log[q - 1] == pre.log[q - 1]);
                        assert(hits_at(post.log, q, key_or_all(j)));
                    }
                    if j == k {
                        assert(hits_at(post.log, n, key_or_all(j)));
                    }
                }
            }
        }
        assert forall|u: int, j: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if let Task::Blocked { keys, seen } = task_of(post.task, u) {
                assert(task_of(pre.task, u) == task_of(post.task, u));
                assert(!keys.contains(k));
            }
        }
    }

    #[inductive(wake)]
    fn wake_inductive(pre: Self, post: Self, k: Option<int>) {
        assert forall|u: int, j: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            assert(task_of(post.task, u) == task_of(pre.task, u) || task_of(post.task, u) is Running);
            if let Task::Checked { since, keys, seen } = task_of(post.task, u) {
                if keys.contains(j) && hits(pre.log, since as int, key_or_all(j)) {
                    let q = choose|q: int| since < q <= pre.log.len()
                        && #[trigger] hits_at(pre.log, q, key_or_all(j));
                    assert(post.log[q - 1] == pre.log[q - 1]);
                    assert(hits_at(post.log, q, key_or_all(j)));
                }
            }
        }
        assert forall|u: int, j: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if let Task::Blocked { keys, seen } = task_of(post.task, u) {
                assert(task_of(pre.task, u) == task_of(post.task, u));
            }
        }
    }

    #[inductive(block)]
    fn block_inductive(pre: Self, post: Self, t: int) {
        assert forall|u: int, j: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if u == t {
                let since = task_of(pre.task, t)->Checked_since;
                let keys = task_of(pre.task, t)->Checked_keys;
                if keys.contains(j) && hits(pre.log, since as int, key_or_all(j)) {
                    let q = choose|q: int| since < q <= pre.log.len()
                        && #[trigger] hits_at(pre.log, q, key_or_all(j));
                    assert(hits_at(pre.log, q, |x: int| keys.contains(x)));
                }
            } else {
                assert(task_of(post.task, u) == task_of(pre.task, u));
            }
        }
        assert forall|u: int, j: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
            }
        }
    }

    #[inductive(retry)]
    fn retry_inductive(pre: Self, post: Self, t: int) {
        assert forall|u: int, j: int| #[trigger] blocked_ok(post.task, post.ver, post.pending, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
            }
        }
        assert forall|u: int, j: int| #[trigger] checked_ok(post.task, post.ver, post.pending, post.log, u, j) by {
            assert(blocked_ok(pre.task, pre.ver, pre.pending, u, j) && checked_ok(pre.task, pre.ver, pre.pending, pre.log, u, j));
            if u != t {
                assert(task_of(post.task, u) == task_of(pre.task, u));
            }
        }
    }
}}

#[cfg(verus_keep_ghost)]
verus! {

/// No lost wakeup: with every CPU's pending list drained, each blocked
/// task's keys are exactly as its readiness check saw them (it found them
/// not ready, so it is correctly asleep).
pub proof fn lemma_no_lost_wakeup(s: wake_sm::State, t: int, k: int)
    requires
        s.invariant(),
        forall|c: int| #[trigger] pend_of(s.pending, c) == Set::<int>::empty(),
        task_of(s.task, t) is Blocked,
        task_of(s.task, t)->Blocked_keys.contains(k),
    ensures ver_of(s.ver, k) == task_of(s.task, t)->Blocked_seen[k],
{
    assert(blocked_ok(s.task, s.ver, s.pending, t, k));
    if queued(s.pending, k) {
        let c = choose|c: int| #[trigger] pend_of(s.pending, c).contains(k);
        assert(pend_of(s.pending, c) == Set::<int>::empty());
    }
}

} // verus!
