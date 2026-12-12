//! Decisions of the cross-process futex table (`futex_shared::Table`) and
//! a Verus inductive proof that no counted FUTEX_WAKE is lost (C6 / Wakeups).
//!
//! The three exec decisions are the ones `futex_shared::Table` makes:
//! * [`wake_eligible`]: `wake` picks an entry iff it waits on the key, is
//!   not already woken and is not in the waker's process.
//! * [`end_wait_woken`]: `end_wait` / `cancel_for_signal` report a wake iff
//!   the forgotten entry was already chosen by a remote wake (signal race:
//!   return 0, leave the signal pending).
//! * [`cancel_or_woken`]: the re-check after arming saw the word changed;
//!   woken unless the entry is there and unwoken (a missing entry was a
//!   parked waiter that `wake` already removed and unparked).
//!
//! Verus (`crates/kernel/verus/futex_decide.rs`, this exact file) models the
//! FIFO table as `Seq<Entry>` with steps arm / wake / end-wait / purge whose
//! choices are the specs of these functions, and proves the inductive
//! invariant `inv`: every wake FUTEX_WAKE counted is either still pending on
//! a queued entry, already reported to its waiter (wait returned 0 or the
//! parked thread was unparked), or dropped with an exiting process:
//! `counted == reported + dropped + nwoken(q)`, entries per thread unique.
//! `wake` is FIFO: it scans in queue order and stops only at `max`, so an
//! eligible waiter is never skipped while a later one is woken
//! (`lemma_wake_from`).
//!
//! Wiring: `futex_shared.rs` (uncommitted edits by another owner) still
//! inlines these three expressions; it should call them once free.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// `Table::wake` chooses an entry (`key` is `futex_shared::Key`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (w_key == key && !w_woken && w_pid != waker),
))]
pub fn wake_eligible(w_key: u128, w_woken: bool, w_pid: i64, key: u128, waker: i64) -> bool {
    w_key == key && !w_woken && w_pid != waker
}

/// `Table::end_wait` / `cancel_for_signal`: `entry` is the forgotten
/// entry's `woken` flag (`None`: not registered). True: return 0.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (entry == Some(true)),
))]
pub fn end_wait_woken(entry: Option<bool>) -> bool {
    matches!(entry, Some(true))
}

/// `Table::cancel_or_woken`: `entry` as in [`end_wait_woken`]. True:
/// return 0 (a missing entry was removed by `wake`, which unparked it).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (entry != Some(false)),
))]
pub fn cancel_or_woken(entry: Option<bool>) -> bool {
    !matches!(entry, Some(false))
}

#[cfg(verus_keep_ghost)]
verus! {

/// One table entry; `t` names the thread `(pid, tid)`.
pub struct Entry {
    pub t: int,
    pub pid: int,
    pub key: int,
    pub woken: bool,
    pub parked: bool,
}

pub struct State {
    pub q: Seq<Entry>,
    /// Wakes FUTEX_WAKE returned in its count.
    pub counted: nat,
    /// Counted wakes delivered: a wait returned 0, or a parked thread was
    /// unparked by the wake itself.
    pub reported: nat,
    /// Counted wakes of entries purged with their exiting process.
    pub dropped: nat,
}

pub open spec fn elig(e: Entry, key: int, waker: int) -> bool {
    e.key == key && !e.woken && e.pid != waker
}

pub open spec fn nwoken(q: Seq<Entry>) -> nat
    decreases q.len(),
{
    if q.len() == 0 {
        0
    } else {
        nwoken(q.drop_last()) + if q.last().woken { 1nat } else { 0nat }
    }
}

pub open spec fn unique(q: Seq<Entry>) -> bool {
    forall|i: int, j: int| 0 <= i < j < q.len() ==> q[i].t != q[j].t
}

pub open spec fn inv(s: State) -> bool {
    &&& s.counted == s.reported + s.dropped + nwoken(s.q)
    &&& unique(s.q)
}

pub proof fn lemma_nwoken_concat(a: Seq<Entry>, b: Seq<Entry>)
    ensures nwoken(a + b) == nwoken(a) + nwoken(b),
    decreases b.len(),
{
    if b.len() > 0 {
        lemma_nwoken_concat(a, b.drop_last());
        assert((a + b).drop_last() == a + b.drop_last());
    } else {
        assert(a + b == a);
    }
}

pub proof fn lemma_nwoken_one(e: Entry)
    ensures nwoken(seq![e]) == if e.woken { 1nat } else { 0nat },
{
    let s = seq![e];
    assert(s.drop_last() =~= Seq::<Entry>::empty());
    assert(nwoken(Seq::<Entry>::empty()) == 0);
    assert(s.last() == e);
    assert(nwoken(s) == nwoken(s.drop_last()) + if s.last().woken { 1nat } else { 0nat });
}

/// Removing entry `i` drops its woken count.
pub proof fn lemma_nwoken_remove(q: Seq<Entry>, i: int)
    requires 0 <= i < q.len(),
    ensures nwoken(q) == nwoken(q.remove(i)) + if q[i].woken { 1nat } else { 0nat },
{
    let a = q.subrange(0, i);
    let b = q.subrange(i + 1, q.len() as int);
    assert(q == a + seq![q[i]] + b);
    assert(q.remove(i) == a + b);
    lemma_nwoken_concat(a + seq![q[i]], b);
    lemma_nwoken_concat(a, seq![q[i]]);
    lemma_nwoken_concat(a, b);
    lemma_nwoken_one(q[i]);
}

/// Replacing entry `i` by `e`.
pub proof fn lemma_nwoken_update(q: Seq<Entry>, i: int, e: Entry)
    requires 0 <= i < q.len(),
    ensures
        nwoken(q.update(i, e)) + (if q[i].woken { 1nat } else { 0nat })
            == nwoken(q) + if e.woken { 1nat } else { 0nat },
{
    lemma_nwoken_remove(q, i);
    lemma_nwoken_remove(q.update(i, e), i);
    assert(q.update(i, e).remove(i) == q.remove(i));
}

/// `Table::wake`'s loop from index `i` with `n` already counted: returns
/// the new queue, entries marked woken, parked threads unparked (`up`: the
/// unpark callback's answer) and the index it stopped at.
pub open spec fn wake_from(
    q: Seq<Entry>, i: int, n: nat, key: int, max: nat, waker: int, up: spec_fn(Entry) -> bool,
) -> (Seq<Entry>, nat, nat, int)
    decreases q.len() - i,
{
    if i < 0 || i >= q.len() || n >= max {
        (q, 0, 0, i)
    } else if !elig(q[i], key, waker) {
        wake_from(q, i + 1, n, key, max, waker, up)
    } else if !q[i].parked {
        let r = wake_from(q.update(i, Entry { woken: true, ..q[i] }), i + 1, n + 1, key, max, waker, up);
        (r.0, r.1 + 1, r.2, r.3)
    } else {
        let d: nat = if up(q[i]) { 1 } else { 0 };
        let r = wake_from(q.remove(i), i, n + d, key, max, waker, up);
        (r.0, r.1, r.2 + d, r.3)
    }
}

/// Count deliverable wakes in the original suffix, independent of the
/// scan budget and queue edits. A stale parked waiter contributes nothing.
pub open spec fn deliverable(q: Seq<Entry>, key: int, waker: int, up: spec_fn(Entry) -> bool) -> nat
    decreases q.len(),
{
    if q.len() == 0 {
        0
    } else {
        let e = q[0];
        let hit = e.key == key && e.pid != waker && !e.woken && (!e.parked || up(e));
        deliverable(q.drop_first(), key, waker, up) + if hit { 1nat } else { 0nat }
    }
}

/// The wake count exhausts either the budget or all deliverable waiters.
/// Conservation alone would allow counting a failed unpark as delivered.
pub proof fn lemma_wake_count(
    q: Seq<Entry>, i: int, n: nat, key: int, max: nat, waker: int, up: spec_fn(Entry) -> bool,
)
    requires 0 <= i <= q.len(), n <= max,
    ensures ({
        let r = wake_from(q, i, n, key, max, waker, up);
        let total = n + deliverable(q.subrange(i, q.len() as int), key, waker, up);
        n + r.1 + r.2 == if total < max { total } else { max }
    }),
    decreases q.len() - i,
{
    let suffix = q.subrange(i, q.len() as int);
    if i == q.len() || n == max { return; }
    assert(suffix[0] == q[i]);
    if !elig(q[i], key, waker) {
        assert(suffix.drop_first() =~= q.subrange(i + 1, q.len() as int));
        lemma_wake_count(q, i + 1, n, key, max, waker, up);
    } else if !q[i].parked {
        let next = q.update(i, Entry { woken: true, ..q[i] });
        assert(suffix.drop_first() =~= next.subrange(i + 1, next.len() as int));
        lemma_wake_count(next, i + 1, n + 1, key, max, waker, up);
    } else {
        let next = q.remove(i);
        let credit: nat = if up(q[i]) { 1 } else { 0 };
        assert(suffix.drop_first() =~= next.subrange(i, next.len() as int));
        lemma_wake_count(next, i, n + credit, key, max, waker, up);
    }
}

/// Counting, uniqueness, and FIFO of [`wake_from`]: entries before the
/// stop index are not eligible, the rest of the queue is untouched, and it
/// stops early only at `max`.
pub proof fn lemma_wake_from(
    q: Seq<Entry>, i: int, n: nat, key: int, max: nat, waker: int, up: spec_fn(Entry) -> bool,
)
    requires
        0 <= i <= q.len(),
        n <= max,
        unique(q),
        forall|p: int| 0 <= p < i ==> !elig(#[trigger] q[p], key, waker),
    ensures ({
        let (q2, m, d, c) = wake_from(q, i, n, key, max, waker, up);
        &&& nwoken(q2) == nwoken(q) + m
        &&& n + m + d <= max
        &&& unique(q2)
        &&& i <= c <= q2.len()
        &&& forall|p: int| 0 <= p < c ==> !elig(#[trigger] q2[p], key, waker)
        &&& q2.len() <= q.len()
        &&& forall|p: int| c <= p < q2.len() ==> #[trigger] q2[p] == q[p + (q.len() - q2.len())]
        &&& (c < q2.len() ==> n + m + d == max)
    }),
    decreases q.len() - i,
{
    if i >= q.len() || n >= max {
        return;
    } else if !elig(q[i], key, waker) {
        lemma_wake_from(q, i + 1, n, key, max, waker, up);
    } else if !q[i].parked {
        let e = Entry { woken: true, ..q[i] };
        let q1 = q.update(i, e);
        lemma_nwoken_update(q, i, e);
        assert forall|a: int, b: int| 0 <= a < b < q1.len() implies q1[a].t != q1[b].t by {
            assert(q[a].t != q[b].t);
        }
        assert forall|p: int| 0 <= p < i + 1 implies !elig(#[trigger] q1[p], key, waker) by {
            if p < i { assert(q1[p] == q[p]); }
        }
        lemma_wake_from(q1, i + 1, n + 1, key, max, waker, up);
        let c = wake_from(q1, i + 1, n + 1, key, max, waker, up).3;
        let q2 = wake_from(q1, i + 1, n + 1, key, max, waker, up).0;
        assert forall|p: int| c <= p < q2.len() implies #[trigger] q2[p] == q[p + (q.len() - q2.len())] by {
            assert(q2[p] == q1[p + (q1.len() - q2.len())]);
        }
    } else {
        let d: nat = if up(q[i]) { 1 } else { 0 };
        let q1 = q.remove(i);
        lemma_nwoken_remove(q, i);
        assert forall|a: int, b: int| 0 <= a < b < q1.len() implies q1[a].t != q1[b].t by {
            if b < i { assert(q[a].t != q[b].t); }
            else if a < i { assert(q[a].t != q[b + 1].t); }
            else { assert(q[a + 1].t != q[b + 1].t); }
        }
        assert forall|p: int| 0 <= p < i implies !elig(#[trigger] q1[p], key, waker) by {
            assert(q1[p] == q[p]);
        }
        lemma_wake_from(q1, i, n + d, key, max, waker, up);
        let c = wake_from(q1, i, n + d, key, max, waker, up).3;
        let q2 = wake_from(q1, i, n + d, key, max, waker, up).0;
        assert forall|p: int| c <= p < q2.len() implies #[trigger] q2[p] == q[p + (q.len() - q2.len())] by {
            assert(q2[p] == q1[p + (q1.len() - q2.len())]);
            assert(q1[p + (q1.len() - q2.len())] == q[p + (q1.len() - q2.len()) + 1]);
        }
    }
}

/// FUTEX_WAKE(key, max) from process `waker`: returns the post state and
/// the count it reports (`n`).
pub open spec fn step_wake(s: State, key: int, max: nat, waker: int, up: spec_fn(Entry) -> bool) -> (State, nat) {
    let r = wake_from(s.q, 0, 0, key, max, waker, up);
    (State { q: r.0, counted: s.counted + r.1 + r.2, reported: s.reported + r.2, ..s }, r.1 + r.2)
}

/// Entry index of thread `t`, if registered.
pub open spec fn find(q: Seq<Entry>, t: int) -> Option<int> {
    if exists|i: int| 0 <= i < q.len() && q[i].t == t {
        Some(choose|i: int| 0 <= i < q.len() && q[i].t == t)
    } else {
        None
    }
}

/// The wait of `t` ends (signal, timeout, EAGAIN after re-check, or the
/// `arm` that consumes a pending wake): the entry is forgotten and the wait
/// returns 0 iff `ret0` (the decision's spec).
pub open spec fn step_end(s: State, t: int, recheck: bool) -> (State, bool) {
    match find(s.q, t) {
        None => (s, if recheck { None::<bool> != Some(false) } else { None::<bool> == Some(true) }),
        Some(i) => {
            let w = Some(s.q[i].woken);
            let ret0 = if recheck { w != Some(false) } else { w == Some(true) };
            (State {
                q: s.q.remove(i),
                reported: s.reported + if s.q[i].woken { 1nat } else { 0nat },
                ..s
            }, ret0)
        }
    }
}

/// `arm` / `arm_parked` of a thread with no pending wake: register it
/// (an existing unwoken entry is re-keyed in place, keeping its FIFO slot
/// for `arm`; `arm_parked` re-queues at the tail).
pub open spec fn step_arm(s: State, e: Entry) -> State {
    match find(s.q, e.t) {
        Some(i) => State { q: s.q.update(i, Entry { woken: s.q[i].woken, ..e }), ..s },
        None => State { q: s.q.push(Entry { woken: false, ..e }), ..s },
    }
}

/// `purge` of one entry of an exiting process.
pub open spec fn step_purge(s: State, i: int) -> State {
    State {
        q: s.q.remove(i),
        dropped: s.dropped + if s.q[i].woken { 1nat } else { 0nat },
        ..s
    }
}

proof fn lemma_unique_remove(q: Seq<Entry>, i: int)
    requires unique(q), 0 <= i < q.len(),
    ensures unique(q.remove(i)), forall|j: int| 0 <= j < q.remove(i).len() ==> #[trigger] q.remove(i)[j].t != q[i].t,
{
    let r = q.remove(i);
    assert forall|a: int, b: int| 0 <= a < b < r.len() implies r[a].t != r[b].t by {
        if b < i { assert(q[a].t != q[b].t); }
        else if a < i { assert(q[a].t != q[b + 1].t); }
        else { assert(q[a + 1].t != q[b + 1].t); }
    }
    assert forall|j: int| 0 <= j < r.len() implies #[trigger] r[j].t != q[i].t by {
        if j < i { assert(q[j].t != q[i].t); } else { assert(q[i].t != q[j + 1].t); }
    }
}

pub proof fn lemma_wake_inductive(s: State, key: int, max: nat, waker: int, up: spec_fn(Entry) -> bool)
    requires inv(s),
    ensures ({
        let (s2, n) = step_wake(s, key, max, waker, up);
        &&& inv(s2)
        &&& n <= max
        &&& n == if deliverable(s.q, key, waker, up) < max { deliverable(s.q, key, waker, up) } else { max }
        &&& s2.counted == s.counted + n
    }),
{
    assert(s.q.subrange(0, s.q.len() as int) =~= s.q);
    lemma_wake_count(s.q, 0, 0, key, max, waker, up);
    lemma_wake_from(s.q, 0, 0, key, max, waker, up);
}

/// Signal race / re-check: the entry's counted wake is reported by this
/// return (0), and afterwards `t` has no entry, so it is reported once.
pub proof fn lemma_end_inductive(s: State, t: int, recheck: bool)
    requires inv(s),
    ensures ({
        let (s2, ret0) = step_end(s, t, recheck);
        &&& inv(s2)
        &&& find(s2.q, t) is None
        &&& (s2.reported > s.reported ==> ret0)
        &&& s2.counted == s.counted
    }),
{
    match find(s.q, t) {
        None => {}
        Some(i) => {
            lemma_nwoken_remove(s.q, i);
            lemma_unique_remove(s.q, i);
            let r = s.q.remove(i);
            if exists|j: int| 0 <= j < r.len() && r[j].t == t {
                let j = choose|j: int| 0 <= j < r.len() && r[j].t == t;
                assert(r[j].t != s.q[i].t);
            }
        }
    }
}

pub proof fn lemma_arm_inductive(s: State, e: Entry)
    requires inv(s),
    ensures inv(step_arm(s, e)), step_arm(s, e).counted == s.counted,
{
    match find(s.q, e.t) {
        Some(i) => {
            let e2 = Entry { woken: s.q[i].woken, ..e };
            lemma_nwoken_update(s.q, i, e2);
            let q2 = s.q.update(i, e2);
            assert forall|a: int, b: int| 0 <= a < b < q2.len() implies q2[a].t != q2[b].t by {
                assert(s.q[a].t != s.q[b].t);
            }
        }
        None => {
            let e2 = Entry { woken: false, ..e };
            lemma_nwoken_concat(s.q, seq![e2]);
            lemma_nwoken_one(e2);
            let q2 = s.q.push(e2);
            assert(q2 == s.q + seq![e2]);
            assert forall|a: int, b: int| 0 <= a < b < q2.len() implies q2[a].t != q2[b].t by {
                if b < s.q.len() { assert(s.q[a].t != s.q[b].t); }
                else { assert(!(0 <= a < s.q.len() && s.q[a].t == e.t)); }
            }
        }
    }
}

pub proof fn lemma_purge_inductive(s: State, i: int)
    requires inv(s), 0 <= i < s.q.len(),
    ensures inv(step_purge(s, i)), step_purge(s, i).counted == s.counted,
{
    lemma_nwoken_remove(s.q, i);
    lemma_unique_remove(s.q, i);
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_match_the_table() {
        assert!(wake_eligible(5, false, 1, 5, 2));
        assert!(!wake_eligible(5, true, 1, 5, 2));
        assert!(!wake_eligible(5, false, 2, 5, 2));
        assert!(!wake_eligible(6, false, 1, 5, 2));
        assert!(end_wait_woken(Some(true)));
        assert!(!end_wait_woken(Some(false)) && !end_wait_woken(None));
        assert!(cancel_or_woken(None) && cancel_or_woken(Some(true)));
        assert!(!cancel_or_woken(Some(false)));
    }
}
