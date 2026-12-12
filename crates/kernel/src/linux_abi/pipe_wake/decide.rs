//! Pure decisions of the keyed pipe/eventfd/socket wake path (C11 in place).
//!
//! `wake_ring::wake_sm` proves the no-lost-wakeup protocol for abstract
//! steps; these functions are the production steps it trusted:
//! * [`note_key`]: `pipe_wake::note` (the `PipeGuard` drop of every
//!   mutation of a `PipeCell`: pipe, eventfd, unix socket queues) adds the
//!   key to this CPU's pending list as a set insert (`wake_sm::mutate`).
//! * [`drain_plan`]: `tasks::drain_pipe_wakes` turns a taken pending list
//!   into wakes: every queued key (`wake_sm::drain`), then the global IO key
//!   when anything was queued.
//! * [`lemma_drain_wakes_every_queued`]: after the plan's wakes are logged,
//!   `woken_since` must answer true for any snapshot taken before them, for
//!   a waiter on any queued key or on IO (with `WakeRing::woken_since`'s
//!   soundness this is the poll/epoll/eventfd re-check).
//!
//! Verus: `crates/kernel/verus/pipe_wake_decide.rs` (this exact file).

#[cfg(verus_keep_ghost)]
use crate::wake_ring::{hits, hits_at};
use alloc::vec::Vec;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Wake key of the global IO wait (`tasks::IO`, `WaitOn::PipeReadable(0)`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const IO_KEY: usize = 0;

/// Append a new key exactly once, preserving pending order. Repeated notes are no-ops.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    ensures
        forall|x: usize| final(q)@.contains(x) <==> (old(q)@.contains(x) || x == key),
        old(q)@.contains(key) ==> final(q)@ == old(q)@,
        !old(q)@.contains(key) ==> final(q)@ == old(q)@.push(key),
))]
pub fn note_key(q: &mut Vec<usize>, key: usize) {
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= q.len(),
            q@ == old(q)@,
            forall|j: int| 0 <= j < i ==> q@[j] != key,
        decreases q.len() - i,
    ))]
    while i < q.len() {
        if q[i] == key {
            return;
        }
        i += 1;
    }
    q.push(key);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(q@.last() == key);
        assert forall|x: usize| old(q)@.contains(x) implies q@.contains(x) by {
            let j = choose|j: int| 0 <= j < old(q)@.len() && old(q)@[j] == x;
            assert(q@[j] == x);
        }
        assert forall|x: usize| q@.contains(x) implies (old(q)@.contains(x) || x == key) by {
            let j = choose|j: int| 0 <= j < q@.len() && q@[j] == x;
            if j < old(q)@.len() {
                assert(old(q)@[j] == x);
            }
        }
    }
}

/// Keys to wake for a taken pending list: all of them, then [`IO_KEY`]
/// when any was queued (blocking `read`/`write` still wait on IO).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r@ == if keys@.len() == 0 { keys@ } else { keys@.push(IO_KEY) },
))]
pub fn drain_plan(mut keys: Vec<usize>) -> Vec<usize> {
    if !keys.is_empty() {
        keys.push(IO_KEY);
    }
    keys
}

#[cfg(verus_keep_ghost)]
verus! {

/// The wake events a plan appends to the log, in order.
pub open spec fn plan_events(plan: Seq<usize>) -> Seq<Option<usize>> {
    plan.map_values(|k: usize| Some(k))
}

/// After the drain's wakes are logged, a waiter that snapshot the log
/// before them on any queued key, or on IO, is hit.
pub proof fn lemma_drain_wakes_every_queued(
    log: Seq<Option<usize>>,
    keys: Seq<usize>,
    plan: Seq<usize>,
    since: int,
    k: usize,
)
    requires
        plan == (if keys.len() == 0 { keys } else { keys.push(IO_KEY) }),
        0 <= since <= log.len(),
        keys.contains(k) || (keys.len() > 0 && k == IO_KEY),
    ensures
        hits(log + plan_events(plan), since, |x: usize| x == k),
{
    let nl = log + plan_events(plan);
    let j = if keys.contains(k) {
        choose|j: int| 0 <= j < keys.len() && keys[j] == k
    } else {
        keys.len() as int
    };
    assert(plan[j] == k);
    let q = log.len() + j + 1;
    assert(nl[q - 1] == plan_events(plan)[j]);
    assert(hits_at(nl, q, |x: usize| x == k));
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn note_key_is_a_set_insert() {
        let mut q = vec![3, 5];
        note_key(&mut q, 5);
        assert_eq!(q, vec![3, 5]);
        note_key(&mut q, 7);
        assert_eq!(q, vec![3, 5, 7]);
    }

    #[test]
    fn drain_plan_wakes_io_only_after_a_change() {
        assert!(drain_plan(Vec::new()).is_empty());
        assert_eq!(drain_plan(vec![9, 4]), vec![9, 4, IO_KEY]);
    }
}
