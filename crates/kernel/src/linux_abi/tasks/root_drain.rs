//! Bind drain completion to a single scheduler lifetime, not a reusable PID.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
use alloc::vec::Vec;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(super) struct Ticket {
    pid: i64,
    epoch: u64,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub(super) closed spec fn identity(t: Ticket) -> (i64, u64) { (t.pid, t.epoch) }

    proof fn pid_word_injective(a: i64, b: i64)
        ensures (a as u64 == b as u64) <==> (a == b),
    {
        assert((a as u64 == b as u64) <==> (a == b)) by(bit_vector);
    }
}

/// fetch_update issues the old value. Reserve zero for idle and MAX for
/// sticky exhaustion; neither may appear in a ticket or assignment.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(n) => 0 < current < u64::MAX && n == current + 1,
        None => current == 0 || current == u64::MAX,
    },
))]
pub(super) fn next_serial(current: u64) -> Option<u64> {
    if current == 0 || current == u64::MAX {
        None
    } else {
        Some(current + 1)
    }
}

/// Preserve all PID bits, including the sign bit, in the handback word.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == pid as u64,))]
pub(super) fn pid_word(pid: i64) -> u64 {
    pid as u64
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(t) => root == Some(pid) && !draining && epoch != 0 && epoch < u64::MAX && identity(t) == (pid, epoch),
        None => root != Some(pid) || draining || epoch == 0 || epoch == u64::MAX,
    },
))]
pub(super) fn issue(root: Option<i64>, epoch: u64, draining: bool, pid: i64) -> Option<Ticket> {
    if draining || epoch == 0 || epoch == u64::MAX {
        return None;
    }
    match root {
        Some(owner) if owner == pid => Some(Ticket { pid, epoch }),
        _ => None,
    }
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (draining && epoch != 0 && epoch < u64::MAX && identity(ticket) == (root.unwrap(), epoch) && root is Some),
))]
pub(super) fn accepts(root: Option<i64>, epoch: u64, draining: bool, ticket: Ticket) -> bool {
    match root {
        Some(owner) => draining && epoch != 0 && epoch < u64::MAX && epoch == ticket.epoch && owner == ticket.pid,
        None => false,
    }
}

/// After acquiring the dock, a stale scan cannot authorize a new claim.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (epoch != 0 && epoch < u64::MAX && active == epoch && owner == Some(pid)),
))]
pub(super) fn scan_valid(active: u64, epoch: u64, owner: Option<i64>, pid: i64) -> bool {
    match owner {
        Some(p) => active == epoch && epoch != 0 && epoch < u64::MAX && p == pid,
        None => false,
    }
}

/// Only for a still-current lease after dropping SCHED to try the dock.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Destination {
    Dock,
    Parked,
    Retry,
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures (r is Dock) == (dock == Some(pid)),
            (r is Parked) == (dock != Some(pid) && parked),
            (r is Retry) == (dock != Some(pid) && !parked),
))]
pub(super) fn destination(dock: Option<i64>, pid: i64, parked: bool) -> Destination {
    match dock {
        Some(found) if found == pid => Destination::Dock,
        _ if parked => Destination::Parked,
        _ => Destination::Retry,
    }
}

/// An active lease can acknowledge departure only after a CR3 readback.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (pid == 0 && held != 0 && kernel != 0 && current == kernel && current != held),
))]
pub(super) fn departed(pid: u64, held: u64, kernel: u64, current: u64) -> bool {
    pid == 0 && held != 0 && kernel != 0 && current == kernel && held != kernel
}

#[cfg(test)]
#[test]
fn departure_requires_distinct_live_roots() {
    assert!(!departed(7, 0x1000, 0x2000, 0x2000));
    assert!(departed(0, 0x1000, 0x2000, 0x2000));
    assert!(!departed(0, 0x1000, 0, 0));
    assert!(!departed(0, 0, 0x2000, 0x2000));
    assert!(!departed(0, 0x1000, 0x1000, 0x1000));
    assert!(!departed(0, 0x1000, 0x2000, 0x1000));
    assert!(!departed(0, 0x1000, 0x2000, 0x3000));
}

/// Recall remote siblings when a private waiter has no local successor.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (!nonprivate && runnable == 0 && leased > 0),
))]
pub(super) fn must_recall(nonprivate: bool, runnable: usize, leased: usize) -> bool {
    !nonprivate && runnable == 0 && leased != 0
}

/// A lease completion must still belong to the same lifetime and thread.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (epoch != 0 && active == epoch && current == Some((pid, tid))),
))]
pub(super) fn owns_completion(
    active: u64,
    epoch: u64,
    current: Option<(i64, u64)>,
    pid: i64,
    tid: u64,
) -> bool {
    match current {
        Some((p, t)) => epoch != 0 && active == epoch && p == pid && t == tid,
        None => false,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
    pub(super) open spec fn native_accepts(w: [u64; 6]) -> bool {
        w[1] != 0 && w[0] == w[1] && w[2] == w[3] && w[4] == w[5]
    }
}

/// Encode both occupied-slot calls from one identity sample. The HAL
/// compares the native returns with the independent Rust decisions.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0[0] == active, r.0[1] == epoch, r.1[0] == assigned, r.1[1] == serial,
        r.0[2] == owner as u64, r.0[3] == pid as u64, r.0[4] == thread, r.0[5] == tid,
        r.1[2] == r.0[2], r.1[3] == r.0[3], r.1[4] == r.0[4], r.1[5] == r.0[5],
        native_accepts(r.0) == (epoch != 0 && active == epoch && owner == pid && thread == tid),
        native_accepts(r.1) == (serial != 0 && assigned == serial && owner == pid && thread == tid),
))]
pub(super) fn paired_words(
    active: u64, epoch: u64, assigned: u64, serial: u64,
    owner: i64, pid: i64, thread: u64, tid: u64,
) -> ([u64; 6], [u64; 6]) {
    #[cfg(verus_keep_ghost)]
    proof! { pid_word_injective(owner, pid); }
    let saved = pid_word(owner);
    let reply = pid_word(pid);
    (
        [active, epoch, saved, reply, thread, tid],
        [assigned, serial, saved, reply, thread, tid],
    )
}

#[cfg(test)]
mod tests {
    use super::owns_completion;

    #[test]
    fn drain_tickets_use_only_allocatable_epochs() {
        let pid = 7;
        for epoch in [0, 1, u64::MAX - 1, u64::MAX] {
            let valid = super::next_serial(epoch).is_some();
            assert_eq!(super::issue(Some(pid), epoch, false, pid).is_some(), valid);
            // Exercise completion independently, including malformed tickets.
            let ticket = super::Ticket { pid, epoch };
            assert_eq!(super::accepts(Some(pid), epoch, true, ticket), valid);
        }
    }

    #[test]
    fn paired_arguments_preserve_identity_and_verdict() {
        let values = [0, 1, 2, i64::MAX as u64, 1 << 63, u64::MAX];
        let accepts = |[a, b, c, d, e, f]: [u64; 6]| b != 0 && a == b && c == d && e == f;
        for mut n in 0..46_656usize {
            let [active, epoch, owner, pid, thread, tid] = core::array::from_fn(|_| {
                let word = values[n % values.len()];
                n /= values.len();
                word
            });
            let (assigned, serial) = (!active, !epoch);
            let current = Some((owner as i64, thread));
            let (life, lease) = super::paired_words(
                active, epoch, assigned, serial, owner as i64, pid as i64, thread, tid,
            );
            assert_eq!(life, [active, epoch, owner, pid, thread, tid]);
            assert_eq!(lease, [assigned, serial, owner, pid, thread, tid]);
            assert_eq!(accepts(life), owns_completion(active, epoch, current, pid as i64, tid));
            assert_eq!(accepts(lease), owns_completion(assigned, serial, current, pid as i64, tid));
        }
    }


    #[test]
    fn completion_requires_matching_nonzero_epoch() {
        let owns = |active, epoch| owns_completion(active, epoch, Some((0, 0)), 0, 0);
        assert!(!owns(0, 0));
        assert!(!owns(0, 1));
        assert!(!owns(1, u64::MAX));
        assert!(owns(1, 1));
        assert!(owns(u64::MAX, u64::MAX));
    }

    #[test]
    fn completion_requires_exact_current_thread() {
        let owns = |current| owns_completion(1, 1, current, i64::MIN, u64::MAX);
        assert!(owns(Some((i64::MIN, u64::MAX))));
        assert!(!owns(None));
        assert!(!owns(Some((i64::MAX, u64::MAX))));
        assert!(!owns(Some((i64::MIN, 0))));
    }
}

/// Caller holds the per-CPU slot lock. Refusal leaves the original image intact.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (*old(slot) is None),
            *final(slot) == (if r { Some(image) } else { *old(slot) }),
))]
pub(super) fn deposit_once<T>(slot: &mut Option<T>, image: T) -> bool {
    if slot.is_some() {
        return false;
    }
    *slot = Some(image);
    true
}

#[cfg(test)]
#[test]
fn outstanding_image_is_never_replaced() {
    let mut slot = None;
    assert!(deposit_once(&mut slot, (1, 7)));
    assert!(!deposit_once(&mut slot, (1, 7)));
    assert!(!deposit_once(&mut slot, (2, 9)));
    assert_eq!(slot.take(), Some((1, 7)));
    assert_eq!(slot.take(), None);
    assert!(deposit_once(&mut slot, (2, 9)));
    assert_eq!(slot.take(), Some((2, 9)));
}

/// A lease may only start on a distinct AP after the last assignment has
/// left its root and any requested image has been consumed.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (0 < cpu && cpu < limit && pid == 0 && held == 0 && !want && !occupied),
))]
pub(super) fn available(
    cpu: usize, limit: usize, pid: u64, held: u64, want: bool, occupied: bool,
) -> bool {
    cpu != 0 && cpu < limit && pid == 0 && held == 0 && !want && !occupied
}

#[cfg(test)]
#[test]
fn only_idle_ap_can_start_a_lease() {
    for cpu in [0, 1, 7, 8, usize::MAX] {
        for bits in 0..16u64 {
            assert_eq!(
                available(cpu, 8, bits & 1, bits & 2, bits & 4 != 0, bits & 8 != 0),
                (1..8).contains(&cpu) && bits == 0,
            );
        }
    }
}

/// An out-of-bounds index leaves every record untouched. On success the old tail
/// fills the hole unless the selected record was itself the tail.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        i >= old(xs)@.len() ==> r.is_none() && final(xs)@ == old(xs)@,
        i < old(xs)@.len() ==> r == Some(old(xs)@[i as int]) && final(xs)@.len() + 1 == old(xs)@.len(),
        forall|j:int| 0 <= j < final(xs)@.len() ==> #[trigger] final(xs)@[j] ==
            if j == i { old(xs)@.last() } else { old(xs)@[j] },
))]
pub(super) fn remove_at<T>(xs: &mut Vec<T>, i: usize) -> Option<T> {
    if i >= xs.len() {
        return None;
    }
    Some(xs.swap_remove(i))
}

/// A returned image belongs to the exact process, CPU and thread.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == ((record_pid, record_cpu, record_tid) == (pid, cpu, tid)),
))]
pub(super) fn matches_record(record_pid: i64, record_cpu: usize, record_tid: u64, pid: i64, cpu: usize, tid: u64) -> bool {
    record_pid == pid && record_cpu == cpu && record_tid == tid
}

/// Only the pending word is writable. A clear never changes blocked signals.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures
    *final(word) == if post { *old(word) | mask } else { *old(word) & !mask },
))]
pub(crate) fn edit_pending(word: &mut u64, mask: u64, post: bool) {
    if post {
        *word |= mask;
    } else {
        *word &= !mask;
    }
}

/// Only commit in place when neither pending source requires delivery.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures ({
    let next = (match set {
        None => old,
        Some(bits) => if how == 0 { old | bits } else if how == 1 { old & !bits } else { bits },
    }) & !unblockable;
    r == if how <= 2 && process & !next == 0 && thread & !next == 0 { Some(next) } else { None }
}),))]
pub(super) fn leased_mask(old: u64, how: u64, set: Option<u64>, process: u64, thread: u64, unblockable: u64) -> Option<u64> {
    let next = match (how, set) {
        (_, None) => old,
        (0, Some(s)) => old | s,
        (1, Some(s)) => old & !s,
        (_, Some(s)) => s,
    } & !unblockable;
    if how > 2 || process & !next != 0 || thread & !next != 0 {
        return None;
    }
    Some(next)
}

/// The adapter projects only the saved thread ID, not registers or signals.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(super) trait Record {
    #[cfg(verus_keep_ghost)]
    verus! { uninterp spec fn id(&self) -> u64; }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.id()))]
    fn saved_tid(&self) -> u64;
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    match r {
        Some(i) => i < xs@.len() && (owner, xs@[i as int].0, xs@[i as int].1.id()) == (pid, cpu, tid) &&
            forall|j:int| 0 <= j < i ==> (owner, #[trigger] xs@[j].0, xs@[j].1.id()) != (pid, cpu, tid),
        None => forall|j:int| 0 <= j < xs@.len() ==> (owner, #[trigger] xs@[j].0, xs@[j].1.id()) != (pid, cpu, tid),
    },
))]
pub(super) fn record_index<T: Record>(xs: &[(usize, T)], owner: i64, pid: i64, cpu: usize, tid: u64) -> Option<usize> {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        i <= xs@.len(),
        forall|j:int| 0 <= j < i ==> (owner, #[trigger] xs@[j].0, xs@[j].1.id()) != (pid, cpu, tid),
        decreases xs@.len() - i,
    ))]
    while i < xs.len() {
        let entry = xs.get(i)?;
        if matches_record(owner, entry.0, entry.1.saved_tid(), pid, cpu, tid) {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    match r {
        None => final(xs)@ == old(xs)@ && forall|j:int| 0 <= j < old(xs)@.len() ==>
            (owner, #[trigger] old(xs)@[j].0, old(xs)@[j].1.id()) != (pid, cpu, tid),
        Some(t) => owner == pid && t.id() == tid && final(xs)@.len() + 1 == old(xs)@.len() &&
            exists|k:int| 0 <= k < old(xs)@.len() && #[trigger] old(xs)@[k] == (cpu, t) &&
                (forall|j:int| 0 <= j < final(xs)@.len() ==> #[trigger] final(xs)@[j] ==
                    if j == k { old(xs)@.last() } else { old(xs)@[j] }),
    },
))]
pub(super) fn take_record<T: Record>(xs: &mut Vec<(usize, T)>, owner: i64, pid: i64, cpu: usize, tid: u64) -> Option<T> {
    let i = record_index(xs.as_slice(), owner, pid, cpu, tid)?;
    Some(remove_at(xs, i)?.1)
}

/// A collision on either projection prevents admission, even when the full
/// pair does not occur. Check before consuming a serial or runnable image.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ok => ensures
    ok <==> forall|j:int| 0 <= j < xs@.len() ==>
        (#[trigger] xs@[j]).0 != cpu && xs@[j].1.id() != tid,
))]
pub(super) fn can_lend<T: Record>(xs: &[(usize, T)], cpu: usize, tid: u64) -> bool {
    let mut n = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        n <= xs@.len(),
        forall|j:int| 0 <= j < n ==> (#[trigger] xs@[j]).0 != cpu && xs@[j].1.id() != tid,
        decreases xs@.len() - n,
    ))]
    while n < xs.len() {
        let Some(e) = xs.get(n) else { return false };
        if !distinct_record(e.0, e.1.saved_tid(), cpu, tid) {
            return false;
        }
        n += 1;
    }
    true
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures
    final(xs)@ == old(xs)@.push((cpu, image)),
))]
pub(super) fn append_record<T>(xs: &mut Vec<(usize, T)>, cpu: usize, image: T) {
    xs.push((cpu, image));
}

/// A process cannot lend the same thread twice or have two records on one AP.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (owner != cpu && saved != candidate),
))]
pub(super) fn distinct_record(owner: usize, saved: u64, cpu: usize, candidate: u64) -> bool {
    owner != cpu && saved != candidate
}

#[cfg(test)]
#[test]
fn admission_needs_both_free_cpu_and_free_thread() {
    assert!(!distinct_record(1, 7, 1, 7));
    assert!(!distinct_record(1, 7, 1, 8));
    assert!(!distinct_record(1, 7, 2, 7));
    assert!(distinct_record(1, 7, 2, 8));
}

#[cfg(verus_keep_ghost)]
verus! {
// One serialized owner lifetime, no external edits. Track the entire image,
// not just its TID, even if removing a peer moves the tail into its hole.
spec fn saved<T: Record>(xs: Seq<(usize, T)>, cpu: usize, image: T) -> bool {
    (exists|i:int| 0 <= i < xs.len() && #[trigger] xs[i] == (cpu, image)) &&
    (forall|i:int| 0 <= i < xs.len() && ((#[trigger] xs[i]).0 == cpu || xs[i].1.id() == image.id()) ==> xs[i] == (cpu, image))
}

proof fn peer_swap<T: Record>(a: Seq<(usize,T)>, b: Seq<(usize,T)>, k: int, cpu: usize, image: T)
    requires saved(a, cpu, image), 0 <= k < a.len(), a[k].0 != cpu,
        b.len() + 1 == a.len(),
        forall|j:int| 0 <= j < b.len() ==> #[trigger] b[j] == if j == k { a.last() } else { a[j] },
    ensures saved(b, cpu, image),
{
    let i = choose|i:int| 0 <= i < a.len() && #[trigger] a[i] == (cpu, image);
    let dst = if i == b.len() { k } else { i };
    assert(0 <= dst < b.len());
    assert(b[dst] == (cpu, image));
    assert forall|j:int| 0 <= j < b.len() && ((#[trigger] b[j]).0 == cpu || b[j].1.id() == image.id()) implies b[j] == (cpu, image) by {
        if j == k { assert(b[j] == a[b.len() as int]); }
    }
}

fn restore_after_peers<T: Record>(mut xs: Vec<(usize,T)>, pid: i64, cpu: usize, image: T,
    mut peers: Vec<(usize,u64,Option<T>)>) -> (r: Option<T>)
    requires forall|j:int| 0 <= j < peers@.len() ==> (#[trigger] peers@[j]).0 != cpu,
    ensures r == if forall|j:int| 0 <= j < xs@.len() ==>
        (#[trigger] xs@[j]).0 != cpu && xs@[j].1.id() != image.id() { Some(image) } else { None },
{
    let tid = image.saved_tid();
    if !can_lend(xs.as_slice(), cpu, tid) { return None; }
    let ghost original = image;
    let ghost end = xs@.len();
    append_record(&mut xs, cpu, image);
    assert(xs@[end as int] == (cpu, original));
    // A stack of serialized operations, next event last. Some offers a new
    // peer image, None returns the named thread (possibly a stale request).
    while peers.len() > 0
        invariant saved(xs@, cpu, original), tid == original.id(),
            forall|j:int| 0 <= j < peers@.len() ==> (#[trigger] peers@[j]).0 != cpu,
        decreases peers@.len(),
    {
        let (other, thread, offer) = peers.pop().unwrap();
        if let Some(candidate) = offer {
            if can_lend(xs.as_slice(), other, candidate.saved_tid()) {
                let ghost prev = xs@;
                append_record(&mut xs, other, candidate);
                proof {
                    let i = choose|i:int| 0 <= i < prev.len() && #[trigger] prev[i] == (cpu, original);
                    assert(xs@[i] == (cpu, original));
                }
            }
            continue;
        }
        let ghost before = xs@;
        if let Some(t) = take_record(&mut xs, pid, pid, other, thread) {
            proof {
                let k = choose|k:int| 0 <= k < before.len() && #[trigger] before[k] == (other,t) &&
                    (forall|j:int| 0 <= j < xs@.len() ==> #[trigger] xs@[j] ==
                        if j == k { before.last() } else { before[j] });
                peer_swap(before, xs@, k, cpu, original);
            }
        }
    }
    let ghost before = xs@;
    let result = take_record(&mut xs, pid, pid, cpu, tid);
    proof {
        let i = choose|i:int| 0 <= i < before.len() && #[trigger] before[i] == (cpu, original);
        assert(before[i].1.id() == tid);
        assert(before[i].0 == cpu);
        assert(result.is_some());
    }
    result
}
}

#[cfg(verus_keep_ghost)]
verus! {
// A serialized reclaim batch, after signal edits. Assume each accepted
// reply names a saved key and each CPU occurs at most once in the batch.
// No ordering or adjacency assumption on the saved vector or replies.
spec fn present<T: Record>(xs: Seq<(usize,T)>, key: (usize,u64)) -> bool {
    exists|i:int| 0 <= i < xs.len() && (#[trigger] xs[i]).0 == key.0 && xs[i].1.id() == key.1
}

fn restore_batch<T: Record>(mut xs: Vec<(usize,T)>, pid: i64, mut replies: Vec<(usize,u64)>) -> (out: Vec<(usize,T)>)
    requires
        forall|j:int| 0 <= j < replies@.len() ==> present(xs@, #[trigger] replies@[j]),
        forall|i:int,j:int| 0 <= i < j < replies@.len() ==>
            (#[trigger] replies@[i]).0 != (#[trigger] replies@[j]).0,
    ensures out@.len() == replies@.len(),
        forall|j:int| 0 <= j < out@.len() ==>
            ((#[trigger] out@[j]).0, out@[j].1.id()) == replies@[replies@.len() - 1 - j],
{
    let ghost batch = replies@;
    let mut out: Vec<(usize,T)> = Vec::new();
    while replies.len() > 0
        invariant
            out@.len() + replies@.len() == batch.len(),
            forall|j:int| 0 <= j < replies@.len() ==> #[trigger] replies@[j] == batch[j],
            forall|j:int| 0 <= j < out@.len() ==>
                ((#[trigger] out@[j]).0, out@[j].1.id()) == batch[batch.len() - 1 - j],
            forall|j:int| 0 <= j < replies@.len() ==> present(xs@, #[trigger] replies@[j]),
            forall|i:int,j:int| 0 <= i < j < replies@.len() ==>
                (#[trigger] replies@[i]).0 != (#[trigger] replies@[j]).0,
        decreases replies@.len(),
    {
        let ghost pending = replies@;
        let (cpu, tid) = replies.pop().unwrap();
        let ghost before = xs@;
        proof {
            assert(pending[replies@.len() as int] == (cpu, tid));
            assert(present(before, (cpu, tid)));
            let i = choose|i:int| 0 <= i < before.len() && (#[trigger] before[i]).0 == cpu && before[i].1.id() == tid;
            assert(before[i].0 == cpu && before[i].1.id() == tid);
        }
        let returned = take_record(&mut xs, pid, pid, cpu, tid);
        assert(returned.is_some());
        let image = returned.unwrap();
        proof {
            assert(batch[replies@.len() as int] == (cpu, tid));
            let k = choose|k:int| 0 <= k < before.len() && #[trigger] before[k] == (cpu,image) &&
                (forall|j:int| 0 <= j < xs@.len() ==> #[trigger] xs@[j] ==
                    if j == k { before.last() } else { before[j] });
            assert forall|j:int| 0 <= j < replies@.len() implies present(xs@, #[trigger] replies@[j]) by {
                let key = replies@[j];
                assert(pending[j] == key);
                assert(key.0 != cpu);
                assert(present(before, key));
                let i = choose|i:int| 0 <= i < before.len() && (#[trigger] before[i]).0 == key.0 && before[i].1.id() == key.1;
                let dst = if i == xs@.len() { k } else { i };
                assert(0 <= dst < xs@.len());
                assert(xs@[dst] == before[i]);
                assert(xs@[dst].0 == key.0 && xs@[dst].1.id() == key.1);
            }
        }
        out.push((cpu, image));
    }
    out
}
// One sample per CPU under SCHED: current runqueue key, assignment,
// optional requested reply (CPU, PID, TID, epoch, serial). Absent includes
// skipped CPUs. Assume the runqueue-to-record relation for this owner,
// not membership or uniqueness of the incoming replies.
type Sample = (Option<(i64,u64)>, u64, Option<(usize,i64,u64,u64,u64)>);

spec fn indexed_claims<T: Record>(xs: Seq<(usize,T)>, claims: Map<usize,u64>) -> bool {
    (forall|i:int| 0 <= i < xs.len() ==> claims.contains_key((#[trigger] xs[i]).0) && claims[xs[i].0] == xs[i].1.id()) &&
    (forall|i:int,j:int| 0 <= i < xs.len() && 0 <= j < xs.len() && i != j ==> (#[trigger] xs[i]).0 != (#[trigger] xs[j]).0)
}

// Serialized, single-owner projection. Claims start empty; pop order is
// execution order. The caller must serialize each paired edit under SCHED.
fn claim_history<T: Record>(mut ops: Vec<(usize,u64,Option<T>)>, pid: i64)
    -> (out: (Vec<(usize,T)>,Ghost<Map<usize,u64>>))
    ensures indexed_claims(out.0@,out.1@), forall|c:usize| out.1@.contains_key(c) ==> present(out.0@,(c,out.1@[c])),
{
    let mut xs: Vec<(usize,T)> = Vec::new();
    let ghost mut claims = Map::<usize,u64>::empty();
    while ops.len() > 0
        invariant indexed_claims(xs@,claims), forall|c:usize| claims.contains_key(c) ==> present(xs@,(c,claims[c])),
        decreases ops@.len(),
    {
        let (cpu, thread, offer) = ops.pop().unwrap();
        let ghost before = xs@;
        if let Some(image) = offer {
            let tid = image.saved_tid();
            if !can_lend(xs.as_slice(),cpu,tid) { continue; }
            append_record(&mut xs,cpu,image);
            assert(xs@[before.len() as int] == (cpu,image));
            assert(present(xs@,(cpu,tid)));
            assert forall|c:usize| claims.contains_key(c) implies present(xs@,(c,claims[c])) by {
                assert(present(before,(c,claims[c])));
                let j = choose|j:int| 0 <= j < before.len() && (#[trigger] before[j]).0 == c && before[j].1.id() == claims[c];
                assert(xs@[j] == before[j]);
            }
            proof { claims = claims.insert(cpu,tid); }
        } else if let Some(image) = take_record(&mut xs,pid,pid,cpu,thread) {
            proof {
                let k = choose|k:int| 0 <= k < before.len() && #[trigger] before[k] == (cpu,image) &&
                    (forall|j:int| 0 <= j < xs@.len() ==> #[trigger] xs@[j] ==
                        if j == k { before.last() } else { before[j] });
                assert forall|c:usize| claims.contains_key(c) && c != cpu implies present(xs@,(c,claims[c])) by {
                    assert(present(before,(c,claims[c])));
                    let j = choose|j:int| 0 <= j < before.len() && (#[trigger] before[j]).0 == c && before[j].1.id() == claims[c];
                    let dst = if j == xs@.len() { k } else { j };
                    assert(0 <= dst < xs@.len());
                    assert(xs@[dst] == before[j]);
                }
                assert forall|i:int| 0 <= i < xs@.len() implies (#[trigger] xs@[i]).0 != cpu by {
                    let src = if i == k { before.len()-1 } else { i };
                    assert(xs@[i] == before[src]);
                }
                claims = claims.remove(cpu);
            }
        }
    }
    (xs,Ghost(claims))
}

// Sampling must reflect the serialized claims only on CPUs reporting a
// reply for this owner. Neither a valid epoch nor a valid reply is assumed.
proof fn claim_scan_premise<T: Record>(xs: Seq<(usize,T)>, claims: Map<usize,u64>,
    slots: Seq<Sample>, pid: i64)
    requires
        forall|c:usize| claims.contains_key(c) ==> present(xs,(c,claims[c])),
        forall|i:int| 0 <= i < slots.len() ==> match (#[trigger] slots[i]).0 {
            Some((p,t)) => p == pid && slots[i].2.is_some() ==>
                claims.contains_key(i as usize) && claims[i as usize] == t,
            None => true,
        },
    ensures forall|i:int| 0 <= i < slots.len() ==> match (#[trigger] slots[i]).0 {
        Some((p,t)) => p == pid && slots[i].2.is_some() ==> present(xs,(i as usize,t)),
        None => true,
    },
{}

spec fn accepted(s: Sample, cpu: int, pid: i64, epoch: u64, tid: u64) -> bool {
    epoch != 0 && s.1 != 0 && s.0 == Some((pid,tid)) &&
        s.2 == Some((cpu as usize,pid,tid,epoch,s.1))
}

fn scan_batch<T: Record>(xs: Vec<(usize,T)>, pid: i64, epoch: u64, slots: Vec<Sample>)
    -> (out: Vec<(usize,T)>)
    requires forall|i:int| 0 <= i < slots@.len() ==> match
        (#[trigger] slots@[i]).0 { Some((p,t)) => p == pid && slots@[i].2.is_some() ==> present(xs@, (i as usize,t)), None => true },
    ensures
        forall|i:int,t:u64| 0 <= i < slots@.len() && #[trigger] accepted(slots@[i],i,pid,epoch,t) ==>
            exists|j:int| 0 <= j < out@.len() && (#[trigger] out@[j]).0 == i && out@[j].1.id() == t,
        forall|i:int,j:int| 0 <= i < j < out@.len() ==> (#[trigger] out@[i]).0 < (#[trigger] out@[j]).0,
        forall|j:int| 0 <= j < out@.len() ==> {
        let cpu = (#[trigger] out@[j]).0 as int;
        cpu < slots@.len() && accepted(slots@[cpu],cpu,pid,epoch,out@[j].1.id())
    },
{
    // Push in reverse so restore_batch pops in the production scan order.
    let mut n = slots.len();
    let mut keys: Vec<(usize,u64)> = Vec::new();
    while n > 0
        invariant n <= slots@.len(),
            forall|i:int| 0 <= i < slots@.len() ==> match
                (#[trigger] slots@[i]).0 { Some((p,t)) => p == pid && slots@[i].2.is_some() ==> present(xs@, (i as usize,t)), None => true },
            forall|i:int,t:u64| n <= i < slots@.len() && #[trigger] accepted(slots@[i],i,pid,epoch,t) ==>
                exists|j:int| 0 <= j < keys@.len() && #[trigger] keys@[j] == (i as usize,t),
            forall|j:int| 0 <= j < keys@.len() ==> present(xs@, #[trigger] keys@[j]),
            forall|j:int| 0 <= j < keys@.len() ==> {
                let cpu = (#[trigger] keys@[j]).0 as int;
                n <= cpu < slots@.len() && accepted(slots@[cpu],cpu,pid,epoch,keys@[j].1)
            },
            forall|i:int,j:int| 0 <= i < j < keys@.len() ==>
                (#[trigger] keys@[i]).0 > (#[trigger] keys@[j]).0,
        decreases n,
    {
        let ghost prev = keys@;
        n -= 1;
        let (current, assigned, reply) = slots[n];
        if let Some((cpu, owner, tid, root, serial)) = reply {
            let fresh = owns_completion(assigned, serial, current, owner, tid);
            let allowed = owns_completion(epoch, root, current, owner, tid);
            let hit = cpu == n && owner == pid && fresh && allowed;
            assert(hit == accepted(slots@[n as int], n as int, pid, epoch, tid));
            if hit {
                assert(present(xs@, (cpu,tid)));
                keys.push((cpu,tid));
            }
        }
        proof {
            assert forall|i:int,t:u64| n <= i < slots@.len() && #[trigger] accepted(slots@[i],i,pid,epoch,t)
                implies exists|j:int| 0 <= j < keys@.len() && #[trigger] keys@[j] == (i as usize,t) by {
                if i == n {
                    assert(keys@[prev.len() as int] == (i as usize,t));
                } else {
                    let j = choose|j:int| 0 <= j < prev.len() && #[trigger] prev[j] == (i as usize,t);
                    assert(keys@[j] == prev[j]);
                }
            }
        }
    }
    let ghost batch = keys@;
    let out = restore_batch(xs, pid, keys);
    assert forall|j:int| 0 <= j < out@.len() implies {
        let cpu = (#[trigger] out@[j]).0 as int;
        cpu < slots@.len() && accepted(slots@[cpu],cpu,pid,epoch,out@[j].1.id())
    } by {
        let k = batch.len() - 1 - j;
        assert(0 <= k < batch.len());
        assert(batch[k] == (out@[j].0,out@[j].1.id()));
    }
    assert forall|i:int,t:u64| 0 <= i < slots@.len() && #[trigger] accepted(slots@[i],i,pid,epoch,t)
        implies exists|j:int| 0 <= j < out@.len() && (#[trigger] out@[j]).0 == i && out@[j].1.id() == t by {
        let k = choose|k:int| 0 <= k < batch.len() && #[trigger] batch[k] == (i as usize,t);
        let j = batch.len() - 1 - k;
        assert(0 <= j < out@.len());
        assert((out@[j].0,out@[j].1.id()) == batch[k]);
    }
    out
}
}

/// A tick consumes only a mark for the currently running process. Absence
/// of both a mark and a running entry never authorizes a kill.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == ((*old(mark)) is Some && *old(mark) == current),
        *final(mark) == (if r { None } else { *old(mark) }),
))]
pub(super) fn take_tick_kill(mark: &mut Option<i64>, current: Option<i64>) -> bool {
    if mark.is_some() && *mark == current {
        *mark = None;
        true
    } else {
        false
    }
}

/// Preemption may not move the victim away from its CPU-local kill mark.
/// The non-preempting park path instead retires the victim under SCHED.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (cpu < marks.len() && marks@[cpu as int] != Some(pid)),
))]
pub(super) fn preemptible(marks: &[Option<i64>], cpu: usize, pid: i64) -> bool {
    match marks.get(cpu) {
        Some(mark) => *mark != Some(pid),
        None => false,
    }
}
