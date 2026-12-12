//! Coverage core of `tasks::shm_zap` (zap a shared-memory window from every
//! address space that maps it): one sweep over the address spaces current on
//! other CPUs (`Sched::running_mm`), and the retry rule around it.
//!
//! Verus checks the production loop for any number of slots, including holes
//! and duplicate roots. Even on retry, each unseen nonzero slot must allow
//! Gone or Busy at that exact index. If no retry is requested, every nonzero root whose
//! callback cannot report Gone is in `seen`. Existing entries are preserved;
//! additions are distinct, come from the input and require a successful visit.
//! This is coverage of a completed round, not eventual lock acquisition or
//! a proof that the scheduler supplies every mapper. The Kani fixtures below
//! also exercise a bounded retry history.
//!
//! Trusted: the caller holds `SCHED` for each round (so `running_mm` and the
//! liveness of each mm are stable within a round), a mapper that starts
//! running between rounds was parked earlier and so already zapped, and a
//! contended mm lock is eventually released (fairness of the retry backoff),
//! and a task that can map shm has its own user root (`pml4 != 0`; root 0
//! is only a kernel-only task on the boot root, which has no user VMAs).

#[cfg(not(verus_keep_ghost))]
use alloc::vec::Vec;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Outcome of trying to visit one running address space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Visit {
    /// The mm is gone (task exited): nothing maps through it any more.
    Gone,
    /// Its mm lock is held (its owner may wait for `SCHED`): retry later.
    Busy,
    /// Locked and processed (zapped if it maps the object).
    Done,
}

#[cfg(verus_keep_ghost)]
verus! {
    pub open spec fn root<T>(s: Option<(u64, T)>) -> u64 {
        match s { Some((r, _)) => r, None => 0 }
    }
}

/// One round over `roots` (0 = no running task). Roots in `seen` are skipped;
/// every root `visit` reports [`Visit::Done`] is added to `seen` before the
/// next one is looked at. Returns whether some root was [`Visit::Busy`] (the
/// caller must release `SCHED`, back off and call again).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(retry =>
    requires forall|j: usize, r: u64| j < roots.len() && r != 0 && root(roots@[j as int]) == r ==> visit.requires((j,r)),
    ensures
        old(seen)@.is_prefix_of(final(seen)@),
        old(seen)@.no_duplicates() ==> final(seen)@.no_duplicates(),
        forall|i: int| 0 <= i < roots.len() ==>
            root(#[trigger] roots@[i]) == 0 || final(seen)@.contains(root(roots@[i]))
            || visit.ensures((i as usize, root(roots@[i])), Visit::Gone)
            || (retry && visit.ensures((i as usize, root(roots@[i])), Visit::Busy)),
        forall|r: u64| final(seen)@.contains(r) && !old(seen)@.contains(r) ==>
            r != 0 && exists|i: int| 0 <= i < roots.len() && root(#[trigger] roots@[i]) == r
                && visit.ensures((i as usize,r), Visit::Done),
        retry ==> exists|j: usize, r: u64| j < roots.len() && r != 0 && root(roots@[j as int]) == r
            && visit.ensures((j,r), Visit::Busy)
            && !old(seen)@.contains(r),
))]
pub fn sweep<T, F: Fn(usize, u64) -> Visit>(
    roots: &[Option<(u64, T)>],
    seen: &mut Vec<u64>,
    visit: F,
) -> bool {
    let mut busy = false;
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= roots.len(),
            forall|j: usize, r: u64| j < roots.len() && r != 0 && root(roots@[j as int]) == r ==> visit.requires((j,r)),
            old(seen)@.is_prefix_of(seen@),
            old(seen)@.no_duplicates() ==> seen@.no_duplicates(),
            forall|k: int| 0 <= k < i ==>
                root(#[trigger] roots@[k]) == 0 || seen@.contains(root(roots@[k]))
                || visit.ensures((k as usize, root(roots@[k])), Visit::Gone)
                || (busy && visit.ensures((k as usize, root(roots@[k])), Visit::Busy)),
            forall|r: u64| seen@.contains(r) && !old(seen)@.contains(r) ==>
                r != 0 && exists|k: int| 0 <= k < i && root(#[trigger] roots@[k]) == r
                    && visit.ensures((k as usize,r), Visit::Done),
            busy ==> exists|j: usize, r: u64| j < i && r != 0 && root(roots@[j as int]) == r
                && visit.ensures((j,r), Visit::Busy)
                && !old(seen)@.contains(r),
        decreases roots.len() - i,
    ))]
    while i < roots.len() {
        let r = match &roots[i] {
            Some((r, _)) => *r,
            None => 0,
        };
        #[cfg(verus_keep_ghost)]
        proof! { assert(root(roots@[i as int]) == r); }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost before = seen@; }
        let skip = r == 0 || seen.contains(&r);
        #[cfg(verus_keep_ghost)]
        proof! { assert(skip == (r == 0 || seen@.contains(r))); }
        if !skip {
            let outcome = visit(i, r);
            #[cfg(verus_keep_ghost)]
            proof! { assert(visit.ensures((i,r), outcome)); }
            match outcome {
                Visit::Gone => {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(visit.ensures((i,r), Visit::Gone)); }
                }
                Visit::Busy => {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        assert(!old(seen)@.contains(r)) by {
                            if old(seen)@.contains(r) {
                                let j = choose|j:int| 0 <= j < old(seen)@.len() && old(seen)@[j] == r;
                                assert(seen@[j] == r);
                            }
                        }
                    }
                    busy = true;
                }
                Visit::Done => {
                    seen.push(r);
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(seen@[seen@.len() - 1] == r); assert(seen@.contains(r)); }
                }
            }
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|k:int| 0 <= k < i implies
                root(#[trigger] roots@[k]) == 0 || seen@.contains(root(roots@[k])) || visit.ensures((k as usize, root(roots@[k])), Visit::Gone)
                || (busy && visit.ensures((k as usize, root(roots@[k])), Visit::Busy)) by {
                let v = root(roots@[k]);
                if before.contains(v) {
                    let j = choose|j:int| 0 <= j < before.len() && before[j] == v;
                    assert(seen@[j] == v);
                }
            }
            assert(r == 0 || seen@.contains(r) || visit.ensures((i,r), Visit::Gone)
                || (busy && visit.ensures((i,r), Visit::Busy)));
        }
        i += 1;
    }
    busy
}

// Adapt the small stateful fixtures to the same production slot traversal.
#[cfg(any(test, kani))]
fn sweep_fixture<const N: usize>(
    roots: [u64; N],
    seen: &mut Vec<u64>,
    visit: impl FnMut(u64) -> Visit,
) -> bool {
    let f = core::cell::RefCell::new(visit);
    sweep(&roots.map(|r| Some((r, ()))), seen, |_, r| {
        f.borrow_mut()(r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn holes_gone_and_previsited_slots_do_not_hide_a_live_mapper() {
        let slots = [
            None,
            Some((0, ())),
            Some((1, ())),
            Some((2, ())),
            Some((3, ())),
            Some((3, ())),
        ];
        let mut seen = vec![1];
        let calls = core::cell::RefCell::new(Vec::new());
        assert!(!sweep(&slots, &mut seen, |_, r| {
            calls.borrow_mut().push(r);
            if r == 2 { Visit::Gone } else { Visit::Done }
        }));
        assert_eq!(seen, [1, 3]);
        assert_eq!(calls.into_inner(), [2, 3]);

        // Same root, but the first slot no longer has a live mm handle.
        let slots = [Some((4, false)), Some((4, true))];
        assert!(!sweep(&slots, &mut seen, |i, _| {
            if slots[i].unwrap().1 {
                Visit::Done
            } else {
                Visit::Gone
            }
        }));
        assert_eq!(seen, [1, 3, 4]);
    }

    #[test]
    fn busy_retries_then_covers_and_shared_root_once() {
        let roots = [0x1000, 0x2000, 0x1000, 0];
        let mut seen = vec![0x3000];
        let mut visits = Vec::new();
        let busy = sweep_fixture(roots, &mut seen, |r| {
            if r == 0x2000 {
                return Visit::Busy;
            }
            visits.push(r);
            Visit::Done
        });
        assert!(busy, "a busy mm lock must force another round");
        assert!(!sweep_fixture(roots, &mut seen, |r| {
            visits.push(r);
            Visit::Done
        }));
        assert_eq!(
            visits,
            [0x1000, 0x2000],
            "shared root zapped once, busy one on retry"
        );
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use alloc::vec;

    const NCPU: usize = 2;
    const MAX_BUSY: u8 = 1;

    /// Roots from a small pool so CLONE_VM sharing (equal roots) is explored.
    fn any_root() -> u64 {
        let k: u8 = kani::any();
        kani::assume(k <= 2);
        k as u64 * 0x1000
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_shm_zap_covers_every_running_mapper() {
        let roots: [u64; NCPU] = [any_root(), any_root()];
        // Liveness is per mm, i.e. per root (CLONE_VM sharers share it).
        let alive: [bool; 3] = kani::any();
        // A root already zapped by the cur/parked pass.
        let pre = any_root();
        let mut seen = Vec::with_capacity(NCPU + 1);
        if pre != 0 {
            seen.push(pre);
        }
        let mut busy_left: [u8; 3] = kani::any();
        let mut visits = [0u8; 3];
        // Round 1, then retries: each Busy consumes one unit of the finite
        // contention budget (fairness), so the loop is bounded.
        for _round in 0..(NCPU as u8 * MAX_BUSY + 1) {
            let busy = sweep_fixture(roots, &mut seen, |r| {
                let k = (r / 0x1000) as usize;
                if !alive[k] {
                    return Visit::Gone;
                }
                if busy_left[k] > 0 && busy_left[k] <= MAX_BUSY && kani::any() {
                    busy_left[k] -= 1;
                    return Visit::Busy;
                }
                visits[k] += 1;
                Visit::Done
            });
            if !busy {
                for &r in roots.iter() {
                    let k = (r / 0x1000) as usize;
                    if r != 0 && alive[k] {
                        assert!(
                            visits[k] == 1 || r == pre,
                            "a running mapper missed by the zap"
                        );
                    }
                }
                for k in 0..3 {
                    assert!(visits[k] <= 1, "address space visited twice");
                }
                return;
            }
        }
        // A Busy round costs budget; at most NCPU*MAX_BUSY such rounds.
        assert!(
            false,
            "retry loop did not terminate within the contention budget"
        );
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_busy_forces_retry() {
        let roots: [u64; NCPU] = [any_root(), any_root()];
        let mut seen = vec![];
        let mut saw_busy = false;
        let busy = sweep_fixture(roots, &mut seen, |_| {
            let v: bool = kani::any();
            if v {
                saw_busy = true;
                Visit::Busy
            } else {
                Visit::Done
            }
        });
        assert_eq!(busy, saw_busy);
    }
}
