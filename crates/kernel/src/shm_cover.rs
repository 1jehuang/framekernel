//! Coverage core of `tasks::shm_zap` (zap a shared-memory window from every
//! address space that maps it): one sweep over the address spaces current on
//! other CPUs (`Sched::running_mm`), and the retry rule around it.
//!
//! Production calls [`sweep`] (in place); the Kani harnesses below drive the
//! same function. Proved (`prove_shm_zap_covers_every_running_mapper`, 2
//! CPUs, CLONE_VM-shared roots, any interleaving of a busy mm lock for up to
//! 1 round per mm, a root already zapped as `cur`/parked):
//! - when the retry loop stops (`busy == false`), every running address
//!   space whose mm is still alive was visited (zapped if it maps the
//!   object) or had already been zapped by the `cur`/parked pass;
//! - no address space is visited twice (shared roots under CLONE_VM are
//!   zapped once);
//! - a busy (contended) mm lock is never skipped silently: it forces another
//!   round (`prove_busy_forces_retry`).
//!
//! Trusted: the caller holds `SCHED` for each round (so `running_mm` and the
//! liveness of each mm are stable within a round), a mapper that starts
//! running between rounds was parked earlier and so already zapped, and a
//! contended mm lock is eventually released (fairness of the retry backoff),
//! and a task that can map shm has its own user root (`pml4 != 0`; root 0
//! is only a kernel-only task on the boot root, which has no user VMAs).

use alloc::vec::Vec;

/// Outcome of trying to visit one running address space.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Visit {
    /// The mm is gone (task exited): nothing maps through it any more.
    Gone,
    /// Its mm lock is held (its owner may wait for `SCHED`): retry later.
    Busy,
    /// Locked and processed (zapped if it maps the object).
    Done,
}

/// One round over `roots` (0 = no running task). Roots in `seen` are skipped;
/// every root `visit` reports [`Visit::Done`] is added to `seen` before the
/// next one is looked at. Returns whether some root was [`Visit::Busy`] (the
/// caller must release `SCHED`, back off and call again).
pub fn sweep(
    roots: impl Iterator<Item = u64>,
    seen: &mut Vec<u64>,
    mut visit: impl FnMut(u64) -> Visit,
) -> bool {
    let mut busy = false;
    for r in roots {
        if r == 0 || seen.contains(&r) {
            continue;
        }
        match visit(r) {
            Visit::Gone => {}
            Visit::Busy => busy = true,
            Visit::Done => seen.push(r),
        }
    }
    busy
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn busy_retries_then_covers_and_shared_root_once() {
        let roots = [0x1000, 0x2000, 0x1000, 0];
        let mut seen = vec![0x3000];
        let mut visits = Vec::new();
        let busy = sweep(roots.iter().copied(), &mut seen, |r| {
            if r == 0x2000 {
                return Visit::Busy;
            }
            visits.push(r);
            Visit::Done
        });
        assert!(busy, "a busy mm lock must force another round");
        assert!(!sweep(roots.iter().copied(), &mut seen, |r| {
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
            let busy = sweep(roots.iter().copied(), &mut seen, |r| {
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
        let busy = sweep(roots.iter().copied(), &mut seen, |_| {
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
