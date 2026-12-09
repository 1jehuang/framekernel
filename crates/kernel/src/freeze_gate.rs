//! Snapshot freeze gate: may `freeze(FREEZE_TREE)` capture the tree now?
//!
//! Pure policy, used by `linux_abi::tasks::live_snapshot::freeze` under the
//! scheduler lock and model-checked against tree members running on other
//! CPUs (`modelcheck::kernel_freeze`): the freezer captures only once no
//! descendant of `root` is current on any CPU, and holds the scheduler lock
//! from that check through the capture, so no member can be dispatched
//! (dispatch takes the same lock) and no capture sees a torn write.

/// Whether a descendant of `root` is on some CPU right now (not parked).
/// `parked` and `running` yield `(pid, parent pid)`.
pub fn running_in_tree<P, R>(parked: P, running: R, root: i64) -> bool
where
    P: Iterator<Item = (i64, i64)> + Clone,
    R: Iterator<Item = (i64, i64)> + Clone,
{
    // A single active freezer has no remote member to wait for, however
    // large its parked tree. A running direct child already settles the
    // opposite case without consulting any parked task either.
    let mut other_running = false;
    for (pid, parent) in running.clone() {
        if pid != root {
            if parent == root {
                return true;
            }
            other_running = true;
        }
    }
    if !other_running {
        return false;
    }
    let mut tree = alloc::vec![root];
    let mut i = 0;
    while i < tree.len() {
        let parent = tree[i];
        for (pid, pp) in parked.clone() {
            if pp == parent && !tree.contains(&pid) {
                tree.push(pid);
            }
        }
        if parent != root && running.clone().any(|(pid, pp)| pp == parent && pid != root) {
            return true;
        }
        i += 1;
    }
    false
}

// For these immediate cases, even asking the parked iterator for a single
// element is a verification failure. The parked graph need not be modeled.
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn prove_freeze_immediate_skips_parked() {
    let root: i64 = kani::any();
    let running: [(i64, i64); 2] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= running.len());
    let active = &running[..n];
    let direct = active.iter().any(|&(pid, pp)| pid != root && pp == root);
    kani::assume(direct || active.iter().all(|&(pid, _)| pid == root));
    let parked = core::iter::once_with(|| -> (i64, i64) { panic!("parked scan") });
    assert_eq!(
        running_in_tree(parked, active.iter().copied(), root),
        direct
    );
}

#[cfg(test)]
mod tests {
    use super::running_in_tree;

    #[test]
    fn immediate_verdict_does_not_scan_parked_tasks() {
        let parked = core::iter::once_with(|| -> (i64, i64) { panic!("unexpected parked scan") });
        assert!(!running_in_tree(parked.clone(), [(7, 1)].into_iter(), 7));
        assert!(!running_in_tree(parked.clone(), core::iter::empty(), 7));
        assert!(running_in_tree(parked, [(9, 1), (8, 7)].into_iter(), 7));
    }

    #[test]
    fn all_small_freeze_graphs_match_reachability() {
        // Enumerate ordered lists, including duplicates, cycles and empty
        // lists. Each node can be the root by renaming, so use root zero.
        let mut lists = alloc::vec![alloc::vec![]];
        for pid in 0..3 {
            for parent in 0..3 {
                lists.push(alloc::vec![(pid, parent)]);
                for other in 0..3 {
                    for pp in 0..3 {
                        lists.push(alloc::vec![(pid, parent), (other, pp)]);
                    }
                }
            }
        }
        for p in &lists {
            let mut reachable = [true, false, false];
            for _ in 0..2 {
                let prev = reachable;
                for &(pid, parent) in p {
                    reachable[pid as usize] |= prev[parent as usize];
                }
            }
            for r in &lists {
                let expected = r
                    .iter()
                    .any(|&(pid, pp)| pid != 0 && reachable[pp as usize]);
                assert_eq!(
                    running_in_tree(p.iter().copied(), r.iter().copied(), 0),
                    expected,
                    "parked={p:?} running={r:?}"
                );
            }
        }
    }

    #[test]
    fn reverse_ordered_parked_chain_does_not_hide_running_member() {
        // Enumerate a long chain leaf-first so a single forward pass cannot
        // discover every ancestor. An unrelated active peer must not stall it.
        let parked: alloc::vec::Vec<_> = (2..=65).rev().map(|pid| (pid, pid - 1)).collect();
        for parent in 1..=65 {
            let active = [(99, parent), (101, 100)];
            assert!(running_in_tree(
                parked.iter().copied(),
                active.iter().copied(),
                1
            ));
        }
        let unrelated = [(1, 0), (101, 100)];
        assert!(!running_in_tree(
            parked.iter().copied(),
            unrelated.iter().copied(),
            1
        ));
    }

    #[test]
    fn grandchild_running_elsewhere_blocks_freeze() {
        let parked = [(2, 1), (3, 2)];
        assert!(running_in_tree(
            parked.iter().copied(),
            [(4, 3)].iter().copied(),
            1
        ));
        assert!(!running_in_tree(
            parked.iter().copied(),
            [(9, 8)].iter().copied(),
            1
        ));
        // The freezer itself (root) is current: not a blocker.
        assert!(!running_in_tree(
            parked.iter().copied(),
            [(1, 0)].iter().copied(),
            1
        ));
    }
}
