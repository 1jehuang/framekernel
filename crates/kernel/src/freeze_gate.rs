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
    let mut tree = alloc::vec![root];
    let mut i = 0;
    while i < tree.len() {
        let parent = tree[i];
        for (pid, pp) in parked.clone() {
            if pp == parent && !tree.contains(&pid) {
                tree.push(pid);
            }
        }
        if running.clone().any(|(pid, pp)| pp == parent && pid != root) {
            return true;
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::running_in_tree;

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
