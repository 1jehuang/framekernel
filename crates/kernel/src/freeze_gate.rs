//! Snapshot freeze gate: may `freeze(FREEZE_TREE)` capture the tree now?
//!
//! Pure policy, used by `linux_abi::tasks::live_snapshot::freeze` under the
//! scheduler lock and model-checked against tree members running on other
//! CPUs (`modelcheck::kernel_freeze`): the freezer captures only once no
//! descendant of `root` is current on any CPU, and holds the scheduler lock
//! from that check through the capture, so no member can be dispatched
//! (dispatch takes the same lock) and no capture sees a torn write.
//!
//! Verus (root `crates/kernel/verus/freeze_gate.rs`): [`immediate`] and
//! [`tree_running`] (the whole decision of [`running_in_tree`]) equal
//! [`spec_tree_running`] for any parked/running lists (reachability through
//! parked parent links, any depth, duplicates and cycles allowed), and the
//! freeze protocol model below ([`FzSt`], [`FzStep`]) proves the capture is
//! quiescent and a thaw reproduces it.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// `x` reaches `root` through at most `n` parked parent links.
pub open spec fn reach(parked: Seq<(i64, i64)>, root: i64, x: i64, n: nat) -> bool
    decreases n,
{
    x == root || (n > 0 && exists|j: int| 0 <= j < parked.len() && #[trigger] parked[j].0 == x
        && reach(parked, root, parked[j].1, (n - 1) as nat))
}

/// `x` is `root` or a parked descendant of it (the snapshot tree).
pub open spec fn in_tree(parked: Seq<(i64, i64)>, root: i64, x: i64) -> bool {
    exists|n: nat| #[trigger] reach(parked, root, x, n)
}

/// Some task other than `root` is current on a CPU with its parent in the tree.
pub open spec fn spec_tree_running(parked: Seq<(i64, i64)>, running: Seq<(i64, i64)>, root: i64) -> bool {
    exists|k: int| 0 <= k < running.len() && running[k].0 != root
        && #[trigger] in_tree(parked, root, running[k].1)
}

pub proof fn lemma_reach_step(parked: Seq<(i64, i64)>, root: i64, j: int, n: nat)
    requires 0 <= j < parked.len(), reach(parked, root, parked[j].1, n),
    ensures reach(parked, root, parked[j].0, n + 1),
{
    assert(reach(parked, root, parked[j].0, n + 1)) by {
        reveal_with_fuel(reach, 2);
    }
}

/// A tree closed under parked children of its members contains every
/// `n`-hop descendant of `root`.
pub proof fn lemma_closed_contains(parked: Seq<(i64, i64)>, root: i64, tree: Seq<i64>, x: i64, n: nat)
    requires
        tree.contains(root),
        forall|j: int| 0 <= j < parked.len() && tree.contains(#[trigger] parked[j].1)
            ==> tree.contains(parked[j].0),
        reach(parked, root, x, n),
    ensures tree.contains(x),
    decreases n,
{
    if x != root {
        let j = choose|j: int| 0 <= j < parked.len() && #[trigger] parked[j].0 == x
            && reach(parked, root, parked[j].1, (n - 1) as nat);
        lemma_closed_contains(parked, root, tree, parked[j].1, (n - 1) as nat);
    }
}

/// Freeze protocol model. `lock` is the scheduler lock held by the
/// freezer; `parked` / `running` are the scheduler lists; `mem` is each
/// task's user-visible state (registers + memory image); `cap` is the
/// captured image of the tree. Other CPUs dispatch and park only without
/// the freezer holding the lock (`ap_dispatch` / `switch_out` take it); a
/// running task other than the freezer (`root`) writes its own state with
/// no lock. The freezer captures only under the lock and only when
/// [`spec_tree_running`] is false (production [`running_in_tree`]).
pub struct FzSt {
    pub lock: bool,
    pub parked: Seq<(i64, i64)>,
    pub running: Seq<(i64, i64)>,
    pub mem: Map<i64, int>,
    pub cap: Option<Map<i64, int>>,
    /// The snapshot handed off when the freezer drops the lock.
    pub saved: Option<Map<i64, int>>,
}

pub enum FzStep {
    Dispatch(int),
    Park(int),
    Write(int, int),
    Lock,
    Unlock,
    Capture,
    Thaw,
}

pub open spec fn is_parked(s: FzSt, x: i64) -> bool {
    exists|j: int| 0 <= j < s.parked.len() && #[trigger] s.parked[j].0 == x
}

pub open spec fn fz_next(s: FzSt, st: FzStep, root: i64) -> Option<FzSt> {
    match st {
        FzStep::Dispatch(j) => if !s.lock && 0 <= j < s.parked.len() {
            Some(FzSt { parked: s.parked.remove(j), running: s.running.push(s.parked[j]), ..s })
        } else { None },
        FzStep::Park(k) => if !s.lock && 0 <= k < s.running.len() {
            Some(FzSt { running: s.running.remove(k), parked: s.parked.push(s.running[k]), ..s })
        } else { None },
        FzStep::Write(k, v) => if 0 <= k < s.running.len() && s.running[k].0 != root
            && !is_parked(s, s.running[k].0) {
            Some(FzSt { mem: s.mem.insert(s.running[k].0, v), ..s })
        } else { None },
        FzStep::Lock => if !s.lock { Some(FzSt { lock: true, cap: None, ..s }) } else { None },
        FzStep::Unlock => if s.lock {
            Some(FzSt { lock: false, cap: None, saved: if s.cap is Some { s.cap } else { s.saved }, ..s })
        } else { None },
        FzStep::Capture => if s.lock && !spec_tree_running(s.parked, s.running, root) {
            Some(FzSt { cap: Some(s.mem), ..s })
        } else { None },
        FzStep::Thaw => if s.lock && s.saved is Some {
            Some(FzSt { mem: s.saved->Some_0, cap: None, ..s })
        } else { None },
    }
}

/// The capture is quiescent and current: while the freezer still holds
/// the lock after capturing, no tree member other than `root` runs and
/// every tree member's state equals the captured image.
pub open spec fn fz_inv(s: FzSt, root: i64) -> bool {
    (s.cap is Some ==> s.lock) && (s.lock && s.cap is Some ==> {
        &&& !spec_tree_running(s.parked, s.running, root)
        &&& forall|x: i64| x != root && #[trigger] in_tree(s.parked, root, x)
            ==> s.mem.dom().contains(x) == s.cap->Some_0.dom().contains(x)
                && (s.mem.dom().contains(x) ==> s.mem[x] == s.cap->Some_0[x])
    })
}

/// A running non-root task that is not parked is outside the tree when
/// nothing in the tree runs.
pub proof fn lemma_writer_outside(s: FzSt, root: i64, k: int)
    requires
        0 <= k < s.running.len(), s.running[k].0 != root, !is_parked(s, s.running[k].0),
        !spec_tree_running(s.parked, s.running, root),
    ensures !in_tree(s.parked, root, s.running[k].0),
{
    if in_tree(s.parked, root, s.running[k].0) {
        let n = choose|n: nat| #[trigger] reach(s.parked, root, s.running[k].0, n);
        reveal_with_fuel(reach, 1);
        assert(n > 0);
        let j = choose|j: int| 0 <= j < s.parked.len() && #[trigger] s.parked[j].0 == s.running[k].0
            && reach(s.parked, root, s.parked[j].1, (n - 1) as nat);
        assert(is_parked(s, s.running[k].0));
    }
}

pub proof fn lemma_fz_step(s: FzSt, st: FzStep, root: i64)
    requires fz_inv(s, root), fz_next(s, st, root) is Some,
    ensures fz_inv(fz_next(s, st, root)->Some_0, root),
{
    let t = fz_next(s, st, root)->Some_0;
    match st {
        FzStep::Write(k, v) => {
            if s.lock && s.cap is Some {
                let w = s.running[k].0;
                lemma_writer_outside(s, root, k);
                assert forall|x: i64| x != root && #[trigger] in_tree(t.parked, root, x)
                    implies t.mem.dom().contains(x) == t.cap->Some_0.dom().contains(x)
                        && (t.mem.dom().contains(x) ==> t.mem[x] == t.cap->Some_0[x]) by {
                    assert(x != w);
                    assert(in_tree(s.parked, root, x));
                }
            }
        },
        FzStep::Dispatch(_) => { assert(fz_inv(t, root)); },
        FzStep::Park(_) => { assert(fz_inv(t, root)); },
        FzStep::Lock => { assert(fz_inv(t, root)); },
        FzStep::Unlock => { assert(fz_inv(t, root)); },
        FzStep::Capture => { assert(fz_inv(t, root)); },
        FzStep::Thaw => { assert(fz_inv(t, root)); },
    }
}

/// Every freeze/thaw trace: after `Capture` and any interleaving of other
/// CPUs' steps, while the freezer holds the lock the tree is quiescent and
/// equals the capture; `Thaw` then reproduces it exactly.
pub proof fn lemma_fz_trace(s: FzSt, steps: Seq<FzStep>, root: i64) -> (t: Option<FzSt>)
    requires fz_inv(s, root),
    ensures t is Some ==> fz_inv(t->Some_0, root),
    decreases steps.len(),
{
    if steps.len() == 0 {
        Some(s)
    } else {
        match fz_next(s, steps[0], root) {
            Some(n) => {
                lemma_fz_step(s, steps[0], root);
                lemma_fz_trace(n, steps.drop_first(), root)
            },
            None => None,
        }
    }
}

/// Restore reproduces the capture: `Unlock` hands the capture off as
/// `saved` unchanged, and after `Thaw` every task is in exactly its saved
/// state.
pub proof fn lemma_thaw_reproduces(s: FzSt, root: i64)
    requires fz_inv(s, root), fz_next(s, FzStep::Thaw, root) is Some,
    ensures fz_next(s, FzStep::Thaw, root)->Some_0.mem == s.saved->Some_0,
        fz_inv(fz_next(s, FzStep::Thaw, root)->Some_0, root),
{
    lemma_fz_step(s, FzStep::Thaw, root);
}

/// `Unlock` after `Capture` hands off exactly the captured image.
pub proof fn lemma_unlock_saves(s: FzSt, root: i64)
    requires s.lock, s.cap is Some,
    ensures fz_next(s, FzStep::Unlock, root)->Some_0.saved == s.cap,
{}

/// Initial state (freezer not holding the lock, nothing captured) satisfies it.
pub proof fn lemma_fz_init(parked: Seq<(i64, i64)>, running: Seq<(i64, i64)>, mem: Map<i64, int>, root: i64)
    ensures fz_inv(FzSt { lock: false, parked, running, mem, cap: None, saved: None }, root),
{}

} // verus!

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == v@.contains(x),
))]
fn contains(v: &[i64], x: i64) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= v.len(), forall|a: int| 0 <= a < i ==> v@[a] != x,
        decreases v.len() - i,
    ))]
    while i < v.len() {
        if v[i] == x {
            return true;
        }
        i += 1;
    }
    false
}

/// The answer from `running` alone, without looking at any parked task:
/// `Some(false)` if nothing but `root` runs, `Some(true)` if a direct child
/// of `root` runs, else `None` (walk the tree).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        forall|parked: Seq<(i64, i64)>| #[trigger] spec_tree_running(parked, running@, root)
            == (r == Some(true)) || r is None,
))]
pub fn immediate(running: &[(i64, i64)], root: i64) -> Option<bool> {
    let mut other_running = false;
    let mut k = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= running.len(),
            forall|a: int| 0 <= a < k ==> running@[a].0 == root || running@[a].1 != root,
            other_running == exists|a: int| 0 <= a < k && running@[a].0 != root,
        decreases running.len() - k,
    ))]
    while k < running.len() {
        let (pid, parent) = running[k];
        if pid != root {
            if parent == root {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert forall|parked: Seq<(i64, i64)>| #[trigger] spec_tree_running(parked, running@, root) by {
                        assert(reach(parked, root, root, 0));
                        assert(in_tree(parked, root, running@[k as int].1));
                    }
                }
                return Some(true);
            }
            other_running = true;
        }
        k += 1;
    }
    if !other_running {
        return Some(false);
    }
    None
}

/// The tree walk: is a non-`root` task current with its parent in the tree
/// (`root` plus parked descendants)? Partial correctness for any input
/// (termination: `tree` holds distinct pids of `parked`, so it is finite).
#[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == spec_tree_running(parked@, running@, root),
))]
pub fn tree_running(parked: &[(i64, i64)], running: &[(i64, i64)], root: i64) -> bool {
    let mut tree: alloc::vec::Vec<i64> = alloc::vec::Vec::new();
    tree.push(root);
    let mut i = 0;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(reach(parked@, root, root, 0));
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= tree.len(),
            tree@.len() >= 1, tree@[0] == root,
            forall|a: int| 0 <= a < tree.len() ==> #[trigger] in_tree(parked@, root, tree@[a]),
            forall|a: int, j: int| #![trigger tree@[a], parked@[j]] 0 <= a < i && 0 <= j < parked.len() && parked@[j].1 == tree@[a]
                ==> tree@.contains(parked@[j].0),
            forall|a: int, k: int| #![trigger tree@[a], running@[k]] 0 <= a < i && 0 <= k < running.len() && running@[k].1 == tree@[a]
                ==> running@[k].0 == root,
    ))]
    while i < tree.len() {
        let parent = tree[i];
        let mut k = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                i < tree.len(), parent == tree@[i as int], k <= running.len(),
                forall|a: int| 0 <= a < tree.len() ==> #[trigger] in_tree(parked@, root, tree@[a]),
                forall|b: int| 0 <= b < k && running@[b].1 == parent ==> #[trigger] running@[b].0 == root,
            decreases running.len() - k,
        ))]
        while k < running.len() {
            if running[k].1 == parent && running[k].0 != root {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(in_tree(parked@, root, tree@[i as int]));
                    assert(in_tree(parked@, root, running@[k as int].1));
                }
                return true;
            }
            k += 1;
        }
        let mut j = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                i < tree.len(), parent == tree@[i as int], j <= parked.len(),
                tree@.len() >= 1, tree@[0] == root,
                forall|a: int| 0 <= a < tree.len() ==> #[trigger] in_tree(parked@, root, tree@[a]),
                forall|a: int, jj: int| #![trigger tree@[a], parked@[jj]] 0 <= a < i && 0 <= jj < parked.len() && parked@[jj].1 == tree@[a]
                    ==> tree@.contains(parked@[jj].0),
                forall|b: int| 0 <= b < j && #[trigger] parked@[b].1 == parent ==> tree@.contains(parked@[b].0),
                forall|a: int, kk: int| #![trigger tree@[a], running@[kk]] 0 <= a < i && 0 <= kk < running.len() && running@[kk].1 == tree@[a]
                    ==> running@[kk].0 == root,
            decreases parked.len() - j,
        ))]
        while j < parked.len() {
            let (pid, pp) = parked[j];
            if pp == parent && !contains(&tree, pid) {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(in_tree(parked@, root, tree@[i as int]));
                    let n = choose|n: nat| #[trigger] reach(parked@, root, parent, n);
                    lemma_reach_step(parked@, root, j as int, n);
                }
                #[cfg(verus_keep_ghost)]
                proof_decl! { let ghost old_tree = tree@; }
                tree.push(pid);
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(tree@[tree@.len() - 1] == pid);
                    assert forall|x: i64| old_tree.contains(x) implies tree@.contains(x) by {
                        let a = choose|a: int| 0 <= a < old_tree.len() && old_tree[a] == x;
                        assert(tree@[a] == x);
                    }
                }
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(tree@.contains(parked@[j as int].0) || parked@[j as int].1 != parent);
            }
            j += 1;
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(tree@.contains(root)) by { assert(tree@[0] == root); }
        assert forall|j: int| 0 <= j < parked.len() && tree@.contains(#[trigger] parked@[j].1)
            implies tree@.contains(parked@[j].0) by {
            let a = choose|a: int| 0 <= a < tree.len() && tree@[a] == parked@[j].1;
        }
        assert forall|k: int| 0 <= k < running.len() && running@[k].0 != root
            implies !#[trigger] in_tree(parked@, root, running@[k].1) by {
            if in_tree(parked@, root, running@[k].1) {
                let n = choose|n: nat| #[trigger] reach(parked@, root, running@[k].1, n);
                lemma_closed_contains(parked@, root, tree@, running@[k].1, n);
                let a = choose|a: int| 0 <= a < tree.len() && tree@[a] == running@[k].1;
            }
        }
    }
    false
}

/// Whether a descendant of `root` is on some CPU right now (not parked).
/// `parked` and `running` yield `(pid, parent pid)`. The verdict is
/// [`immediate`] or else [`tree_running`] (both Verus-verified against
/// [`spec_tree_running`]); parked tasks are not scanned when `running`
/// alone settles it.
#[cfg_attr(verus_keep_ghost, verifier::external)]
pub fn running_in_tree<P, R>(parked: P, running: R, root: i64) -> bool
where
    P: Iterator<Item = (i64, i64)> + Clone,
    R: Iterator<Item = (i64, i64)> + Clone,
{
    let running: alloc::vec::Vec<(i64, i64)> = running.collect();
    if let Some(r) = immediate(&running, root) {
        return r;
    }
    let parked: alloc::vec::Vec<(i64, i64)> = parked.collect();
    tree_running(&parked, &running, root)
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
