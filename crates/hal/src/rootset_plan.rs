//! Pure decision logic of the per-CPU TLB root set ([`crate::tlb::rootset`]).
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/rootset.rs`).
//! Specs and proofs are attached with `cfg_attr(verus_keep_ghost, ...)` and
//! `verus!` blocks under `cfg(verus_keep_ghost)`, so a normal build sees plain
//! Rust and has no Verus dependency.
//!
//! Protocol (see `docs/PROOF-COVERAGE.md`, "TLB root set"): only the owning CPU
//! writes its slots (`note` before a CR3 load, `prune` right after a full
//! flush of every PCID, in IPI context). Remote initiators read the slots one
//! at a time ([`holds`] is NOT atomic). Soundness of the remote skip needs the
//! guarantee proved here: **a prune never clears or overwrites a slot that
//! holds a root which may still be cached** (`cur` or `last`), so a root that
//! was in slot `j` when a scan started is still in slot `j` when the scan gets
//! there (`lemma_scan_finds_stable_root`). The previous prune moved the kept
//! roots into slots 0 and 1 and then cleared the rest, so a scan that read
//! slot 0 before the move and slot 2 after the clear missed a cached root.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Slots per CPU.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SLOTS: usize = 4;

#[cfg(verus_keep_ghost)]
verus! {

/// Roots that may still be cached right after a full flush: the loaded root
/// and the root a possibly interrupted `note` is about to load.
pub open spec fn keep(r: u64, cur: u64, last: u64, kernel: u64) -> bool {
    r != 0 && r != kernel && (r == cur || r == last)
}

/// Slot `i` after applying `plan` to `snap`.
pub open spec fn applied(snap: [u64; SLOTS], plan: [Option<u64>; SLOTS], i: int) -> u64 {
    match plan@[i] {
        Some(v) => v,
        None => snap@[i],
    }
}

pub open spec fn contains(snap: [u64; SLOTS], plan: [Option<u64>; SLOTS], r: u64) -> bool {
    exists|i: int| 0 <= i < SLOTS && applied(snap, plan, i) == r
}

/// A remote reader scans slot `k` at time `k` (states `ss[0..]`, with owner
/// steps in between). If `r` sits in slot `j` at the start and no owner step
/// removes it from slot `j` (the prune guarantee below, for as long as `r`
/// may be cached), the scan reads `r` at slot `j`.
pub proof fn lemma_scan_finds_stable_root(ss: Seq<Seq<u64>>, r: u64, j: int)
    requires
        0 <= j < SLOTS,
        ss.len() == SLOTS,
        ss[0][j] == r,
        forall|t: int| 0 <= t < SLOTS - 1 && #[trigger] ss[t][j] == r ==> ss[t + 1][j] == r,
    ensures
        ss[j][j] == r,
{
    lemma_stable_until(ss, r, j, j);
}

proof fn lemma_stable_until(ss: Seq<Seq<u64>>, r: u64, j: int, t: int)
    requires
        0 <= t <= j < SLOTS,
        ss.len() == SLOTS,
        ss[0][j] == r,
        forall|u: int| 0 <= u < SLOTS - 1 && #[trigger] ss[u][j] == r ==> ss[u + 1][j] == r,
    ensures
        ss[t][j] == r,
    decreases t,
{
    if t > 0 {
        lemma_stable_until(ss, r, j, t - 1);
    }
}

} // verus!

/// Writes a prune performs after a full flush (slot `i`: `None` = untouched,
/// `Some(v)` = store `v`), and whether the overflow flag may be cleared.
///
/// Proved (Verus): a slot holding a kept root is never written; afterwards
/// every slot is free or holds a kept root; with `clear_ovf`, both `cur` and
/// `last` (when they are kept roots) are present.
#[cfg_attr(verus_keep_ghost, verus_spec(res =>
    ensures
        forall|i: int| 0 <= i < SLOTS && keep(snap@[i], cur, last, kernel) ==> res.0@[i].is_none(),
        forall|i: int| 0 <= i < SLOTS ==> applied(snap, res.0, i) == 0
            || keep(#[trigger] applied(snap, res.0, i), cur, last, kernel),
        res.1 && keep(cur, cur, last, kernel) ==> contains(snap, res.0, cur),
        res.1 && keep(last, cur, last, kernel) ==> contains(snap, res.0, last),
))]
pub fn prune_plan(
    snap: [u64; SLOTS],
    cur: u64,
    last: u64,
    kernel: u64,
) -> ([Option<u64>; SLOTS], bool) {
    let mut plan: [Option<u64>; SLOTS] = [None, None, None, None];
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            0 <= i <= SLOTS,
            forall|k: int| 0 <= k < SLOTS && keep(snap@[k], cur, last, kernel) ==> plan@[k].is_none(),
            forall|k: int| 0 <= k < i ==> (#[trigger] plan@[k] == Some(0u64)
                || (plan@[k].is_none() && (snap@[k] == 0 || keep(snap@[k], cur, last, kernel)))),
            forall|k: int| i <= k < SLOTS ==> #[trigger] plan@[k].is_none(),
        decreases SLOTS - i,
    ))]
    while i < SLOTS {
        let v = snap[i];
        let kept = v != 0 && v != kernel && (v == cur || v == last);
        if !kept && v != 0 {
            plan[i] = Some(0);
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|k: int| 0 <= k < SLOTS implies applied(snap, plan, k) == 0
            || keep(#[trigger] applied(snap, plan, k), cur, last, kernel) by {
            assert(plan@[k] == Some(0u64) || plan@[k].is_none());
        }
    }
    let ok_cur = place(snap, &mut plan, cur, cur, last, kernel);
    let ok_last = place(snap, &mut plan, last, cur, last, kernel);
    (plan, ok_cur && ok_last)
}

/// Make sure the kept root `r` is present, writing it only into a slot that
/// is free after `plan`. `false`: no free slot (keep the overflow flag).
#[cfg_attr(verus_keep_ghost, verus_spec(ok =>
    requires
        r == cur || r == last,
        forall|k: int| 0 <= k < SLOTS && keep(snap@[k], cur, last, kernel) ==> old(plan)@[k].is_none(),
        forall|k: int| 0 <= k < SLOTS ==> applied(snap, *old(plan), k) == 0
            || keep(#[trigger] applied(snap, *old(plan), k), cur, last, kernel),
    ensures
        forall|k: int| 0 <= k < SLOTS && keep(snap@[k], cur, last, kernel) ==> final(plan)@[k].is_none(),
        forall|k: int| 0 <= k < SLOTS ==> applied(snap, *final(plan), k) == 0
            || keep(#[trigger] applied(snap, *final(plan), k), cur, last, kernel),
        forall|x: u64| x != 0 && contains(snap, *old(plan), x) ==> contains(snap, *final(plan), x),
        ok && keep(r, cur, last, kernel) ==> contains(snap, *final(plan), r),
))]
fn place(
    snap: [u64; SLOTS],
    plan: &mut [Option<u64>; SLOTS],
    r: u64,
    cur: u64,
    last: u64,
    kernel: u64,
) -> bool {
    // `cur`/`last` only appear in the spec (which slots must stay untouched).
    let _ = (cur, last);
    if r == 0 || r == kernel {
        return true;
    }
    let mut i = 0;
    let mut free = SLOTS;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            0 <= i <= SLOTS,
            *plan == *old(plan),
            forall|k: int| 0 <= k < SLOTS && keep(snap@[k], cur, last, kernel) ==> old(plan)@[k].is_none(),
            forall|k: int| 0 <= k < SLOTS ==> applied(snap, *old(plan), k) == 0
                || keep(#[trigger] applied(snap, *old(plan), k), cur, last, kernel),
            free == SLOTS || (free < i && applied(snap, *plan, free as int) == 0),
            forall|k: int| 0 <= k < i ==> applied(snap, *plan, k) != r,
        decreases SLOTS - i,
    ))]
    while i < SLOTS {
        let v = match plan[i] {
            Some(w) => w,
            None => snap[i],
        };
        if v == r {
            #[cfg(verus_keep_ghost)]
            proof! { assert(applied(snap, *plan, i as int) == r); }
            return true;
        }
        if v == 0 && free == SLOTS {
            free = i;
        }
        i += 1;
    }
    if free == SLOTS {
        return false;
    }
    #[cfg(verus_keep_ghost)]
    let ghost_before = *plan;
    plan[free] = Some(r);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|x: u64| x != 0 && contains(snap, ghost_before, x) implies contains(snap, *plan, x) by {
            let w = choose|w: int| 0 <= w < SLOTS && applied(snap, ghost_before, w) == x;
            assert(w != free as int);
            assert(applied(snap, *plan, w) == x);
        }
        assert(applied(snap, *plan, free as int) == r);
        assert forall|k: int| 0 <= k < SLOTS implies applied(snap, *plan, k) == 0
            || keep(#[trigger] applied(snap, *plan, k), cur, last, kernel) by {
            if k != free as int {
                assert(applied(snap, *plan, k) == applied(snap, ghost_before, k));
            }
        }
    }
    true
}
