//! The rename move plan (`CowVfs::rename`), Verus-verified in place
//! (crate root `crates/kernel/verus/overlay_move.rs`).
//!
//! `CowVfs::rename` moves `old` and every visible descendant to the same
//! relative position under `new`, one entry at a time (`hide(from)`, then
//! `overlay.insert(to, ..)`). The overlay model (`overlay_step`, op
//! `Rename`) treats that as one simultaneous update whose destinations and
//! vacated sources are disjoint (`rename_wf`). This module computes the
//! destinations and proves exactly the facts that make the sequential loop
//! equal the simultaneous one:
//! - every destination is `rebase(from)`: `new` plus `from`'s suffix after
//!   `old` (`plan`);
//! - no destination is any source, so a later `hide(from)` never erases an
//!   earlier `insert(to)` (`lemma_plan_disjoint`);
//! - distinct sources get distinct destinations, so no insert overwrites
//!   another moved entry (`lemma_rebase_injective`).
//!
//! `plan` re-checks its preconditions (each source is `old` or under it,
//! and the trap facts `rename_decide` enforced) and returns `None` instead
//! of a plan when they fail, so the proofs hold whatever the callers or the
//! containers did.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

extern crate alloc;
use alloc::vec::Vec;

#[cfg(verus_keep_ghost)]
verus! {

/// `p` is strictly below `r`: `r` followed by `/` is a prefix of `p`.
pub open spec fn under_spec(p: Seq<u8>, r: Seq<u8>) -> bool {
    &&& p.len() > r.len()
    &&& p.subrange(0, r.len() as int) == r
    &&& p[r.len() as int] == 0x2f
}

/// `old` itself or anything below it: the names a rename of `old` moves.
pub open spec fn in_tree(p: Seq<u8>, r: Seq<u8>) -> bool {
    p == r || under_spec(p, r)
}

pub open spec fn rebase_spec(f: Seq<u8>, old: Seq<u8>, new: Seq<u8>) -> Seq<u8> {
    new + f.subrange(old.len() as int, f.len() as int)
}

/// The `rename_decide` trap facts that admit a move.
pub open spec fn traps_ok(old: Seq<u8>, new: Seq<u8>) -> bool {
    old != new && !under_spec(new, old) && !under_spec(old, new)
}

/// A destination is `new` or below it.
pub proof fn lemma_rebase_in_new(f: Seq<u8>, old: Seq<u8>, new: Seq<u8>)
    requires in_tree(f, old),
    ensures in_tree(rebase_spec(f, old, new), new),
{
    let t = rebase_spec(f, old, new);
    if f != old {
        assert(t.subrange(0, new.len() as int) =~= new);
        assert(t[new.len() as int] == f[old.len() as int]);
    } else {
        assert(t =~= new);
    }
}

/// Nothing in `new`'s tree is in `old`'s tree when the traps passed.
pub proof fn lemma_trees_disjoint(t: Seq<u8>, old: Seq<u8>, new: Seq<u8>)
    requires in_tree(t, new), traps_ok(old, new),
    ensures !in_tree(t, old),
{
    if in_tree(t, old) {
        if t == new {
            // then new is old (excluded) or under old (excluded)
        } else if t == old {
            // old under new: excluded
        } else {
            // t under both: the shorter root is a prefix of the longer one
            // followed by '/', or they are equal.
            if new.len() == old.len() {
                assert(new =~= t.subrange(0, new.len() as int));
                assert(old =~= t.subrange(0, old.len() as int));
            } else if new.len() < old.len() {
                assert(old.subrange(0, new.len() as int) =~= t.subrange(0, new.len() as int));
                assert(old[new.len() as int] == t[new.len() as int]);
                assert(under_spec(old, new));
            } else {
                assert(new.subrange(0, old.len() as int) =~= t.subrange(0, old.len() as int));
                assert(new[old.len() as int] == t[old.len() as int]);
                assert(under_spec(new, old));
            }
        }
    }
}

/// No destination is a source: the loop's `hide(from)` never erases an
/// earlier `insert(to)`.
pub proof fn lemma_plan_disjoint(f: Seq<u8>, g: Seq<u8>, old: Seq<u8>, new: Seq<u8>)
    requires in_tree(f, old), in_tree(g, old), traps_ok(old, new),
    ensures rebase_spec(f, old, new) != g,
{
    lemma_rebase_in_new(f, old, new);
    lemma_trees_disjoint(rebase_spec(f, old, new), old, new);
}

/// Distinct sources get distinct destinations.
pub proof fn lemma_rebase_injective(f: Seq<u8>, g: Seq<u8>, old: Seq<u8>, new: Seq<u8>)
    requires in_tree(f, old), in_tree(g, old), rebase_spec(f, old, new) == rebase_spec(g, old, new),
    ensures f == g,
{
    let sf = f.subrange(old.len() as int, f.len() as int);
    let sg = g.subrange(old.len() as int, g.len() as int);
    assert((new + sf).subrange(new.len() as int, (new + sf).len() as int) =~= sf);
    assert((new + sg).subrange(new.len() as int, (new + sg).len() as int) =~= sg);
    assert(f =~= old + sf);
    assert(g =~= old + sg);
}

} // verus!

/// `under_spec`: `p` is strictly below `r`.
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == under_spec(p@, r@),
))]
pub fn under(p: &[u8], r: &[u8]) -> bool {
    if p.len() <= r.len() {
        return false;
    }
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= r.len(),
            r.len() < p.len(),
            forall|k: int| 0 <= k < i ==> p@[k] == r@[k],
        decreases r.len() - i,
    ))]
    while i < r.len() {
        if p[i] != r[i] {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(p@.subrange(0, r@.len() as int)[i as int] != r@[i as int]);
            }
            return false; // under: byte mismatch
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(p@.subrange(0, r@.len() as int) =~= r@);
    }
    p[r.len()] == b'/' // under: separator
}

/// `rebase_spec`: `new` followed by `f`'s suffix after `old`.
#[cfg_attr(verus_keep_ghost, verus_spec(t =>
    requires old_len <= f.len(),
    ensures t@ == rebase_spec(f@, f@.subrange(0, old_len as int), new@),
))]
fn rebase(f: &[u8], old_len: usize, new: &[u8]) -> Vec<u8> {
    let mut t: Vec<u8> = Vec::new();
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= new.len(), t@ == new@.subrange(0, i as int),
        decreases new.len() - i,
    ))]
    while i < new.len() {
        t.push(new[i]);
        i += 1;
    }
    let mut j = old_len;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            old_len <= j <= f.len(),
            t@ == new@ + f@.subrange(old_len as int, j as int),
        decreases f.len() - j,
    ))]
    while j < f.len() {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(f@.subrange(old_len as int, j as int).push(f@[j as int])
                =~= f@.subrange(old_len as int, j as int + 1));
        }
        t.push(f[j]);
        j += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(new@.subrange(0, new@.len() as int) =~= new@);
    }
    t
}

/// Destinations for a rename of `old` to `new` moving `froms` (`old` and
/// its visible descendants). `Some` exactly when the trap facts hold and every
/// source is in `old`'s tree; then `tos[i]` is `froms[i]` rebased, no
/// destination is a source, and distinct sources map to distinct
/// destinations (the `rename_wf` facts of the `overlay_step` model).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r is Some) <==> (traps_ok(old@, new@)
            && forall|i: int| 0 <= i < froms.len() ==> in_tree(#[trigger] froms@[i]@, old@)),
        r is Some ==> {
            let tos = r.unwrap();
            &&& traps_ok(old@, new@)
            &&& tos.len() == froms.len()
            &&& forall|i: int| 0 <= i < froms.len() ==> in_tree(#[trigger] froms@[i]@, old@)
            &&& forall|i: int| 0 <= i < froms.len() ==> #[trigger] tos@[i]@ == rebase_spec(froms@[i]@, old@, new@)
            &&& forall|i: int, j: int| 0 <= i < froms.len() && 0 <= j < froms.len()
                ==> #[trigger] tos@[i]@ != #[trigger] froms@[j]@
            &&& forall|i: int, j: int| 0 <= i < froms.len() && 0 <= j < froms.len()
                && #[trigger] froms@[i]@ != #[trigger] froms@[j]@ ==> tos@[i]@ != tos@[j]@
        },
))]
pub fn plan(froms: &[Vec<u8>], old: &[u8], new: &[u8]) -> Option<Vec<Vec<u8>>> {
    if old.len() == new.len() && under_eq(old, new) {
        return None; // plan: same path
    }
    if under(new, old) || under(old, new) {
        return None; // plan: trap
    }
    let mut tos: Vec<Vec<u8>> = Vec::new();
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= froms.len(),
            tos.len() == i,
            traps_ok(old@, new@),
            forall|k: int| 0 <= k < i ==> in_tree(#[trigger] froms@[k]@, old@),
            forall|k: int| 0 <= k < i ==> #[trigger] tos@[k]@ == rebase_spec(froms@[k]@, old@, new@),
        decreases froms.len() - i,
    ))]
    while i < froms.len() {
        let f = &froms[i];
        if !(under(f, old) || (f.len() == old.len() && under_eq(f, old))) {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(!in_tree(froms@[i as int]@, old@));
            }
            return None; // plan: source outside old
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            if f@ != old@ {
                assert(f@.subrange(0, old@.len() as int) == old@);
            } else {
                assert(f@.subrange(0, old@.len() as int) =~= old@);
            }
        }
        tos.push(rebase(f, old.len(), new));
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|a: int, b: int| 0 <= a < froms.len() && 0 <= b < froms.len()
            implies #[trigger] tos@[a]@ != #[trigger] froms@[b]@ by {
            lemma_plan_disjoint(froms@[a]@, froms@[b]@, old@, new@);
        }
        assert forall|a: int, b: int| 0 <= a < froms.len() && 0 <= b < froms.len()
            && #[trigger] froms@[a]@ != #[trigger] froms@[b]@ implies tos@[a]@ != tos@[b]@ by {
            if tos@[a]@ == tos@[b]@ {
                lemma_rebase_injective(froms@[a]@, froms@[b]@, old@, new@);
            }
        }
    }
    Some(tos)
}

/// Byte equality of two equal-length slices.
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    requires a.len() == c.len(),
    ensures b == (a@ == c@),
))]
fn under_eq(a: &[u8], c: &[u8]) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= a.len(), a.len() == c.len(),
            forall|k: int| 0 <= k < i ==> a@[k] == c@[k],
        decreases a.len() - i,
    ))]
    while i < a.len() {
        if a[i] != c[i] {
            return false; // eq: mismatch
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(a@ =~= c@);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn plan_rebases_and_refuses_traps() {
        let froms = vec![b"/a".to_vec(), b"/a/x".to_vec(), b"/a/x/y".to_vec()];
        let tos = plan(&froms, b"/a", b"/b/c").unwrap();
        assert_eq!(
            tos,
            vec![b"/b/c".to_vec(), b"/b/c/x".to_vec(), b"/b/c/x/y".to_vec()]
        );
        assert!(plan(&froms, b"/a", b"/a/z").is_none());
        assert!(plan(&[b"/a/x".to_vec()], b"/a/x", b"/a").is_none());
        assert!(plan(&froms, b"/a", b"/a").is_none());
        assert!(plan(&[b"/ab".to_vec()], b"/a", b"/q").is_none());
        assert!(under(b"/a/b", b"/a") && !under(b"/ab", b"/a") && !under(b"/a", b"/a"));
    }
}
