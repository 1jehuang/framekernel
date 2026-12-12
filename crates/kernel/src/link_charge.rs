//! Disk-delta charge moves of `CowVfs` hard links (`drop_name`,
//! `sync_links`), Verus-verified in place (crate root
//! `crates/kernel/verus/link_charge.rs`).
//!
//! `CowVfs` keeps `delta_bytes == sum(charges)` (every name's bytes,
//! orphans included). A hard-link group's payload is charged once, to one
//! of its names. When a name goes away its charge either moves to a
//! surviving link (`drop_step` with an heir: payload lives on, still
//! charged) or leaves `delta_bytes` (no heir). When one link's payload is
//! replaced or synced, the other links' charges are released (new payload)
//! or folded into the writer (`sync_step`). Verus proves, for any values:
//! - each step preserves `delta == sum(charges)` exactly (no quota bypass:
//!   a surviving payload is never uncharged; no leak: a dropped payload is
//!   never left charged);
//! - steps never underflow or overflow given that invariant;
//! - over histories of ANY length of drop/sync steps on any name indices
//!   the invariant holds (`lemma_history`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Sum of all name charges. `apply` below is, case by case, exactly the
/// `ensures` of the production `drop_step`/`sync_step`.
pub open spec fn sum(s: Seq<usize>) -> int
    decreases s.len(),
{
    if s.len() == 0 { 0 } else { sum(s.drop_last()) + s.last() as int }
}

pub proof fn lemma_sum_update(s: Seq<usize>, i: int, v: usize)
    requires 0 <= i < s.len(),
    ensures sum(s.update(i, v)) == sum(s) - s[i] as int + v as int,
    decreases s.len(),
{
    if i < s.len() - 1 {
        lemma_sum_update(s.drop_last(), i, v);
        assert(s.update(i, v).drop_last() =~= s.drop_last().update(i, v));
    } else {
        assert(s.update(i, v).drop_last() =~= s.drop_last());
    }
}

pub proof fn lemma_elem_le_sum(s: Seq<usize>, i: int)
    requires 0 <= i < s.len(),
    ensures s[i] as int <= sum(s), sum(s) >= 0,
    decreases s.len(),
{
    if s.len() > 0 {
        lemma_sum_nonneg(s.drop_last());
        if i < s.len() - 1 { lemma_elem_le_sum(s.drop_last(), i); }
    }
}

pub proof fn lemma_sum_nonneg(s: Seq<usize>)
    ensures sum(s) >= 0,
    decreases s.len(),
{
    if s.len() > 0 { lemma_sum_nonneg(s.drop_last()); }
}

pub proof fn lemma_pair_le_sum(s: Seq<usize>, i: int, j: int)
    requires 0 <= i < s.len(), 0 <= j < s.len(), i != j,
    ensures s[i] as int + s[j] as int <= sum(s),
{
    lemma_sum_update(s, i, 0);
    lemma_elem_le_sum(s.update(i, 0), j);
}

/// One charge move, on name indices into the charge table.
pub enum Op {
    /// Name `i` goes away; its charge moves to `heir` if a link survives.
    Drop { i: int, heir: Option<int> },
    /// `path`'s entry changed; `other` link's charge is released
    /// (`new_payload`) or folded into `path`.
    Sync { path: int, other: int, new_payload: bool },
}

pub open spec fn op_ok(s: Seq<usize>, op: Op) -> bool {
    match op {
        Op::Drop { i, heir } => 0 <= i < s.len() && match heir {
            Some(h) => 0 <= h < s.len() && h != i,
            None => true,
        },
        Op::Sync { path, other, .. } => 0 <= path < s.len() && 0 <= other < s.len() && path != other,
    }
}

pub open spec fn apply(d: usize, s: Seq<usize>, op: Op) -> (usize, Seq<usize>) {
    match op {
        Op::Drop { i, heir } => match heir {
            Some(h) => (d, s.update(i, 0).update(h, (s[h] + s[i]) as usize)),
            None => ((d - s[i]) as usize, s.update(i, 0)),
        },
        Op::Sync { path, other, new_payload } => if new_payload {
            ((d - s[other]) as usize, s.update(other, 0))
        } else {
            (d, s.update(other, 0).update(path, (s[path] + s[other]) as usize))
        },
    }
}

/// `replace_delta` model.
pub open spec fn replace_spec(used: usize, old: usize, new: usize, limit: usize) -> Option<usize> {
    if old <= used && used as int - old as int + new as int <= limit as int {
        Some((used as int - old as int + new as int) as usize)
    } else { None }
}

/// One serialized disk-delta event (namespace lock): a name's charge
/// replaced (`old` -> `new`; a write, create or rename) or the delta
/// quota rewritten (`vfs_portable` re-basing a moved namespace).
pub enum DeltaOp {
    Replace(usize, usize),
    SetLimit(usize),
}

/// `(delta_bytes, max_delta_bytes, cap)` after `h`. `cap` is ghost: the
/// limit in force, raised to the usage when a limit write lowered it
/// below usage; only a limit write changes it.
pub open spec fn run_delta(u: usize, l: usize, c: int, h: Seq<DeltaOp>) -> (usize, usize, int)
    decreases h.len(),
{
    if h.len() == 0 {
        (u, l, c)
    } else {
        let (u2, l2, c2) = match h[0] {
            DeltaOp::Replace(o, n) => (match replace_spec(u, o, n, l) { Some(v) => v, None => u }, l, c),
            DeltaOp::SetLimit(x) => (u, x, if u >= x { u as int } else { x as int }),
        };
        run_delta(u2, l2, c2, h.drop_first())
    }
}

/// Any interleaving of charge replacements and quota rewrites: usage never
/// exceeds `max(limit, usage when the limit was set)`; an admitted
/// replacement always ends within the limit in force; with no quota
/// rewrite, usage within the limit stays within it.
pub proof fn lemma_delta_limit_race(u: usize, l: usize, c: int, h: Seq<DeltaOp>)
    requires u <= c, l <= c,
    ensures
        run_delta(u, l, c, h).0 <= run_delta(u, l, c, h).2,
        run_delta(u, l, c, h).1 <= run_delta(u, l, c, h).2,
        u <= l && (forall|i: int| 0 <= i < h.len() ==> !(h[i] is SetLimit))
            ==> run_delta(u, l, c, h).0 <= l,
    decreases h.len(),
{
    if h.len() > 0 {
        let (u2, l2, c2) = match h[0] {
            DeltaOp::Replace(o, n) => (match replace_spec(u, o, n, l) { Some(v) => v, None => u }, l, c),
            DeltaOp::SetLimit(y) => (u, y, if u >= y { u as int } else { y as int }),
        };
        lemma_delta_limit_race(u2, l2, c2, h.drop_first());
        if forall|i: int| 0 <= i < h.len() ==> !(h[i] is SetLimit) {
            assert(!(h[0] is SetLimit));
            assert forall|i: int| 0 <= i < h.drop_first().len() implies !(h.drop_first()[i] is SetLimit) by {
                assert(h.drop_first()[i] == h[i + 1]);
            }
        }
    }
}

} // verus!

/// Replace one name's charge (zero for a fresh orphan). Reject inconsistent
/// old accounting as well as an unrepresentable or over-limit result.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == replace_spec(used, old, new, limit),
))]
pub fn replace_delta(used: usize, old: usize, new: usize, limit: usize) -> Option<usize> {
    if old > used || new > limit || used - old > limit - new {
        None
    } else {
        Some((used - old) + new)
    }
}

/// Rename reserves one orphan slot for a still-open destination. If its last
/// handle closes before commit, removing that slot cannot invalidate an
/// admitted rename. Other counts are held fixed by the namespace lock; this
/// checks the arithmetic, not lock coverage or the weak-reference protocol.
#[cfg(verus_keep_ghost)]
verus! {
fn check_rename_last_close(used: usize, displaced: usize, copied: usize, limit: usize)
    requires copied < usize::MAX,
{
    if let Some(reserved) = replace_delta(used, displaced, copied + 1, limit) {
        let closed = replace_delta(used, displaced, copied, limit);
        assert(reserved > 0);
        assert(closed == Some((reserved - 1) as usize));
    }
}
}

/// `drop_name`: name with charge `c` goes away. `heir`: the surviving
/// link's current charge, if any. Returns the new `delta_bytes` and the
/// heir's new charge.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        match heir { Some(h) => c as int + h as int <= delta as int, None => c <= delta },
    ensures
        match heir {
            Some(h) => r.0 == delta && r.1 == Some((h + c) as usize),
            None => r.0 == delta - c && r.1.is_none(),
        }
))]
pub fn drop_step(delta: usize, c: usize, heir: Option<usize>) -> (usize, Option<usize>) {
    match heir {
        Some(h) => (delta, Some(h + c)),
        None => (delta - c, None),
    }
}

/// `sync_links`: another link with charge `other` stops holding the bytes.
/// Returns the new `delta_bytes` and the writer's new charge.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        path as int + other as int <= delta as int,
    ensures
        new_payload ==> r.0 == delta - other && r.1 == path,
        !new_payload ==> r.0 == delta && r.1 == path + other,
))]
pub fn sync_step(delta: usize, path: usize, other: usize, new_payload: bool) -> (usize, usize) {
    if new_payload {
        (delta - other, path)
    } else {
        (delta, path + other)
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Unlink the charged alias, then rewrite through a different surviving
/// link. Folding the heir into the writer before checking quota must give
/// exactly the same admission and usage as replacing the whole group.
fn check_heir_rewrite(used: usize, removed: usize, heir: usize, writer: usize,
                      new: usize, limit: usize)
    requires removed as int + heir as int + writer as int <= used as int,
{
    let (after_drop, inherited) = drop_step(used, removed, Some(heir));
    assert(inherited.is_some());
    if let Some(charge) = inherited {
        let (after_sync, folded) = sync_step(after_drop, writer, charge, false);
        let rewrite = replace_delta(after_sync, folded, new, limit);
        let ghost exact: int = used as int - removed as int - heir as int - writer as int + new as int;
        assert(rewrite == if exact <= limit as int { Some(exact as usize) } else { None });
    }
}

/// A pressure sweep refunds a dead orphan before retrying a write on a
/// different inode. Compose the two production arithmetic functions: even
/// at usize::MAX the retry admits exactly when the remaining charges fit.
fn check_refund_then_replace(used: usize, orphan: usize, old: usize, new: usize, limit: usize)
    requires orphan as int + old as int <= used as int,
{
    let (remaining, _) = drop_step(used, orphan, None);
    let retry = replace_delta(remaining, old, new, limit);
    let ghost exact: int = used as int - orphan as int - old as int + new as int;
    assert(retry == if exact <= limit as int { Some(exact as usize) } else { None });
}

/// One step through the production functions keeps `delta == sum`.
pub proof fn lemma_step(d: usize, s: Seq<usize>, op: Op)
    requires d as int == sum(s), op_ok(s, op),
    ensures apply(d, s, op).0 as int == sum(apply(d, s, op).1),
{
    match op {
        Op::Drop { i, heir } => {
            lemma_elem_le_sum(s, i);
            lemma_sum_update(s, i, 0);
            match heir {
                Some(h) => {
                    lemma_pair_le_sum(s, i, h);
                    lemma_sum_update(s.update(i, 0), h, (s[h] + s[i]) as usize);
                }
                None => {}
            }
        }
        Op::Sync { path, other, new_payload } => {
            lemma_pair_le_sum(s, path, other);
            lemma_sum_update(s, other, 0);
            if !new_payload {
                lemma_sum_update(s.update(other, 0), path, (s[path] + s[other]) as usize);
            }
        }
    }
}

pub open spec fn run(d: usize, s: Seq<usize>, ops: Seq<Op>) -> (usize, Seq<usize>)
    decreases ops.len(),
{
    if ops.len() == 0 { (d, s) } else {
        let (d2, s2) = run(d, s, ops.drop_last());
        if op_ok(s2, ops.last()) { apply(d2, s2, ops.last()) } else { (d2, s2) }
    }
}

/// Any history of link charge moves keeps `delta_bytes == sum(charges)`.
pub proof fn lemma_history(d: usize, s: Seq<usize>, ops: Seq<Op>)
    requires d as int == sum(s),
    ensures run(d, s, ops).0 as int == sum(run(d, s, ops).1),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_history(d, s, ops.drop_last());
        let (d2, s2) = run(d, s, ops.drop_last());
        if op_ok(s2, ops.last()) { lemma_step(d2, s2, ops.last()); }
    }
}

} // verus!
