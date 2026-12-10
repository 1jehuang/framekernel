//! Pure core of the CoW sharer count ([`crate::cowref`]): the value each
//! atomic RMW step computes, and the frame -> table slot index.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/cowref_step.rs`).
//!
//! Proved for every input and every history (unbounded; the Kani harnesses
//! in `cowref` covered 6 steps):
//! - [`share_step`] never wraps: it refuses at `MAX_EXTRA` and otherwise adds
//!   exactly one; [`put_step`] never underflows: `Last` exactly at 0.
//! - Conservation (`lemma_history`): from a fresh exclusively mapped frame
//!   (count 0, one mapping), over any sequence of steps the count equals
//!   mappings - 1 while mapped, and `Last` is returned exactly once, by the
//!   step that drops the final mapping. So the frame is freed exactly once
//!   and never while mapped. Each step is one successful CAS, so any CPU
//!   interleaving is such a sequence (CAS atomicity: hardware axiom).
//! - [`slot_index`] is `Some(i)` only with `i < len`, and only for frames at
//!   or above `base`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Extra-sharer ceiling (must equal `cowref::MAX_EXTRA`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_EXTRA: u32 = u32::MAX - 1;
/// Frame size.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE: u64 = 4096;

#[cfg(verus_keep_ghost)]
verus! {
/// Contract of [`share_step`] (named for `cow_ledger_model`).
pub open spec fn share_post(cur: u32, r: Option<u32>) -> bool {
    match r {
        None => cur >= MAX_EXTRA,
        Some(n) => cur < MAX_EXTRA && n == cur + 1,
    }
}
/// Contract of [`put_step`] (named for `cow_ledger_model`).
pub open spec fn put_post(cur: u32, r: Option<u32>) -> bool {
    match r {
        None => cur == 0,
        Some(n) => cur > 0 && n == cur - 1,
    }
}
}

/// New count for a `share` CAS from `cur`, or `None` (refuse: copy eagerly).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures share_post(cur, r),
))]
pub fn share_step(cur: u32) -> Option<u32> {
    if cur >= MAX_EXTRA {
        None
    } else {
        Some(cur + 1)
    }
}

/// New count for a `put` CAS from `cur`, or `None`: `cur == 0`, this was the
/// last mapping (no CAS; the caller frees).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures put_post(cur, r),
))]
pub fn put_step(cur: u32) -> Option<u32> {
    if cur == 0 {
        None
    } else {
        Some(cur - 1)
    }
}

/// Table slot of frame `addr` for a table of `len` counts starting at `base`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            None => addr < base || (addr - base) as int / PAGE as int >= len as int,
            Some(i) => base <= addr && i < len && i as int == (addr - base) as int / PAGE as int,
        },
))]
pub fn slot_index(addr: u64, base: u64, len: usize) -> Option<usize> {
    if addr < base {
        return None;
    }
    let idx = (addr - base) / PAGE;
    if idx >= len as u64 {
        None
    } else {
        Some(idx as usize)
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// One mapping operation: `true` = fork alias (share), `false` = drop (put).
pub open spec fn run(ops: Seq<bool>, count: u32, mappings: nat, freed: bool) -> (nat, bool)
    decreases ops.len(),
{
    if ops.len() == 0 || freed {
        (mappings, freed)
    } else if ops[0] {
        if count >= MAX_EXTRA { run(ops.drop_first(), count, mappings, freed) }
        else { run(ops.drop_first(), (count + 1) as u32, mappings + 1, freed) }
    } else if count == 0 {
        run(ops.drop_first(), count, 0, true)
    } else {
        run(ops.drop_first(), (count - 1) as u32, (mappings - 1) as nat, freed)
    }
}

/// Conservation over any history, stepping through the production
/// functions: with count == mappings - 1, every share/put step preserves it
/// and `Last` (None from `put_step`) happens exactly when mappings hits 0.
pub proof fn lemma_step(count: u32, mappings: nat, share: bool)
    requires mappings >= 1, count as nat == mappings - 1,
    ensures
        share && count < MAX_EXTRA ==> (count + 1) as nat == (mappings + 1) - 1,
        !share && count == 0 ==> mappings == 1,
        !share && count > 0 ==> (count - 1) as nat == (mappings - 1) - 1 && mappings - 1 >= 1,
{
}

/// By induction: starting exclusive (count 0, 1 mapping), the invariant
/// holds after any finite history, and once freed the mapping count is 0.
pub proof fn lemma_history(ops: Seq<bool>, count: u32, mappings: nat)
    requires mappings >= 1, count as nat == mappings - 1,
    ensures run(ops, count, mappings, false).1 ==> run(ops, count, mappings, false).0 == 0,
        !run(ops, count, mappings, false).1 ==> run(ops, count, mappings, false).0 >= 1,
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_step(count, mappings, ops[0]);
        if ops[0] {
            if count < MAX_EXTRA {
                lemma_history(ops.drop_first(), (count + 1) as u32, mappings + 1);
            } else {
                lemma_history(ops.drop_first(), count, mappings);
            }
        } else if count > 0 {
            lemma_history(ops.drop_first(), (count - 1) as u32, (mappings - 1) as nat);
        } else {
            lemma_freed_absorbs(ops.drop_first(), count);
        }
    }
}

/// After the free, further steps change nothing (no double free).
pub proof fn lemma_freed_absorbs(ops: Seq<bool>, count: u32)
    ensures run(ops, count, 0, true) == (0nat, true),
    decreases ops.len(),
{
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps() {
        assert_eq!(share_step(0), Some(1));
        assert_eq!(share_step(MAX_EXTRA), None);
        assert_eq!(put_step(0), None);
        assert_eq!(put_step(3), Some(2));
        assert_eq!(slot_index(0x1000, 0x2000, 4), None);
        assert_eq!(slot_index(0x5000, 0x2000, 4), Some(3));
        assert_eq!(slot_index(0x6000, 0x2000, 4), None);
    }
}
