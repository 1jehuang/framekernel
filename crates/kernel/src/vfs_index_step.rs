//! Descent step of the merged VFS path index ([`crate::vfs_index`]).
//!
//! This exact file is compiled by rustc into `kernel` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/kernel/verus/vfs_index_step.rs`).
//! `PathIndex::get_counted` goes one trie level deeper only via
//! [`descend`]; at the last level a branch's children are full-hash
//! collision leaves (`vfs_index::kid_level`). The ghost step counter of
//! that loop is therefore bounded by [`LEVELS`] + 1, whatever the number of
//! CowVfs layers or indexed paths (K-a / K-b3: lookup cost is O(1) in layer
//! depth and workspace size, plus hashing the path once).
//!
//! Verus proves, for every input:
//! * [`descend`] returns `Some(l + 1)` exactly when `l + 1 < LEVELS`, so any
//!   chain `0 -> descend -> descend ...` has at most `LEVELS` levels;
//! * [`chunk`] is a valid child slot (`< 32`) at every level;
//! * [`max_branch_visits`], the loop `get_counted` runs, takes exactly
//!   `LEVELS` steps.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Hash bits consumed per trie level.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BITS: u32 = 5;
/// Trie levels: `LEVELS * BITS >= 64`, so the whole 64-bit hash is used by
/// the last level and only full-hash collisions share a leaf bucket.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LEVELS: u32 = 13;

/// The level below `level`, or `None` when `level` is the last one.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        level + 1 < LEVELS ==> r == Some((level + 1) as u32),
        level + 1 >= LEVELS ==> r.is_none(),
))]
pub fn descend(level: u32) -> Option<u32> {
    if level < LEVELS - 1 {
        Some(level + 1)
    } else {
        None
    }
}

/// Child index (0..32) of `hash` at `level`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires level < LEVELS,
    ensures r < 32,
))]
pub fn chunk(hash: u64, level: u32) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((hash >> ((level * BITS) as u64)) & 31u64) <= 31u64) by (bit_vector);
    }
    ((hash >> (level * BITS) as u64) & 31) as u32
}

/// The ghost-counted bound itself: walking from level 0 with [`descend`]
/// visits at most [`LEVELS`] branch levels (plus one leaf).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == LEVELS))]
pub fn max_branch_visits() -> u32 {
    let mut level: u32 = 0;
    let mut steps: u32 = 1;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant level < LEVELS, steps == level + 1,
        decreases LEVELS - level,
    ))]
    loop {
        match descend(level) {
            Some(l) => {
                level = l;
                steps += 1;
            }
            None => return steps,
        }
    }
}
