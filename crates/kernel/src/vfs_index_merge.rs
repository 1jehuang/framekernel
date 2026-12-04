//! Merge rule of the CowVfs layer index: unbounded index == walk refinement.
//!
//! This exact file is compiled by rustc into `kernel` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/kernel/verus/vfs_index_merge.rs`).
//! Production uses both decisions:
//! * `CowVfs::snapshot` extends the parent's merged index with each overlay
//!   entry via [`index_edit`] (whiteout removes, anything else inserts);
//! * the reference walk `CowVfs::lookup_walk` interprets each layer's own
//!   entry via [`walk_step`] (newest layer first, a whiteout hides older ones).
//!
//! Verus proves `lemma_index_refines_walk`: for **every** stack of layers (any
//! depth, any keys, any mix of entries and whiteouts) and every path, the
//! index built by folding [`index_edit`] over the layers, oldest first, maps
//! the path to exactly what the walk returns. The exhaustive tests in
//! `vfs::index_refine` remain as the concrete check that `PathIndex`
//! behaves as a map (including under forced hash collisions).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// What one overlay entry does to the merged index of the layer below.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IndexEdit {
    /// A whiteout: the path disappears from the merged view.
    Remove,
    /// A file/dir/symlink entry: it replaces whatever was below.
    Insert,
}

/// The walk's reading of one layer's entry for the looked-up path.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WalkStep {
    /// No entry here: continue to the parent layer.
    Below,
    /// A whiteout: the path is absent, stop.
    Hidden,
    /// An entry: it is the answer, stop.
    Found,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == index_edit_spec(is_whiteout),
))]
pub fn index_edit(is_whiteout: bool) -> IndexEdit {
    match is_whiteout {
        true => IndexEdit::Remove,
        false => IndexEdit::Insert,
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == walk_step_spec(has_entry, is_whiteout),
))]
pub fn walk_step(has_entry: bool, is_whiteout: bool) -> WalkStep {
    if !has_entry {
        WalkStep::Below
    } else if is_whiteout {
        WalkStep::Hidden
    } else {
        WalkStep::Found
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// A layer's own entries: `Some(v)` an entry, `None` a whiteout.
pub type Layer<K, V> = Map<K, Option<V>>;

/// Spec of the merged index of `layers` (index 0 oldest) at path `k`, built
/// the way `snapshot` builds it: each layer's entry for `k`, if any, edits
/// the index of the stack below it via `index_edit` (a map is updated
/// pointwise, so this per-key fold is the whole index).
pub open spec fn index_of<K, V>(layers: Seq<Layer<K, V>>, k: K) -> Option<V>
    decreases layers.len(),
{
    if layers.len() == 0 {
        None
    } else {
        let top = layers.last();
        if !top.contains_key(k) {
            index_of(layers.drop_last(), k)
        } else {
            match index_edit_spec(top[k].is_none()) {
                IndexEdit::Remove => None,
                IndexEdit::Insert => top[k],
            }
        }
    }
}

/// Spec of [`index_edit`] (its `ensures` pins the exec fn to this).
pub open spec fn index_edit_spec(is_whiteout: bool) -> IndexEdit {
    if is_whiteout { IndexEdit::Remove } else { IndexEdit::Insert }
}

/// Spec of [`walk_step`] (its `ensures` pins the exec fn to this).
pub open spec fn walk_step_spec(has_entry: bool, is_whiteout: bool) -> WalkStep {
    if !has_entry { WalkStep::Below } else if is_whiteout { WalkStep::Hidden } else { WalkStep::Found }
}

/// Spec of the reference walk: newest layer first.
pub open spec fn walk<K, V>(layers: Seq<Layer<K, V>>, k: K) -> Option<V>
    decreases layers.len(),
{
    if layers.len() == 0 {
        None
    } else {
        let top = layers.last();
        match walk_step_spec(top.contains_key(k), top.contains_key(k) && top[k].is_none()) {
            WalkStep::Below => walk(layers.drop_last(), k),
            WalkStep::Hidden => None,
            WalkStep::Found => top[k],
        }
    }
}

/// Unbounded refinement: for every layer stack and path, index == walk.
pub proof fn lemma_index_refines_walk<K, V>(layers: Seq<Layer<K, V>>, k: K)
    ensures
        index_of(layers, k) == walk(layers, k),
    decreases layers.len(),
{
    if layers.len() > 0 {
        lemma_index_refines_walk(layers.drop_last(), k);
    }
}

} // verus!
