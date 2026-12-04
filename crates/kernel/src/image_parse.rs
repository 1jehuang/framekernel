//! Index and quota arithmetic of the hostile snapshot-image blob parsers
//! (`live_snapshot::image_io`: objects, orphan page tables, zombies,
//! registers). Verus (`crates/kernel/verus/image_parse.rs`) proves, for
//! blobs and files of ANY length: the orphan page-table walk never indexes
//! past the table or a page body, visits every page of the file exactly
//! once and terminates; the orphan quota `budget` never underflows and the
//! bytes accepted over ANY object sequence never exceed the importer's
//! starting budget; zombie and flag words are accepted only in range.
//! The byte reads themselves go through the Verus `snapshot_reader`
//! contract (`Rd`) or `split_first`/`get`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Page size of image bodies (`snapshot_image::PAGE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PG: usize = 4096;
/// Bytes after a present-page tag: a 32-byte body digest.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DIGEST_BYTES: usize = 32;

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn page_len_spec(len: usize, off: usize) -> usize {
    if len - off < PG { (len - off) as usize } else { PG }
}

pub open spec fn take_spec(budget: usize, n: usize) -> Option<usize> {
    if n > budget { None } else { Some((budget - n) as usize) }
}

/// Budget after a sequence of orphan charges (refused charge stops import).
pub open spec fn budget_run(budget: usize, ns: Seq<usize>) -> Option<usize>
    decreases ns.len(),
{
    if ns.len() == 0 { Some(budget) } else {
        match budget_run(budget, ns.drop_last()) {
            Some(b) => take_spec(b, ns.last()),
            None => None,
        }
    }
}

pub open spec fn sum(ns: Seq<usize>) -> int
    decreases ns.len(),
{
    if ns.len() == 0 { 0 } else { sum(ns.drop_last()) + ns.last() }
}

/// Over ANY orphan sequence an accepted import holds at most `budget`
/// bytes in total and the remaining budget is exactly what is left.
pub proof fn lemma_budget(budget: usize, ns: Seq<usize>)
    ensures match budget_run(budget, ns) {
        Some(b) => sum(ns) + b == budget && sum(ns) <= budget,
        None => true,
    },
    decreases ns.len(),
{
    if ns.len() > 0 { lemma_budget(budget, ns.drop_last()); }
}

/// The orphan page walk `off = 0, off += page_len(len, off)` while
/// `off < len` visits offsets `k * PG` and ends exactly at `len`.
pub open spec fn walk(len: usize, k: nat) -> int { if k * PG < len { (k * PG) as int } else { len as int } }

pub proof fn lemma_walk_step(len: usize, k: nat)
    requires (k * PG) < len,
    ensures (k * PG) + page_len_spec(len, (k * PG) as usize) == walk(len, k + 1),
{
    assert((k + 1) * PG == k * PG + PG) by (nonlinear_arith);
}

} // verus!

/// Orphan page table: bytes the entry after `tag` consumes from a table
/// with `rest` bytes left, or `None` for a bad tag / truncated digest.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (if tag == 0 { Some(0usize) } else if tag == 1 && rest >= DIGEST_BYTES { Some(DIGEST_BYTES) } else { None::<usize> }),
        match r { Some(n) => n <= rest, None => true },
))]
pub const fn orphan_entry(rest: usize, tag: u8) -> Option<usize> {
    if tag == 0 {
        Some(0)
    } else if tag == 1 && rest >= DIGEST_BYTES {
        Some(DIGEST_BYTES)
    } else {
        None
    }
}

/// Bytes of the file page at `off`: a full page, or the tail.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires off < len,
    ensures r == page_len_spec(len, off), 0 < r <= PG, off + r <= len,
))]
pub const fn page_len(len: usize, off: usize) -> usize {
    let left = len - off;
    if left < PG { left } else { PG }
}

/// Charge `n` orphan bytes against the importer's remaining `budget`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == take_spec(budget, n),
))]
pub const fn budget_take(budget: usize, n: usize) -> Option<usize> {
    if n > budget { None } else { Some(budget - n) }
}

/// A 0/1 flag word.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if v == 0 { Some(false) } else if v == 1 { Some(true) } else { None::<bool> }),
))]
pub const fn flag_word(v: u64) -> Option<bool> {
    if v == 0 {
        Some(false)
    } else if v == 1 {
        Some(true)
    } else {
        None
    }
}

/// A zombie record: a known parent, a positive i32 vpid, a u32 status.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (parent < nprocs as u64 && vpid >= 1 && vpid <= 0x7fff_ffff && status <= 0xffff_ffff),
))]
pub const fn zombie_ok(parent: u64, nprocs: usize, vpid: u64, status: u64) -> bool {
    parent < nprocs as u64 && vpid != 0 && vpid <= i32::MAX as u64 && status <= u32::MAX as u64
}
