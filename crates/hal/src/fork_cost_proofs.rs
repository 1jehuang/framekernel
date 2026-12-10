//! HAL cost contract for lazily shared page tables (Kani, production
//! `fork_tree` code): the page-table frames munmap and mprotect may need to
//! unshare a fork-shared tree.
//!
//! - `cost_try_unmap_owned_range_le6`: the munmap pre-pass (phase A:
//!   `make_path_private` of both boundary pages, then `drop_covered`)
//!   allocates at most 6 page-table frames (two paths x three levels), and
//!   `drop_covered` none at all.
//! - `cost_try_protect_range_one_per_shared_table`: `unshare_range` (the
//!   mprotect pre-pass) allocates at most one frame per shared link meeting
//!   the range, and none when the shared table is adopted (last holder).
//!
//! The tree is one fork-shared path (root -> L3 -> L2 -> L1 -> leaf) with
//! each link nondeterministically shared or private and each shared table
//! nondeterministically still held by another space (copy) or not (adopt),
//! under any page-aligned range.
use super::fork_tree::{self, ForkMemory};
use super::*;

const C: usize = 8;
const ROOT: u64 = 0x1000;
const L3: u64 = 0x2000;
const L2: u64 = 0x3000;
const L1: u64 = 0x4000;
const LEAF: u64 = 0x10_0000;
const FRESH: u64 = 0x80_0000;
const VA: u64 = (1 << 39) | (2 << 30) | (3 << 21) | (4 << 12);

/// Sparse table memory: the path's few entries plus fresh copies, with
/// ghost counts of page-table frames and user-data frames allocated.
struct Model {
    key: [(u64, usize); C],
    val: [u64; C],
    n: usize,
    pt_allocs: u32,
    leaf_allocs: u32,
}

impl Model {
    fn new() -> Self {
        Self {
            key: [(0, 0); C],
            val: [0; C],
            n: 0,
            pt_allocs: 0,
            leaf_allocs: 0,
        }
    }
}

impl ForkMemory for Model {
    fn alloc_zero(&mut self) -> Result<u64, &'static str> {
        if kani::any() {
            return Err("oom");
        }
        self.pt_allocs += 1;
        Ok(FRESH + 0x1000 * self.pt_allocs as u64)
    }
    fn alloc_leaf(&mut self) -> Result<u64, &'static str> {
        self.leaf_allocs += 1;
        Ok(FRESH + 0x10_0000 + 0x1000 * self.leaf_allocs as u64)
    }
    fn entry(&self, table: u64, index: usize) -> u64 {
        let mut k = 0;
        while k < self.n {
            if self.key[k] == (table, index) {
                return self.val[k];
            }
            k += 1;
        }
        0
    }
    fn set(&mut self, table: u64, index: usize, entry: u64) {
        let mut k = 0;
        while k < self.n {
            if self.key[k] == (table, index) {
                self.val[k] = entry;
                return;
            }
            k += 1;
        }
        if entry == 0 {
            return;
        }
        kani::assume(self.n < C);
        self.key[self.n] = (table, index);
        self.val[self.n] = entry;
        self.n += 1;
    }
    fn copy_leaf(&mut self, _src: u64, _dst: u64) {}
    fn free(&mut self, _frame: u64) {}
    fn fill(&mut self, _dst: u64, _bytes: &[u8]) {}
    fn share(&mut self, _frame: u64) -> bool {
        true
    }
    fn unshare(&mut self, _frame: u64) {}
    fn cow_share(&mut self, _frame: u64) -> bool {
        true
    }
    fn cow_put(&mut self, _frame: u64) -> bool {
        kani::any()
    }
    fn cow_is_shared(&self, _frame: u64) -> bool {
        kani::any()
    }
    fn retire_subtree(&mut self, _table: u64, _level: usize) {}
}

/// `va`'s path, each link shared or private at random. Returns the
/// number of shared links and their spans `(start, len)`.
fn any_tree(m: &mut Model, va: u64) -> [(bool, u64, u64); 3] {
    let link = |t: u64| -> u64 {
        let e = t | FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER;
        if kani::any() {
            crate::pt_share::shared_link(e)
        } else {
            e
        }
    };
    let (e4, e3, e2) = (link(L3), link(L2), link(L1));
    m.set(ROOT, ((va >> 39) & 511) as usize, e4);
    m.set(L3, ((va >> 30) & 511) as usize, e3);
    m.set(L2, ((va >> 21) & 511) as usize, e2);
    m.set(L1, ((va >> 12) & 511) as usize, LEAF | PageFlags::USER_RW.0);
    let span = |shift: u32| (va >> shift << shift, 1u64 << shift);
    let sh = crate::pt_share::is_shared_link;
    let (s4, l4) = span(39);
    let (s3, l3) = span(30);
    let (s2, l2) = span(21);
    [(sh(e4), s4, l4), (sh(e3), s3, l3), (sh(e2), s2, l2)]
}

const B21: u64 = VA >> 21 << 21;
const B30: u64 = VA >> 30 << 30;
const B39: u64 = VA >> 39 << 39;

/// COST try_unmap_owned_range (phase A, `pt_share_hw::prepare_unmap`):
/// <= 6 page-table frames, `drop_covered` allocates nothing, no data frame.
/// Sharing, holders and allocation failures are symbolic; the range is one
/// concrete case per harness (concrete walk bounds keep CBMC tractable).
fn unmap_cost(lo: u64, hi: u64) {
    let mut m = Model::new();
    any_tree(&mut m, VA);
    if fork_tree::make_path_private(&mut m, ROOT, lo, || {}).is_err() {
        return;
    }
    if fork_tree::make_path_private(&mut m, ROOT, hi - 1, || {}).is_err() {
        return;
    }
    let before = m.pt_allocs;
    let _ = fork_tree::drop_covered(&mut m, ROOT, lo, hi);
    assert_eq!(m.pt_allocs, before, "drop_covered allocated");
    assert!(m.pt_allocs <= 6, "munmap pre-pass > 6 table frames");
    assert_eq!(m.leaf_allocs, 0);
}

/// COST try_protect_range (phase A, `fork_tree::unshare_range`): at most
/// one page-table frame per shared link meeting the range.
fn protect_cost(lo: u64, hi: u64) {
    let mut m = Model::new();
    let links = any_tree(&mut m, VA);
    let mut met = 0u32;
    for (shared, s, len) in links {
        if shared && s < hi && s + len > lo {
            met += 1;
        }
    }
    let _ = fork_tree::unshare_range(&mut m, ROOT, lo, hi);
    assert!(
        m.pt_allocs <= met,
        "protect pre-pass > 1 frame per shared table"
    );
    assert_eq!(m.leaf_allocs, 0);
}

// Ranges: one page; partial / whole L1 table; whole L2; whole L3 span;
// a range crossing partial tables at both ends.

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_unmap_page() {
    unmap_cost(VA, VA + 4096);
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_protect_page() {
    protect_cost(VA, VA + 4096);
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_unmap_partial_l1() {
    unmap_cost(B21, VA + 4096);
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_protect_partial_l1() {
    protect_cost(B21, VA + 4096);
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_unmap_whole_l1() {
    unmap_cost(B21, B21 + (1 << 21));
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_protect_whole_l1() {
    protect_cost(B21, B21 + (1 << 21));
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_unmap_whole_l2() {
    unmap_cost(B30, B30 + (1 << 30));
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_protect_whole_l2() {
    protect_cost(B30, B30 + (1 << 30));
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_unmap_whole_l3() {
    unmap_cost(B39, B39 + (1 << 39));
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_protect_whole_l3() {
    protect_cost(B39, B39 + (1 << 39));
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_unmap_crossing() {
    unmap_cost(VA, B30 + (1 << 30) + 4096);
}

/// @proves_module:paging
#[kani::proof]
#[kani::unwind(514)]
fn cost_try_protect_crossing() {
    protect_cost(VA, B30 + (1 << 30) + 4096);
}
