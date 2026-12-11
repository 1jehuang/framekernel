//! HAL cost contract, page-table half (Kani, production `walk::*_in` code).
//!
//! Ghost cost counters: a `TableMemory` model that counts every page-table
//! entry read, entry write and table-frame allocation (the expensive effects a
//! walk can have: cache-missing loads, stores the MMU must observe, and
//! zeroed 4 KiB frames). Each harness proves an EXACT or tight bound on those
//! counters for one production primitive, so a regression that adds a walk,
//! a redundant write, or an avoidable table allocation fails the proof.
//! Rows: docs/PROOF-COVERAGE.md, "Performance (cost contract)".
use super::walk::*;
use super::*;

const N: usize = 6;
const C: usize = 8;

/// Sparse bounded page-table memory with ghost cost counters.
struct Costed {
    key: [(u64, usize); C],
    val: [u64; C],
    n: usize,
    used: usize,
    reads: core::cell::Cell<u32>,
    writes: u32,
    allocs: u32,
}

impl Costed {
    fn new() -> Self {
        Self {
            key: [(0, 0); C],
            val: [0; C],
            n: 0,
            used: 1,
            reads: core::cell::Cell::new(0),
            writes: 0,
            allocs: 0,
        }
    }
    fn reset_cost(&mut self) {
        self.reads.set(0);
        self.writes = 0;
        self.allocs = 0;
    }
    fn get(&self, table: u64, index: usize) -> u64 {
        assert!(table % 4096 == 0 && table >= 0x1000);
        assert!(table / 0x1000 <= self.used as u64 && index < 512);
        let mut k = 0;
        while k < self.n {
            if self.key[k] == (table, index) {
                return self.val[k];
            }
            k += 1;
        }
        0
    }
}

impl TableMemory for Costed {
    fn read(&self, table: u64, index: usize) -> u64 {
        // `read` takes &self: count through a ghost cell.
        self.reads.set(self.reads.get() + 1);
        self.get(table, index)
    }
    fn write(&mut self, table: u64, index: usize, entry: u64) {
        let _ = self.get(table, index);
        self.writes += 1;
        let mut k = 0;
        while k < self.n {
            if self.key[k] == (table, index) {
                self.val[k] = entry;
                return;
            }
            k += 1;
        }
        assert!(self.n < C);
        self.key[self.n] = (table, index);
        self.val[self.n] = entry;
        self.n += 1;
    }
    fn alloc_table(&mut self) -> Option<u64> {
        if self.used == N || kani::any() {
            return None;
        }
        self.used += 1;
        self.allocs += 1;
        Some(0x1000 * self.used as u64)
    }
}

const ROOT: u64 = 0x1000;

fn any_page() -> u64 {
    let va: u64 = kani::any();
    kani::assume(va & 4095 == 0);
    va
}
fn any_frame() -> u64 {
    let pa: u64 = kani::any();
    kani::assume(pa > 0x1000 * N as u64);
    pa
}

/// Number of missing intermediate levels on the walk to `va`'s leaf table.
fn missing_levels(m: &Costed, va: u64) -> u32 {
    let mut t = ROOT;
    let mut missing = 0;
    let mut present = true;
    for idx in [p4_index(va), p3_index(va), p2_index(va)] {
        if present {
            let e = m.get(t, idx);
            if e & FLAG_PRESENT != 0 {
                t = e & ADDR;
                continue;
            }
            present = false;
        }
        missing += 1;
    }
    missing
}

/// @proves_module:paging
/// COST map_4k: one 4-level walk. reads <= 4, writes <= 4, and on success
/// allocs == exactly the number of missing levels (never a spare table,
/// never re-allocating an existing one) and the leaf is written once.
#[kani::proof]
#[kani::unwind(10)]
fn cost_map_4k_exact() {
    let mut m = Costed::new();
    let va = any_page();
    let need = missing_levels(&m, va);
    let r = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    assert!(m.reads.get() <= 4);
    assert!(m.writes <= 4);
    assert!(m.allocs <= 3);
    if r.is_ok() {
        assert_eq!(m.allocs, need);
        assert_eq!(m.reads.get(), 4);
    }
}

/// @proves_module:paging
/// NO AVOIDABLE WORK map_4k: remapping a page whose tables exist (same
/// privilege) costs exactly 4 reads, 1 write (the leaf), 0 allocations.
#[kani::proof]
#[kani::unwind(10)]
fn cost_remap_populated_is_one_write() {
    let mut m = Costed::new();
    let va = any_page();
    let flags = PageFlags(kani::any());
    kani::assume(map_4k_in(&mut m, ROOT, va, any_frame(), flags).is_ok());
    m.reset_cost();
    let r = map_4k_in(&mut m, ROOT, va, any_frame(), flags);
    if r.is_ok() {
        assert_eq!(m.allocs, 0);
        assert_eq!(m.writes, 1);
        assert_eq!(m.reads.get(), 4);
    }
}

/// @proves_module:paging
/// COST unmap_4k: never allocates, reads <= 4, and writes exactly once iff
/// a leaf was removed (no write on a miss).
#[kani::proof]
#[kani::unwind(10)]
fn cost_unmap_4k_exact() {
    let mut m = Costed::new();
    let va = any_page();
    if kani::any() {
        let _ = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    }
    let probe = if kani::any() { va } else { any_page() };
    m.reset_cost();
    let r = unmap_4k_entry_in(&mut m, ROOT, probe);
    assert_eq!(m.allocs, 0);
    assert!(m.reads.get() <= 4);
    assert_eq!(m.writes, u32::from(r.is_some()));
}

/// @proves_module:paging
/// COST lookup/translate: pure, <= 4 reads, no writes, no allocations.
#[kani::proof]
#[kani::unwind(10)]
fn cost_lookup_read_only() {
    let mut m = Costed::new();
    let va = any_page();
    let _ = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    m.reset_cost();
    let _ = lookup_in(&m, ROOT, if kani::any() { va } else { any_page() });
    assert!(m.reads.get() <= 4);
    assert_eq!((m.writes, m.allocs), (0, 0));
}

/// @proves_module:paging
/// NO AVOIDABLE WORK protect_page (one page of mprotect): one walk (<= 4
/// reads), no allocation, no write when no live leaf exists, and exactly
/// one store (the leaf) when the ancestors already carry the USER bit.
/// Before this proof the leaf was unmapped and remapped: 8 reads, 2 writes.
#[kani::proof]
#[kani::unwind(10)]
fn cost_protect_page_one_walk() {
    let mut m = Costed::new();
    let va = any_page();
    let flags = PageFlags(kani::any());
    let mapped = kani::any()
        && map_4k_in(
            &mut m,
            ROOT,
            va,
            any_frame(),
            PageFlags(flags.0 | FLAG_USER),
        )
        .is_ok();
    m.reset_cost();
    let r = protect_page_in(&mut m, ROOT, va, flags);
    assert_eq!(m.allocs, 0);
    assert!(m.reads.get() <= 4);
    if r.is_none() {
        assert_eq!(m.writes, 0);
    } else {
        assert!(mapped);
        assert_eq!(m.writes, 1);
    }
}

/// @proves_module:mm
/// ZERO EXACTLY ONCE (production `mm::scrub_before_exposure`, the body of
/// `alloc_frame`, `alloc_frame_charged`, `alloc_contiguous`): an issued run
/// of `count` frames is scrubbed exactly `count` times, each frame exactly
/// once and in order; a failed allocation scrubs nothing. Callers must not
/// re-zero (gate: scripts/check-no-double-zero.py).
#[kani::proof]
#[kani::unwind(8)]
fn cost_fresh_frame_zeroed_exactly_once() {
    let count = u64::from(kani::any::<u8>() % 4);
    let mut info = crate::boot::BootInfo::empty();
    info.push_usable_region(0x10_0000, 3 * 4096);
    let mut fa = crate::mm::FrameAllocator::empty();
    fa.init_from_boot_info(&info);
    // Production issue step (`alloc_contiguous`, `alloc_frame` when count==1).
    let issued = fa.alloc_contiguous(count).ok_or(());
    let ok = issued.is_ok();
    let head = issued.as_ref().map(|f| f.addr()).unwrap_or(0);
    let mut n = 0u64;
    let r = crate::mm::scrub_before_exposure(issued, count, |f| {
        assert_eq!(f.addr(), head + n * 4096);
        n += 1;
    });
    assert_eq!(r.is_ok(), ok);
    assert_eq!(n, if ok { count } else { 0 });
}

/// @proves_module:tlb
/// ONE INVLPG PER PAGE (production `tlb::plan_local`, run by
/// `flush_page_local` and the shootdown initiator's local flush): for any
/// caps, PCID and va, the executed ops contain at most one `invlpg`, never
/// the same op twice, at most one full flush and nothing besides it, and
/// still cover every op `plan_local_dual` planned (each dropped op equals or
/// is subsumed by a kept one).
#[kani::proof]
#[kani::unwind(4)]
fn cost_tlb_local_flush_one_op_per_page() {
    use crate::tlb::FlushOp;
    let c = crate::tlb::FlushCaps {
        pcide: kani::any(),
        invpcid: kani::any(),
    };
    let (va, cur): (u64, u16) = (kani::any(), kani::any());
    let plan = crate::tlb::plan_local(c, va, cur);
    let ops = plan.ops();
    assert!(!ops.is_empty() && ops.len() <= 2);
    let invlpgs = ops
        .iter()
        .filter(|o| matches!(o, FlushOp::Invlpg(_)))
        .count();
    assert!(invlpgs <= 1);
    if ops.len() == 2 {
        assert!(ops[0] != ops[1]);
        assert!(!ops.contains(&FlushOp::Cr4PgeToggle));
    }
    for want in crate::tlb::plan_local_dual(c, va, cur) {
        assert!(ops.contains(&want) || ops == [FlushOp::Cr4PgeToggle]);
    }
    if !c.pcide {
        assert_eq!(ops, [FlushOp::Invlpg(va)]);
    }
}

/// @proves_module:paging
/// H9 (production `pcid::switch_cr3`, the one value `switch_pml4` writes):
/// one CR3 load whose address is the root; with PCIDE and a tagged root it
/// carries NOFLUSH and that PCID (no TLB flush); NOFLUSH or PCID bits never
/// appear without PCIDE or for an untagged root (which must flush).
#[kani::proof]
fn cost_switch_pml4_one_cr3_no_flush_when_tagged() {
    use crate::paging::pcid::{CR3_NOFLUSH, MAX_KPCID, switch_cr3};
    let (phys, on): (u64, bool) = (kani::any(), kani::any());
    let lookup: Option<u16> = kani::any();
    let (cr3, p) = switch_cr3(phys, lookup, on);
    let root = phys & 0x000F_FFFF_FFFF_F000;
    assert_eq!(cr3 & 0x000F_FFFF_FFFF_F000, root);
    let tagged = matches!(lookup, Some(k) if on && k >= 1 && k <= MAX_KPCID);
    if tagged {
        assert_eq!(cr3, root | p as u64 | CR3_NOFLUSH);
        assert_eq!(Some(p), lookup);
    } else {
        assert_eq!(cr3, root);
    }
}

/// @proves_module:paging
/// COST leaf lookup (production `leaf_entry_in`, the walk of
/// `read_prot_none_page`): pure, one walk (<= 4 reads), no write or alloc.
#[kani::proof]
#[kani::unwind(10)]
fn cost_leaf_entry_read_only() {
    let mut m = Costed::new();
    let va = any_page();
    let _ = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    m.reset_cost();
    let _ = leaf_entry_in(&m, ROOT, if kani::any() { va } else { any_page() });
    assert!(m.reads.get() <= 4);
    assert_eq!((m.writes, m.allocs), (0, 0));
}

/// @proves_module:paging
/// COST absent span (production `walk::absent_span_pages`, run by
/// `absent_span_pages`, `move_range` and `unmap_owned_range` to skip holes):
/// pure, at most the 3 upper-level reads, and 0 reads for a rejected
/// (misaligned or non-canonical) address.
#[kani::proof]
#[kani::unwind(10)]
fn cost_absent_span_read_only() {
    let mut m = Costed::new();
    let va = any_page();
    let _ = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    m.reset_cost();
    let probe: u64 = if kani::any() { va } else { kani::any() };
    let _ = super::walk::absent_span_pages(&m, ROOT, probe);
    assert!(m.reads.get() <= 3);
    if probe & 4095 != 0 || !is_canonical_address(probe) {
        assert_eq!(m.reads.get(), 0);
    }
    assert_eq!((m.writes, m.allocs), (0, 0));
}

/// @proves_module:paging
/// COST occupied_mask (production `occupied_mask_in`): pure. A window inside
/// one leaf table costs one upper walk plus one read per page (3 + n); any
/// other window costs at most two walks per page; n is clamped to 64.
#[kani::proof]
#[kani::unwind(10)]
fn cost_occupied_mask_bounded() {
    let mut m = Costed::new();
    let va = any_page();
    let _ = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    m.reset_cost();
    let start: u64 = if kani::any() { va } else { kani::any() };
    let n = u64::from(kani::any::<u8>() % 4);
    let _ = occupied_mask_in(&m, ROOT, start, n);
    assert_eq!((m.writes, m.allocs), (0, 0));
    let last = start.wrapping_add(n.saturating_sub(1) * 0x1000);
    let one_table = n > 0
        && start & 4095 == 0
        && last >= start
        && is_canonical_address(start)
        && is_canonical_address(last)
        && start >> 21 == last >> 21;
    if one_table {
        assert!(m.reads.get() as u64 <= 3 + n);
    } else {
        assert!(m.reads.get() as u64 <= 8 * n);
    }
}

/// @proves_module:paging
/// COST move_range per page (production `prepare_move_in` + `commit_move_in`): a hole costs one
/// walk and no write; a move costs at most two walks, one table per
/// missing destination level, and exactly two leaf stores when the
/// destination tables already exist (clear src, install dst after acknowledgement).
#[kani::proof]
#[kani::unwind(10)]
fn cost_move_page_bounded() {
    let mut m = Costed::new();
    let src = any_page();
    let dst = any_page();
    let mapped =
        kani::any() && map_4k_in(&mut m, ROOT, src, any_frame(), PageFlags(kani::any())).is_ok();
    let need = missing_levels(&m, dst);
    m.reset_cost();
    let r = prepare_move_in(&mut m, ROOT, src, dst);
    if let Ok(Some(ref p)) = r {
        assert!(commit_move_in(&mut m, core::slice::from_ref(p), |_| true).is_ok());
    }
    // Four source reads, then at most four destination reads. Commit uses the saved slots.
    assert!(m.reads.get() <= 8);
    assert!(m.allocs <= need && m.allocs <= 3);
    assert!(m.writes <= m.allocs + 2);
    match r {
        Ok(None) => {
            assert!(m.reads.get() <= 4);
            assert_eq!((m.writes, m.allocs), (0, 0));
        }
        Ok(Some(_)) => {
            assert!(mapped);
            if need == 0 {
                assert_eq!((m.writes, m.allocs), (2, 0));
            }
        }
        Err(_) => {}
    }
}

/// @proves_module:paging
/// COST map_4k_shared / map_4k_shm (production `map_4k_soft_in` with
/// software leaf bits): one walk, <= 4 reads, <= 4 writes, allocations
/// exactly the missing levels on success, and a single leaf store when the
/// tables already exist. The caller flushes only if a present leaf was
/// replaced (`old & FLAG_PRESENT`), i.e. at most one shootdown per call.
#[kani::proof]
#[kani::unwind(10)]
fn cost_map_4k_soft_exact() {
    let mut m = Costed::new();
    let va = any_page();
    if kani::any() {
        let _ = map_4k_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()));
    }
    let need = missing_levels(&m, va);
    m.reset_cost();
    let soft = if kani::any() { FLAG_SHARED } else { 0 };
    let r = map_4k_soft_in(&mut m, ROOT, va, any_frame(), PageFlags(kani::any()), soft);
    assert!(m.reads.get() <= 4);
    assert!(m.writes <= 4);
    if r.is_ok() {
        assert_eq!(m.allocs, need);
        assert_eq!(m.reads.get(), 4);
        if need == 0 {
            assert_eq!(m.writes, 1);
        }
    }
}

/// @proves_module:paging
/// COST retire_stale (production `tlb_retire::{may_retire, reclaim_leaf}`,
/// the whole body of `retire_stale`): O(1), no table access, and at most one
/// frame released, only when the covering flush was acknowledged, covered
/// the leaf's root and began after the leaf was cleared.
#[kani::proof]
fn cost_retire_stale_releases_at_most_one() {
    use crate::tlb_retire::{Reclaim, may_retire, reclaim_leaf};
    let (entry, seq, root, aseq, aroot, ok): (u64, u64, u64, u64, u64, bool) = (
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
    let acked = may_retire(seq, root, aseq, aroot, ok);
    match reclaim_leaf(entry, acked) {
        Reclaim::Leak => assert!(!acked || entry & (FLAG_PRESENT | (1 << 10)) == 0),
        Reclaim::Owned(a) | Reclaim::Shared(a) => {
            assert!(ok && root == aroot && seq < aseq);
            assert_eq!(a, entry & ADDR);
        }
    }
}

/// @proves_module:mm
/// COST dealloc_frame / dealloc_frames (production
/// `FrameAllocator::dealloc_frame(s)`): each call returns at most one frame
/// to the pool (`allocated_frames` drops by exactly the reclaimed count);
/// a double free reclaims nothing and changes no count.
#[kani::proof]
#[kani::unwind(8)]
fn cost_dealloc_one_frame_per_call() {
    let mut info = crate::boot::BootInfo::empty();
    info.push_usable_region(0x10_0000, 3 * 4096);
    let mut fa = crate::mm::FrameAllocator::empty();
    fa.init_from_boot_info(&info);
    let Some(f) = fa.alloc_frame() else { return };
    // A second live frame, so a double decrement cannot hide in saturation.
    let Some(_g) = fa.alloc_frame() else { return };
    let addr = f.addr();
    let before = fa.allocated_frames();
    let n = fa.dealloc_frames([f]);
    assert_eq!(n, 1);
    assert_eq!(fa.allocated_frames(), before - n as u64);
    let again = crate::mm::PhysFrame::from_cleared_leaf(addr);
    let mid = fa.allocated_frames();
    assert_eq!(fa.dealloc_frames([again]), 0);
    assert_eq!(fa.allocated_frames(), mid);
}

/// @proves_module:mm
/// COST zero_frame: one counted page zeroing (`Cost::PageZeroed`) per call
/// for an admitted frame, never two.
#[kani::proof]
#[kani::unwind(260)]
fn cost_zero_frame_counts_once() {
    use crate::cost::{Cost, OP_OTHER, get, set_enabled};
    let mut info = crate::boot::BootInfo::empty();
    info.push_usable_region(0x10_0000, 4096);
    let mut fa = crate::mm::FrameAllocator::empty();
    fa.init_from_boot_info(&info);
    let Some(f) = fa.alloc_frame() else { return };
    set_enabled(true);
    let before = get(OP_OTHER as usize, Cost::PageZeroed);
    crate::mm::zero_frame(&f);
    assert_eq!(get(OP_OTHER as usize, Cost::PageZeroed), before + 1);
}
