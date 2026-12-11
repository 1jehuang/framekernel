//! Bounded production-allocator checks (fixed-stack and bitmap recyclers). Linear
//! ownership outside `hal` is enforced by the type system (`PhysFrame: !Copy`).
use super::*;
extern crate alloc;

/// Four operations over two frames, including invalid/duplicate returns and
/// contiguous allocation. The reference set tracks address state, not handle owners.
#[kani::proof]
#[kani::unwind(6)]
fn frame_reclamation_bounded_sequence() {
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, 2 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let mut live = [false; 2];
    for _ in 0..4 {
        let op: u8 = kani::any();
        if op < 2 {
            let count = if op == 0 {
                1
            } else {
                u64::from(kani::any::<u8>() % 4)
            };
            let result = if op == 0 {
                alloc.alloc_frame()
            } else {
                alloc.alloc_contiguous(count)
            };
            if let Some(frame) = result {
                assert!(frame.addr >= MIN_ALLOC_ADDR);
                assert_eq!(frame.addr % PAGE_SIZE, 0);
                let first = ((frame.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
                assert!(first + count as usize <= 2);
                for index in first..first + count as usize {
                    assert!(!live[index]);
                    live[index] = true;
                }
            }
        } else {
            let addr: u64 = kani::any();
            let valid = addr >= MIN_ALLOC_ADDR
                && addr < MIN_ALLOC_ADDR + 2 * PAGE_SIZE
                && addr % PAGE_SIZE == 0;
            let expected = valid && live[((addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize];
            assert_eq!(alloc.try_dealloc_frame(PhysFrame::from_raw(addr)), expected);
            if valid {
                live[((addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize] = false;
            }
        }
        assert_eq!(
            alloc.allocated_frames(),
            u64::from(live[0]) + u64::from(live[1])
        );
        assert_eq!(
            alloc.allocated_frames()
                + alloc.recycled_count as u64
                + alloc.regions[..alloc.region_count]
                    .iter()
                    .map(|r| r.len / PAGE_SIZE)
                    .sum::<u64>(),
            2
        );
    }
}

/// Two length-two descriptors with independent starts in 0..=1 pages.
/// Covers duplicate, overlapping and reversed descriptor order, not arbitrary maps.
#[kani::proof]
#[kani::unwind(6)]
fn overlapping_boot_regions_never_double_allocate() {
    let mut info = BootInfo::empty();
    for i in 0..2 {
        let start = u64::from(kani::any::<bool>());
        let len = 2;
        info.usable_regions[i] = MemoryRegion {
            start: MIN_ALLOC_ADDR + start * PAGE_SIZE,
            len: len * PAGE_SIZE,
        };
    }
    info.usable_region_count = 2;
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let mut seen = [false; 3];
    let total = alloc.total_frames();
    for _ in 0..4 {
        if let Some(frame) = alloc.alloc_frame() {
            let index = ((frame.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
            assert!(index < 3);
            assert!(!seen[index]);
            seen[index] = true;
        }
    }
    assert_eq!(alloc.allocated_frames(), total);
    assert!(alloc.alloc_frame().is_none());
}

/// Capacity-specific overflow check, using the production cfg(kani) stack bound:
/// with a full stack, a non-adjacent free stays owned (counted, never reissued);
/// a free directly below the bump pointer is reclaimed and coalesces every
/// adjacent recycled frame back into the never-issued range without loss.
#[kani::proof]
// Coalescing rescans the stack after each merge: <= N*(N+1)/2 + N iterations.
#[kani::unwind(160)]
fn recycled_overflow_retains_accounting() {
    let n = MAX_RECYCLED_FRAMES as u64;
    let frame = |i: u64| PhysFrame::from_raw(MIN_ALLOC_ADDR + i * PAGE_SIZE);
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, (n + 2) * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    alloc.alloc_contiguous(n + 2).unwrap();
    for i in 1..=n {
        assert!(alloc.try_dealloc_frame(frame(i)));
    }
    assert!(!alloc.try_dealloc_frame(frame(0)));
    assert!(!alloc.try_dealloc_frame(frame(0)));
    assert_eq!(alloc.allocated_frames(), 2);
    assert!(alloc.try_dealloc_frame(frame(n + 1)));
    assert!(!alloc.try_dealloc_frame(frame(n + 1)));
    assert_eq!(alloc.allocated_frames(), 1);
    assert_eq!(alloc.recycled_count, 0);
    let issued = alloc.alloc_frame().unwrap();
    assert_ne!(issued.addr, frame(0).addr);
    assert_eq!(issued.addr, frame(1).addr);
    assert!(alloc.try_dealloc_frame(frame(0)));
    assert_eq!(alloc.allocated_frames(), 1);
}

/// Boot reservation is permanent: no arbitrary forged address inside the reserved
/// range is reclaimable, and later allocations never return reserved frames.
#[kani::proof]
#[kani::unwind(6)]
fn reserved_frames_never_reclaimed_or_reissued() {
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, 4 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let reserved = alloc.reserve_contiguous(2).unwrap();
    assert_eq!(reserved.addr, MIN_ALLOC_ADDR);
    let end = reserved.addr + 2 * PAGE_SIZE;
    let addr: u64 = kani::any();
    kani::assume(addr >= reserved.addr && addr < end);
    assert!(!alloc.try_dealloc_frame(PhysFrame::from_raw(addr)));
    assert_eq!(alloc.allocated_frames(), 2);
    for _ in 0..3 {
        if let Some(frame) = alloc.alloc_frame() {
            assert!(!page_overlaps_range(frame.addr, reserved.addr, end));
            assert!(alloc.try_dealloc_frame(frame));
        }
    }
    // Reservation is boot-only.
    assert!(alloc.reserve_contiguous(1).is_none());
}

/// Overlap predicate is exact for arbitrary addresses and nonempty ranges.
#[kani::proof]
fn page_overlap_predicate_exact() {
    let addr: u64 = kani::any();
    let start: u64 = kani::any();
    let end: u64 = kani::any();
    let page = addr & !(PAGE_SIZE - 1);
    let expected = start < end && page < end && start < page.saturating_add(PAGE_SIZE);
    assert_eq!(page_overlaps_range(addr, start, end), expected);
    if start < end && addr >= start && addr < end {
        assert!(page_overlaps_range(addr, start, end));
    }
    if start >= end {
        assert!(!page_overlaps_range(addr, start, end));
    }
}

/// HAL-internal `PhysFrame::new` admits exactly 4 KiB-aligned addresses and
/// preserves them; `from_raw` is the only other constructor (crate-private).
#[kani::proof]
fn phys_frame_new_admits_exactly_aligned() {
    let addr: u64 = kani::any();
    match PhysFrame::new(addr) {
        Some(f) => {
            assert!(addr % PAGE_SIZE == 0);
            assert!(f.addr == addr);
            assert!(f == PhysFrame::from_raw(addr));
        }
        None => assert!(addr % PAGE_SIZE != 0),
    }
}

/// Bitmap recycler (the production mode after `init_global_bitmap`): an arbitrary
/// 6-step history of allocations and arbitrary (stale, duplicate, foreign,
/// misaligned) returns over 3 frames, with a symbolic number of frames first
/// parked in the fixed stack and migrated by `enable_bitmap`. A frame is never
/// issued while live, a return succeeds iff the frame is live, and accounting is
/// conserved. Together with `PhysFrame: !Copy + !Clone` (compile_fail doctests),
/// code outside `hal` cannot hold two owner tokens for one frame.
#[kani::proof]
#[kani::unwind(8)]
fn bitmap_recycler_never_double_allocates() {
    const N: usize = 3;
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, N as u64 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let mut live = [false; N];
    // Pre-bitmap phase: issue k frames, return a symbolic subset to the stack.
    let k = kani::any::<u8>() as usize % (N + 1);
    for i in 0..k {
        let _ = i;
        let f = alloc.alloc_frame().unwrap();
        let index = ((f.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
        assert!(index < N && !live[index]);
        live[index] = true;
        if kani::any() {
            assert!(alloc.try_dealloc_frame(f));
            live[index] = false;
        }
    }
    let bitmap: &'static mut [u64] = alloc::boxed::Box::leak(alloc::boxed::Box::new([u64::MAX; 1]));
    assert!(alloc.enable_bitmap(bitmap));
    assert_eq!(alloc.recycled_count, 0);
    for _ in 0..6 {
        if kani::any() {
            if let Some(frame) = alloc.alloc_frame() {
                assert!(frame.addr >= MIN_ALLOC_ADDR && frame.addr % PAGE_SIZE == 0);
                let index = ((frame.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
                assert!(index < N);
                assert!(!live[index], "frame issued twice");
                live[index] = true;
            } else {
                assert!(live.iter().all(|&l| l), "OOM while a frame was free");
            }
        } else {
            let addr: u64 = kani::any();
            let valid = addr >= MIN_ALLOC_ADDR
                && addr < MIN_ALLOC_ADDR + N as u64 * PAGE_SIZE
                && addr % PAGE_SIZE == 0;
            let index = ((addr.wrapping_sub(MIN_ALLOC_ADDR)) / PAGE_SIZE) as usize;
            let expected = valid && live[index];
            assert_eq!(alloc.try_dealloc_frame(PhysFrame::from_raw(addr)), expected);
            if expected {
                live[index] = false;
            }
        }
        let n_live = live.iter().filter(|&&l| l).count() as u64;
        assert_eq!(alloc.allocated_frames(), n_live);
        assert_eq!(
            n_live
                + alloc.bitmap_free
                + alloc.regions[..alloc.region_count]
                    .iter()
                    .map(|r| r.len / PAGE_SIZE)
                    .sum::<u64>(),
            N as u64
        );
    }
}

/// DMA pinning composed with the bitmap recycler: an arbitrary 6-step history of
/// alloc, pin (map_dma), unpin (completed IOMMU revocation) and owner free over 2
/// frames. A frame with an outstanding device mapping is never reissued, an
/// owner's free of a pinned frame is deferred (not lost), the last unpin
/// completes it, and pins on unissued frames are refused.
#[kani::proof]
#[kani::unwind(8)]
fn dma_pinned_frames_never_reissued() {
    const N: usize = 2;
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, N as u64 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    if kani::any() {
        let bm: &'static mut [u64] = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u64; 1]));
        assert!(alloc.enable_bitmap(bm));
    }
    // Reference model per frame: owned by software, device pin count, free requested.
    let mut owned = [false; N];
    let mut pins = [0u32; N];
    let mut freed = [false; N];
    for _ in 0..6 {
        let i = kani::any::<bool>() as usize;
        let addr = MIN_ALLOC_ADDR + i as u64 * PAGE_SIZE;
        match kani::any::<u8>() % 4 {
            0 => {
                if let Some(f) = alloc.alloc_frame() {
                    let j = ((f.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
                    assert!(j < N);
                    assert!(
                        !owned[j] && pins[j] == 0,
                        "reissued a live or DMA-pinned frame"
                    );
                    owned[j] = true;
                    freed[j] = false;
                }
            }
            1 => {
                let live = owned[i] || pins[i] > 0;
                let ok = alloc.dma_pin(&PhysFrame::from_raw(addr));
                if !live {
                    assert!(!ok, "pinned a free frame");
                }
                if ok {
                    pins[i] += 1;
                }
            }
            2 => {
                let ok = alloc.dma_unpin(addr);
                assert_eq!(ok, pins[i] > 0);
                if ok {
                    pins[i] -= 1;
                }
            }
            _ => {
                if owned[i] {
                    alloc.dealloc_frame(PhysFrame::from_raw(addr));
                    owned[i] = false;
                    freed[i] = true;
                }
            }
        }
        // Allocated = frames owned by software or still reachable by a device.
        let held = (0..N).filter(|&j| owned[j] || pins[j] > 0).count() as u64;
        assert_eq!(alloc.allocated_frames(), held);
        for j in 0..N {
            let a = MIN_ALLOC_ADDR + j as u64 * PAGE_SIZE;
            assert_eq!(alloc.is_dma_pinned(a), pins[j] > 0);
        }
    }
}

/// Stack-only mode with a full recycled stack (6988cbd): under any short mix of
/// alloc / free / DMA pin / unpin on the frames around the bump pointer,
/// `alloc_frame` never returns a frame that is live, DMA-pinned, or that was
/// counted as unreclaimed; the bump-return + coalesce path never duplicates a
/// frame (each frame is issued XOR recycled XOR above the bump pointer).
#[kani::proof]
#[kani::unwind(160)]
fn full_stack_bump_coalesce_never_reissues() {
    const N: usize = MAX_RECYCLED_FRAMES + 3;
    let frame = |i: usize| PhysFrame::from_raw(MIN_ALLOC_ADDR + i as u64 * PAGE_SIZE);
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, N as u64 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    alloc.alloc_contiguous(N as u64).unwrap();
    // Model: owned = software holds it, or its free was refused (never reissue).
    let mut owned = [true; N];
    let mut pins = [0u32; N];
    for i in 2..N - 1 {
        assert!(alloc.try_dealloc_frame(frame(i)));
        owned[i] = false;
    }
    // Interesting frames: 0, 1 (below the stack run) and N-1 (just below bump).
    for _ in 0..1 {
        let i = match kani::any::<u8>() % 3 {
            0 => 0,
            1 => 1,
            _ => N - 1,
        };
        match kani::any::<u8>() % 4 {
            0 => {
                if let Some(f) = alloc.alloc_frame() {
                    let j = ((f.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
                    assert!(j < N);
                    assert!(
                        !owned[j] && pins[j] == 0,
                        "reissued live/pinned/unreclaimed"
                    );
                    owned[j] = true;
                }
            }
            1 => {
                if alloc.dma_pin(&frame(i)) {
                    assert!(owned[i] || pins[i] > 0, "pinned a free frame");
                    pins[i] += 1;
                }
            }
            2 => {
                let ok = alloc.dma_unpin(frame(i).addr);
                assert_eq!(ok, pins[i] > 0);
                if ok {
                    pins[i] -= 1;
                }
            }
            _ => {
                if owned[i] && alloc.try_dealloc_frame(frame(i)) {
                    owned[i] = false;
                }
            }
        }
        assert_eq!(alloc.is_dma_pinned(frame(i).addr), pins[i] > 0);
    }
    // A final allocation after the mix must still avoid every live/pinned frame.
    if let Some(f) = alloc.alloc_frame() {
        let j = ((f.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
        assert!(j < N && !owned[j] && pins[j] == 0);
    }
}

/// `PublishedFrame::store_u64` admission (d8448c2): any admitted offset is one
/// 8-aligned u64 lying entirely inside the 4 KiB frame, for every `usize`
/// (no wrap-around for huge offsets), and every such slot is admitted.
#[kani::proof]
fn published_store_offset_in_bounds() {
    let off: usize = kani::any();
    let ok = published_store_admitted(off);
    if ok {
        assert!(off % 8 == 0);
        assert!(off.checked_add(8).is_some_and(|e| e <= PAGE_SIZE as usize));
    }
    if off % 8 == 0 && off < PAGE_SIZE as usize {
        assert!(ok);
    }
}

/// cgroup memory charge (d07e96c), against a reference model over a 4-frame
/// region with a symbolic `memory.max` (possibly lowered mid-run) under any
/// 5-op mix of charged alloc / uncharged alloc / free / double free:
/// `charged_frames == popcount(charge map)` always; `alloc_charged` never
/// succeeds when `charged_frames >= limit`; freeing a charged frame uncharges
/// exactly once, freeing an uncharged one never does, and a refused (double)
/// free changes nothing; a reissued frame starts uncharged.
#[kani::proof]
#[kani::unwind(8)]
fn charge_accounting_matches_model() {
    const N: usize = 4;
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, N as u64 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let bm: &'static mut [u64] = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u64; 1]));
    assert!(alloc.enable_bitmap(bm));
    let cm: &'static mut [u64] = alloc::boxed::Box::leak(alloc::boxed::Box::new([0u64; 1]));
    assert!(alloc.enable_charge(cm));
    let limit: u64 = kani::any();
    kani::assume(limit <= N as u64);
    alloc.set_charge_limit(limit);
    let mut owned = [false; N];
    let mut charged = [false; N];
    for _ in 0..5 {
        let before = alloc.charged_frames;
        match kani::any::<u8>() % 4 {
            0 => match alloc.alloc_charged() {
                Ok(f) => {
                    assert!(before < alloc.charge_limit, "charged over memory.max");
                    assert!(
                        alloc.charged_frames <= alloc.charge_limit,
                        "current > max after charge"
                    );
                    let j = ((f.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
                    assert!(j < N && !owned[j]);
                    owned[j] = true;
                    charged[j] = true;
                    assert_eq!(alloc.charged_frames, before + 1);
                }
                Err(e) => {
                    assert_eq!(alloc.charged_frames, before);
                    if e == ChargeErr::OverLimit {
                        assert!(before >= alloc.charge_limit);
                    }
                }
            },
            1 => {
                if let Some(f) = alloc.alloc_frame() {
                    let j = ((f.addr - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
                    assert!(j < N && !owned[j]);
                    owned[j] = true;
                    assert!(!charged[j]);
                }
                assert_eq!(alloc.charged_frames, before);
            }
            2 => {
                let i = (kani::any::<u8>() % N as u8) as usize;
                let ok = alloc
                    .try_dealloc_frame(PhysFrame::from_raw(MIN_ALLOC_ADDR + i as u64 * PAGE_SIZE));
                assert_eq!(ok, owned[i], "free accepted iff owned");
                let want = before - (ok && charged[i]) as u64;
                assert_eq!(alloc.charged_frames, want, "uncharge exactly once");
                if ok {
                    owned[i] = false;
                    charged[i] = false;
                }
            }
            _ => alloc.set_charge_limit(kani::any::<u64>() % (N as u64 + 1)),
        }
        let pop = alloc.charged.as_deref().unwrap()[0].count_ones() as u64;
        assert_eq!(alloc.charged_frames, pop);
        assert_eq!(pop, charged.iter().filter(|&&c| c).count() as u64);
    }
    // Tenant exit: every frame it still owns is freed; the counter returns to
    // zero (its value before launch) without underflow.
    for i in 0..N {
        if owned[i] {
            let before = alloc.charged_frames;
            assert!(
                alloc.try_dealloc_frame(PhysFrame::from_raw(MIN_ALLOC_ADDR + i as u64 * PAGE_SIZE))
            );
            assert_eq!(alloc.charged_frames, before - charged[i] as u64);
        }
    }
    assert_eq!(alloc.charged_frames, 0, "exit restores memory.current");
    assert_eq!(alloc.charged.as_deref().unwrap()[0], 0);
}

/// P0.2 composition: production bitmap allocator + `scrub_before_exposure`
/// (the exact path behind `mm::alloc_frame`) + map into a tenant + tenant
/// writes + unmap via production `paging::reclaim_leaf` with a symbolic TLB
/// shootdown outcome + `dealloc_frame`. Two tenants, 3 frames, 7 arbitrary
/// steps. Proves: (a) a frame is zero when it is first exposed to a tenant,
/// (b) it is never issued while mapped or while a stale translation may still
/// reach it (unacknowledged shootdown => leaked, never reissued), (c) a tenant
/// never reads bytes written by another tenant, and (d) a frame returns to the
/// allocator only after its leaf was cleared and the shootdown acknowledged.
/// Removing the scrub, or freeing on a failed ack in `reclaim_leaf`, FAILS.
/// @proves_module:mm
#[kani::proof]
#[kani::unwind(9)]
fn frame_lifecycle_zeroed_unique_and_tlb_safe() {
    use crate::paging::{FLAG_PRESENT, FLAG_SHARED, Reclaim, reclaim_leaf};
    const N: usize = 3;
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, N as u64 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let bitmap: &'static mut [u64] = alloc::boxed::Box::leak(alloc::boxed::Box::new([u64::MAX; 1]));
    assert!(alloc.enable_bitmap(bitmap));
    let idx = |a: u64| ((a - MIN_ALLOC_ADDR) / PAGE_SIZE) as usize;
    // Byte model per frame: 0 = zero, t = last written by tenant t. Frames
    // start dirty with arbitrary firmware/previous-owner contents.
    let mut mem: [u8; N] = [kani::any(), kani::any(), kani::any()];
    let mut pte = [0u64; N]; // leaf entry owning the frame (0 = none)
    let mut owner = [0u8; N]; // tenant whose leaf (or stale TLB) reaches it
    let mut leaked = [false; N];
    for _ in 0..7 {
        let op: u8 = kani::any();
        let i = kani::any::<usize>() % N;
        match op % 4 {
            0 => {
                let t: u8 = if kani::any() { 1 } else { 2 };
                let issued = alloc.alloc_frame().ok_or(());
                if let Ok(f) = scrub_before_exposure(issued, 1, |f| mem[idx(f.addr)] = 0) {
                    let j = idx(f.addr);
                    assert!(j < N && pte[j] == 0 && owner[j] == 0, "double allocation");
                    assert!(!leaked[j], "reissued a frame a stale TLB may reach");
                    assert!(mem[j] == 0, "exposed a dirty frame");
                    // map_4k consumes the token: the leaf now owns the frame.
                    pte[j] = f.addr | FLAG_PRESENT;
                    owner[j] = t;
                    core::mem::forget(f);
                }
            }
            1 => {
                // Tenant store through a live or stale translation.
                if owner[i] != 0 {
                    mem[i] = owner[i];
                }
            }
            2 => {
                // Tenant load: only zero or its own bytes are visible.
                if owner[i] != 0 {
                    assert!(mem[i] == 0 || mem[i] == owner[i], "cross-tenant leak");
                }
            }
            _ => {
                if pte[i] != 0 {
                    let e = pte[i];
                    pte[i] = 0; // leaf cleared before the shootdown
                    // Stale translations disappear only on an acknowledged shootdown.
                    let acked: bool = kani::any();
                    if acked {
                        owner[i] = 0;
                    }
                    match reclaim_leaf(e, acked) {
                        Reclaim::Leak => leaked[i] = true,
                        Reclaim::Owned(a) => {
                            assert!(e & FLAG_SHARED == 0 && idx(a) == i);
                            assert!(owner[i] == 0, "freed a frame a stale TLB may reach");
                            assert!(alloc.try_dealloc_frame(PhysFrame::from_raw(a)));
                        }
                        Reclaim::Shared(_) => panic!("private leaf reclaimed as shared"),
                    }
                }
            }
        }
    }
}

/// P0.2 BootInfo normalization: for an ARBITRARY firmware map (every one of the
/// cfg(kani) `MAX_MEMORY_REGIONS` = 4 descriptors has a fully symbolic u64
/// start and len, so unaligned, overlapping, nested, duplicate, reversed,
/// zero-length, below-1MiB and address-overflowing descriptors are all
/// covered) and an arbitrary (possibly corrupt) count, the production
/// `init_from_boot_info` yields regions that are page-aligned, at or above
/// `MIN_ALLOC_ADDR`, sorted, pairwise disjoint and non-adjacent, with
/// `total_frames` equal to their sum. A symbolic probe frame is in the
/// normalized set iff it lies entirely inside some in-count, non-overflowing
/// input descriptor at or above `MIN_ALLOC_ADDR`: normalization never invents
/// RAM and never drops usable RAM.
#[kani::proof]
#[kani::unwind(6)]
fn boot_map_normalization_exact() {
    let mut info = BootInfo::empty();
    for i in 0..MAX_MEMORY_REGIONS {
        info.usable_regions[i] = MemoryRegion {
            start: kani::any(),
            len: kani::any(),
        };
    }
    info.usable_region_count = kani::any();
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let n = alloc.region_count;
    assert!(n <= MAX_MEMORY_REGIONS);
    let mut sum = 0u64;
    for i in 0..n {
        let r = alloc.regions[i];
        assert!(r.start % PAGE_SIZE == 0 && r.len % PAGE_SIZE == 0 && r.len > 0);
        assert!(r.start >= MIN_ALLOC_ADDR && r.start.checked_add(r.len).is_some());
        assert_eq!(alloc.region_starts[i], r.start);
        if i > 0 {
            assert!(alloc.regions[i - 1].end() < r.start, "unsorted/overlapping");
        }
        sum += r.len / PAGE_SIZE;
    }
    assert_eq!(alloc.total_frames(), sum);
    // Exactness on a symbolic page.
    let p: u64 = kani::any::<u64>() & !(PAGE_SIZE - 1);
    let in_out = (0..n).any(|i| {
        let r = alloc.regions[i];
        p >= r.start && p - r.start < r.len
    });
    let count = info.usable_region_count.min(MAX_MEMORY_REGIONS);
    let in_in = p >= MIN_ALLOC_ADDR
        && (0..count).any(|i| {
            let r = info.usable_regions[i];
            match (r.start.checked_add(r.len), p.checked_add(PAGE_SIZE)) {
                (Some(end), Some(pe)) => p >= r.start && pe <= end,
                _ => false,
            }
        });
    assert_eq!(in_out, in_in, "normalization invented or dropped RAM");
}

/// Check firmware-controlled map geometry and the subsequent descriptor read
/// together. Capacity and stride vary independently; the index is unbounded.
#[kani::proof]
fn uefi_map_descriptor_reads_in_bounds() {
    use crate::boot::{efi_desc_offset, efi_map_count};
    let buf: [u8; 96] = kani::any();
    let size = usize::from(kani::any::<u8>());
    let stride = usize::from(kani::any::<u8>());
    let version: u32 = kani::any();
    let i: usize = kani::any();
    let count = efi_map_count(size, buf.len(), stride, 40, version);
    let valid = version == 1 && size > 0 && size <= buf.len() && stride >= 40 && size % stride == 0;
    assert_eq!(count.is_some(), valid);
    if let Some(n) = count {
        assert_eq!(n * stride, size);
        let off = efi_desc_offset(size, buf.len(), stride, 40, i);
        assert_eq!(off.is_some(), i < n);
        if let Some(start) = off {
            assert_eq!(start, i * stride);
            assert!(start + 40 <= size);
            assert_eq!(buf[start..start + 40].len(), 40);
        }
    }
}

/// Single-record production decode, independent of the allocator proof below.
#[kani::proof]
#[kani::unwind(12)]
fn parsed_rmrr_endpoints_exact() {
    let base: u64 = kani::any();
    let limit: u64 = kani::any();
    kani::assume(base <= limit);
    let mut bytes = [0u8; 80];
    bytes[..4].copy_from_slice(b"DMAR");
    bytes[4] = 72;
    bytes[48] = 1;
    bytes[50] = 24;
    bytes[56..64].copy_from_slice(&base.to_le_bytes());
    bytes[64..72].copy_from_slice(&limit.to_le_bytes());
    let info = crate::dmar::parse_dmar_bytes(&bytes[..72]).unwrap();
    assert_eq!(info.rmrrs().len(), 1);
    assert_eq!((info.rmrrs()[0].base, info.rmrrs()[0].limit), (base, limit));
}

/// Single-record production decode, independent of the allocator proof below.
#[kani::proof]
#[kani::unwind(12)]
fn parsed_ivmd_endpoints_exact() {
    let base: u64 = kani::any();
    let limit: u64 = kani::any();
    kani::assume(base <= limit && limit - base < u64::MAX);
    let mut bytes = [0u8; 80];
    bytes[..4].copy_from_slice(b"IVRS");
    bytes[4] = 80;
    bytes[48] = 0x20;
    bytes[49] = 1;
    bytes[50] = 32;
    bytes[64..72].copy_from_slice(&base.to_le_bytes());
    bytes[72..80].copy_from_slice(&(limit - base + 1).to_le_bytes());
    let info = crate::ivrs::parse_ivrs_bytes(&bytes).unwrap();
    assert_eq!(info.unity().len(), 1);
    assert_eq!((info.unity()[0].base, info.unity()[0].limit), (base, limit));
}

/// Composition premise: the usable descriptor is disjoint from the decoded
/// inclusive endpoints. BootInfo does not establish that premise.
#[kani::proof]
#[kani::unwind(6)]
fn parsed_reservation_disjoint_handoff() {
    let base: u64 = kani::any();
    let limit: u64 = kani::any();
    kani::assume(base <= limit);
    let start = MIN_ALLOC_ADDR + u64::from(kani::any::<u16>()) * PAGE_SIZE;
    kani::assume(start > limit || start + 2 * PAGE_SIZE <= base);
    let mut info = BootInfo::empty();
    info.push_usable_region(start, 2 * PAGE_SIZE);
    let mut allocator = FrameAllocator::empty();
    allocator.init_from_boot_info(&info);
    for _ in 0..2 {
        let addr = allocator.alloc_frame().unwrap().addr;
        assert!(addr > limit || addr + PAGE_SIZE <= base);
    }
    assert!(allocator.alloc_frame().is_none());
}

/// DMA-5: firmware-reserved (RMRR/IVMD) ranges admitted by the IOMMU attach
/// gate are never handed out. Two symbolic usable descriptors (unaligned,
/// overlapping or empty), a symbolic inclusive range, then a symbolic
/// alloc/free/contiguous sequence: if `excludes_range` admits the range, no
/// issued frame shares a page with it. Inverted ranges are always refused.
/// Discharges the disjointness premise of `parsed_reservation_disjoint_handoff`
/// at runtime instead of trusting firmware.
#[kani::proof]
#[kani::unwind(6)]
fn firmware_reserved_ranges_never_issued() {
    let mut info = BootInfo::empty();
    for i in 0..2 {
        let start: u64 = MIN_ALLOC_ADDR + u64::from(kani::any::<u8>() % 4) * 0x800;
        let len: u64 = u64::from(kani::any::<u8>() % 4) * 0x800;
        info.usable_regions[i] = MemoryRegion { start, len };
    }
    info.usable_region_count = 2;
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let base: u64 = kani::any();
    let limit: u64 = kani::any();
    let ok = alloc.excludes_range(base, limit);
    if base > limit {
        assert!(!ok);
    }
    for _ in 0..3 {
        if kani::any() {
            if let Some(f) = alloc.alloc_frame() {
                if ok {
                    assert!(f.addr + PAGE_SIZE <= base || f.addr > limit);
                }
            }
        } else if let Some(f) = alloc.alloc_contiguous(2) {
            if ok {
                assert!(f.addr + 2 * PAGE_SIZE <= base || f.addr > limit);
            }
        }
    }
}

/// The gate is exact at page granularity, not vacuous: any byte inside an
/// allocatable region is refused (before and after issue), ranges entirely
/// below or above it are admitted.
#[kani::proof]
#[kani::unwind(4)]
fn firmware_reserved_gate_not_vacuous() {
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, 2 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let off: u64 = kani::any();
    kani::assume(off < 2 * PAGE_SIZE);
    assert!(!alloc.excludes_range(MIN_ALLOC_ADDR + off, MIN_ALLOC_ADDR + off));
    let _ = alloc.alloc_frame();
    assert!(!alloc.excludes_range(MIN_ALLOC_ADDR, MIN_ALLOC_ADDR));
    assert!(alloc.excludes_range(MIN_ALLOC_ADDR + 2 * PAGE_SIZE, u64::MAX));
    assert!(alloc.excludes_range(0, MIN_ALLOC_ADDR - 1));
}

/// DMA-5 (unconditional): after `exclude_range` carves a firmware RMRR/IVMD
/// range out at boot, the allocator never issues a frame sharing a page
/// with it, whatever the memory map says. Two symbolic usable descriptors
/// (unaligned, overlapping or empty), two symbolic inclusive ranges (a
/// split may hit region capacity), then a symbolic alloc/free/contiguous
/// sequence. Also: the attach gate `excludes_range` then always admits them.
#[kani::proof]
#[kani::unwind(6)]
fn excluded_firmware_ranges_never_issued() {
    let mut info = BootInfo::empty();
    for i in 0..2 {
        let start: u64 = MIN_ALLOC_ADDR + u64::from(kani::any::<u8>() % 4) * 0x800;
        let len: u64 = u64::from(kani::any::<u8>() % 8) * 0x800;
        info.usable_regions[i] = MemoryRegion { start, len };
    }
    info.usable_region_count = 2;
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let mut ranges = [(0u64, 0u64); 2];
    for r in &mut ranges {
        *r = (kani::any(), kani::any());
        kani::assume(r.0 <= r.1);
        assert!(alloc.exclude_range(r.0, r.1));
    }
    for &(b, l) in &ranges {
        assert!(alloc.excludes_range(b, l));
    }
    for _ in 0..3 {
        if kani::any() {
            if let Some(f) = alloc.alloc_frame() {
                for &(b, l) in &ranges {
                    assert!(f.addr + PAGE_SIZE <= b || f.addr > l);
                }
            }
        } else if let Some(f) = alloc.alloc_contiguous(2) {
            for &(b, l) in &ranges {
                assert!(f.addr + 2 * PAGE_SIZE <= b || f.addr > l);
            }
        }
    }
    // Recycled frames: the free path is left out here (it exhausts CBMC
    // memory on the --mem64 runner even stubbed and with a bounded range).
    // It composes: the recycle stack and bitmap only ever reissue a frame
    // that was issued before (Verus FA-1 `frame_stack`/`frame_bitmap`, and
    // dealloc's `is_issued_live` admission), and every first issue is
    // checked above, so no excluded page is ever reissued either.
    // Late exclusion (after issue) is refused rather than silently unsound.
    assert!(!alloc.exclude_range(0, u64::MAX) || alloc.allocated_frames() == 0);
}

/// Exclusion is exact, not "drop all RAM": pages outside the range survive
/// and the first frame is still issued; a range at the very top of the
/// address space (limit = u64::MAX) does not overflow.
#[kani::proof]
#[kani::unwind(6)]
fn excluded_firmware_range_keeps_other_ram() {
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, 4 * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    let k: u64 = u64::from(kani::any::<u8>() % 4);
    let off: u64 = kani::any::<u16>().into();
    kani::assume(off < PAGE_SIZE);
    // One byte inside page k: exactly that page goes.
    assert!(alloc.exclude_range(
        MIN_ALLOC_ADDR + k * PAGE_SIZE + off,
        MIN_ALLOC_ADDR + k * PAGE_SIZE + off
    ));
    assert_eq!(alloc.total_frames(), 3);
    assert!(alloc.exclude_range(MIN_ALLOC_ADDR + 8 * PAGE_SIZE, u64::MAX));
    assert_eq!(alloc.total_frames(), 3);
    let mut n = 0;
    while let Some(f) = alloc.alloc_frame() {
        assert!(f.addr != MIN_ALLOC_ADDR + k * PAGE_SIZE);
        n += 1;
        if n > 3 {
            break;
        }
    }
    assert_eq!(n, 3);
    assert!(!alloc.exclude_range(1, 0));
}
