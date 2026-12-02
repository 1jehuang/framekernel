//! Bounded production-allocator checks, not an arbitrary-history or linear-ownership proof.
use super::*;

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

/// Capacity-specific overflow check, using the production cfg(kani) stack bound.
#[kani::proof]
#[kani::unwind(20)]
fn recycled_overflow_retains_accounting() {
    let mut info = BootInfo::empty();
    info.push_usable_region(MIN_ALLOC_ADDR, (MAX_RECYCLED_FRAMES as u64 + 1) * PAGE_SIZE);
    let mut alloc = FrameAllocator::empty();
    alloc.init_from_boot_info(&info);
    alloc
        .alloc_contiguous(MAX_RECYCLED_FRAMES as u64 + 1)
        .unwrap();
    for i in 0..MAX_RECYCLED_FRAMES {
        assert!(
            alloc.try_dealloc_frame(PhysFrame::from_raw(MIN_ALLOC_ADDR + i as u64 * PAGE_SIZE))
        );
    }
    let retained = PhysFrame::from_raw(MIN_ALLOC_ADDR + MAX_RECYCLED_FRAMES as u64 * PAGE_SIZE);
    assert!(!alloc.try_dealloc_frame(retained));
    assert!(!alloc.try_dealloc_frame(retained));
    assert_eq!(alloc.allocated_frames(), 1);
    let issued = alloc.alloc_frame().unwrap();
    assert_ne!(issued, retained);
    assert!(alloc.try_dealloc_frame(retained));
    assert!(!alloc.try_dealloc_frame(retained));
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
