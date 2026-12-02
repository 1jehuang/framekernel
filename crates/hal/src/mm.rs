//! Physical 4 KiB frame allocator and `#[global_allocator]` kernel heap.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::boot::{BootInfo, MAX_MEMORY_REGIONS, MemoryRegion, PAGE_SIZE};

/// Minimum physical address we will hand out (skip low 1 MiB legacy/BIOS area).
const MIN_ALLOC_ADDR: u64 = 0x10_0000;

/// A 4 KiB-aligned physical memory frame.
///
/// Unforgeable outside `hal`: the private `_cap` field forbids struct literals in
/// other crates and every constructor is `pub(crate)`, so safe kernel code can
/// only obtain a `PhysFrame` from the allocator (or another HAL API that issued
/// it). `addr` stays readable for diagnostics.
///
/// ```compile_fail
/// let _forged = hal::mm::PhysFrame { addr: 0x1000 };
/// ```
/// ```compile_fail
/// let _forged = hal::mm::PhysFrame::new(0x1000);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysFrame {
    pub addr: u64,
    _cap: (),
}

impl PhysFrame {
    /// HAL-internal: wrap a raw physical address. Callers must ensure the
    /// address names a frame they own (allocator output, PTE contents, tests).
    #[inline]
    pub(crate) const fn from_raw(addr: u64) -> Self {
        Self { addr, _cap: () }
    }

    #[inline]
    #[cfg_attr(
        not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
        allow(dead_code)
    )]
    pub(crate) const fn new(addr: u64) -> Option<Self> {
        if addr % PAGE_SIZE == 0 {
            Some(Self::from_raw(addr))
        } else {
            None
        }
    }
}

/// Simple spinlock for early single-core / SMP-safe kernel access.
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: SpinLock enforces mutual exclusion via atomic compare-exchange.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub const fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(data),
        }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        SpinLockGuard { lock: self }
    }
}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> core::ops::Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: Guard holds the spinlock exclusively.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Guard holds the spinlock exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

#[cfg(not(kani))]
const MAX_RECYCLED_FRAMES: usize = 4096;
#[cfg(kani)]
const MAX_RECYCLED_FRAMES: usize = 16;

/// Region-backed physical frame allocator with O(1) recycled allocation.
///
/// Reclamation checks issued-address membership and rejects already recycled frames.
/// `PhysFrame` remains a public, copyable address, not a linear ownership token:
/// a stale/forged handle naming a currently allocated frame cannot be distinguished
/// from its legitimate owner. Callers must still uphold exclusive ownership.
pub struct FrameAllocator {
    regions: [MemoryRegion; MAX_MEMORY_REGIONS],
    region_count: usize,
    region_starts: [u64; MAX_MEMORY_REGIONS],
    recycled: [u64; MAX_RECYCLED_FRAMES],
    recycled_count: usize,
    allocated_frames: u64,
    total_frames: u64,
}

impl FrameAllocator {
    pub const fn empty() -> Self {
        Self {
            regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            region_count: 0,
            region_starts: [0; MAX_MEMORY_REGIONS],
            recycled: [0; MAX_RECYCLED_FRAMES],
            recycled_count: 0,
            allocated_frames: 0,
            total_frames: 0,
        }
    }

    /// Initialize from `BootInfo`, clamping all usable ranges to >= 1 MiB and 4 KiB alignment.
    pub fn init_from_boot_info(&mut self, info: &BootInfo) {
        self.region_count = 0;
        self.recycled_count = 0;
        self.allocated_frames = 0;
        self.total_frames = 0;

        // Treat malformed handoffs conservatively. Overflowing ranges are discarded,
        // and a corrupt count cannot index outside the fixed boot map.
        for r in &info.usable_regions[..info.usable_region_count.min(MAX_MEMORY_REGIONS)] {
            let Some(raw_end) = r.start.checked_add(r.len) else {
                continue;
            };
            let Some(start) = r.start.max(MIN_ALLOC_ADDR).checked_add(PAGE_SIZE - 1) else {
                continue;
            };
            let start = align_down(start, PAGE_SIZE);
            let end = align_down(raw_end, PAGE_SIZE);
            if end > start {
                self.regions[self.region_count] = MemoryRegion {
                    start,
                    len: end - start,
                };
                self.region_count += 1;
            }
        }
        if self.region_count == 1 {
            self.region_starts[0] = self.regions[0].start;
            self.total_frames = self.regions[0].len / PAGE_SIZE;
            return;
        }
        // Sort and union overlaps before any frame is issued. Input order, repeated
        // descriptors and nested ranges must never cause duplicate allocation.
        for i in 1..self.region_count {
            let mut j = i;
            while j > 0 && self.regions[j].start < self.regions[j - 1].start {
                self.regions.swap(j, j - 1);
                j -= 1;
            }
        }
        let mut merged = 0;
        for i in 0..self.region_count {
            let r = self.regions[i];
            if merged > 0 && r.start <= self.regions[merged - 1].end() {
                let last = &mut self.regions[merged - 1];
                last.len = last.end().max(r.end()) - last.start;
            } else {
                self.regions[merged] = r;
                merged += 1;
            }
        }
        self.region_count = merged;
        for i in 0..merged {
            self.region_starts[i] = self.regions[i].start;
            self.total_frames += self.regions[i].len / PAGE_SIZE;
        }
    }

    /// Allocate a single 4 KiB physical frame.
    pub fn alloc_frame(&mut self) -> Option<PhysFrame> {
        if self.recycled_count > 0 {
            self.recycled_count -= 1;
            let addr = self.recycled[self.recycled_count];
            self.allocated_frames += 1;
            return Some(PhysFrame::from_raw(addr));
        }
        self.alloc_contiguous(1)
    }

    /// Allocate `count` contiguous 4 KiB physical frames.
    pub fn alloc_contiguous(&mut self, count: u64) -> Option<PhysFrame> {
        if count == 0 {
            return None;
        }
        let needed = count.checked_mul(PAGE_SIZE)?;
        for i in 0..self.region_count {
            let r = &mut self.regions[i];
            if r.len >= needed {
                let addr = r.start;
                r.start += needed;
                r.len -= needed;
                self.allocated_frames += count;
                return Some(PhysFrame::from_raw(addr));
            }
        }
        None
    }

    /// Permanently carve `count` frames for a boot-time owner such as the kernel heap.
    ///
    /// Only valid before any ordinary allocation. Reserved frames remain counted as
    /// allocated but are excluded from the issued range, so forged handles naming
    /// them can never be reclaimed and later handed to another owner.
    pub fn reserve_contiguous(&mut self, count: u64) -> Option<PhysFrame> {
        if self.allocated_frames != 0 || self.recycled_count != 0 {
            return None;
        }
        let frame = self.alloc_contiguous(count)?;
        for i in 0..self.region_count {
            if self.region_starts[i] == frame.addr {
                self.region_starts[i] = self.regions[i].start;
                return Some(frame);
            }
        }
        // Unreachable for a fresh allocator: alloc_contiguous returns a region start.
        None
    }

    /// Return an issued, not currently recycled frame to the free pool.
    /// Invalid addresses and duplicate returns are ignored in release builds too.
    /// If the fixed recycled stack is full, retain the frame as allocated. This
    /// intentionally leaks capacity unless its owner retries after space opens,
    /// rather than undercounting ownership or forgetting duplicate-return state.
    pub fn dealloc_frame(&mut self, frame: PhysFrame) {
        self.try_dealloc_frame(frame);
    }

    fn try_dealloc_frame(&mut self, frame: PhysFrame) -> bool {
        if frame.addr % PAGE_SIZE != 0 || self.recycled_count == MAX_RECYCLED_FRAMES {
            return false;
        }
        for i in 0..self.recycled_count {
            if self.recycled[i] == frame.addr {
                return false;
            }
        }
        let mut issued = false;
        for i in 0..self.region_count {
            if self.region_starts[i] <= frame.addr && frame.addr < self.regions[i].start {
                issued = true;
                break;
            }
        }
        if !issued {
            return false;
        }
        self.recycled[self.recycled_count] = frame.addr;
        self.recycled_count += 1;
        self.allocated_frames -= 1;
        true
    }

    /// Bulk-return frames, reporting only successfully reclaimed frames.
    pub fn dealloc_frames(&mut self, frames: &[PhysFrame]) -> usize {
        let mut reclaimed = 0;
        for &frame in frames {
            reclaimed += usize::from(self.try_dealloc_frame(frame));
        }
        reclaimed
    }

    pub fn total_frames(&self) -> u64 {
        self.total_frames
    }

    pub fn allocated_frames(&self) -> u64 {
        self.allocated_frames
    }
}

#[inline]
const fn align_up(addr: u64, align: u64) -> u64 {
    (addr + align - 1) & !(align - 1)
}

#[inline]
const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

static FRAME_ALLOC: SpinLock<FrameAllocator> = SpinLock::new(FrameAllocator::empty());

/// One-shot guard for global allocator and heap initialization.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
static MM_INITIALIZED: AtomicBool = AtomicBool::new(false);
/// Physical byte range `[start, end)` permanently owned by the kernel heap.
/// Published once before the heap is usable, never changed afterward.
static HEAP_RESERVED_START: AtomicU64 = AtomicU64::new(0);
static HEAP_RESERVED_END: AtomicU64 = AtomicU64::new(0);

/// True when the 4 KiB page containing `addr` overlaps `[start, end)`.
#[inline]
pub(crate) const fn page_overlaps_range(addr: u64, start: u64, end: u64) -> bool {
    let page = align_down(addr, PAGE_SIZE);
    let page_end = page.saturating_add(PAGE_SIZE);
    start < end && page < end && start < page_end
}

/// True if `frame` names memory permanently reserved for the kernel heap.
///
/// This rejects one concrete class of forged handles. It does not establish
/// ownership of other live frames (tenant pages, page tables, stacks, image).
#[inline]
pub fn is_kernel_reserved_frame(frame: PhysFrame) -> bool {
    page_overlaps_range(
        frame.addr,
        HEAP_RESERVED_START.load(Ordering::Acquire),
        HEAP_RESERVED_END.load(Ordering::Acquire),
    )
}

/// Admission for public raw frame writes: aligned and not kernel-reserved.
#[inline]
fn frame_write_admitted(frame: PhysFrame) -> bool {
    frame.addr.is_multiple_of(PAGE_SIZE) && !is_kernel_reserved_frame(frame)
}

/// Initialize the global physical frame allocator and carve out the initial kernel heap.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn init(boot_info: &BootInfo, heap_pages: u64) -> (u64, u64) {
    // Reinitialization would reissue live frames and re-seat the live heap.
    if MM_INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return (0, 0);
    }
    let mut alloc = FRAME_ALLOC.lock();
    alloc.init_from_boot_info(boot_info);
    let total = alloc.total_frames();
    let heap_base = alloc
        .reserve_contiguous(heap_pages)
        .expect("insufficient physical RAM for initial kernel heap");
    let heap_bytes = (heap_pages * PAGE_SIZE) as usize;
    HEAP_RESERVED_START.store(heap_base.addr, Ordering::Release);
    HEAP_RESERVED_END.store(heap_base.addr + heap_pages * PAGE_SIZE, Ordering::Release);
    drop(alloc);

    // SAFETY: Under UEFI identity mapping, `heap_base.addr` is directly writable
    // physical RAM exclusively owned by the kernel heap.
    unsafe {
        KERNEL_HEAP.init(heap_base.addr as usize, heap_bytes);
    }
    (total, heap_pages)
}

/// Physical heap initialization is unavailable without kernel-owned mappings.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn init(_boot_info: &BootInfo, _heap_pages: u64) -> (u64, u64) {
    panic!("physical heap initialization is unavailable on hosted targets")
}

/// Allocate one 4 KiB physical frame from the global allocator.
pub fn alloc_frame() -> Option<PhysFrame> {
    FRAME_ALLOC.lock().alloc_frame()
}

/// Return one 4 KiB physical frame to the global allocator.
pub fn dealloc_frame(frame: PhysFrame) {
    FRAME_ALLOC.lock().dealloc_frame(frame);
}

/// Bulk-return a slice of 4 KiB physical frames to the global allocator in one lock acquisition.
pub fn dealloc_frames(frames: &[PhysFrame]) -> usize {
    FRAME_ALLOC.lock().dealloc_frames(frames)
}

/// Return `(allocated_frames, total_frames)`.
pub fn frame_stats() -> (u64, u64) {
    let a = FRAME_ALLOC.lock();
    (a.allocated_frames(), a.total_frames())
}

/// Zero an entire 4 KiB physical frame.
///
/// Misaligned and kernel-heap frames are ignored rather than written.
pub fn zero_frame(frame: PhysFrame) {
    if !frame_write_admitted(frame) {
        return;
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    // SAFETY: Caller owns `frame`; under identity mapping `frame.addr` is writable RAM.
    unsafe {
        core::ptr::write_bytes(frame.addr as *mut u8, 0, PAGE_SIZE as usize);
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = frame;
}

/// Copy `data` into `frame` at byte `offset` (must fit within `PAGE_SIZE`).
pub fn write_frame(frame: PhysFrame, offset: usize, data: &[u8]) -> Result<(), &'static str> {
    if offset
        .checked_add(data.len())
        .is_none_or(|end| end > PAGE_SIZE as usize)
    {
        return Err("write_frame out of bounds");
    }
    if !frame_write_admitted(frame) {
        return Err("write_frame rejected misaligned or kernel-reserved frame");
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    // SAFETY: Caller owns `frame` and `offset + data.len() <= PAGE_SIZE`.
    unsafe {
        core::ptr::copy_nonoverlapping(
            data.as_ptr(),
            (frame.addr as usize + offset) as *mut u8,
            data.len(),
        );
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (frame, offset, data);
        Err("physical frame writes are unavailable on hosted targets")
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal free-list kernel heap (`#[global_allocator]`)
// ---------------------------------------------------------------------------

struct FreeBlock {
    size: usize,
    next: Option<NonNull<FreeBlock>>,
}

struct FreeListHeap {
    head: Option<NonNull<FreeBlock>>,
}

// SAFETY: Access is serialized by `SpinLock<FreeListHeap>`.
unsafe impl Send for FreeListHeap {}

impl FreeListHeap {
    const fn empty() -> Self {
        Self { head: None }
    }

    /// # Safety
    /// `start..start+size` must be valid, writable, exclusively owned memory.
    unsafe fn init(&mut self, start: usize, size: usize) {
        let aligned_start =
            align_up(start as u64, core::mem::align_of::<FreeBlock>() as u64) as usize;
        let padding = aligned_start - start;
        if size <= padding + core::mem::size_of::<FreeBlock>() {
            return;
        }
        let usable = size - padding;
        let block = aligned_start as *mut FreeBlock;
        // SAFETY: `block` is aligned and within the exclusively owned heap region.
        unsafe {
            block.write(FreeBlock {
                size: usable,
                next: None,
            });
            self.head = NonNull::new(block);
        }
    }

    fn alloc(&mut self, layout: Layout) -> *mut u8 {
        let min_size = core::mem::size_of::<FreeBlock>();
        let min_align = core::mem::align_of::<FreeBlock>();
        let size = layout.size().max(min_size);
        let align = layout.align().max(min_align);

        let mut prev: Option<NonNull<FreeBlock>> = None;
        let mut cur = self.head;

        while let Some(node_ptr) = cur {
            // SAFETY: Every node on the free list is a valid `FreeBlock`.
            let node = unsafe { node_ptr.as_ref() };
            let block_start = node_ptr.as_ptr() as usize;
            let block_end = block_start + node.size;
            let alloc_start = align_up(block_start as u64, align as u64) as usize;
            let alloc_end = match alloc_start.checked_add(size) {
                Some(e) => e,
                None => return ptr::null_mut(),
            };

            if alloc_end <= block_end {
                let next_node = node.next;
                // Unlink current node.
                if let Some(mut p) = prev {
                    // SAFETY: `p` is a valid free-list node.
                    unsafe { p.as_mut().next = next_node };
                } else {
                    self.head = next_node;
                }

                // Return trailing slack if large enough for a FreeBlock.
                let tail_start = align_up(alloc_end as u64, min_align as u64) as usize;
                if block_end > tail_start && block_end - tail_start >= min_size {
                    // SAFETY: Trailing region is unused and aligned for FreeBlock.
                    unsafe {
                        self.push_free(tail_start, block_end - tail_start);
                    }
                }
                // Return leading alignment slack if large enough for a FreeBlock.
                if alloc_start > block_start && alloc_start - block_start >= min_size {
                    // SAFETY: Leading region is unused and aligned for FreeBlock.
                    unsafe {
                        self.push_free(block_start, alloc_start - block_start);
                    }
                }

                return alloc_start as *mut u8;
            }

            prev = Some(node_ptr);
            cur = node.next;
        }

        ptr::null_mut()
    }

    /// # Safety
    /// `ptr` must have been returned by `self.alloc(layout)` and not yet freed.
    unsafe fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        let min_size = core::mem::size_of::<FreeBlock>();
        let size = layout.size().max(min_size);
        // SAFETY: Freed region is at least `size_of::<FreeBlock>()` and aligned.
        unsafe {
            self.push_free(ptr as usize, size);
        }
    }

    /// Insert a free block in address order and coalesce with adjacent blocks.
    ///
    /// # Safety
    /// `addr..addr+size` must be valid, unused, writable memory aligned to `FreeBlock`.
    unsafe fn push_free(&mut self, addr: usize, size: usize) {
        if size < core::mem::size_of::<FreeBlock>() {
            return;
        }
        let mut prev: Option<NonNull<FreeBlock>> = None;
        let mut cur = self.head;
        while let Some(node_ptr) = cur {
            if (node_ptr.as_ptr() as usize) > addr {
                break;
            }
            prev = cur;
            // SAFETY: Valid free-list node.
            cur = unsafe { node_ptr.as_ref().next };
        }

        let new_ptr = addr as *mut FreeBlock;
        // SAFETY: `addr` is aligned and exclusively owned.
        unsafe {
            new_ptr.write(FreeBlock { size, next: cur });
        }
        let mut new_nn = NonNull::new(new_ptr).unwrap();

        // Coalesce with next block if adjacent.
        if let Some(next_nn) = cur {
            if addr + size == next_nn.as_ptr() as usize {
                // SAFETY: Both blocks are valid free-list nodes.
                unsafe {
                    let next_ref = next_nn.as_ref();
                    new_nn.as_mut().size += next_ref.size;
                    new_nn.as_mut().next = next_ref.next;
                }
            }
        }

        // Link or coalesce with previous block.
        if let Some(mut prev_nn) = prev {
            // SAFETY: `prev_nn` is a valid free-list node.
            unsafe {
                let prev_addr = prev_nn.as_ptr() as usize;
                if prev_addr + prev_nn.as_ref().size == addr {
                    prev_nn.as_mut().size += new_nn.as_ref().size;
                    prev_nn.as_mut().next = new_nn.as_ref().next;
                } else {
                    prev_nn.as_mut().next = Some(new_nn);
                }
            }
        } else {
            self.head = Some(new_nn);
        }
    }
}

pub struct LockedHeap(SpinLock<FreeListHeap>);

impl LockedHeap {
    pub const fn empty() -> Self {
        Self(SpinLock::new(FreeListHeap::empty()))
    }

    /// # Safety
    /// Caller guarantees `start..start+size` is exclusively owned writable memory.
    pub unsafe fn init(&self, start: usize, size: usize) {
        // SAFETY: Forwarded to FreeListHeap::init.
        unsafe { self.0.lock().init(start, size) };
    }
}

// SAFETY: LockedHeap serializes all allocations/deallocations via SpinLock.
unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.lock().alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller upholds GlobalAlloc::dealloc contract.
        unsafe { self.0.lock().dealloc(ptr, layout) };
    }
}

#[cfg(any(target_os = "uefi", target_os = "none"))]
#[global_allocator]
static KERNEL_HEAP: LockedHeap = LockedHeap::empty();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    fn hosted_frame_writes_reject_physical_addresses() {
        let frame = PhysFrame::new(PAGE_SIZE).unwrap();
        zero_frame(frame);
        assert!(write_frame(frame, 0, &[1]).is_err());
        assert!(write_frame(frame, PAGE_SIZE as usize, &[1]).is_err());
    }

    #[test]
    fn frame_allocator_alloc_dealloc_and_reuse() {
        let mut info = BootInfo::empty();
        // Low memory (< 1 MiB) should be skipped; 2 MiB..3 MiB gives 256 frames.
        info.push_usable_region(0x0, 0x8_0000);
        info.push_usable_region(0x20_0000, 256 * PAGE_SIZE);

        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        assert_eq!(alloc.total_frames(), 256);
        assert_eq!(alloc.allocated_frames(), 0);

        let f1 = alloc.alloc_frame().unwrap();
        let f2 = alloc.alloc_frame().unwrap();
        assert_eq!(f1.addr, 0x20_0000);
        assert_eq!(f2.addr, 0x20_1000);
        assert_eq!(alloc.allocated_frames(), 2);

        alloc.dealloc_frame(f1);
        assert_eq!(alloc.allocated_frames(), 1);

        let f3 = alloc.alloc_frame().unwrap();
        assert_eq!(f3.addr, f1.addr, "deallocated frame should be reused");
    }

    #[test]
    fn reclamation_rejects_unissued_foreign_misaligned_and_duplicate_frames() {
        let mut info = BootInfo::empty();
        info.push_usable_region(MIN_ALLOC_ADDR, 4 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let first = alloc.alloc_frame().unwrap();
        for addr in [
            0,
            MIN_ALLOC_ADDR - PAGE_SIZE,
            MIN_ALLOC_ADDR + 1,
            MIN_ALLOC_ADDR + PAGE_SIZE,
            MIN_ALLOC_ADDR + 4 * PAGE_SIZE,
            u64::MAX,
        ] {
            alloc.dealloc_frame(PhysFrame::from_raw(addr));
            assert_eq!(alloc.allocated_frames(), 1);
            assert_eq!(alloc.recycled_count, 0);
        }
        assert_eq!(alloc.dealloc_frames(&[first, first]), 1);
        assert_eq!(alloc.allocated_frames(), 0);
        assert_eq!(alloc.alloc_frame(), Some(first));
        assert_ne!(alloc.alloc_frame(), Some(first));
    }

    #[test]
    fn overlapping_and_malformed_boot_regions_are_safe() {
        let mut info = BootInfo::empty();
        for (i, (start, len)) in [
            (MIN_ALLOC_ADDR + 2 * PAGE_SIZE, 3 * PAGE_SIZE),
            (MIN_ALLOC_ADDR + 1, 3 * PAGE_SIZE),
            (MIN_ALLOC_ADDR + 2 * PAGE_SIZE, PAGE_SIZE),
            (MIN_ALLOC_ADDR + 5 * PAGE_SIZE, PAGE_SIZE),
            (u64::MAX - PAGE_SIZE, 2 * PAGE_SIZE),
            (u64::MAX, 0),
        ]
        .into_iter()
        .enumerate()
        {
            info.usable_regions[i] = MemoryRegion { start, len };
        }
        info.usable_region_count = usize::MAX;
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        assert_eq!(alloc.total_frames(), 5);
        for index in 1..=5 {
            assert_eq!(
                alloc.alloc_frame().unwrap().addr,
                MIN_ALLOC_ADDR + index * PAGE_SIZE
            );
        }
        assert!(alloc.alloc_frame().is_none());
        assert_eq!(alloc.allocated_frames(), 5);
    }

    #[test]
    fn recycled_overflow_retains_ownership_until_retry() {
        let mut info = BootInfo::empty();
        info.push_usable_region(MIN_ALLOC_ADDR, (MAX_RECYCLED_FRAMES as u64 + 1) * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        alloc
            .alloc_contiguous(MAX_RECYCLED_FRAMES as u64 + 1)
            .unwrap();
        for index in 0..MAX_RECYCLED_FRAMES {
            alloc.dealloc_frame(PhysFrame::from_raw(
                MIN_ALLOC_ADDR + index as u64 * PAGE_SIZE,
            ));
        }
        let retained = PhysFrame::from_raw(MIN_ALLOC_ADDR + MAX_RECYCLED_FRAMES as u64 * PAGE_SIZE);
        assert_eq!(alloc.dealloc_frames(&[retained, retained]), 0);
        assert_eq!(alloc.allocated_frames(), 1);
        let popped = alloc.alloc_frame().unwrap();
        assert_ne!(popped, retained);
        assert_eq!(alloc.dealloc_frames(&[retained, retained]), 1);
        assert_eq!(alloc.allocated_frames(), 1);
        assert_eq!(alloc.alloc_frame(), Some(retained));
        for _ in 1..MAX_RECYCLED_FRAMES {
            let frame = alloc.alloc_frame().unwrap();
            assert_ne!(frame, retained);
            assert_ne!(frame, popped);
        }
        assert!(alloc.alloc_frame().is_none());
    }

    #[test]
    fn reserved_boot_frames_are_permanent() {
        let mut info = BootInfo::empty();
        info.push_usable_region(MIN_ALLOC_ADDR, 4 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let heap = alloc.reserve_contiguous(2).unwrap();
        for addr in [heap.addr, heap.addr + PAGE_SIZE] {
            assert!(!alloc.try_dealloc_frame(PhysFrame::from_raw(addr)));
        }
        let a = alloc.alloc_frame().unwrap();
        let b = alloc.alloc_frame().unwrap();
        assert!(a.addr >= heap.addr + 2 * PAGE_SIZE && b.addr >= heap.addr + 2 * PAGE_SIZE);
        assert!(alloc.alloc_frame().is_none());
        assert_eq!(alloc.dealloc_frames(&[a, b]), 2);
        assert_eq!(alloc.allocated_frames(), 2);
        assert!(alloc.reserve_contiguous(1).is_none());
    }

    #[test]
    fn page_overlap_edges() {
        let (s, e) = (0x20_0000, 0x20_2000);
        assert!(page_overlaps_range(s, s, e));
        assert!(page_overlaps_range(s + 0x1fff, s, e));
        assert!(page_overlaps_range(s + 0x1001, s, e));
        assert!(!page_overlaps_range(s - 1, s + 1, e));
        assert!(!page_overlaps_range(s - PAGE_SIZE, s, e));
        assert!(!page_overlaps_range(e, s, e));
        assert!(!page_overlaps_range(u64::MAX, s, e));
        assert!(!page_overlaps_range(s, 0, 0));
    }

    #[test]
    fn free_list_heap_alloc_and_coalesce() {
        let mut backing = vec![0u8; 64 * 1024];
        let heap = LockedHeap::empty();
        // SAFETY: `backing` is exclusively owned for the duration of this test.
        unsafe {
            heap.init(backing.as_mut_ptr() as usize, backing.len());
            let l1 = Layout::from_size_align(4096, 16).unwrap();
            let p1 = heap.alloc(l1);
            let p2 = heap.alloc(l1);
            assert!(!p1.is_null() && !p2.is_null() && p1 != p2);
            heap.dealloc(p1, l1);
            heap.dealloc(p2, l1);
            // After coalescing, we should be able to allocate a single 32 KiB block.
            let big = Layout::from_size_align(32 * 1024, 16).unwrap();
            let p3 = heap.alloc(big);
            assert!(!p3.is_null());
            heap.dealloc(p3, big);
        }
    }
}

#[cfg(kani)]
#[path = "mm_proofs.rs"]
mod proofs;
