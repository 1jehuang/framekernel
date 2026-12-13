//! Physical 4 KiB frame allocator and `#[global_allocator]` kernel heap.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{self, NonNull};
use core::sync::atomic::{AtomicU64, Ordering};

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
/// ```compile_fail
/// // Linear: a frame handle cannot be duplicated, so no two owners (or a stale
/// // copy after `dealloc_frame`) can exist through safe code.
/// fn dup(f: hal::mm::PhysFrame) -> (hal::mm::PhysFrame, hal::mm::PhysFrame) { (f, f) }
/// ```
/// ```compile_fail
/// fn dup(f: &hal::mm::PhysFrame) -> hal::mm::PhysFrame { f.clone() }
/// ```
/// ```compile_fail
/// // Retargeting: an owned token cannot be pointed at another frame.
/// fn retarget(f: &mut hal::mm::PhysFrame) { f.addr = 0x1000; }
/// ```
/// ```compile_fail
/// fn retarget(f: &mut hal::mm::SharedFrame) { f.addr = 0x1000; }
/// ```
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysFrame {
    // Private to `mm` (and its `proofs`/`tests` children): no code elsewhere in
    // `hal` can construct a frame or retarget one. Mint sites are the named
    // constructors below (P0.1 capability closure).
    addr: u64,
    _cap: (),
}

impl PhysFrame {
    /// Physical address (read-only outside `hal`: the field is private so safe
    /// code cannot retarget an owned token at another frame).
    #[inline]
    pub const fn addr(&self) -> u64 {
        self.addr
    }

    /// Allocator-internal mint: wrap a raw physical address. Private to `mm`.
    #[inline]
    const fn from_raw(addr: u64) -> Self {
        Self { addr, _cap: () }
    }

    /// Ownership transfer from a page-table leaf that was just cleared (and,
    /// for frames still reachable by a stale TLB, acknowledged): the leaf was
    /// the frame's sole owner, so exactly one token is re-minted. Only
    /// `paging` teardown/unmap may call this (enforced by
    /// `scripts/check-frame-mints.sh`).
    #[inline]
    pub(crate) const fn from_cleared_leaf(addr: u64) -> Self {
        Self::from_raw(addr)
    }

    /// A non-owning placeholder (address 0, below `MIN_ALLOC_ADDR`) for slots
    /// filled before use. The allocator, `dma_pin` and the mappers reject it.
    #[inline]
    pub(crate) const fn placeholder() -> Self {
        Self::from_raw(0)
    }

    /// Boot selftests only: a deliberately forged handle, used to prove the
    /// allocator and mappers refuse it. Never call on a real path
    /// (enforced by `scripts/check-frame-mints.sh`).
    #[inline]
    #[cfg_attr(
        not(any(test, target_os = "uefi", target_os = "none")),
        allow(dead_code)
    )]
    pub(crate) const fn forged_for_selftest(addr: u64) -> Self {
        Self::from_raw(addr)
    }

    /// Duplicate (mm-internal tests and proofs only).
    #[inline]
    #[cfg_attr(not(any(test, kani)), allow(dead_code))]
    const fn alias(&self) -> Self {
        Self::from_raw(self.addr)
    }

    /// Convert an exclusively owned frame into a shared, read-only frame (the
    /// cross-tenant CAS page cache). Consumes the owner token: safe code can
    /// never write it again. The returned [`SharedOwner`] holds one reference;
    /// every `FLAG_SHARED` PTE holds another, and the frame returns to the
    /// allocator when the last one goes. `Err(self)` (frame untouched) if the
    /// reference table is full: map the frame privately instead.
    ///
    /// Taking `self` by value is `frame_spec::lemma_share`'s precondition
    /// (no PTE maps the frame, not yet shared): a frame some leaf maps has
    /// no token, so a live private mapping is never promoted to shared
    /// (`frame_spec::lemma_mapped_private_not_shareable`; by-value receiver
    /// enforced by `scripts/check-frame-mints.sh`).
    #[inline]
    pub fn into_shared(self) -> Result<SharedOwner, PhysFrame> {
        if !SHARED_REFS.lock().register(self.addr) {
            return Err(self);
        }
        Ok(SharedOwner {
            frame: SharedFrame::from_raw(self.addr),
        })
    }

    #[inline]
    #[cfg_attr(
        not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
        allow(dead_code)
    )]
    #[cfg_attr(not(any(test, kani)), allow(dead_code))]
    pub(crate) const fn new(addr: u64) -> Option<Self> {
        // Verus: mm_plan::frame_aligned is exactly 4 KiB alignment.
        if crate::mm_plan::frame_aligned(addr) {
            Some(Self::from_raw(addr))
        } else {
            None
        }
    }
}

/// A shared, immutable frame handle (only obtainable from a [`SharedOwner`]
/// or [`PublishedFrame::shared`]). Copyable because it confers no write or
/// free right; HAL APIs taking one (`map_4k_shared`, [`copy_frame`]) refuse a
/// frame whose last reference is gone, so a stale copy is harmless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SharedFrame {
    addr: u64,
    _cap: (),
}

/// The owner reference of a shared frame (linear: not `Copy`/`Clone`).
/// Dropping it without [`SharedOwner::release`] keeps the frame forever.
#[derive(Debug)]
pub struct SharedOwner {
    frame: SharedFrame,
}

impl SharedOwner {
    /// Handle for mapping (`map_4k_shared`) while the owner lives.
    #[inline]
    pub fn frame(&self) -> SharedFrame {
        self.frame
    }

    /// Drop the owner reference: the frame is freed now if no PTE maps it,
    /// otherwise when the last mapping goes.
    pub fn release(self) {
        shared_dec(self.frame);
    }
}

/// The owner reference of a writable `MAP_SHARED` anonymous frame (linear:
/// not `Copy`/`Clone`). Counted in the same table as [`SharedFrame`]s (one
/// reference here plus one per `FLAG_SHM` leaf in any address space) but it
/// is a distinct type: it never yields a [`SharedFrame`], is never inserted
/// in the CAS cache, and `map_4k_shared` cannot map it. Only
/// `paging::map_4k_shm` maps it (W allowed); fork aliases those leaves and
/// never CoW-marks them. The frame is freed when the last reference goes.
/// Dropping it without [`ShmOwner::release`] keeps the frame forever.
#[derive(Debug)]
pub struct ShmOwner {
    addr: u64,
}

impl ShmOwner {
    /// Physical address (read-only outside `hal`).
    #[inline]
    pub const fn addr(&self) -> u64 {
        self.addr
    }

    /// Drop the owner reference: freed now if no leaf maps it, otherwise
    /// when the last `FLAG_SHM` leaf goes.
    pub fn release(self) {
        shared_dec(SharedFrame::from_raw(self.addr));
    }

    /// A second owner reference to the same frame (a snapshot of a
    /// `MAP_SHARED` object holds its frames this way). `None` if the
    /// reference count is saturated.
    pub fn share(&self) -> Option<ShmOwner> {
        shared_inc(SharedFrame::from_raw(self.addr)).then_some(ShmOwner { addr: self.addr })
    }

    /// Copy the page's 4 KiB into `buf` (file `MAP_SHARED` writeback). Other
    /// address spaces may be storing to it concurrently: the copy is a
    /// byte snapshot, as Linux writeback of a mapped page is.
    pub fn read_page(&self, buf: &mut [u8; PAGE_SIZE as usize]) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        // SAFETY: `self` is a live owner reference (registered in
        // SHARED_REFS by `into_shm`, released only by consuming `self`), so
        // `addr` is a 4 KiB-aligned identity-mapped RAM frame that cannot be
        // freed or reused while `&self` exists. User stores racing the copy
        // only change which bytes are seen; u8 has no invalid values. A
        // volatile-free byte copy of RAM that user mode may write is the
        // same as `copy_from_user` of a shared page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::phys::ptr::<u8>(self.addr) as *const u8,
                buf.as_mut_ptr(),
                PAGE_SIZE as usize,
            );
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        buf.fill(0);
    }

    /// Store `data` at byte `offset` of the page (a `write(2)` into a file
    /// that has a live shared mapping). `Err` if it does not fit.
    pub fn write_page(&self, offset: usize, data: &[u8]) -> Result<(), &'static str> {
        if offset
            .checked_add(data.len())
            .is_none_or(|end| end > PAGE_SIZE as usize)
        {
            return Err("write_page out of bounds");
        }
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        // SAFETY: as in `read_page`, the owner reference keeps `addr` a live
        // user RAM frame (never a CAS or kernel frame: `into_shm` only takes
        // exclusively owned allocator frames); `offset + len <= PAGE_SIZE`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                data.as_ptr(),
                crate::phys::ptr::<u8>(self.addr + offset as u64),
                data.len(),
            );
        }
        Ok(())
    }
}

impl PhysFrame {
    /// Turn an exclusively owned (zeroed, charged) frame into a `MAP_SHARED`
    /// page. Cache occupancy never prevents admission of an issued frame.
    #[inline]
    pub fn into_shm(self) -> Result<ShmOwner, PhysFrame> {
        if !SHARED_REFS.lock().register_shm(self.addr) {
            return Err(self);
        }
        Ok(ShmOwner { addr: self.addr })
    }
}

/// Reference counts of every live shared frame (see `shared_refs`).
static SHARED_REFS: SpinLock<crate::shared_refs::Registry<{ crate::shared_refs::CAPACITY }>> =
    SpinLock::new(crate::shared_refs::Registry::new());

/// Shared frames returned to the allocator so far.
static SHARED_FREED: AtomicU64 = AtomicU64::new(0);

/// Add a reference (a new `FLAG_SHARED` leaf). `false` if the frame is not
/// live (never shared, already freed) or saturated: do not map it.
pub(crate) fn shared_inc(f: SharedFrame) -> bool {
    SHARED_REFS
        .lock()
        .apply(f.addr, crate::shared_refs::RefOp::Inc)
        .is_ok()
}

/// Drop a reference (a leaf removed after its shootdown, or the owner);
/// frees the frame at zero. An untracked frame is ignored (never freed).
pub(crate) fn shared_dec(f: SharedFrame) {
    let r = SHARED_REFS
        .lock()
        .apply(f.addr, crate::shared_refs::RefOp::Dec);
    if r == Ok(crate::shared_refs::RefStep::Free) {
        SHARED_FREED.fetch_add(1, Ordering::Relaxed);
        dealloc_frame(PhysFrame::from_raw(f.addr));
    }
}

/// References to shared frames beyond one each (their owner). Zero when no
/// address space maps any shared frame, e.g. after a session's teardown.
pub fn shared_mapped_refs() -> u64 {
    SHARED_REFS.lock().extra_refs()
}

/// `(live shared frames, shared frames freed so far)`.
pub fn shared_frame_stats() -> (usize, u64) {
    (
        SHARED_REFS.lock().len(),
        SHARED_FREED.load(Ordering::Relaxed),
    )
}

impl SharedFrame {
    /// Physical address (read-only outside `hal`).
    #[inline]
    pub const fn addr(&self) -> u64 {
        self.addr
    }

    #[inline]
    #[cfg_attr(
        not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))),
        allow(dead_code)
    )]
    const fn from_raw(addr: u64) -> Self {
        Self { addr, _cap: () }
    }

    /// A `FLAG_SHARED` leaf's reference, recovered from the leaf entry while
    /// the leaf (or the entry just cleared) still holds that reference. Only
    /// `paging` may call this (enforced by `scripts/check-frame-mints.sh`).
    #[inline]
    pub(crate) const fn from_shared_leaf(addr: u64) -> Self {
        Self::from_raw(addr)
    }
}

/// Pure admission check for [`PublishedFrame::store_u64`]: one 8-aligned u64
/// fully inside the page. Written without `offset + 8` so huge offsets cannot
/// wrap past the bound in release builds.
#[inline]
pub(crate) const fn published_store_admitted(offset: usize) -> bool {
    crate::mm_plan::published_store_admitted(offset)
}

/// A kernel-written page published read-only to every user address space (the
/// vDSO `vvar` clock page). The owner keeps sole write access through aligned
/// volatile word stores (user readers use a seqcount); [`Self::shared`] hands
/// out read-only, never-freed aliases for `map_4k_shared`. The frame is never
/// returned to the allocator (it lives for the kernel's lifetime).
pub struct PublishedFrame {
    frame: PhysFrame,
}

impl PublishedFrame {
    /// Take ownership of `frame` forever and zero it. The frame is registered
    /// as a shared frame whose owner reference is never released.
    pub fn new(frame: PhysFrame) -> Self {
        zero_frame(&frame);
        let _ = SHARED_REFS.lock().register(frame.addr);
        Self { frame }
    }

    /// Read-only alias for mapping into user address spaces.
    pub fn shared(&self) -> SharedFrame {
        SharedFrame::from_raw(self.frame.addr)
    }

    /// Single-instruction volatile store of `v` at 8-byte-aligned `offset`.
    pub fn store_u64(&self, offset: usize, v: u64) -> Result<(), &'static str> {
        if !published_store_admitted(offset) {
            return Err("published store misaligned or out of bounds");
        }
        if !frame_write_admitted(&self.frame) {
            return Err("published frame rejected");
        }
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        {
            // SAFETY: we own the frame (identity/direct-mapped RAM) and `offset` is
            // 8-aligned within it, so this is one aligned in-bounds u64 store. Users
            // only map it read-only and the kernel never forms references into it.
            unsafe {
                core::ptr::write_volatile(
                    crate::phys::ptr::<u8>(self.frame.addr + offset as u64) as *mut u64,
                    v,
                );
            }
            Ok(())
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
        {
            let _ = v;
            Err("physical frame writes are unavailable on hosted targets")
        }
    }
}

pub use crate::spinlock::{SpinLock, SpinLockGuard};

#[cfg(not(kani))]
const MAX_RECYCLED_FRAMES: usize = 4096;
#[cfg(kani)]
const MAX_RECYCLED_FRAMES: usize = 16;

/// Region-backed physical frame allocator with O(1) recycled allocation.
///
/// Frames a device may currently DMA to (see `dma_pin`).
#[cfg(not(kani))]
const MAX_DMA_PINS: usize = 4096;
#[cfg(kani)]
const MAX_DMA_PINS: usize = 2;
/// Hash buckets for the O(1) unpinned fast path (power of two).
#[cfg(not(kani))]
const PIN_BUCKETS: usize = 1024;
// Kani: one bucket, so every frame in the proofs collides and the per-bucket
// counts (not just distinct buckets) are what `is_dma_pinned` relies on.
#[cfg(kani)]
const PIN_BUCKETS: usize = 1;

// The pin table and its bucket filter are the Verus-verified
// `crate::dma_pins` operations (`find_b`, `pin_b`, `unpin_b`, `defer_free_b`).
use crate::dma_pins::DmaPin;

/// Reclamation checks issued-address membership and rejects already recycled frames.
/// Outside `hal`, `PhysFrame` is a linear (non-`Copy`) owner token. Frames that
/// a device may DMA to are pinned and never returned to the free pool until every
/// device mapping is revoked and its IOTLB invalidation has completed.
pub struct FrameAllocator {
    dma_pins: [DmaPin; MAX_DMA_PINS],
    /// High-water mark: every live pin is in `dma_pins[..pins_hw]`, so the
    /// per-free pin check scans only slots ever used, not all 1024.
    pins_hw: usize,
    /// Live pins per hash bucket of the frame number. A zero bucket proves
    /// `addr` is unpinned in O(1), so the per-free pin check (every munmap,
    /// exit and CoW break) never scans the pin table for unpinned frames.
    pin_buckets: [u16; PIN_BUCKETS],
    regions: [MemoryRegion; MAX_MEMORY_REGIONS],
    region_count: usize,
    region_starts: [u64; MAX_MEMORY_REGIONS],
    recycled: [u64; MAX_RECYCLED_FRAMES],
    recycled_count: usize,
    allocated_frames: u64,
    total_frames: u64,
    /// Optional unbounded recycling: one bit per frame from `bitmap_base`
    /// (set = recycled and free). Replaces the fixed stack once enabled, so
    /// reclamation never silently leaks capacity and duplicates are O(1).
    bitmap: Option<&'static mut [u64]>,
    bitmap_base: u64,
    bitmap_hint: usize,
    bitmap_free: u64,
    /// Stack-only mode: frees dropped because the stack was full (see dealloc).
    unreclaimed_frames: u64,
    /// Optional summary: bit `w` set iff `bitmap[w] != 0`. Lets `alloc_frame`
    /// skip fully allocated words 64 at a time, so a free at a low address
    /// (which lowers the hint) never makes the next allocation scan the
    /// whole allocated span (hundreds of GiB on metal).
    summary: Option<&'static mut [u64]>,
    /// cgroup v2 `memory` charge: one bit per frame (same indexing as
    /// `bitmap`), set while the frame is charged. Freeing a charged frame
    /// uncharges it wherever the free happens (munmap, exit, shared-frame
    /// last unref), so `charged_frames` can never drift.
    charged: Option<&'static mut [u64]>,
    charged_frames: u64,
    /// `memory.max` in frames (`u64::MAX` = "max").
    charge_limit: u64,
    /// Per-tenant charge domains (K-e2): owning domain of every charged
    /// frame (one byte per frame, `0` = uncharged), each domain's
    /// `memory.current` and effective `memory.max`. A frame is charged to
    /// the domain that allocated it and uncharged from that same domain
    /// wherever it is freed.
    charge_owner: Option<&'static mut [u8]>,
    dom_counts: [u64; crate::charge_domain::DOMAINS],
    dom_limits: [u64; crate::charge_domain::DOMAINS],
}

/// Why [`FrameAllocator::alloc_charged`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargeErr {
    /// The charge would exceed `memory.max`.
    OverLimit,
    /// Physical RAM exhausted.
    NoMemory,
}

impl FrameAllocator {
    pub const fn empty() -> Self {
        Self {
            dma_pins: [DmaPin::EMPTY; MAX_DMA_PINS],
            pins_hw: 0,
            pin_buckets: [0; PIN_BUCKETS],
            regions: [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS],
            region_count: 0,
            region_starts: [0; MAX_MEMORY_REGIONS],
            recycled: [0; MAX_RECYCLED_FRAMES],
            recycled_count: 0,
            allocated_frames: 0,
            total_frames: 0,
            bitmap: None,
            bitmap_base: 0,
            bitmap_hint: 0,
            bitmap_free: 0,
            unreclaimed_frames: 0,
            summary: None,
            charged: None,
            charged_frames: 0,
            charge_limit: u64::MAX,
            charge_owner: None,
            dom_counts: [0; crate::charge_domain::DOMAINS],
            dom_limits: [u64::MAX; crate::charge_domain::DOMAINS],
        }
    }

    /// Attach a zeroed charge bitmap (one bit per frame) after `enable_bitmap`.
    pub fn enable_charge(&mut self, charged: &'static mut [u64]) -> bool {
        let Some(bm) = self.bitmap.as_deref() else {
            return false;
        };
        if self.charged.is_some() || charged.len() < bm.len() {
            return false;
        }
        charged.iter_mut().for_each(|w| *w = 0);
        self.charged = Some(charged);
        true
    }

    /// Attach a zeroed owner map (one byte per frame) after `enable_charge`:
    /// charges are then also booked to per-tenant domains.
    pub fn enable_charge_domains(&mut self, owner: &'static mut [u8]) -> bool {
        let Some(cm) = self.charged.as_deref() else {
            return false;
        };
        if self.charge_owner.is_some() || owner.len() < cm.len() * 64 {
            return false;
        }
        owner.iter_mut().for_each(|b| *b = 0);
        self.charge_owner = Some(owner);
        true
    }

    /// Allocate one frame charged to the default domain.
    pub fn alloc_charged(&mut self) -> Result<PhysFrame, ChargeErr> {
        self.alloc_charged_to(DEFAULT_DOMAIN)
    }

    /// Allocate one frame charged against `memory.max` of domain `d` (and
    /// the root limit). Without a charge bitmap nothing could be uncharged,
    /// so charging is refused as OOM.
    pub fn alloc_charged_to(&mut self, d: u8) -> Result<PhysFrame, ChargeErr> {
        if d == 0 || d as usize >= crate::charge_domain::DOMAINS {
            return Err(ChargeErr::OverLimit);
        }
        if self.charged_frames >= self.charge_limit {
            return Err(ChargeErr::OverLimit);
        }
        if self.charged.is_none() {
            return Err(ChargeErr::NoMemory);
        }
        let frame = self.alloc_frame().ok_or(ChargeErr::NoMemory)?;
        match self.charge_index(frame.addr) {
            Some((word, shift)) => {
                if let Some(om) = self.charge_owner.as_deref_mut() {
                    let idx = word * 64 + shift as usize;
                    // Verified (Verus, K-e2): admits only below domain `d`'s
                    // own memory.max and moves only `d`'s count.
                    if idx >= om.len()
                        || !crate::charge_domain::charge_owned(
                            om,
                            &mut self.dom_counts,
                            &self.dom_limits,
                            idx,
                            d,
                        )
                    {
                        self.try_dealloc_frame(frame);
                        return Err(ChargeErr::OverLimit);
                    }
                }
                // Verified (Verus, K-e): admits only below `memory.max` and
                // keeps `charged_frames` == set bits of the charge map.
                let cm = self.charged.as_deref_mut().expect("checked charge map");
                if !crate::frame_charge::charge_bit(
                    cm,
                    &mut self.charged_frames,
                    self.charge_limit,
                    word,
                    shift,
                ) {
                    self.try_dealloc_frame(frame);
                    return Err(ChargeErr::OverLimit);
                }
                Ok(frame)
            }
            None => {
                self.try_dealloc_frame(frame);
                Err(ChargeErr::NoMemory)
            }
        }
    }

    fn charge_index(&self, addr: u64) -> Option<(usize, u64)> {
        let cm = self.charged.as_deref()?;
        let index = (addr.checked_sub(self.bitmap_base)? / PAGE_SIZE) as usize;
        (index / 64 < cm.len()).then_some((index / 64, (index % 64) as u64))
    }

    /// Domain `d`'s `(memory.current, memory.max)` in frames.
    pub fn domain_stats(&self, d: u8) -> (u64, u64) {
        let d = d as usize;
        if d == 0 || d >= crate::charge_domain::DOMAINS {
            return (0, 0);
        }
        (self.dom_counts[d], self.dom_limits[d])
    }

    /// Set domain `d`'s `memory.max` (frames). Lowering it below the
    /// domain's usage is allowed: its further charges fail until it drops.
    pub fn set_domain_limit(&mut self, d: u8, frames: u64) {
        let d = d as usize;
        if d != 0 && d < crate::charge_domain::DOMAINS {
            self.dom_limits[d] = frames;
        }
    }

    /// `(memory.current, memory.max)` in frames.
    pub fn charge_stats(&self) -> (u64, u64) {
        (self.charged_frames, self.charge_limit)
    }

    /// Set `memory.max` (frames). Lowering it below the current charge is
    /// allowed (Linux semantics): further charges fail until usage drops.
    pub fn set_charge_limit(&mut self, frames: u64) {
        self.charge_limit = frames;
    }

    /// True iff no frame this allocator can ever issue (or take back) touches
    /// a page of the inclusive firmware range `[base, limit]` (an ACPI DMAR
    /// RMRR or IVRS IVMD block, widened to whole pages exactly as the IOMMU
    /// maps it). Issued frames lie in `[region_starts[i], regions[i].end())`.
    /// An inverted range is refused (fail closed). Kani:
    /// `firmware_reserved_ranges_never_issued`.
    pub fn excludes_range(&self, base: u64, limit: u64) -> bool {
        if base > limit {
            return false;
        }
        let lo = base & !(PAGE_SIZE - 1);
        let hi = limit | (PAGE_SIZE - 1);
        for i in 0..self.region_count.min(MAX_MEMORY_REGIONS) {
            let s = self.region_starts[i];
            let e = self.regions[i].start.saturating_add(self.regions[i].len);
            if s < e && s <= hi && lo < e {
                return false;
            }
        }
        true
    }

    /// Permanently remove every page touching the inclusive firmware range
    /// `[base, limit]` (ACPI DMAR RMRR / IVRS IVMD) from the allocatable
    /// regions, so `excludes_range(base, limit)` holds unconditionally and no
    /// frame in it is ever issued. Only valid before any frame is issued
    /// (returns `false`, changing nothing, otherwise or for an inverted range).
    /// A region split that finds no free slot drops the upper piece: RAM is
    /// lost, never aliased (fail closed). Kani:
    /// `excluded_firmware_ranges_never_issued`.
    pub fn exclude_range(&mut self, base: u64, limit: u64) -> bool {
        if base > limit
            || self.allocated_frames != 0
            || self.recycled_count != 0
            || self.bitmap.is_some()
        {
            return false;
        }
        let lo = base & !(PAGE_SIZE - 1);
        // Exclusive end; saturates at the top of the address space, where no
        // page-aligned region end can exceed it.
        let hi = (limit | (PAGE_SIZE - 1)).saturating_add(1);
        let mut out = [MemoryRegion::EMPTY; MAX_MEMORY_REGIONS];
        let mut n = 0;
        for i in 0..self.region_count.min(MAX_MEMORY_REGIONS) {
            let (s, e) = (self.regions[i].start, self.regions[i].end());
            let pieces = if e <= lo || s >= hi {
                [(s, e), (0, 0)]
            } else {
                [(s, lo.min(e)), (hi.max(s), e)]
            };
            for (ps, pe) in pieces {
                if ps < pe && n < MAX_MEMORY_REGIONS {
                    out[n] = MemoryRegion {
                        start: ps,
                        len: pe - ps,
                    };
                    n += 1;
                }
            }
        }
        self.regions = out;
        self.region_count = n;
        self.total_frames = 0;
        for i in 0..n {
            self.region_starts[i] = self.regions[i].start;
            self.total_frames += self.regions[i].len / PAGE_SIZE;
        }
        true
    }

    /// Physical span `[base, end)` covered by every region (issued or not).
    pub fn span(&self) -> (u64, u64) {
        let mut base = u64::MAX;
        let mut end = 0;
        for i in 0..self.region_count {
            base = base.min(self.region_starts[i]);
            end = end.max(self.regions[i].start + self.regions[i].len);
        }
        if base > end { (0, 0) } else { (base, end) }
    }

    /// Attach a zeroed summary (one bit per bitmap word) after `enable_bitmap`.
    pub fn enable_summary(&mut self, summary: &'static mut [u64]) -> bool {
        let Some(bm) = self.bitmap.as_deref() else {
            return false;
        };
        if self.summary.is_some() || summary.len() * 64 < bm.len() {
            return false;
        }
        summary.iter_mut().for_each(|w| *w = 0);
        for (i, w) in bm.iter().enumerate() {
            if *w != 0 {
                summary[i / 64] |= 1 << (i % 64);
            }
        }
        self.summary = Some(summary);
        true
    }

    /// First bitmap word index `>= from` that has a free bit, via the summary.
    fn next_free_word(&self, from: usize, words: usize) -> Option<usize> {
        let sm = self.summary.as_deref()?;
        let mut s = from / 64;
        let mut mask = !0u64 << (from % 64);
        while s < sm.len() {
            let w = sm[s] & mask;
            if w != 0 {
                let i = s * 64 + w.trailing_zeros() as usize;
                return (i < words).then_some(i);
            }
            mask = !0;
            s += 1;
        }
        Some(words)
    }

    /// Switch recycling to a zeroed bitmap covering `span()`. Frames already in
    /// the fixed stack migrate into it. Rejected if too small or already enabled.
    pub fn enable_bitmap(&mut self, bitmap: &'static mut [u64]) -> bool {
        let (base, end) = self.span();
        let frames = (end - base) / PAGE_SIZE;
        if self.bitmap.is_some() || (bitmap.len() as u64) * 64 < frames {
            return false;
        }
        bitmap.iter_mut().for_each(|w| *w = 0);
        self.bitmap_base = base;
        self.bitmap = Some(bitmap);
        self.bitmap_hint = 0;
        self.bitmap_free = 0;
        let pending = self.recycled_count;
        self.recycled_count = 0;
        for i in 0..pending {
            let addr = self.recycled[i];
            self.allocated_frames += 1;
            self.try_dealloc_frame(PhysFrame::from_raw(addr));
        }
        true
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
        if self.bitmap_free > 0 {
            if let Some(words) = self.bitmap.as_deref().map(<[u64]>::len) {
                let from = self
                    .next_free_word(self.bitmap_hint, words)
                    .unwrap_or(self.bitmap_hint);
                let bm = self.bitmap.as_deref_mut().expect("checked bitmap");
                // Verified (Verus, FA-1): issues only a free frame and clears
                // exactly its bit.
                if let Some((i, bit)) = crate::frame_bitmap::take_free(bm, from) {
                    if bm[i] == 0 {
                        if let Some(sm) = self.summary.as_deref_mut() {
                            sm[i / 64] &= !(1 << (i % 64));
                        }
                    }
                    self.bitmap_hint = i;
                    self.bitmap_free -= 1;
                    self.allocated_frames += 1;
                    // Verified (Verus): the address of exactly bit `(i, bit)`,
                    // injective over the bitmap (`frame_tlb_model::refine_take_free`).
                    let addr = crate::frame_bitmap::frame_addr(self.bitmap_base, i, bit);
                    return Some(PhysFrame::from_raw(addr));
                }
            }
        }
        // Verified (Verus, FA-1): issues a recycled frame exactly once.
        if let Some(addr) = crate::frame_stack::pop(&self.recycled, &mut self.recycled_count) {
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
            // Verified (Verus, FA-1): issues only never-issued frames and
            // moves the bump pointer past them, region end unchanged.
            if let Some(addr) = crate::frame_bump::carve(&mut r.start, &mut r.len, needed) {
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
    /// With the bitmap (always enabled by `mm::init`) every valid free is
    /// reclaimed. In stack-only mode a full stack returns the frame to its
    /// region's bump range when adjacent (coalescing recycled neighbours);
    /// otherwise it stays allocated and is counted in `unreclaimed_frames`.
    pub fn dealloc_frame(&mut self, frame: PhysFrame) {
        self.try_dealloc_frame(frame);
    }

    /// Index of the live pin for `addr`, if any.
    fn pin_slot(&self, addr: u64) -> Option<usize> {
        // Verus (`dma_pins::find_b`): exactly the live slot; a zero bucket
        // is never consulted for a pinned frame.
        crate::dma_pins::find_b(&self.dma_pins, self.pins_hw, &self.pin_buckets, addr)
    }

    /// Whether a device may currently DMA to `addr`.
    pub fn is_dma_pinned(&self, addr: u64) -> bool {
        self.pin_slot(addr).is_some()
    }

    /// Record one more device mapping of an allocated frame. Must precede the
    /// IOMMU map (and bus mastering without an IOMMU). Fails if the frame is not
    /// currently issued, is draining, or the pin table is full; do not map then.
    pub fn dma_pin(&mut self, frame: &PhysFrame) -> bool {
        if !self.is_issued_live(frame.addr) {
            return false;
        }
        // Never hand a user-mapped frame to a device (P2.4 exclusion).
        if crate::dmaguard::claim_dma(frame.addr) == crate::dmaguard::Claim::Conflict {
            return false;
        }
        // Verus (`dma_pins::pin_b`): one more mapping of exactly this frame,
        // bucket counts kept exact; refused (table full, count would wrap)
        // without any change.
        crate::dma_pins::pin_b(
            &mut self.dma_pins,
            &mut self.pins_hw,
            &mut self.pin_buckets,
            frame.addr,
        ) != crate::dma_pins::Pin::Refused
    }

    /// Drop one device mapping. Call only after the IOMMU unmap *and* IOTLB
    /// invalidation completed (or the device is quiesced without an IOMMU). If
    /// the owner already freed the frame, the deferred free happens now.
    /// Returns false for a frame that was not pinned.
    pub fn dma_unpin(&mut self, addr: u64) -> bool {
        // Verus (`dma_pins::unpin_b`): the frame stays pinned iff mappings
        // remain; bucket counts kept exact.
        match crate::dma_pins::unpin_b(
            &mut self.dma_pins,
            self.pins_hw,
            &mut self.pin_buckets,
            addr,
        ) {
            crate::dma_pins::Unpin::NotPinned => false,
            crate::dma_pins::Unpin::Held => true,
            crate::dma_pins::Unpin::Released { deferred } => {
                if deferred {
                    self.try_dealloc_frame(PhysFrame::from_raw(addr));
                }
                true
            }
        }
    }

    /// Issued and not currently free (recycled stack or bitmap).
    fn is_issued_live(&self, addr: u64) -> bool {
        if addr % PAGE_SIZE != 0
            || !(0..self.region_count)
                .any(|i| self.region_starts[i] <= addr && addr < self.regions[i].start)
        {
            return false;
        }
        if let Some(bm) = self.bitmap.as_deref() {
            let Some(index) = addr.checked_sub(self.bitmap_base) else {
                return false;
            };
            let index = (index / PAGE_SIZE) as usize;
            return index / 64 < bm.len() && bm[index / 64] & (1 << (index % 64)) == 0;
        }
        !crate::frame_stack::contains(&self.recycled, self.recycled_count, addr)
    }

    /// Free `frame`; on success its DMA/user exclusion tags are cleared
    /// (`dmaguard::on_free`), only here, once its exclusive owner gave it back.
    fn try_dealloc_frame(&mut self, frame: PhysFrame) -> bool {
        let addr = frame.addr;
        let freed = self.try_dealloc_frame_inner(frame);
        if freed {
            crate::dmaguard::on_free(addr);
        }
        freed
    }

    fn try_dealloc_frame_inner(&mut self, frame: PhysFrame) -> bool {
        if frame.addr % PAGE_SIZE != 0 {
            return false;
        }
        // A device may still write this frame: defer the free until the
        // last IOMMU revocation completes. Never hand it to another owner.
        // Verus (`dma_pins::defer_free_b`): true iff pinned.
        if crate::dma_pins::defer_free_b(
            &mut self.dma_pins,
            self.pins_hw,
            &self.pin_buckets,
            frame.addr,
        ) {
            return false;
        }
        // Fork CoW (P2.4): a frame still mapped by another address space is
        // only unreferenced here; the final mapping's owner frees it. Shared
        // frames are user-mapped, so never DMA-pinned (dmaguard): the pin
        // deferral above cannot apply to them.
        if crate::cowref::put(frame.addr) == crate::cowref::Put::Shared {
            return false;
        }
        if self.bitmap.is_some() {
            let issued = (0..self.region_count)
                .any(|i| self.region_starts[i] <= frame.addr && frame.addr < self.regions[i].start);
            let Some(index) = frame.addr.checked_sub(self.bitmap_base) else {
                return false;
            };
            let index = (index / PAGE_SIZE) as usize;
            let bm = self.bitmap.as_deref_mut().expect("checked bitmap");
            let (word, shift) = (index / 64, (index % 64) as u64);
            // Verified (Verus, FA-1): refuses a double free without any
            // state change; otherwise frees exactly this frame.
            if !issued || !crate::frame_bitmap::release(bm, word, shift) {
                return false;
            }
            if let Some(cm) = self.charged.as_deref_mut() {
                if word < cm.len() {
                    // Verified (Verus, K-e): uncharges exactly a charged
                    // frame, keeping `charged_frames` == set bits.
                    crate::frame_charge::uncharge_bit(cm, &mut self.charged_frames, word, shift);
                }
            }
            if let Some(om) = self.charge_owner.as_deref_mut() {
                let idx = word * 64 + shift as usize;
                if idx < om.len() {
                    // Verified (Verus, K-e2): uncharges the domain that was
                    // charged, never the domain running the free.
                    crate::charge_domain::uncharge_owned(om, &mut self.dom_counts, idx);
                }
            }
            if let Some(sm) = self.summary.as_deref_mut() {
                sm[word / 64] |= 1 << (word % 64);
            }
            self.bitmap_hint = self.bitmap_hint.min(word);
            self.bitmap_free += 1;
            self.allocated_frames -= 1;
            return true;
        }
        if crate::frame_stack::contains(&self.recycled, self.recycled_count, frame.addr) {
            return false;
        }
        let Some(region) = (0..self.region_count)
            .find(|&i| self.region_starts[i] <= frame.addr && frame.addr < self.regions[i].start)
        else {
            return false;
        };
        if self.recycled_count == MAX_RECYCLED_FRAMES {
            // Stack full: the frame directly below a region's bump pointer goes
            // back to that never-issued region, then any recycled frames that
            // became adjacent follow it. Never lose a frame that can be merged.
            // Verified (Verus, FA-1): takes back only the frame directly
            // below the bump pointer, inside the region.
            let lo = self.region_starts[region];
            let r = &mut self.regions[region];
            if crate::frame_bump::extend_down(&mut r.start, &mut r.len, lo, frame.addr) {
                self.allocated_frames -= 1;
                self.coalesce_into_bump(region);
                return true;
            }
            // Only reachable without the bitmap (mm::init always enables it):
            // counted, never silently dropped, and never reissued.
            self.unreclaimed_frames += 1;
            return false;
        }
        // Verified (Verus, FA-1): refuses a double free; never holds a
        // frame twice.
        if !crate::frame_stack::push(&mut self.recycled, &mut self.recycled_count, frame.addr) {
            return false;
        }
        self.allocated_frames -= 1;
        true
    }

    /// Move recycled frames adjacent to `region`'s bump pointer back into the
    /// never-issued range (swap-remove from the stack). Keeps each frame in
    /// exactly one place: recycled XOR above the bump pointer.
    fn coalesce_into_bump(&mut self, region: usize) {
        let lo = self.region_starts[region];
        let (buckets, pins, hw) = (&self.pin_buckets, &self.dma_pins, self.pins_hw);
        let r = &mut self.regions[region];
        // Verified (Verus, FA-1): every frame leaving the stack lands in the
        // never-issued range and vice versa; the stack stays distinct and
        // no recycled frame is left above the bump pointer.
        crate::frame_bump::coalesce(
            &mut self.recycled,
            &mut self.recycled_count,
            lo,
            &mut r.start,
            &mut r.len,
            |a| crate::dma_pins::find_b(pins, hw, buckets, a).is_some(),
        );
    }

    /// Frames freed while the stack was full and not mergeable (stack-only mode).
    pub fn unreclaimed_frames(&self) -> u64 {
        self.unreclaimed_frames
    }

    /// Bulk-return frames, reporting only successfully reclaimed frames.
    pub fn dealloc_frames(&mut self, frames: impl IntoIterator<Item = PhysFrame>) -> usize {
        let mut reclaimed = 0;
        for frame in frames {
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

const _: () = assert!(crate::frame_bump::PAGE == PAGE_SIZE);
const _: () = assert!(crate::frame_scrub::PAGE == PAGE_SIZE);
const _: () = assert!(crate::mm_plan::PAGE == PAGE_SIZE);

static FRAME_ALLOC: SpinLock<FrameAllocator> = SpinLock::new(FrameAllocator::empty());

/// Whether the firmware-reserved range `[base, limit]` (inclusive, RMRR/IVMD)
/// is disjoint from every frame the global allocator can issue. The IOMMU
/// refuses to install such a range into a device domain otherwise, so a
/// firmware block that overlaps allocatable RAM never aliases a tenant frame.
pub fn firmware_range_excluded(base: u64, limit: u64) -> bool {
    FRAME_ALLOC.lock().excludes_range(base, limit)
}

/// One-shot guard for global allocator and heap initialization.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
static MM_INITIALIZED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Physical byte range `[start, end)` permanently owned by the kernel heap.
/// Published once before the heap is usable, never changed afterward.
static HEAP_RESERVED_START: AtomicU64 = AtomicU64::new(0);
static HEAP_RESERVED_END: AtomicU64 = AtomicU64::new(0);

/// True when the 4 KiB page containing `addr` overlaps `[start, end)`.
#[inline]
pub(crate) const fn page_overlaps_range(addr: u64, start: u64, end: u64) -> bool {
    crate::mm_plan::page_overlaps_range(addr, start, end)
}

/// True if `frame` names memory permanently reserved for the kernel heap.
///
/// This rejects one concrete class of forged handles. It does not establish
/// ownership of other live frames (tenant pages, page tables, stacks, image).
#[inline]
pub fn is_kernel_reserved_frame(frame: &PhysFrame) -> bool {
    page_overlaps_range(
        frame.addr,
        HEAP_RESERVED_START.load(Ordering::Acquire),
        HEAP_RESERVED_END.load(Ordering::Acquire),
    )
}

/// Admission for public raw frame writes: aligned and not kernel-reserved.
#[inline]
fn frame_write_admitted(frame: &PhysFrame) -> bool {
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
    // DMA-5: firmware RMRR/IVMD blocks stay device-reachable through the
    // IOMMU, so they must never be issued as frames. Carve them out before
    // the first allocation (heap, bitmap) rather than trusting the memory map.
    let mut excluded = 0u32;
    crate::iommu::for_each_firmware_reserved(boot_info.rsdp_addr.unwrap_or(0), |b, l| {
        if alloc.exclude_range(b, l) {
            excluded += 1;
        }
    });
    if excluded != 0 {
        crate::kprintln!("[rust-kernel] mm: excluded {excluded} firmware-reserved DMA ranges");
    }
    let total = alloc.total_frames();
    let heap_base = alloc
        .reserve_contiguous(heap_pages)
        .expect("insufficient physical RAM for initial kernel heap");
    let heap_bytes = (heap_pages * PAGE_SIZE) as usize;
    HEAP_RESERVED_START.store(heap_base.addr, Ordering::Release);
    HEAP_RESERVED_END.store(heap_base.addr + heap_pages * PAGE_SIZE, Ordering::Release);
    // Unbounded O(1) frame recycling: one bit per frame across the RAM span.
    let (span_base, span_end) = alloc.span();
    let words = ((span_end - span_base) / PAGE_SIZE).div_ceil(64);
    let bitmap_pages = (words * 8).div_ceil(PAGE_SIZE);
    // Mandatory: without it, frees beyond the fixed recycle stack could only
    // be counted as unreclaimed. Boot fails loudly rather than run leaky.
    let bitmap = alloc
        .alloc_contiguous(bitmap_pages)
        .expect("insufficient contiguous RAM for the frame bitmap");
    {
        // SAFETY: `bitmap` is `bitmap_pages` freshly issued, identity-mapped,
        // contiguous frames owned exclusively by the allocator for the kernel's
        // lifetime; `words * 8 <= bitmap_pages * PAGE_SIZE`, and u64 alignment holds.
        let slice = unsafe {
            core::slice::from_raw_parts_mut(crate::phys::ptr::<u64>(bitmap.addr), words as usize)
        };
        assert!(alloc.enable_bitmap(slice), "frame bitmap rejected");
        {
            let sum_words = words.div_ceil(64);
            let sum_pages = (sum_words * 8).div_ceil(PAGE_SIZE);
            if let Some(sum) = alloc.alloc_contiguous(sum_pages) {
                // SAFETY: as for the bitmap: fresh, exclusively owned,
                // identity-mapped contiguous frames; `sum_words * 8` fits.
                let sum = unsafe {
                    core::slice::from_raw_parts_mut(
                        crate::phys::ptr::<u64>(sum.addr),
                        sum_words as usize,
                    )
                };
                alloc.enable_summary(sum);
            }
        }
        // cgroup memory charge map: same shape as the bitmap. Mandatory so
        // charged allocations (all user memory) work from the first exec.
        let charge = alloc
            .alloc_contiguous(bitmap_pages)
            .expect("insufficient contiguous RAM for the memory charge map");
        // SAFETY: as for the bitmap: fresh, exclusively owned, identity-mapped
        // contiguous frames for the kernel's lifetime; `words * 8` fits.
        let charge = unsafe {
            core::slice::from_raw_parts_mut(crate::phys::ptr::<u64>(charge.addr), words as usize)
        };
        assert!(alloc.enable_charge(charge), "memory charge map rejected");
        // Per-tenant charge domains: one owner byte per frame of the map.
        let owner_bytes = words * 64;
        let owner = alloc
            .alloc_contiguous(owner_bytes.div_ceil(PAGE_SIZE))
            .expect("insufficient contiguous RAM for the memory owner map");
        // SAFETY: as for the charge map: fresh, exclusively owned,
        // identity-mapped contiguous frames for the kernel's lifetime;
        // `owner_bytes` fits in the pages allocated above.
        let owner = unsafe {
            core::slice::from_raw_parts_mut(
                crate::phys::ptr::<u8>(owner.addr),
                owner_bytes as usize,
            )
        };
        assert!(
            alloc.enable_charge_domains(owner),
            "memory owner map rejected"
        );
        // DMA/user exclusion tags (dmaguard): 2 bits per frame of the span,
        // installed before any device is enabled or user page mapped.
        let frames = (span_end - span_base) / PAGE_SIZE;
        let tag_words = crate::dmaguard::words_for(frames);
        let tag_pages = (tag_words as u64 * 8).div_ceil(PAGE_SIZE);
        let tags = alloc
            .alloc_contiguous(tag_pages)
            .expect("insufficient contiguous RAM for the DMA guard table");
        // SAFETY: fresh, exclusively owned, identity-mapped contiguous frames
        // kept for the kernel's lifetime; zeroed here before the slice exists.
        // `AtomicU64` has the size and alignment of `u64`, so the zeroed words
        // are valid `AtomicU64(0)` values; `tag_words * 8` fits in the pages.
        let tags: &'static [core::sync::atomic::AtomicU64] = unsafe {
            core::ptr::write_bytes(
                crate::phys::ptr::<u8>(tags.addr),
                0,
                (tag_pages * PAGE_SIZE) as usize,
            );
            core::slice::from_raw_parts(
                crate::phys::ptr::<core::sync::atomic::AtomicU64>(tags.addr),
                tag_words,
            )
        };
        assert!(
            crate::dmaguard::install(tags, span_base),
            "dmaguard table rejected"
        );
        // Mandatory writable SHM admission, independent of CAS cache pressure.
        let shm_pages = (frames * 4).div_ceil(PAGE_SIZE);
        let shm = alloc
            .alloc_contiguous(shm_pages)
            .expect("insufficient RAM for SHM counts");
        // SAFETY: fresh page-aligned contiguous RAM exclusively held by the
        // registry for the kernel lifetime. Initialize every u32 before
        // forming a slice. Its byte length is at most shm_pages * PAGE_SIZE.
        let counts = unsafe {
            let ptr = crate::phys::ptr::<u32>(shm.addr);
            core::ptr::write_bytes(ptr, 0, frames as usize);
            core::slice::from_raw_parts_mut(ptr, frames as usize)
        };
        SHARED_REFS.lock().install(span_base, counts);
        // Fork CoW sharer counts (cowref): one u32 per frame of the span.
        let cow_pages = (frames * 4).div_ceil(PAGE_SIZE);
        let cow = alloc
            .alloc_contiguous(cow_pages)
            .expect("insufficient contiguous RAM for the CoW count table");
        // SAFETY: fresh, exclusively owned, identity-mapped contiguous frames
        // kept for the kernel's lifetime; zeroed before the slice exists.
        // `AtomicU32` has the size and alignment of `u32`, so zeroed words are
        // valid `AtomicU32(0)`; `frames * 4` bytes fit in `cow_pages` pages.
        let cow: &'static [core::sync::atomic::AtomicU32] = unsafe {
            core::ptr::write_bytes(
                crate::phys::ptr::<u8>(cow.addr),
                0,
                (cow_pages * PAGE_SIZE) as usize,
            );
            core::slice::from_raw_parts(
                crate::phys::ptr::<core::sync::atomic::AtomicU32>(cow.addr),
                frames as usize,
            )
        };
        assert!(
            crate::cowref::install(cow, span_base),
            "cowref table rejected"
        );
    }
    drop(alloc);

    // SAFETY: Under UEFI identity mapping, `heap_base.addr` is directly writable
    // physical RAM exclusively owned by the kernel heap.
    unsafe {
        KERNEL_HEAP.init(crate::phys::p2v(heap_base.addr) as usize, heap_bytes);
    }
    (total, heap_pages)
}

/// Physical heap initialization is unavailable without kernel-owned mappings.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn init(_boot_info: &BootInfo, _heap_pages: u64) -> (u64, u64) {
    panic!("physical heap initialization is unavailable on hosted targets")
}

/// Zero-before-exposure: every frame leaving the allocator through a public
/// API is scrubbed by `scrub` before the owner token is returned, so no caller
/// (and no tenant it maps the frame into) can observe a previous owner's
/// bytes. The scrub runs after the allocator lock is dropped (the token is
/// already exclusive). Shared with the Kani lifecycle proof.
#[inline]
pub(crate) fn scrub_before_exposure<E>(
    issued: Result<PhysFrame, E>,
    count: u64,
    mut scrub: impl FnMut(&PhysFrame),
) -> Result<PhysFrame, E> {
    struct Each<F>(F);
    impl<F: FnMut(&PhysFrame)> crate::frame_scrub::Scrubber for Each<F> {
        #[inline]
        fn scrub(&mut self, addr: u64) {
            (self.0)(&PhysFrame::from_raw(addr));
        }
    }
    if let Ok(head) = &issued {
        // Verified (Verus, FA-2): every issued frame of the span is scrubbed
        // exactly once, nothing else, for any `count`.
        crate::frame_scrub::scrub_span(&mut Each(&mut scrub), head.addr, count);
    }
    issued
}

/// Allocate one zeroed 4 KiB physical frame from the global allocator.
pub fn alloc_frame() -> Option<PhysFrame> {
    crate::cost::add(crate::cost::Cost::FrameAlloc, 1);
    let issued = FRAME_ALLOC.lock().alloc_frame().ok_or(());
    scrub_before_exposure(issued, 1, zero_frame).ok()
}

/// Charge domain every CPU starts in (the boot tenant).
pub const DEFAULT_DOMAIN: u8 = 1;

/// Per-CPU charge domain of the task running there (K-e2). Set by the
/// kernel scheduler before resuming a task; frames that task's faults and
/// usercopies allocate are charged to it.
static CUR_DOMAIN: [core::sync::atomic::AtomicU8; crate::tlb::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU8::new(DEFAULT_DOMAIN) }; crate::tlb::MAX_CPUS];

/// Charge this CPU's further allocations to domain `d` (`1..DOMAINS`).
#[inline]
pub fn set_current_domain(d: u8) {
    if d != 0 && (d as usize) < crate::charge_domain::DOMAINS {
        CUR_DOMAIN[crate::tlb::cpu_slot()].store(d, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The charge domain of this CPU.
#[inline]
pub fn current_domain() -> u8 {
    CUR_DOMAIN[crate::tlb::cpu_slot()].load(core::sync::atomic::Ordering::Relaxed)
}

/// Number of charge domains (valid ids are `1..CHARGE_DOMAINS`).
pub const CHARGE_DOMAINS: usize = crate::charge_domain::DOMAINS;

/// Domain `d`'s `(memory.current, memory.max)` in frames.
pub fn domain_stats(d: u8) -> (u64, u64) {
    FRAME_ALLOC.lock().domain_stats(d)
}

/// Set domain `d`'s `memory.max` in frames (`u64::MAX` = "max").
pub fn set_domain_limit(d: u8, frames: u64) {
    FRAME_ALLOC.lock().set_domain_limit(d, frames);
}

/// Allocate one zeroed user-memory frame charged against the cgroup
/// `memory.max` of this CPU's current domain (and the root limit). The
/// charge is dropped from that domain automatically when the frame is freed.
pub fn alloc_frame_charged() -> Result<PhysFrame, ChargeErr> {
    crate::cost::add(crate::cost::Cost::FrameAlloc, 1);
    let d = current_domain();
    let issued = FRAME_ALLOC.lock().alloc_charged_to(d);
    scrub_before_exposure(issued, 1, zero_frame)
}

/// cgroup `(memory.current, memory.max)` in frames (`u64::MAX` = "max").
pub fn charge_stats() -> (u64, u64) {
    FRAME_ALLOC.lock().charge_stats()
}

/// Set cgroup `memory.max` in frames (`u64::MAX` = "max").
pub fn set_charge_limit(frames: u64) {
    FRAME_ALLOC.lock().set_charge_limit(frames);
}

/// Allocate `count` physically contiguous frames (first frame returned) from
/// never-issued RAM, all zeroed. For long-lived hardware structures (AMD-Vi
/// device table).
pub fn alloc_contiguous(count: u64) -> Option<PhysFrame> {
    let issued = FRAME_ALLOC.lock().alloc_contiguous(count).ok_or(());
    scrub_before_exposure(issued, count, zero_frame).ok()
}

/// Return one 4 KiB physical frame to the global allocator.
pub fn dealloc_frame(frame: PhysFrame) {
    FRAME_ALLOC.lock().dealloc_frame(frame);
}

/// Pin `frame` for device DMA (see `FrameAllocator::dma_pin`).
pub(crate) fn dma_pin(frame: &PhysFrame) -> bool {
    FRAME_ALLOC.lock().dma_pin(frame)
}

/// Release one DMA pin after revocation + invalidation completed.
pub(crate) fn dma_unpin(addr: u64) -> bool {
    FRAME_ALLOC.lock().dma_unpin(addr)
}

/// Guest regression: a DMA-pinned frame survives its owner's free and is
/// returned to the pool only by the final unpin.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn dma_pin_selftest() -> Result<(), &'static str> {
    let f = alloc_frame().ok_or("OOM in DMA pin selftest")?;
    let addr = f.addr;
    let (before, _) = frame_stats();
    if !dma_pin(&f) || !dma_pin(&f) {
        return Err("dma_pin rejected an allocated frame");
    }
    dealloc_frame(f);
    if frame_stats().0 != before || !is_dma_pinned(addr) {
        return Err("free of a DMA-pinned frame was not deferred");
    }
    // Probe the old address without installing a PTE or device mapping.
    // Both gates must stay closed even after the first mapping retires.
    let drain_closed = || {
        !dma_pin(&PhysFrame::from_raw(addr))
            && crate::dmaguard::claim_user(addr) == crate::dmaguard::Claim::Conflict
    };
    if !drain_closed() {
        return Err("deferred frame admitted a new DMA or user claim");
    }
    if !dma_unpin(addr) || frame_stats().0 != before {
        return Err("first unpin released a still-mapped frame");
    }
    if !drain_closed() {
        return Err("partially drained frame admitted a new DMA or user claim");
    }
    if !dma_unpin(addr) || frame_stats().0 != before - 1 || is_dma_pinned(addr) {
        return Err("final unpin did not complete the deferred free");
    }
    if dma_unpin(addr) || dma_pin(&PhysFrame::from_raw(addr)) {
        return Err("stale unpin/pin of a free frame accepted");
    }
    crate::kprintln!("[rust-kernel] DMA drain: user and device claims refused at counts 2 and 1");
    crate::kprintln!("[rust-kernel] P0 DMA pin: deferred free until last IOMMU revocation passed");
    dma_user_exclusion_selftest()
}

/// Guest regression (P2.4 dmaguard): a user-claimed frame is refused for
/// DMA, and a DMA-pinned frame is refused for user mapping, through the real
/// `dma_pin` and `paging::map_4k_borrowed` entry points.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn dma_user_exclusion_selftest() -> Result<(), &'static str> {
    use crate::dmaguard::{Claim, claim_user};
    let u = alloc_frame().ok_or("OOM in DMA/user exclusion selftest")?;
    if claim_user(u.addr) != Claim::Ok {
        return Err("fresh frame refused a user claim");
    }
    if dma_pin(&u) {
        return Err("dma_pin accepted a user-mapped frame");
    }
    dealloc_frame(u);

    let d = alloc_frame().ok_or("OOM in DMA/user exclusion selftest")?;
    if !dma_pin(&d) {
        return Err("dma_pin refused a fresh frame");
    }
    if claim_user(d.addr) != Claim::Conflict {
        return Err("user claim accepted a DMA-pinned frame");
    }
    const TEST_ADDR: u64 = 0x2345_7000;
    if crate::paging::map_4k_borrowed(TEST_ADDR, &d, crate::paging::PageFlags::USER_RO).is_ok() {
        return Err("user mapping of a DMA-pinned frame accepted");
    }
    let addr = d.addr;
    dealloc_frame(d);
    if !dma_unpin(addr) {
        return Err("DMA/user exclusion selftest unpin failed");
    }
    crate::kprintln!(
        "[rust-kernel] P2.4 dmaguard: user-mapped frame refused for DMA, DMA-pinned frame refused for user map"
    );
    Ok(())
}

/// Whether a device may currently DMA to `addr`.
pub fn is_dma_pinned(addr: u64) -> bool {
    FRAME_ALLOC.lock().is_dma_pinned(addr)
}

/// Bulk-return a slice of 4 KiB physical frames to the global allocator in one lock acquisition.
pub fn dealloc_frames(frames: impl IntoIterator<Item = PhysFrame>) -> usize {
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
pub fn zero_frame(frame: &PhysFrame) {
    if !frame_write_admitted(frame) {
        return;
    }
    crate::cost::add(crate::cost::Cost::PageZeroed, 1);
    #[cfg(all(
        not(feature = "form-leaf"),
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    // SAFETY: Caller owns `frame`; under identity mapping `frame.addr` is writable RAM.
    unsafe {
        core::ptr::write_bytes(crate::phys::ptr::<u8>(frame.addr), 0, PAGE_SIZE as usize);
    }
    // FORM-CODEV G4: the FormLang frame-zero leaf (or its verified Rust
    // reference when the `.o` is not linked), Verus spec `zero_frame_words`.
    #[cfg(all(
        feature = "form-leaf",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    {
        // SAFETY: Caller owns `frame`; it is 4 KiB aligned (admitted above),
        // so `FRAME_WORDS` u64s at its direct-map address are aligned,
        // writable RAM that nothing else borrows for this call.
        let dst = unsafe {
            core::slice::from_raw_parts_mut(
                crate::phys::ptr::<u64>(frame.addr),
                crate::form_leaf::FRAME_WORDS,
            )
        };
        crate::form_leaf::zero_frame_words(dst);
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = frame;
}

/// Copy all 4 KiB of `src` into `dst` (private copy-on-write break). Refused
/// if `src` is no longer a live shared frame; the reference table stays
/// locked across the copy, so `src` cannot be freed mid-copy.
pub fn copy_frame(dst: &PhysFrame, src: SharedFrame) -> Result<(), &'static str> {
    if dst.addr == src.addr || !frame_write_admitted(dst) || !src.addr.is_multiple_of(PAGE_SIZE) {
        return Err("copy_frame rejected aliased, misaligned or kernel-reserved frame");
    }
    let refs = SHARED_REFS.lock();
    if refs.count(src.addr) == 0 {
        return Err("copy_frame source is not a live shared frame");
    }
    // FORM-CODEV G4: the FormLang `bulkCopy` leaf (or its verified Rust
    // reference when the `.o` is not linked), Verus spec `copy_frame_words`.
    #[cfg(all(
        feature = "form-leaf",
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    {
        // SAFETY: both frames are distinct and 4 KiB aligned, so the two
        // `FRAME_WORDS`-word ranges are aligned and disjoint (`bulkCopy_spec`
        // `hdis`); caller owns `dst`; `src` is a live shared frame and `refs`
        // (held) keeps it from being freed or written during the copy.
        let (d, s) = unsafe {
            (
                core::slice::from_raw_parts_mut(
                    crate::phys::ptr::<u64>(dst.addr),
                    crate::form_leaf::FRAME_WORDS,
                ),
                core::slice::from_raw_parts(
                    crate::phys::ptr::<u64>(src.addr) as *const u64,
                    crate::form_leaf::FRAME_WORDS,
                ),
            )
        };
        crate::form_leaf::copy_frame_words(d, s);
    }
    #[cfg(all(
        not(feature = "form-leaf"),
        target_arch = "x86_64",
        any(target_os = "uefi", target_os = "none")
    ))]
    // SAFETY: both frames are distinct, 4 KiB-aligned identity-mapped RAM; caller owns `dst`;
    // `src` is a live shared frame and `refs` (held) keeps it from being freed.
    unsafe {
        core::ptr::copy_nonoverlapping(
            crate::phys::ptr::<u8>(src.addr) as *const u8,
            crate::phys::ptr::<u8>(dst.addr),
            PAGE_SIZE as usize,
        );
    }
    drop(refs);
    Ok(())
}

/// Copy `data` into `frame` at byte `offset` (must fit within `PAGE_SIZE`).
pub fn write_frame(frame: &PhysFrame, offset: usize, data: &[u8]) -> Result<(), &'static str> {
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
            crate::phys::ptr::<u8>(frame.addr + offset as u64),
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

/// Requests at least this large are placed top-down to limit fragmentation.
const LARGE_ALLOC_BYTES: usize = 64 * 1024;

/// Small requests (size and alignment rounded up to a power of two, 16 B to
/// 4 KiB) are served from per-class LIFO bins in O(1). Without them every
/// alloc/free walked the address-ordered free list, which on large heaps cost
/// tens of thousands of cycles per call (e.g. ~90k per mprotect VMA rebuild).
const SMALL_CLASSES: usize = 9;
const SMALL_MAX: usize = 16 << (SMALL_CLASSES - 1);
/// Bytes carved from the free list per bin refill.
const BIN_REFILL_BYTES: usize = 16 * 1024;

/// Bin index for `layout`, or `None` for large requests.
fn small_class(layout: Layout) -> Option<usize> {
    let s = layout.size().max(layout.align()).max(16);
    if s > SMALL_MAX {
        return None;
    }
    Some(s.next_power_of_two().trailing_zeros() as usize - 4)
}

struct FreeListHeap {
    head: Option<NonNull<FreeBlock>>,
    /// Per-class singly linked free blocks (next pointer in the first word).
    bins: [usize; SMALL_CLASSES],
}

// SAFETY: Access is serialized by `SpinLock<FreeListHeap>`.
unsafe impl Send for FreeListHeap {}

impl FreeListHeap {
    const fn empty() -> Self {
        Self {
            head: None,
            bins: [0; SMALL_CLASSES],
        }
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
        if let Some(c) = small_class(layout) {
            return self.alloc_small(c);
        }
        self.alloc_list(layout)
    }

    fn alloc_small(&mut self, c: usize) -> *mut u8 {
        if self.bins[c] == 0 {
            let cls = 16usize << c;
            let bytes = BIN_REFILL_BYTES.max(cls);
            let Ok(chunk_layout) = Layout::from_size_align(bytes, cls) else {
                return ptr::null_mut();
            };
            let chunk = self.alloc_list(chunk_layout) as usize;
            if chunk == 0 {
                return ptr::null_mut();
            }
            let mut off = bytes;
            while off >= cls {
                off -= cls;
                // SAFETY: `chunk+off` is a fresh, exclusively owned, `cls`-aligned
                // block of `cls >= 16` bytes inside the chunk just allocated.
                unsafe { self.push_bin(c, chunk + off) };
            }
        }
        let b = self.bins[c];
        // SAFETY: bin entries are owned free blocks whose first word links the bin.
        self.bins[c] = unsafe { (b as *const usize).read() };
        b as *mut u8
    }

    /// # Safety
    /// `addr` is an unused, exclusively owned block of class `c`.
    unsafe fn push_bin(&mut self, c: usize, addr: usize) {
        // SAFETY: caller guarantees ownership; blocks are >= 16 B and aligned.
        unsafe { (addr as *mut usize).write(self.bins[c]) };
        self.bins[c] = addr;
    }

    fn alloc_list(&mut self, layout: Layout) -> *mut u8 {
        let min_size = core::mem::size_of::<FreeBlock>();
        let min_align = core::mem::align_of::<FreeBlock>();
        let size = layout.size().max(min_size);
        let align = layout.align().max(min_align);

        if size >= LARGE_ALLOC_BYTES {
            return self.alloc_large_top_down(size, align);
        }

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

    /// Carve a large allocation from the top of the highest-address free block that fits.
    ///
    /// Small objects are placed first-fit from low addresses, so segregating large, short-lived
    /// buffers (file images, growing VFS payloads) at the top keeps them from splintering the
    /// heap into blocks too small for the next large request.
    fn alloc_large_top_down(&mut self, size: usize, align: usize) -> *mut u8 {
        let min_size = core::mem::size_of::<FreeBlock>();
        let min_align = core::mem::align_of::<FreeBlock>();
        let mut best: Option<(Option<NonNull<FreeBlock>>, NonNull<FreeBlock>, usize)> = None;
        let mut prev: Option<NonNull<FreeBlock>> = None;
        let mut cur = self.head;
        while let Some(node_ptr) = cur {
            // SAFETY: Every node on the free list is a valid `FreeBlock`.
            let node = unsafe { node_ptr.as_ref() };
            let block_start = node_ptr.as_ptr() as usize;
            let block_end = block_start + node.size;
            if let Some(top) = block_end.checked_sub(size) {
                let alloc_start = top & !(align - 1);
                if alloc_start >= block_start {
                    best = Some((prev, node_ptr, alloc_start));
                }
            }
            prev = cur;
            cur = node.next;
        }
        let Some((prev, node_ptr, alloc_start)) = best else {
            return ptr::null_mut();
        };
        // SAFETY: `node_ptr` is a valid free-list node found above.
        let (block_start, block_end, next_node) = unsafe {
            let n = node_ptr.as_ref();
            (
                node_ptr.as_ptr() as usize,
                node_ptr.as_ptr() as usize + n.size,
                n.next,
            )
        };
        if let Some(mut p) = prev {
            // SAFETY: `p` is a valid free-list node.
            unsafe { p.as_mut().next = next_node };
        } else {
            self.head = next_node;
        }
        let tail_start = align_up((alloc_start + size) as u64, min_align as u64) as usize;
        if block_end > tail_start && block_end - tail_start >= min_size {
            // SAFETY: Trailing region is unused and aligned for FreeBlock.
            unsafe { self.push_free(tail_start, block_end - tail_start) };
        }
        if alloc_start - block_start >= min_size {
            // SAFETY: Leading region is unused and aligned for FreeBlock.
            unsafe { self.push_free(block_start, alloc_start - block_start) };
        }
        alloc_start as *mut u8
    }

    /// Returns (free block count, total free bytes, largest free block).
    fn free_stats(&self) -> (usize, usize, usize) {
        let (mut n, mut total, mut largest) = (0, 0, 0);
        let mut cur = self.head;
        while let Some(node_ptr) = cur {
            // SAFETY: Every node on the free list is a valid `FreeBlock`.
            let node = unsafe { node_ptr.as_ref() };
            n += 1;
            total += node.size;
            largest = largest.max(node.size);
            cur = node.next;
        }
        (n, total, largest)
    }

    /// # Safety
    /// `ptr` must have been returned by `self.alloc(layout)` and not yet freed.
    unsafe fn dealloc(&mut self, ptr: *mut u8, layout: Layout) {
        if let Some(c) = small_class(layout) {
            // SAFETY: `ptr` came from `alloc_small(c)` (same layout => same class).
            unsafe { self.push_bin(c, ptr as usize) };
            return;
        }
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

static HEAP_IN_USE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Bytes currently allocated from the kernel heap (requested sizes).
pub fn heap_in_use() -> usize {
    HEAP_IN_USE.load(Ordering::Relaxed)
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
        crate::cost::add(crate::cost::Cost::HeapAlloc, 1);
        let mut heap = self.0.lock();
        let p = heap.alloc(layout);
        if !p.is_null() {
            HEAP_IN_USE.fetch_add(layout.size(), Ordering::Relaxed);
        } else {
            let (blocks, free, largest) = heap.free_stats();
            crate::kprintln!(
                "[heap] alloc of {} bytes failed: in_use={} free={} blocks={} largest={}",
                layout.size(),
                heap_in_use(),
                free,
                blocks,
                largest
            );
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        HEAP_IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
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
        zero_frame(&frame);
        assert!(write_frame(&frame, 0, &[1]).is_err());
        assert!(write_frame(&frame, PAGE_SIZE as usize, &[1]).is_err());
    }

    /// The hosted global registry has no PFN span. An issued frame from a
    /// local allocator must be returned unchanged on failed mandatory
    /// admission so the fault path can undo exactly the original charge.
    #[test]
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    fn shm_refusal_preserves_frame_for_charge_rollback() {
        let mut info = BootInfo::empty();
        info.push_usable_region(0x20_0000, 64 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        assert!(alloc.enable_bitmap(Box::leak(Box::new([0]))));
        assert!(alloc.enable_charge(Box::leak(Box::new([0]))));
        alloc.set_charge_limit(1);
        let frame = alloc.alloc_charged().unwrap();
        let addr = frame.addr();
        let returned = frame.into_shm().unwrap_err();
        assert_eq!(returned.addr(), addr);
        assert_eq!(alloc.alloc_charged(), Err(ChargeErr::OverLimit));
        alloc.dealloc_frame(returned);
        assert_eq!(alloc.charge_stats(), (0, 1));
        let retry = alloc.alloc_charged().unwrap();
        assert_eq!(retry.addr(), addr);
        alloc.dealloc_frame(retry);
        assert_eq!(alloc.charge_stats(), (0, 1));
    }

    #[test]
    fn memory_charge_limits_and_uncharges_on_free() {
        let mut info = BootInfo::empty();
        info.push_usable_region(0x20_0000, 256 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        assert_eq!(
            alloc.alloc_charged(),
            Err(ChargeErr::NoMemory),
            "no map yet"
        );
        let (base, end) = alloc.span();
        let words = ((end - base) / PAGE_SIZE).div_ceil(64) as usize;
        assert!(alloc.enable_bitmap(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(alloc.enable_charge(Box::leak(vec![0u64; words].into_boxed_slice())));
        alloc.set_charge_limit(3);
        let plain = alloc.alloc_frame().unwrap();
        let mut c: Vec<PhysFrame> = (0..3).map(|_| alloc.alloc_charged().unwrap()).collect();
        assert_eq!(alloc.alloc_charged(), Err(ChargeErr::OverLimit));
        assert_eq!(alloc.charge_stats(), (3, 3));
        alloc.dealloc_frame(plain);
        assert_eq!(alloc.charge_stats().0, 3, "uncharged frees never uncharge");
        let c0 = c.remove(0);
        let a0 = c0.addr;
        alloc.dealloc_frame(c0);
        alloc.dealloc_frame(PhysFrame::from_raw(a0));
        assert_eq!(alloc.charge_stats().0, 2, "double free uncharges once");
        let again = alloc.alloc_charged().unwrap();
        alloc.set_charge_limit(1);
        assert_eq!(alloc.alloc_charged(), Err(ChargeErr::OverLimit));
        alloc.dealloc_frame(again);
        for f in c {
            alloc.dealloc_frame(f);
        }
        assert_eq!(alloc.charge_stats(), (0, 1));
        // A reissued frame starts uncharged.
        let p = alloc.alloc_frame().unwrap();
        alloc.dealloc_frame(p);
        assert_eq!(alloc.charge_stats().0, 0);
    }

    /// memcg ledger: over a pseudo-random history of charged/plain
    /// allocations, frees and double frees with a moving `memory.max`,
    /// `memory.current` always equals the number of set charge-map bits (the
    /// charged resident frames) and never rises past the limit.
    #[test]
    fn memory_charge_equals_resident_charged_frames() {
        let mut info = BootInfo::empty();
        info.push_usable_region(0x20_0000, 512 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let (base, end) = alloc.span();
        let words = ((end - base) / PAGE_SIZE).div_ceil(64) as usize;
        assert!(alloc.enable_bitmap(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(alloc.enable_charge(Box::leak(vec![0u64; words].into_boxed_slice())));
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut live: Vec<(PhysFrame, bool)> = Vec::new();
        let mut limit = 64;
        alloc.set_charge_limit(limit);
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let before = alloc.charge_stats().0;
            match x % 7 {
                0 | 1 | 2 => {
                    if let Ok(f) = alloc.alloc_charged() {
                        live.push((f, true));
                    }
                }
                3 => {
                    if let Some(f) = alloc.alloc_frame() {
                        live.push((f, false));
                    }
                }
                4 | 5 if !live.is_empty() => {
                    let (f, _) = live.swap_remove((x as usize >> 8) % live.len());
                    let a = f.addr;
                    alloc.dealloc_frame(f);
                    if x & 0x100 != 0 {
                        alloc.dealloc_frame(PhysFrame::from_raw(a));
                    }
                }
                _ => {
                    limit = (x >> 20) % 96;
                    alloc.set_charge_limit(limit);
                }
            }
            let (cur, max) = alloc.charge_stats();
            let bits: u64 = alloc
                .charged
                .as_deref()
                .unwrap()
                .iter()
                .map(|w| w.count_ones() as u64)
                .sum();
            assert_eq!(cur, bits, "memory.current == charged resident frames");
            assert_eq!(cur, live.iter().filter(|l| l.1).count() as u64);
            assert!(
                cur <= max || cur <= before,
                "a charge never passes memory.max"
            );
        }
    }

    /// Per-tenant domains (K-e2): over a random history of charges by three
    /// domains with moving limits, frees and double frees, each domain's
    /// memory.current equals its live charged frames, the domain counts sum
    /// to the root memory.current, a domain at its limit is refused while
    /// another domain still charges, and a free uncharges the owning domain.
    #[test]
    fn memory_charge_domains_isolate_tenants() {
        let mut info = BootInfo::empty();
        info.push_usable_region(0x20_0000, 512 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let (base, end) = alloc.span();
        let words = ((end - base) / PAGE_SIZE).div_ceil(64) as usize;
        assert!(alloc.enable_bitmap(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(!alloc.enable_charge_domains(Box::leak(vec![0u8; words * 64].into_boxed_slice())));
        assert!(alloc.enable_charge(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(!alloc.enable_charge_domains(Box::leak(vec![0u8; words].into_boxed_slice())));
        assert!(alloc.enable_charge_domains(Box::leak(vec![0u8; words * 64].into_boxed_slice())));
        // Isolation: tenant 2 at its limit cannot charge; tenant 3 still can.
        alloc.set_domain_limit(2, 2);
        let a = alloc.alloc_charged_to(2).unwrap();
        let b = alloc.alloc_charged_to(2).unwrap();
        assert_eq!(alloc.alloc_charged_to(2), Err(ChargeErr::OverLimit));
        let c = alloc.alloc_charged_to(3).unwrap();
        assert_eq!(alloc.domain_stats(2), (2, 2));
        assert_eq!(alloc.domain_stats(3), (1, u64::MAX));
        assert_eq!(alloc.alloc_charged_to(0), Err(ChargeErr::OverLimit));
        assert_eq!(alloc.alloc_charged_to(64), Err(ChargeErr::OverLimit));
        // The root limit still caps everyone.
        alloc.set_charge_limit(3);
        assert_eq!(alloc.alloc_charged_to(3), Err(ChargeErr::OverLimit));
        assert_eq!(
            alloc.domain_stats(3).0,
            1,
            "refused root charge leaves no domain charge"
        );
        alloc.set_charge_limit(u64::MAX);
        for f in [a, b, c] {
            alloc.dealloc_frame(f);
        }
        assert_eq!((alloc.domain_stats(2).0, alloc.domain_stats(3).0), (0, 0));

        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut live: Vec<(PhysFrame, u8)> = Vec::new();
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let d = 1 + (x >> 40) as u8 % 3;
            let before = alloc.domain_stats(d).0;
            match x % 8 {
                0..=3 => match alloc.alloc_charged_to(d) {
                    Ok(f) => live.push((f, d)),
                    Err(_) => assert!(
                        before >= alloc.domain_stats(d).1,
                        "refused only at the tenant's own limit"
                    ),
                },
                4 => {
                    if let Some(f) = alloc.alloc_frame() {
                        live.push((f, 0));
                    }
                }
                5 | 6 if !live.is_empty() => {
                    let (f, _) = live.swap_remove((x as usize >> 8) % live.len());
                    let a = f.addr;
                    alloc.dealloc_frame(f);
                    if x & 0x100 != 0 {
                        alloc.dealloc_frame(PhysFrame::from_raw(a));
                    }
                }
                _ => alloc.set_domain_limit(d, (x >> 20) % 48),
            }
            let mut sum = 0;
            for e in 1..crate::charge_domain::DOMAINS as u8 {
                let (cur, _) = alloc.domain_stats(e);
                assert_eq!(cur, live.iter().filter(|l| l.1 == e).count() as u64);
                sum += cur;
            }
            assert_eq!(sum, alloc.charge_stats().0, "domains sum to the root");
            let (cur, max) = alloc.domain_stats(d);
            assert!(
                cur <= max || cur <= before,
                "a charge never passes the tenant's memory.max"
            );
        }
    }

    #[test]
    fn bitmap_reuses_more_than_stack_of_scattered_frees() {
        let mut info = BootInfo::empty();
        let n = (MAX_RECYCLED_FRAMES as u64) * 4;
        info.push_usable_region(0x20_0000, n * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let (base, end) = alloc.span();
        let words = ((end - base) / PAGE_SIZE).div_ceil(64) as usize;
        assert!(alloc.enable_bitmap(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(alloc.enable_summary(Box::leak(vec![0u64; words.div_ceil(64)].into_boxed_slice())));
        let frames: Vec<u64> = (0..n).map(|_| alloc.alloc_frame().unwrap().addr).collect();
        assert!(alloc.alloc_frame().is_none(), "RAM exhausted");
        // Free a scattered, non-adjacent subset (odd indices, permuted order):
        // 2x the fixed stack, none adjacent to a bump pointer.
        let mut freed: Vec<u64> = frames.iter().copied().skip(1).step_by(2).collect();
        let k = freed.len();
        assert!(k > MAX_RECYCLED_FRAMES);
        for i in 0..k {
            freed.swap(i, (i * 7919) % k);
        }
        for &a in &freed {
            alloc.dealloc_frame(PhysFrame::from_raw(a));
        }
        assert_eq!(alloc.unreclaimed_frames(), 0);
        assert_eq!(alloc.allocated_frames(), n - k as u64);
        // Every freed frame is reissued exactly once; held frames never are.
        let mut again: Vec<u64> = (0..k).map(|_| alloc.alloc_frame().unwrap().addr).collect();
        assert!(alloc.alloc_frame().is_none());
        again.sort();
        freed.sort();
        assert_eq!(again, freed);
    }

    #[test]
    fn bitmap_recycling_reclaims_beyond_fixed_stack_and_rejects_duplicates() {
        let mut info = BootInfo::empty();
        let n = (MAX_RECYCLED_FRAMES as u64) * 3;
        info.push_usable_region(0x20_0000, n * PAGE_SIZE);
        info.push_usable_region(0x100_0000_0000, 64 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let pre = alloc.alloc_frame().unwrap();
        alloc.dealloc_frame(pre); // sits in the fixed stack, must migrate
        let (base, end) = alloc.span();
        let words = ((end - base) / PAGE_SIZE).div_ceil(64) as usize;
        assert!(!alloc.enable_bitmap(Box::leak(vec![0u64; words - 1].into_boxed_slice())));
        assert!(alloc.enable_bitmap(Box::leak(vec![u64::MAX; words].into_boxed_slice())));
        assert!(alloc.enable_summary(Box::leak(
            vec![u64::MAX; words.div_ceil(64)].into_boxed_slice()
        )));
        assert_eq!(alloc.allocated_frames(), 0);
        let frames: Vec<_> = (0..n).map(|_| alloc.alloc_frame().unwrap()).collect();
        assert!(alloc.alloc_frame().unwrap().addr >= 0x100_0000_0000);
        assert_eq!(alloc.allocated_frames(), n + 1);
        for f in &frames {
            alloc.dealloc_frame(f.alias());
        }
        assert_eq!(alloc.allocated_frames(), 1, "every frame reclaimed");
        alloc.dealloc_frame(frames[7].alias());
        alloc.dealloc_frame(PhysFrame::from_raw(0x20_0000 + n * PAGE_SIZE + PAGE_SIZE));
        assert_eq!(alloc.allocated_frames(), 1, "duplicate/unissued ignored");
        let mut again: Vec<_> = (0..n).map(|_| alloc.alloc_frame().unwrap().addr).collect();
        again.sort();
        again.dedup();
        assert_eq!(again.len() as u64, n, "no frame issued twice");
        assert!(
            again
                .iter()
                .all(|&a| a >= 0x20_0000 && a < 0x20_0000 + n * PAGE_SIZE)
        );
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

        let f1_addr = f1.addr;
        alloc.dealloc_frame(f1);
        assert_eq!(alloc.allocated_frames(), 1);

        let f3 = alloc.alloc_frame().unwrap();
        assert_eq!(f3.addr, f1_addr, "deallocated frame should be reused");
    }

    #[test]
    fn device_map_requires_published_tags() {
        let f = PhysFrame::from_raw(MIN_ALLOC_ADDR);
        for write in [false, true] {
            assert_eq!(
                crate::iommu::map_dma(&crate::pci::PciDevice::EMPTY, &f, write),
                Err("DMA map without guard coverage")
            );
        }
    }

    // Real allocator and lock; device revocation is assumed complete.
    #[test]
    #[cfg(not(any(target_os = "uefi", target_os = "none")))]
    fn concurrent_final_unpin_recycles_once() {
        extern crate std;
        use std::{sync::Barrier, thread};

        let mut info = BootInfo::empty();
        info.push_usable_region(MIN_ALLOC_ADDR, PAGE_SIZE);
        let lock = SpinLock::new(FrameAllocator::empty());
        lock.lock().init_from_boot_info(&info);
        let mut frame = lock.lock().alloc_frame().unwrap();
        let addr = frame.addr;
        for _ in 0..16 {
            for _ in 0..4 {
                assert!(lock.lock().dma_pin(&frame));
            }
            lock.lock().dealloc_frame(frame);
            let start = Barrier::new(4);
            let mut counts = thread::scope(|scope| {
                let workers = core::array::from_fn::<_, 4, _>(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let mut alloc = lock.lock();
                        assert!(alloc.dma_unpin(addr));
                        let remaining = alloc.pin_slot(addr).map_or(0, |k| {
                            assert!(alloc.dma_pins[k].free_deferred);
                            alloc.dma_pins[k].count
                        });
                        assert_eq!(alloc.allocated_frames(), if remaining == 0 { 0 } else { 1 });
                        if remaining != 0 {
                            assert!(alloc.alloc_frame().is_none());
                        }
                        remaining
                    })
                });
                workers.map(|worker| worker.join().unwrap())
            });
            counts.sort_unstable();
            assert_eq!(counts, [0, 1, 2, 3]);
            let mut alloc = lock.lock();
            assert!(!alloc.dma_unpin(addr));
            frame = alloc.alloc_frame().unwrap();
            assert_eq!(frame.addr, addr);
            assert!(alloc.alloc_frame().is_none());
        }
        lock.lock().dealloc_frame(frame);
    }

    #[test]
    fn dma_pinned_frames_are_never_reissued_until_unpinned() {
        let mut info = BootInfo::empty();
        info.push_usable_region(MIN_ALLOC_ADDR, 2 * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        let f = alloc.alloc_frame().unwrap();
        let addr = f.addr;
        assert!(alloc.dma_pin(&f));
        alloc.dealloc_frame(f);
        assert_eq!(alloc.allocated_frames(), 1);
        let g = alloc.alloc_frame().unwrap();
        assert_ne!(g.addr, addr);
        assert!(
            alloc.alloc_frame().is_none(),
            "pinned frame must not be reissued"
        );
        assert!(alloc.dma_unpin(addr));
        assert_eq!(alloc.alloc_frame().map(|f| f.addr), Some(addr));
        assert!(!alloc.dma_pin(&PhysFrame::from_raw(addr + 16 * PAGE_SIZE)));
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
        assert_eq!(alloc.dealloc_frames([first.alias(), first.alias()]), 1);
        assert_eq!(alloc.allocated_frames(), 0);
        assert_eq!(alloc.alloc_frame().map(|f| f.addr), Some(first.addr));
        assert_ne!(alloc.alloc_frame().map(|f| f.addr), Some(first.addr));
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
    fn recycled_overflow_returns_adjacent_frames_to_bump_and_counts_the_rest() {
        let n = MAX_RECYCLED_FRAMES as u64;
        let frame = |i: u64| PhysFrame::from_raw(MIN_ALLOC_ADDR + i * PAGE_SIZE);
        let mut info = BootInfo::empty();
        info.push_usable_region(MIN_ALLOC_ADDR, (n + 2) * PAGE_SIZE);
        let mut alloc = FrameAllocator::empty();
        alloc.init_from_boot_info(&info);
        alloc.alloc_contiguous(n + 2).unwrap();
        // Fill the stack with frames 1..=n, leaving 0 and n+1 allocated.
        for i in 1..=n {
            alloc.dealloc_frame(frame(i));
        }
        assert_eq!(alloc.allocated_frames(), 2);
        // Frame 0 is not adjacent to the bump pointer: kept owned and counted.
        assert_eq!(
            alloc.dealloc_frames([frame(0).alias(), frame(0).alias()]),
            0
        );
        assert_eq!(alloc.unreclaimed_frames(), 2);
        assert_eq!(alloc.allocated_frames(), 2);
        // Frame n+1 sits directly below the bump pointer: it and every recycled
        // frame that becomes adjacent (n, n-1, ..., 1) coalesce back into it.
        assert_eq!(
            alloc.dealloc_frames([frame(n + 1).alias(), frame(n + 1).alias()]),
            1
        );
        assert_eq!(alloc.allocated_frames(), 1);
        assert_eq!(alloc.recycled_count, 0, "stack drained into the bump range");
        // Every frame except the still-owned frame 0 is issued exactly once.
        let mut seen = std::collections::BTreeSet::new();
        while let Some(f) = alloc.alloc_frame() {
            assert_ne!(f.addr, frame(0).addr);
            assert!(seen.insert(f.addr));
        }
        assert_eq!(seen.len() as u64, n + 1);
        // Frame 0 is still reclaimable now that the stack has room again.
        assert_eq!(alloc.dealloc_frames([frame(0)]), 1);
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
        assert_eq!(alloc.dealloc_frames([a, b]), 2);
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
    fn small_bins_are_aligned_disjoint_and_reused() {
        let mut backing = vec![0u8; 1024 * 1024];
        let heap = LockedHeap::empty();
        // SAFETY: `backing` is exclusively owned for the duration of this test.
        unsafe {
            heap.init(backing.as_mut_ptr() as usize, backing.len());
            let mut live: Vec<(usize, Layout)> = Vec::new();
            for (i, (size, align)) in [
                (1, 1),
                (24, 8),
                (100, 4),
                (64, 64),
                (3000, 16),
                (4096, 4096),
                (17, 32),
            ]
            .iter()
            .cycle()
            .take(300)
            .enumerate()
            {
                let l = Layout::from_size_align(*size, *align).unwrap();
                let p = heap.alloc(l) as usize;
                assert!(p != 0 && p % align == 0, "alloc {i}");
                for &(q, ql) in &live {
                    assert!(p + size <= q || q + ql.size() <= p, "overlap");
                }
                live.push((p, l));
            }
            let (p, l) = live.pop().unwrap();
            heap.dealloc(p as *mut u8, l);
            assert_eq!(heap.alloc(l) as usize, p, "LIFO reuse");
            for (p, l) in live {
                heap.dealloc(p as *mut u8, l);
            }
        }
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

    #[test]
    fn large_allocs_stay_unfragmented_by_interleaved_small_allocs() {
        let mut backing = vec![0u8; 8 * 1024 * 1024];
        let heap = LockedHeap::empty();
        let small = Layout::from_size_align(64, 8).unwrap();
        let mut smalls = Vec::new();
        // SAFETY: `backing` is exclusively owned for the duration of this test.
        unsafe {
            heap.init(backing.as_mut_ptr() as usize, backing.len());
            // Grow a buffer like a VFS file under repeated appends, leaving a small
            // long-lived allocation behind after every step.
            let mut cur: Option<(*mut u8, Layout)> = None;
            for step in 1..=24usize {
                let l = Layout::from_size_align(step * 128 * 1024, 16).unwrap();
                let p = heap.alloc(l);
                assert!(!p.is_null(), "step {step} failed");
                if let Some((op, ol)) = cur.take() {
                    heap.dealloc(op, ol);
                }
                cur = Some((p, l));
                smalls.push(heap.alloc(small));
            }
            let (p, l) = cur.unwrap();
            heap.dealloc(p, l);
            // Small objects stayed low, so every large free coalesced into one block.
            let (_, free, largest) = heap.0.lock().free_stats();
            assert!(
                largest * 10 >= free * 9,
                "fragmented: free={free} largest={largest}"
            );
            for s in smalls {
                heap.dealloc(s, small);
            }
        }
    }
}

#[cfg(kani)]
#[path = "mm_proofs.rs"]
mod proofs;

#[cfg(kani)]
#[path = "mm_smp_proofs.rs"]
mod smp_proofs;

// FORM-CODEV G4: the form-leaf frame copy/zero cover exactly one page.
const _: () = assert!(crate::form_leaf::FRAME_WORDS * 8 == PAGE_SIZE as usize);
