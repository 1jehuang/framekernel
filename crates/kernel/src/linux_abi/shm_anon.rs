//! `MAP_SHARED | MAP_ANONYMOUS` backing store (Linux shmem for anonymous
//! shared mappings).
//!
//! One [`ShmObject`] per `mmap` call, held by every VMA piece cut from it
//! (mprotect/munmap splits) and every fork copy of those VMAs. It maps a
//! page index (`Vma::file_off / PAGE_SIZE`) to the frame's owner reference;
//! the first fault in any process allocates (charged once) and zeroes the
//! frame, later faults in any sharer map the same frame (`map_4k_shm`).
//! Fork aliases the already-mapped `FLAG_SHM` leaves in the HAL, so pages
//! faulted before or after a fork are shared either way. When the last VMA
//! goes the owner references are released; each frame returns to the
//! allocator once no page table maps it any more.

use alloc::collections::BTreeMap;
use hal::mm::{self, ShmOwner, SpinLock};

pub(crate) struct ShmObject {
    pages: SpinLock<BTreeMap<u64, ShmOwner>>,
    /// `Some` for a `MAP_SHARED` file mapping (see `shm_file`): the page
    /// cache of that inode, written back into the VFS.
    pub(crate) file: Option<super::shm_file::FileBack>,
    /// File objects: pages written since the last writeback (a file page
    /// is mapped writable only by a write fault, which records it here).
    pub(crate) dirty: SpinLock<crate::shm_dirty::DirtySet>,
}

/// Frames held by more than one object (a live object and its freeze
/// snapshots / thawed clones): `addr -> extra holders`. Such a frame is
/// immutable: every holder maps it read-only and a write copies it first
/// (object-level CoW, see `live_snapshot`).
static HELD: SpinLock<BTreeMap<u64, u32>> = SpinLock::new(BTreeMap::new());

fn held(addr: u64) -> bool {
    HELD.lock().contains_key(&addr)
}

/// Give up one object's owner reference (and its `HELD` count).
fn drop_owner(owner: ShmOwner) {
    {
        let mut h = HELD.lock();
        if let Some(n) = h.get_mut(&owner.addr()) {
            *n -= 1;
            if *n == 0 {
                h.remove(&owner.addr());
            }
        }
    }
    owner.release();
}

/// Outcome of [`ShmObject::fault`].
pub(crate) enum Faulted {
    /// Mapped; `true` if this call allocated.
    Mapped(bool),
    /// A write hit a frame other objects hold: it was replaced by a private
    /// copy in this object. Every mapping of the old frame by this object
    /// must be zapped (`tasks::shm_zap`), then the fault retried.
    Copied,
}

/// Why a shared page could not be provided.
pub(crate) enum ShmErr {
    Charge(mm::ChargeErr),
    /// The shared-reference table is full.
    Full,
}

impl ShmObject {
    pub(crate) fn new() -> Self {
        Self {
            pages: SpinLock::new(BTreeMap::new()),
            file: None,
            dirty: SpinLock::new(crate::shm_dirty::DirtySet::new()),
        }
    }

    pub(crate) fn new_file(file: super::shm_file::FileBack) -> Self {
        Self {
            pages: SpinLock::new(BTreeMap::new()),
            file: Some(file),
            dirty: SpinLock::new(crate::shm_dirty::DirtySet::new()),
        }
    }

    /// The page table of the object (file writeback and coherence).
    pub(crate) fn pages(&self) -> hal::mm::SpinLockGuard<'_, BTreeMap<u64, ShmOwner>> {
        self.pages.lock()
    }

    /// Map page `index` of the object at user address `va` with `flags`,
    /// allocating it on first use (filled by `fill`, else zeroed). A frame
    /// that other objects also hold is mapped read-only, and a `write`
    /// fault copies it first (`Faulted::Copied`).
    /// Whether `fault(index, .., write)` on a mapping with `writable` would
    /// copy (`Faulted::Copied`): a write to a frame other objects hold.
    /// Lets the caller do the fallible part of the zap (page-table unshare)
    /// before the copy changes the object.
    pub(crate) fn would_copy(&self, index: u64, writable: bool, write: bool) -> bool {
        write
            && writable
            && self
                .pages
                .lock()
                .get(&index)
                .is_some_and(|o| held(o.addr()))
    }

    pub(crate) fn fault(
        &self,
        index: u64,
        va: u64,
        flags: hal::paging::PageFlags,
        fill: Option<&dyn Fn(&mm::PhysFrame)>,
        write: bool,
    ) -> Result<Faulted, ShmErr> {
        let mut pages = self.pages.lock();
        let writable = flags.0 & hal::paging::FLAG_WRITABLE != 0;
        if let Some(old) = pages.get(&index).filter(|o| held(o.addr())) {
            if !(write && writable) {
                let ro = hal::paging::PageFlags(flags.0 & !hal::paging::FLAG_WRITABLE);
                hal::paging::map_4k_shm(va, old, ro).map_err(|_| ShmErr::Full)?;
                return Ok(Faulted::Mapped(false));
            }
            let mut buf = alloc::boxed::Box::new([0u8; 4096]);
            old.read_page(&mut buf);
            let frame = mm::alloc_frame_charged().map_err(ShmErr::Charge)?;
            let owner = frame.into_shm().map_err(|f| {
                mm::dealloc_frame(f);
                ShmErr::Full
            })?;
            let _ = owner.write_page(0, &buf[..]);
            let old = pages.insert(index, owner).expect("present");
            drop(pages);
            drop_owner(old);
            return Ok(Faulted::Copied);
        }
        let mut fresh = false;
        if !pages.contains_key(&index) {
            let frame = mm::alloc_frame_charged().map_err(ShmErr::Charge)?;
            if let Some(fill) = fill {
                fill(&frame);
            }
            let owner = frame.into_shm().map_err(|f| {
                mm::dealloc_frame(f);
                ShmErr::Full
            })?;
            pages.insert(index, owner);
            fresh = true;
        }
        // A file page is mapped writable only by a write fault, which
        // records it dirty first (O(dirty) writeback, `shm_dirty`): a
        // store through a read-only mapping faults back here.
        // (`crate::shm_wb_plan::fault_plan`, Verus: no lost write.)
        let (map_w, mark) =
            crate::shm_wb_plan::fault_plan(self.file.is_some(), write, writable);
        if mark {
            self.dirty.lock().mark(index);
        }
        let flags = if map_w {
            flags
        } else {
            hal::paging::PageFlags(flags.0 & !hal::paging::FLAG_WRITABLE)
        };
        hal::paging::map_4k_shm(va, &pages[&index], flags).map_err(|_| ShmErr::Full)?;
        Ok(Faulted::Mapped(fresh))
    }

    /// An O(1)-data snapshot of an anonymous object: a new object holding
    /// the same frames (no copy). From now on every holder maps them
    /// read-only and copies on write. The caller must already have
    /// write-protected (and flushed) the live mappings. `None` if a
    /// reference count saturated (nothing is held then).
    pub(crate) fn snapshot(&self) -> Option<ShmObject> {
        let pages = self.pages.lock();
        let mut out = BTreeMap::new();
        for (&i, o) in pages.iter() {
            let Some(c) = o.share() else {
                for c in out.into_values() {
                    drop_owner(c);
                }
                return None;
            };
            *HELD.lock().entry(o.addr()).or_insert(0) += 1;
            out.insert(i, c);
        }
        Some(Self {
            pages: SpinLock::new(out),
            file: None,
            dirty: SpinLock::new(crate::shm_dirty::DirtySet::new()),
        })
    }

    /// Drop the object's pages at index `>= first` (a shrinking truncate;
    /// the caller has unmapped them everywhere first).
    pub(crate) fn truncate_from(&self, first: u64) {
        let gone = self.pages.lock().split_off(&first);
        self.dirty.lock().forget_from(first);
        for owner in gone.into_values() {
            drop_owner(owner);
        }
    }

    /// Whether any page at index `>= first` is resident.
    pub(crate) fn has_from(&self, first: u64) -> bool {
        self.pages.lock().range(first..).next().is_some()
    }

    /// Pages allocated so far (tests, accounting).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn resident(&self) -> usize {
        self.pages.lock().len()
    }

    /// Visit every resident page `(index, bytes)` in index order (image
    /// export of an anonymous object).
    pub(crate) fn for_each_page(&self, mut f: impl FnMut(u64, &[u8; 4096])) {
        let pages = self.pages.lock();
        let mut buf = alloc::boxed::Box::new([0u8; 4096]);
        for (&i, o) in pages.iter() {
            o.read_page(&mut buf);
            f(i, &buf);
        }
    }

    /// An anonymous object holding a fresh charged copy of each page
    /// (image import). Nothing stays allocated on error.
    pub(crate) fn from_pages<'a>(
        pages: impl IntoIterator<Item = (u64, &'a [u8])>,
    ) -> Result<ShmObject, ShmErr> {
        let obj = ShmObject::new();
        {
            let mut map = obj.pages.lock();
            for (i, data) in pages {
                // alloc_frame_charged returns a zeroed frame; the tail past data stays 0.
                let frame = mm::alloc_frame_charged().map_err(ShmErr::Charge)?;
                let _ = mm::write_frame(&frame, 0, &data[..data.len().min(4096)]);
                let owner = frame.into_shm().map_err(|f| {
                    mm::dealloc_frame(f);
                    ShmErr::Full
                })?;
                if let Some(old) = map.insert(i, owner) {
                    drop_owner(old);
                }
            }
        }
        Ok(obj)
    }
}

impl Drop for ShmObject {
    fn drop(&mut self) {
        let pages = core::mem::take(&mut *self.pages.lock());
        for owner in pages.into_values() {
            drop_owner(owner);
        }
    }
}
