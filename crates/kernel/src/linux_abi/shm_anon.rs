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
        }
    }

    pub(crate) fn new_file(file: super::shm_file::FileBack) -> Self {
        Self {
            pages: SpinLock::new(BTreeMap::new()),
            file: Some(file),
        }
    }

    /// The page table of the object (file writeback and coherence).
    pub(crate) fn pages(&self) -> hal::mm::SpinLockGuard<'_, BTreeMap<u64, ShmOwner>> {
        self.pages.lock()
    }

    /// Map page `index` of the object at user address `va` with `flags`,
    /// allocating it on first use (filled by `fill`, else zeroed).
    /// `Ok(true)` if this call allocated.
    pub(crate) fn fault(
        &self,
        index: u64,
        va: u64,
        flags: hal::paging::PageFlags,
        fill: Option<&dyn Fn(&mm::PhysFrame)>,
    ) -> Result<bool, ShmErr> {
        let mut pages = self.pages.lock();
        let mut fresh = false;
        if !pages.contains_key(&index) {
            let frame = mm::alloc_frame_charged().map_err(ShmErr::Charge)?;
            mm::zero_frame(&frame);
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
        hal::paging::map_4k_shm(va, &pages[&index], flags).map_err(|_| ShmErr::Full)?;
        Ok(fresh)
    }

    /// Drop the object's pages at index `>= first` (a shrinking truncate;
    /// the caller has unmapped them everywhere first).
    pub(crate) fn truncate_from(&self, first: u64) {
        let gone = self.pages.lock().split_off(&first);
        for owner in gone.into_values() {
            owner.release();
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
}

impl Drop for ShmObject {
    fn drop(&mut self) {
        let pages = core::mem::take(&mut *self.pages.lock());
        for owner in pages.into_values() {
            owner.release();
        }
    }
}
