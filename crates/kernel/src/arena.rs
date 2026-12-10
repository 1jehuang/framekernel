//! Whole-tenant memory & VFS arena with bulk O(1)-style teardown (`#![forbid(unsafe_code)]`).
//!
//! Every tenant owns a `TenantArena` that tracks:
//! - All mutable 4 KiB physical frames (`PhysFrame`) allocated to that tenant (enforcing
//!   a per-tenant `max_frames` quota with `-ENOMEM` on exhaustion).
//! - The tenant's mutable `CowVfs` overlay root (on top of the shared read-only CAS cache).
//!
//! When a tenant exits, times out, or discards a speculative branch, `teardown()` returns
//! all of the tenant's physical frames to the global allocator in a single bulk lock
//! acquisition (`hal::mm::dealloc_frames`) and drops the `CowVfs` overlay root in one shot—
//! avoiding Linux's `rm -rf` tree walk and scattered per-page reclamation.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hal::boot::PAGE_SIZE;
use hal::mm::PhysFrame;

use crate::sched::TenantId;
use crate::vfs::CowVfs;

/// Linux `ENOMEM` errno.
pub const ENOMEM: i64 = 12;
/// Linux `ENOENT` errno.
pub const ENOENT: i64 = 2;

/// Telemetry returned when a tenant arena is torn down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeardownStats {
    pub tenant: TenantId,
    pub frames_reclaimed: usize,
    pub bytes_reclaimed: u64,
    pub vfs_delta_reclaimed: usize,
}

/// Per-tenant mutable resource arena (physical frames + CoW VFS overlay).
pub struct TenantArena {
    tenant: TenantId,
    max_frames: usize,
    frames: Vec<PhysFrame>,
    vfs: CowVfs,
}

impl TenantArena {
    /// Create a new arena for `tenant` with a physical frame quota and CoW VFS overlay.
    pub fn new(tenant: TenantId, max_frames: usize, vfs: CowVfs) -> Self {
        Self {
            tenant,
            max_frames,
            frames: Vec::new(),
            vfs,
        }
    }

    pub fn tenant(&self) -> TenantId {
        self.tenant
    }

    pub fn max_frames(&self) -> usize {
        self.max_frames
    }

    pub fn frame_count(&self) -> usize {
        self.frames.len()
    }

    pub fn bytes_used(&self) -> u64 {
        (self.frames.len() as u64).saturating_mul(PAGE_SIZE)
    }

    pub fn vfs(&self) -> &CowVfs {
        &self.vfs
    }

    pub fn vfs_mut(&mut self) -> &mut CowVfs {
        &mut self.vfs
    }

    /// Allocate one 4 KiB physical frame from the global HAL allocator into this tenant's arena.
    /// The arena keeps the owner token; the caller gets the physical address.
    pub fn alloc_frame(&mut self) -> Result<u64, i64> {
        self.alloc_frame_with(hal::mm::alloc_frame)
    }

    /// Allocate one 4 KiB physical frame using a custom frame provider (for host tests / proofs).
    pub fn alloc_frame_with<F>(&mut self, mut provider: F) -> Result<u64, i64>
    where
        F: FnMut() -> Option<PhysFrame>,
    {
        if self.frames.len() >= self.max_frames {
            return Err(-ENOMEM);
        }
        let frame = provider().ok_or(-ENOMEM)?;
        let addr = frame.addr();
        self.frames.push(frame);
        Ok(addr)
    }

    /// Tear down the entire tenant arena in bulk: returns all physical frames to the global
    /// HAL allocator in a single lock acquisition and drops the CoW VFS overlay root.
    pub fn teardown(self) -> TeardownStats {
        self.teardown_with(hal::mm::dealloc_frames)
    }

    /// Tear down the entire tenant arena using a custom bulk deallocator (for host tests).
    pub fn teardown_with<F>(mut self, mut bulk_dealloc: F) -> TeardownStats
    where
        F: FnMut(Vec<PhysFrame>) -> usize,
    {
        let tenant = self.tenant;
        let vfs_delta_reclaimed = self.vfs.delta_bytes();
        let frames_reclaimed = if self.frames.is_empty() {
            0
        } else {
            bulk_dealloc(core::mem::take(&mut self.frames))
        };
        TeardownStats {
            tenant,
            frames_reclaimed,
            bytes_reclaimed: (frames_reclaimed as u64).saturating_mul(PAGE_SIZE),
            vfs_delta_reclaimed,
        }
    }
}

/// Host-wide registry of active tenant arenas for O(1) whole-tenant lookup and teardown.
pub struct ArenaTable {
    arenas: BTreeMap<TenantId, TenantArena>,
    /// Mount-time C2 check: tenant workspace roots carved from a shared
    /// backing tree are pairwise disjoint subtrees (`tenant_roots`, Verus).
    roots: crate::tenant_roots::TenantRoots,
}

impl ArenaTable {
    pub fn new() -> Self {
        Self {
            arenas: BTreeMap::new(),
            roots: crate::tenant_roots::TenantRoots::new(),
        }
    }

    pub fn active_tenants(&self) -> usize {
        self.arenas.len()
    }

    pub fn create(&mut self, tenant: TenantId, max_frames: usize, vfs: CowVfs) -> &mut TenantArena {
        self.arenas
            .entry(tenant)
            .or_insert_with(|| TenantArena::new(tenant, max_frames, vfs))
    }

    /// Create `tenant`'s arena with its workspace mounted at `root` of the
    /// shared backing tree. The root is admitted first
    /// ([`crate::tenant_roots::TenantRoots::admit`]): `/`, an unnormalized
    /// path, a second root for the tenant, or a root nested under (or
    /// covering) another tenant's root fails with `EINVAL`/`EBUSY` and
    /// creates nothing.
    pub fn create_rooted(
        &mut self,
        tenant: TenantId,
        max_frames: usize,
        vfs: CowVfs,
        root: &str,
    ) -> Result<&mut TenantArena, i64> {
        if self.arenas.contains_key(&tenant) {
            return Err(-crate::tenant_roots::EBUSY);
        }
        self.roots.admit(tenant.0, root.as_bytes().to_vec())?;
        Ok(self.create(tenant, max_frames, vfs))
    }

    /// The workspace root admitted for `tenant`.
    pub fn root_of(&self, tenant: TenantId) -> Option<&[u8]> {
        self.roots.root_of(tenant.0)
    }

    pub fn get(&self, tenant: TenantId) -> Option<&TenantArena> {
        self.arenas.get(&tenant)
    }

    pub fn get_mut(&mut self, tenant: TenantId) -> Option<&mut TenantArena> {
        self.arenas.get_mut(&tenant)
    }

    /// Bulk-teardown `tenant`, reclaiming all its physical frames and dropping its VFS overlay.
    pub fn teardown(&mut self, tenant: TenantId) -> Result<TeardownStats, i64> {
        let arena = self.arenas.remove(&tenant).ok_or(-ENOENT)?;
        self.roots.release(tenant.0);
        Ok(arena.teardown())
    }

    /// Bulk-teardown `tenant` using a custom bulk deallocator (for host unit tests).
    pub fn teardown_with<F>(
        &mut self,
        tenant: TenantId,
        bulk_dealloc: F,
    ) -> Result<TeardownStats, i64>
    where
        F: FnMut(Vec<PhysFrame>) -> usize,
    {
        let arena = self.arenas.remove(&tenant).ok_or(-ENOENT)?;
        self.roots.release(tenant.0);
        Ok(arena.teardown_with(bulk_dealloc))
    }
}

impl Default for ArenaTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hal::boot::BootInfo;
    use hal::mm::FrameAllocator;

    fn test_allocator(pages: u64) -> FrameAllocator {
        let mut info = BootInfo::empty();
        info.push_usable_region(0x0020_0000, pages * PAGE_SIZE);
        let mut fa = FrameAllocator::empty();
        fa.init_from_boot_info(&info);
        fa
    }

    #[test]
    fn tenant_arena_enforces_quota_and_reclaims_all_frames_in_bulk() {
        let mut fa = test_allocator(16);
        let mut vfs = CowVfs::new(64 * 1024);
        vfs.write_file("/workspace", "artifact.rlib", &[0x5Au8; 2048])
            .unwrap();

        let mut arena = TenantArena::new(TenantId(7), 4, vfs);
        for _ in 0..4 {
            arena.alloc_frame_with(|| fa.alloc_frame()).unwrap();
        }
        // 5th frame exceeds per-tenant quota -> -ENOMEM.
        assert_eq!(arena.alloc_frame_with(|| fa.alloc_frame()), Err(-ENOMEM));
        assert_eq!(fa.allocated_frames(), 4);

        let stats = arena.teardown_with(|frames| fa.dealloc_frames(frames));
        assert_eq!(stats.tenant, TenantId(7));
        assert_eq!(stats.frames_reclaimed, 4);
        assert_eq!(stats.bytes_reclaimed, 4 * PAGE_SIZE);
        assert_eq!(stats.vfs_delta_reclaimed, 2048);
        assert_eq!(fa.allocated_frames(), 0);
    }

    #[test]
    fn arena_table_isolates_tenants_on_teardown() {
        let mut fa = test_allocator(32);
        let mut table = ArenaTable::new();

        let t1 = TenantId(1);
        let t2 = TenantId(2);
        table.create(t1, 8, CowVfs::new(4096));
        table.create(t2, 8, CowVfs::new(4096));

        for _ in 0..5 {
            table
                .get_mut(t1)
                .unwrap()
                .alloc_frame_with(|| fa.alloc_frame())
                .unwrap();
        }
        for _ in 0..3 {
            table
                .get_mut(t2)
                .unwrap()
                .alloc_frame_with(|| fa.alloc_frame())
                .unwrap();
        }
        assert_eq!(fa.allocated_frames(), 8);

        // Tear down tenant 1 only; tenant 2's 3 frames must remain intact.
        let s1 = table
            .teardown_with(t1, |frames| fa.dealloc_frames(frames))
            .unwrap();
        assert_eq!(s1.frames_reclaimed, 5);
        assert_eq!(fa.allocated_frames(), 3);
        assert_eq!(table.active_tenants(), 1);
        assert_eq!(table.get(t2).unwrap().frame_count(), 3);
        assert_eq!(
            table.teardown_with(t1, |frames| fa.dealloc_frames(frames)),
            Err(-ENOENT)
        );
    }

    /// C2 at mount time: overlapping tenant roots are refused, and teardown
    /// frees the root for a later tenant.
    #[test]
    fn rooted_arenas_have_disjoint_roots() {
        use crate::tenant_roots::{EBUSY, EINVAL};
        let mut t = ArenaTable::new();
        let v = || CowVfs::new(4096);
        assert!(t.create_rooted(TenantId(1), 4, v(), "/ws/a").is_ok());
        assert_eq!(
            t.create_rooted(TenantId(2), 4, v(), "/").err(),
            Some(-EINVAL)
        );
        assert_eq!(
            t.create_rooted(TenantId(2), 4, v(), "/ws").err(),
            Some(-EBUSY)
        );
        assert_eq!(
            t.create_rooted(TenantId(2), 4, v(), "/ws/a/b").err(),
            Some(-EBUSY)
        );
        assert_eq!(
            t.create_rooted(TenantId(1), 4, v(), "/ws/z").err(),
            Some(-EBUSY)
        );
        assert_eq!(t.active_tenants(), 1);
        assert!(t.create_rooted(TenantId(2), 4, v(), "/ws/ab").is_ok());
        assert_eq!(t.root_of(TenantId(2)), Some(&b"/ws/ab"[..]));
        t.teardown_with(TenantId(1), |f| f.len()).unwrap();
        assert_eq!(t.root_of(TenantId(1)), None);
        assert!(t.create_rooted(TenantId(3), 4, v(), "/ws/a/b").is_ok());
    }
}
