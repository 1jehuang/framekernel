//! Production [`Mapper`] for the side door: every model call is one HAL call.
//!
//! Refinement claim (checked at boot by [`boot_selftest`], QEMU and bare
//! metal): each `HalMapper` call performs the HAL work the model charges and
//! nothing else. Unmaps and downgrades clear leaves with no shootdown
//! ([`hal::paging::unmap_4k_stale`], [`hal::paging::protect_4k_stale`]);
//! `flush` is exactly one root shootdown ([`hal::paging::flush_stale`]) after
//! which the stale frames are retired. A frame is never reissued before an
//! acknowledged shootdown that started after its leaf was cleared (HAL Kani
//! `stale_leaf_never_reclaimed_early`).
//!
//! PTE read/write counts are not observable at runtime; they are the HAL
//! walk proofs H1-H5. What the boot check measures is allocations, zeroing
//! and TLB flush operations (`hal::cost`).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use hal::mm::{PhysFrame, SharedFrame};
use hal::paging::{PageFlags, StaleLeaf, Unmapped};

use crate::sidedoor::{EINVAL, Mapper};

const ENOMEM: i64 = 12;

/// The side-door mapper over the active address space.
#[derive(Default)]
pub struct HalMapper {
    /// Fresh frames handed out by `fresh_frame` and not yet mapped.
    fresh: BTreeMap<u64, PhysFrame>,
    /// CAS frames the caller may map (read-only, never freed here).
    shared: BTreeMap<u64, SharedFrame>,
    /// Leaves cleared since the last flush.
    stale: Vec<StaleLeaf>,
    /// A downgrade is waiting for a flush.
    dirty: bool,
    /// Successful leaf installs (diagnostics).
    pub mapped: u64,
}

impl HalMapper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Allow `cas_map` to map `f` (a frame of the shared CAS cache).
    pub fn offer_shared(&mut self, f: SharedFrame, addr: u64) {
        self.shared.insert(addr, f);
    }

    /// Leaves awaiting a shootdown.
    pub fn stale_len(&self) -> usize {
        self.stale.len()
    }
}

impl Mapper for HalMapper {
    fn map_4k(&mut self, page: u64, frame: u64, writable: bool) -> Result<(), i64> {
        let flags = if writable {
            PageFlags::USER_RW
        } else {
            PageFlags::USER_RO
        };
        let r = if let Some(f) = self.fresh.remove(&frame) {
            hal::paging::map_4k(page, f, flags)
        } else if let Some(&f) = self.shared.get(&frame) {
            if writable {
                return Err(-EINVAL);
            }
            hal::paging::map_4k_shared(page, f, PageFlags::USER_RO)
        } else {
            return Err(-EINVAL);
        };
        r.map_err(|_| -ENOMEM)?;
        self.mapped += 1;
        Ok(())
    }

    fn unmap_4k(&mut self, page: u64) {
        if let Some(l) = hal::paging::unmap_4k_stale(page) {
            self.stale.push(l);
        }
    }

    fn protect_4k(&mut self, page: u64, writable: bool) {
        // Upgrades are not a side-door operation (they may break a CAS or
        // CoW share, which needs a flush first); only downgrades are lazy.
        if !writable && hal::paging::protect_4k_stale(page, PageFlags::USER_RO) {
            self.dirty = true;
        }
    }

    fn fresh_frame(&mut self) -> Result<u64, i64> {
        let f = hal::mm::alloc_frame_charged().map_err(|_| -ENOMEM)?;
        let a = f.addr();
        self.fresh.insert(a, f);
        Ok(a)
    }

    fn flush(&mut self) {
        let ack = hal::paging::flush_stale(hal::paging::active_pml4());
        for l in self.stale.drain(..) {
            if let Some(Unmapped::Owned(f)) = hal::paging::retire_stale(l, &ack) {
                hal::mm::dealloc_frame(f);
            }
        }
        self.dirty = false;
    }

    fn copy_bytes(&mut self, _n: u64) {
        // Data movement is `hal::uaccess` on the syscall path; the side door
        // never copies (CAS maps are zero-copy).
    }

    fn switch_root(&mut self) {
        hal::paging::switch_pml4(hal::paging::active_pml4());
    }
}

impl Drop for HalMapper {
    fn drop(&mut self) {
        if !self.stale.is_empty() || self.dirty {
            self.flush();
        }
        for (_, f) in core::mem::take(&mut self.fresh) {
            hal::mm::dealloc_frame(f);
        }
    }
}

/// Boot refinement check: production costs match the model's price list on
/// every counter the HAL exposes. Returns a description of the first
/// mismatch.
#[cfg(any(target_os = "uefi", target_os = "none"))]
pub fn boot_selftest() -> Result<(), &'static str> {
    use crate::sidedoor::{Domain, Kernel, LinuxOp, R_ALL, linux_run};
    use hal::cost::{Cost, OP_OTHER};

    const BASE: u64 = 0x0000_0080_0700_0000;
    let was = hal::cost::enabled();
    hal::cost::set_enabled(true);
    let kernel_root = hal::paging::active_pml4();
    let root = hal::paging::create_user_pml4().ok_or("pml4")?;
    hal::paging::switch_pml4(root);

    let op = OP_OTHER as usize;
    let flushes =
        || hal::cost::get(op, Cost::TlbLocalPage) + hal::cost::get(op, Cost::TlbLocalFull);
    let measure = |f: &mut dyn FnMut()| {
        let _s = hal::cost::scope(OP_OTHER);
        hal::cost::reset();
        f();
        (
            hal::cost::get(op, Cost::FrameAlloc),
            hal::cost::get(op, Cost::PtPageAlloc),
            hal::cost::get(op, Cost::PageZeroed),
            flushes(),
        )
    };

    let res = (|| {
        let mut m = HalMapper::new();
        // FLUSH unit: one bare shootdown of this root.
        let (_, _, _, unit) = measure(&mut || m.flush());
        if unit == 0 {
            return Err("flush_stale issued no TLB operation");
        }
        // MmapPopulate n: n data frames + <= 3n table frames (FrameAlloc counts
        // both), each zeroed exactly once, 0 flushes.
        for n in [1u64, 16] {
            let mut r = Ok(());
            let (fa, pt, z, fl) =
                measure(&mut || r = linux_run(&mut m, LinuxOp::MmapPopulate { pages: n }, BASE));
            r.map_err(|_| "populate failed")?;
            if fa != n + pt || pt > 3 * n || z != fa || fl != 0 {
                crate::kprintln!(
                    "[sidedoor] populate n={} frames={} pt={} zeroed={} flushes={}",
                    n,
                    fa,
                    pt,
                    z,
                    fl
                );
                return Err("MmapPopulate cost differs from n*(FRESH_FRAME+MAP_4K)");
            }
            // Mprotect n: exactly one flush, independent of n.
            let (fa, _, _, fl) = measure(&mut || {
                let _ = linux_run(&mut m, LinuxOp::Mprotect { pages: n }, BASE);
            });
            if fa != 0 || fl != unit {
                return Err("Mprotect is not n*PROTECT_4K + one FLUSH");
            }
            // Munmap n: exactly one flush, frames freed after it.
            let (fa, _, _, fl) = measure(&mut || {
                let _ = linux_run(&mut m, LinuxOp::Munmap { pages: n }, BASE);
            });
            if fa != 0 || fl != unit || m.stale_len() != 0 {
                return Err("Munmap is not n*UNMAP_4K + one FLUSH");
            }
            if hal::paging::translate(BASE).is_some() {
                return Err("Munmap left a mapping");
            }
        }

        // sidedoor_flush_scoped: an all-aware domain defers; 0 flushes until drain.
        let mut k = Kernel::new();
        let t = crate::sched::TenantId(7);
        let cap = k.mint(t, R_ALL);
        let mut d = Domain::new(t);
        crate::sidedoor::become_aware(&mut d);
        linux_run(&mut m, LinuxOp::MmapPopulate { pages: 8 }, BASE).map_err(|_| "populate")?;
        let mut deferred = Ok(false);
        let (_, _, _, fl) = measure(&mut || {
            deferred = k.unmap_deferred(&mut m, &cap, &mut d, false, 8, BASE);
        });
        if deferred != Ok(true) || fl != 0 || m.stale_len() != 8 {
            crate::kprintln!(
                "[sidedoor] deferred={:?} flushes={} stale={}",
                deferred,
                fl,
                m.stale_len()
            );
            return Err("deferred unmap flushed or did not defer");
        }
        if hal::paging::translate(BASE).is_some() {
            return Err("deferred unmap left the leaf present");
        }
        let (_, _, _, fl) = measure(&mut || crate::sidedoor::on_tenant_switch(&mut m, &mut d));
        if fl != unit || m.stale_len() != 0 || d.pending != 0 {
            return Err("tenant switch did not drain with one flush");
        }
        Ok(())
    })();

    hal::paging::switch_pml4(kernel_root);
    let _ = hal::paging::destroy_user_pml4(root);
    hal::cost::set_enabled(was);
    res
}
