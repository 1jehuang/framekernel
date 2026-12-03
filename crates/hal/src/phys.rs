//! Physical <-> kernel-virtual translation for the kernel direct map.
//!
//! Every place the HAL dereferences a physical address (frames, page tables,
//! MMIO, firmware tables) goes through [`p2v`]; every place it hands a kernel
//! pointer to hardware (DMA descriptors, CR3, page-table entries, IOMMU
//! tables) goes through [`v2p`]. The kernel direct map is a linear alias of
//! physical memory at [`DIRECT_MAP_BASE`] (PML4 slots 256..511, mirroring the
//! firmware identity map's slots 0..255 with identical attributes), so both
//! are single adds/subtracts.
//!
//! Until `paging::init` installs the direct map in every root and every CPU
//! has loaded it, the offset is 0 (firmware identity). `v2p` also accepts a low
//! identity address unchanged, so pointers taken before the switch stay valid
//! while the low identity map exists.

use core::sync::atomic::{AtomicU64, Ordering};

/// Kernel-virtual base of the direct physical map (PML4 slot 256).
pub const DIRECT_MAP_BASE: u64 = 0xffff_8000_0000_0000;
/// PML4 slot 511, never part of the direct map: kernel scratch mappings.
pub const KERNEL_SCRATCH_BASE: u64 = 0xffff_ff80_0000_0000;
/// First PML4 slot of the kernel half.
pub const KERNEL_HALF_SLOT: usize = 256;

static OFFSET: AtomicU64 = AtomicU64::new(0);

/// Current direct-map offset (0 before the switch, then [`DIRECT_MAP_BASE`]).
#[inline(always)]
pub fn offset() -> u64 {
    OFFSET.load(Ordering::Relaxed)
}

/// Switch every later `p2v` to the high direct map. Call only once the
/// direct map is present in every root and loaded on every online CPU.
pub(crate) fn enable_direct_map() {
    OFFSET.store(DIRECT_MAP_BASE, Ordering::SeqCst);
}

/// Kernel-virtual address of physical address `pa` in the direct map.
#[inline(always)]
pub fn p2v(pa: u64) -> u64 {
    pa.wrapping_add(offset())
}

/// Physical address of a direct-map (or legacy identity) kernel address.
#[inline(always)]
pub const fn v2p(va: u64) -> u64 {
    if va >= DIRECT_MAP_BASE {
        va - DIRECT_MAP_BASE
    } else {
        va
    }
}

/// `p2v` as a typed pointer.
#[inline(always)]
pub fn ptr<T>(pa: u64) -> *mut T {
    p2v(pa) as *mut T
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for pa in [0u64, 0x1000, 0xfee0_0000, 0x7f_ffff_f000, 0x3800_0000_0000] {
            assert_eq!(v2p(p2v(pa)), pa);
            assert_eq!(v2p(pa.wrapping_add(DIRECT_MAP_BASE)), pa);
            assert_eq!(v2p(pa), pa, "low identity passes through");
        }
        // The high alias of the whole 0..128 TiB identity range stays in the
        // kernel half and never wraps.
        assert_eq!(DIRECT_MAP_BASE >> 39 & 511, KERNEL_HALF_SLOT as u64);
        assert!(DIRECT_MAP_BASE.checked_add(0x7fff_ffff_ffff).is_some());
    }
}
