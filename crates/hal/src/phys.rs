//! Physical <-> kernel-virtual translation for the kernel direct map.
//!
//! Every place the HAL dereferences a physical address (frames, page tables,
//! MMIO, firmware tables) goes through [`p2v`]; every place it hands a kernel
//! pointer to hardware (DMA descriptors, CR3, page-table entries, IOMMU
//! tables) goes through [`v2p`]. The kernel direct map is a linear alias of
//! all physical memory at [`PHYS_OFFSET`], so both are single adds/subtracts.
//!
//! `v2p` also accepts a low identity address (below `PHYS_OFFSET`) unchanged,
//! so pointers taken before the kernel left the low identity map stay valid.

/// Kernel-virtual base of the direct physical map.
pub const PHYS_OFFSET: u64 = 0;

/// Kernel-virtual address of physical address `pa` in the direct map.
#[inline(always)]
pub const fn p2v(pa: u64) -> u64 {
    pa.wrapping_add(PHYS_OFFSET)
}

/// Physical address of a direct-map (or legacy identity) kernel address.
#[inline(always)]
pub const fn v2p(va: u64) -> u64 {
    if PHYS_OFFSET != 0 && va >= PHYS_OFFSET {
        va - PHYS_OFFSET
    } else {
        va
    }
}

/// `p2v` as a typed pointer.
#[inline(always)]
pub const fn ptr<T>(pa: u64) -> *mut T {
    p2v(pa) as *mut T
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for pa in [0u64, 0x1000, 0xfee0_0000, 0x7f_ffff_f000] {
            assert_eq!(v2p(p2v(pa)), pa);
        }
    }
}
