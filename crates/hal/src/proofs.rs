//! Formal verification proof harnesses for `crates/hal` security invariants.
//!
//! Run with `cargo kani -p hal` (when Kani is installed) and also exercised by
//! deterministic property tests under `justrust test -p hal --lib`.

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use crate::paging::PageFlags;
    use crate::uaccess;

    /// Proof: `uaccess::is_valid_user_range(addr, len)` NEVER allows overflow or
    /// any address at or above the canonical user/kernel boundary (`0x0000_8000_0000_0000`).
    #[kani::proof]
    fn prove_uaccess_never_crosses_kernel_boundary() {
        let addr: u64 = kani::any();
        let len: usize = kani::any();
        if uaccess::is_valid_user_range(addr, len) {
            let end = addr.checked_add(len as u64);
            assert!(end.is_some(), "valid user range must never overflow u64");
            assert!(
                end.unwrap() <= 0x0000_8000_0000_0000,
                "valid user range must remain strictly in lower canonical half"
            );
        }
    }

    /// Proof: Standard `PageFlags` presets strictly enforce W^X (never both writable and executable).
    #[kani::proof]
    fn prove_page_flags_wx_invariant() {
        let presets = [
            PageFlags::KERNEL_RW,
            PageFlags::USER_RO,
            PageFlags::USER_RW,
            PageFlags::USER_RX,
        ];
        let idx: usize = kani::any();
        kani::assume(idx < presets.len());
        let bits = presets[idx].0;
        let writable = (bits & (1 << 1)) != 0;
        let no_exec = (bits & (1 << 63)) != 0;
        assert!(
            !(writable && !no_exec),
            "W^X violated: page cannot be both writable and executable"
        );
    }

    /// Proof: For ALL arbitrary 64-bit page flag patterns, `PageFlags::is_wx_violation()`
    /// catches every single writable+executable combination without exception.
    #[kani::proof]
    fn prove_wx_violation_detector_soundness() {
        let bits: u64 = kani::any();
        let f = PageFlags(bits);
        let writable = (bits & crate::paging::FLAG_WRITABLE) != 0;
        let executable = (bits & crate::paging::FLAG_NO_EXECUTE) == 0;
        assert_eq!(f.is_wx_violation(), writable && executable);
    }

    /// Proof: For ALL arbitrary 64-bit virtual addresses, all 4 page-table level indices
    /// are strictly `< 512` (zero out-of-bounds indexing in `paging.rs`).
    #[kani::proof]
    fn prove_page_table_indices_in_bounds() {
        let vaddr: u64 = kani::any();
        assert!(crate::paging::p4_index(vaddr) < 512);
        assert!(crate::paging::p3_index(vaddr) < 512);
        assert!(crate::paging::p2_index(vaddr) < 512);
        assert!(crate::paging::p1_index(vaddr) < 512);
    }

    /// Proof: PCI device classification (`is_nvme` vs `is_aws_ena`) is mutually exclusive
    /// and panic-free for ALL arbitrary PCI config space fields.
    #[kani::proof]
    fn prove_pci_device_classification_soundness() {
        let dev = crate::pci::PciDevice {
            bus: kani::any(),
            dev: kani::any(),
            func: kani::any(),
            vendor_id: kani::any(),
            device_id: kani::any(),
            class: kani::any(),
            subclass: kani::any(),
            prog_if: kani::any(),
            bar0: kani::any(),
        };
        assert!(
            !(dev.is_nvme() && dev.is_aws_ena()),
            "a single PCI device cannot be both NVMe storage and AWS ENA NIC"
        );
    }

    /// Proof: ACPI IOMMU signature identification only accepts exact `DMAR` or `IVRS` signatures.
    #[kani::proof]
    fn prove_iommu_signature_identification() {
        let sig: [u8; 4] = kani::any();
        match crate::mitigation::identify_iommu_signature(&sig) {
            Some(crate::mitigation::IommuKind::IntelVtd) => assert_eq!(&sig, b"DMAR"),
            Some(crate::mitigation::IommuKind::AmdVi) => assert_eq!(&sig, b"IVRS"),
            None => {
                assert!(&sig != b"DMAR" && &sig != b"IVRS");
            }
        }
    }

    /// Proof: `FrameAllocator` never double-allocates, always returns 4 KiB-aligned
    /// distinct frames within the usable region, and safely reuses deallocated frames.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_frame_allocator_no_double_alloc_or_overlap() {
        let pages: u64 = kani::any();
        kani::assume((2..=6).contains(&pages));
        let base: u64 = 0x0020_0000;

        let mut info = crate::BootInfo::empty();
        info.push_usable_region(base, pages * crate::PAGE_SIZE);

        let mut fa = crate::mm::FrameAllocator::empty();
        fa.init_from_boot_info(&info);
        assert_eq!(fa.total_frames(), pages);

        let f1 = fa.alloc_frame().expect("first frame");
        let f2 = fa.alloc_frame().expect("second frame");
        assert_eq!(f1.addr % crate::PAGE_SIZE, 0);
        assert_eq!(f2.addr % crate::PAGE_SIZE, 0);
        assert_ne!(
            f1.addr, f2.addr,
            "frame allocator must never double-allocate"
        );
        assert!(f1.addr >= base && f1.addr < base + pages * crate::PAGE_SIZE);
        assert!(f2.addr >= base && f2.addr < base + pages * crate::PAGE_SIZE);
        assert_eq!(fa.allocated_frames(), 2);

        fa.dealloc_frame(f1);
        assert_eq!(fa.allocated_frames(), 1);
        let f3 = fa.alloc_frame().expect("reused frame");
        assert_eq!(f3.addr, f1.addr);
        assert_eq!(fa.allocated_frames(), 2);
    }

    /// Proof: `FrameAllocator::alloc_contiguous(count)` returns a 4 KiB-aligned
    /// contiguous range strictly inside the usable region.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_frame_allocator_contiguous_bounds() {
        let count: u64 = kani::any();
        kani::assume((1..=4).contains(&count));
        let base: u64 = 0x0040_0000;
        let pages: u64 = 6;

        let mut info = crate::BootInfo::empty();
        info.push_usable_region(base, pages * crate::PAGE_SIZE);

        let mut fa = crate::mm::FrameAllocator::empty();
        fa.init_from_boot_info(&info);
        let f = fa.alloc_contiguous(count).expect("contiguous alloc");
        assert_eq!(f.addr % crate::PAGE_SIZE, 0);
        assert!(f.addr >= base);
        assert!(f.addr + count * crate::PAGE_SIZE <= base + pages * crate::PAGE_SIZE);
        assert_eq!(fa.allocated_frames(), count);
    }

    /// Proof: `SpinLock<u64>` preserves arbitrary values across lock/mutate/unlock with zero UB.
    #[kani::proof]
    #[kani::unwind(3)]
    fn prove_spinlock_data_integrity() {
        let init_val: u64 = kani::any();
        let next_val: u64 = kani::any();
        let lock = crate::mm::SpinLock::new(init_val);
        {
            let mut g = lock.lock();
            assert_eq!(*g, init_val);
            *g = next_val;
        }
        assert_eq!(*lock.lock(), next_val);
    }

    /// Proof: `LockedHeap` (`unsafe impl GlobalAlloc` + `FreeListHeap`) allocates
    /// properly aligned, non-overlapping blocks strictly within its backing buffer
    /// and deallocates/reallocates with zero UB.
    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_locked_heap_alloc_dealloc_no_ub() {
        use core::alloc::{GlobalAlloc, Layout};

        #[repr(align(16))]
        struct Buf([u8; 256]);
        let mut buf = Buf([0u8; 256]);
        let start = buf.0.as_mut_ptr() as usize;
        let end = start + buf.0.len();

        let heap = crate::mm::LockedHeap::empty();
        // SAFETY: `buf` is a valid, exclusively owned 256-byte 16-byte-aligned region.
        unsafe { heap.init(start, buf.0.len()) };

        let sz1: usize = if kani::any() { 16 } else { 32 };
        let sz2: usize = if kani::any() { 16 } else { 32 };
        let l1 = Layout::from_size_align(sz1, 8).unwrap();
        let l2 = Layout::from_size_align(sz2, 8).unwrap();

        // SAFETY: `heap` is initialized with 256 bytes and layouts are valid.
        unsafe {
            let p1 = heap.alloc(l1);
            let p2 = heap.alloc(l2);
            assert!(!p1.is_null() && !p2.is_null());
            let a1 = p1 as usize;
            let a2 = p2 as usize;
            assert_eq!(a1 % 8, 0);
            assert_eq!(a2 % 8, 0);
            assert!(a1 >= start && a1 + sz1 <= end);
            assert!(a2 >= start && a2 + sz2 <= end);
            // Must not overlap!
            assert!(a1 + sz1 <= a2 || a2 + sz2 <= a1);

            heap.dealloc(p1, l1);
            heap.dealloc(p2, l2);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::paging::PageFlags;
    use crate::uaccess;

    #[test]
    fn property_uaccess_rejects_kernel_and_overflow_ranges() {
        let cases = [
            (0x0000_7fff_ffff_f000u64, 0x2000usize, false),
            (0xffff_8000_0000_0000u64, 16usize, false),
            (u64::MAX - 4, 16usize, false),
            (0x0000_0080_0000_0000u64, 4096usize, true),
        ];
        for (addr, len, expected) in cases {
            assert_eq!(uaccess::is_valid_user_range(addr, len), expected);
        }
    }

    #[test]
    fn property_page_flags_wx_presets() {
        for f in [
            PageFlags::KERNEL_RW,
            PageFlags::USER_RO,
            PageFlags::USER_RW,
            PageFlags::USER_RX,
        ] {
            let bits = f.0;
            let writable = (bits & (1 << 1)) != 0;
            let no_exec = (bits & (1 << 63)) != 0;
            assert!(!(writable && !no_exec), "W^X violated for flags {bits:#x}");
        }
    }
}
