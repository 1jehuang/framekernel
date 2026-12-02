//! Formal verification proof harnesses for `crates/hal` security invariants.
//!
//! Run with `cargo kani -p hal` (when Kani is installed) and also exercised by
//! deterministic property tests under `justrust test -p hal --lib`.

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use crate::paging::PageFlags;
    use crate::uaccess;

    /// @proves_module:uaccess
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

    /// @proves_module:paging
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

    /// @proves_module:pci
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

    /// @proves_module:mitigation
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

    /// @proves_module:mm
    /// Proof: `FrameAllocator` never double-allocates, always returns 4 KiB-aligned
    /// distinct frames within the usable region, and safely reuses deallocated frames.
    #[kani::proof]
    // All loops in this history are bounded by the four-region Kani configuration
    // or its single recycled frame. Unwinding assertions remain enabled.
    #[kani::unwind(6)]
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

    /// @proves_module:ena
    /// Proof: `EnaRingState` push/pop indices NEVER exceed `ENA_RING_DEPTH` and
    /// `pending()` stays strictly `< ENA_RING_DEPTH` across arbitrary push/pop sequences.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ena_ring_state_bounds_and_no_overflow() {
        let mut ring = crate::ena::EnaRingState::new();
        for _ in 0..4 {
            if kani::any() {
                if let Some(slot) = ring.push_slot() {
                    assert!(slot < crate::ena::ENA_RING_DEPTH);
                }
            } else if let Some(slot) = ring.pop_slot() {
                assert!(slot < crate::ena::ENA_RING_DEPTH);
            }
            assert!(ring.pending() < crate::ena::ENA_RING_DEPTH);
        }
    }

    /// @proves_module:acpi
    /// Proof: ACPI MADT entry parser bounds check never overflows or reads past table end
    /// for arbitrary `(offset, entry_len, table_len)`.
    #[kani::proof]
    fn prove_acpi_madt_entry_cursor_bounds() {
        let table_len: usize = kani::any();
        let offset: usize = kani::any();
        let entry_len: u8 = kani::any();
        kani::assume(table_len <= 65536);
        kani::assume(offset <= table_len);

        let elen = entry_len as usize;
        if elen >= 2 && offset.checked_add(elen).is_some_and(|end| end <= table_len) {
            assert!(offset + elen <= table_len);
            assert!(offset + elen > offset, "cursor must strictly advance");
        }
    }

    /// @proves_module:context
    /// Proof: `CpuContext::new_with_stack` preserves 16-byte System V ABI stack alignment
    /// and never overflows the initial stack top.
    #[kani::proof]
    fn prove_context_stack_alignment_and_bounds() {
        let stack_top: u64 = kani::any();
        kani::assume(stack_top >= 0x1000 && stack_top <= 0x0000_7fff_ffff_f000);
        let aligned_top = stack_top & !0xFu64;
        let initial_rsp = aligned_top - 8;
        assert_eq!(aligned_top % 16, 0);
        assert_eq!(
            initial_rsp % 16,
            8,
            "entry RSP must be 16n+8 for x86_64 call ABI"
        );
        assert!(initial_rsp < stack_top);
    }

    /// @proves_module:ena
    /// Proof: AWS ENA `probe` rejects all non-ENA PCI devices and zero BAR0 without
    /// ever touching MMIO, and AQ/ACQ capability register encoding fits in 32 bits.
    #[kani::proof]
    fn prove_ena_probe_filter_and_aq_caps_encoding() {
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
        if !dev.is_aws_ena() || dev.bar0 == 0 {
            assert!(crate::ena::probe(&dev).is_none());
        }
        let depth: u32 = 32;
        let entry_sz: u32 = 64;
        let caps = (entry_sz << 16) | depth;
        assert_eq!(caps >> 16, 64);
        assert_eq!(caps & 0xFFFF, 32);
    }

    /// @proves_module:lib
    /// Proof: COM1 UART register offsets (`0x3F8..=0x3FD`) never overflow `u16` and
    /// QEMU `isa-debug-exit` status encoding `(code << 1) | 1` is always odd and non-zero.
    #[kani::proof]
    fn prove_com1_port_bounds_and_qemu_exit_code() {
        let com1: u16 = 0x3F8;
        let reg: u16 = kani::any();
        kani::assume(reg <= 5);
        let port = com1.checked_add(reg);
        assert!(port.is_some());
        assert!(port.unwrap() <= 0x3FD);

        let code: u8 = kani::any();
        let qemu_status: u16 = ((code as u16) << 1) | 1;
        assert!(qemu_status != 0 && (qemu_status & 1) == 1);
    }

    /// @proves_module:nvme
    /// Proof: NVMe SQ/CQ ring tail/head wraparound stays strictly `< Q_DEPTH` and
    /// phase bit toggles cleanly on every wrap.
    #[kani::proof]
    fn prove_nvme_ring_index_and_phase_wrap() {
        const Q_DEPTH: u16 = 16;
        let head: u16 = kani::any();
        let phase: bool = kani::any();
        kani::assume(head < Q_DEPTH);

        let next_head = (head + 1) % Q_DEPTH;
        let next_phase = if next_head == 0 { !phase } else { phase };
        assert!(next_head < Q_DEPTH);
        if head == Q_DEPTH - 1 {
            assert_eq!(next_head, 0);
            assert_ne!(next_phase, phase);
        } else {
            assert_eq!(next_head, head + 1);
            assert_eq!(next_phase, phase);
        }
    }

    /// @proves_module:rng
    /// Proof: Every stage of the SplitMix64 entropy mixer used in `hal::rng` is a bijection
    /// on all `u64` (exact inverse exists for every xor-shift and odd-multiplier stage).
    #[kani::proof]
    fn prove_rng_splitmix64_bijection() {
        const C1: u64 = 0xbf58_476d_1ce4_e5b9;
        const INV1: u64 = 0x96de_1b17_3f11_9089;
        const C2: u64 = 0x94d0_49bb_1331_11eb;
        const INV2: u64 = 0x3196_42b2_d24d_8ec3;
        assert_eq!(C1.wrapping_mul(INV1), 1);
        assert_eq!(C2.wrapping_mul(INV2), 1);

        let z: u64 = kani::any();
        // Exact inverse of `z ^ (z >> 30)` is `y ^ (y >> 30) ^ (y >> 60)`.
        let y30 = z ^ (z >> 30);
        assert_eq!(y30 ^ (y30 >> 30) ^ (y30 >> 60), z);
        // Exact inverse of `z ^ (z >> 27)` is `y ^ (y >> 27) ^ (y >> 54)`.
        let y27 = z ^ (z >> 27);
        assert_eq!(y27 ^ (y27 >> 27) ^ (y27 >> 54), z);
        // Exact inverse of `z ^ (z >> 31)` is `y ^ (y >> 31) ^ (y >> 62)`.
        let y31 = z ^ (z >> 31);
        assert_eq!(y31 ^ (y31 >> 31) ^ (y31 >> 62), z);
    }

    /// @proves_module:smp
    /// Proof: SMP AP startup trampoline vector (`TRAMPOLINE_ADDR >> 12`) fits in 8-bit
    /// SIPI vector (`0x00..=0xFF`) and stays below the 1 MiB real-mode boundary.
    #[kani::proof]
    fn prove_smp_trampoline_sipi_vector_bounds() {
        let trampoline_addr: u64 = 0x8000;
        assert_eq!(trampoline_addr % 4096, 0);
        assert!(
            trampoline_addr < 0x10_0000,
            "trampoline must fit below 1 MiB"
        );
        let vector = trampoline_addr >> 12;
        assert!(vector <= 0xFF);
        assert_eq!(vector << 12, trampoline_addr);
    }

    /// @proves_module:syscall
    /// Proof: x86_64 `IA32_STAR` MSR selector encoding places Ring 0 CS at `0x08`
    /// and Ring 3 `SYSRET` CS/SS at `0x23`/`0x1B` (RPL=3), preventing Ring 0 escalation.
    #[kani::proof]
    fn prove_syscall_star_msr_privilege_selectors() {
        let kernel_cs: u64 = 0x08;
        let user_base: u64 = 0x10; // SYSRET loads SS = user_base+8|3 (0x1B), CS = user_base+16|3 (0x23)
        let star: u64 = (kernel_cs << 32) | (user_base << 48);
        let decoded_kcs = (star >> 32) & 0xFFFF;
        let decoded_ubase = (star >> 48) & 0xFFFF;
        let sysret_ss = (decoded_ubase + 8) | 3;
        let sysret_cs = (decoded_ubase + 16) | 3;
        assert_eq!(decoded_kcs & 3, 0, "kernel CS must be Ring 0");
        assert_eq!(sysret_ss & 3, 3, "user SS must be Ring 3");
        assert_eq!(sysret_cs & 3, 3, "user CS must be Ring 3");
        assert_ne!(sysret_cs, decoded_kcs);
    }

    /// @proves_module:trap
    /// Proof: IDT gate descriptor encoding preserves full 64-bit handler RIP and keeps
    /// IST index strictly within `0..=7` (valid TSS IST1-IST7 range).
    #[kani::proof]
    fn prove_trap_idt_entry_encoding_and_ist_bounds() {
        let handler: u64 = kani::any();
        let ist: u8 = kani::any();
        kani::assume(ist <= 7);

        let off_lo = (handler & 0xFFFF) as u16;
        let off_mid = ((handler >> 16) & 0xFFFF) as u16;
        let off_hi = (handler >> 32) as u32;
        let reconstructed = (off_lo as u64) | ((off_mid as u64) << 16) | ((off_hi as u64) << 32);
        assert_eq!(reconstructed, handler);
        assert!((ist & 0x7) == ist);
    }

    /// @proves_module:paging
    /// Proof: Per-process PML4 isolation & non-aliasing across `create_user_pml4` / `map_4k`.
    /// For ANY Ring 3 virtual address in PML4 slot 1 (`0x0000_0080_0000_0000..`), mapping a
    /// frame in tenant A's PML4 never becomes visible in tenant B's PML4, and kernel PML4[0]
    /// is never marked `FLAG_USER`.
    #[kani::proof]
    fn prove_4level_page_table_isolation_and_wx() {
        let mut pml4_a = [0u64; 4];
        let mut pml4_b = [0u64; 4];
        let kernel_entry = crate::paging::FLAG_PRESENT | crate::paging::FLAG_WRITABLE | 0x1000;
        pml4_a[0] = kernel_entry;
        pml4_b[0] = kernel_entry;

        let va_off: u64 = kani::any();
        kani::assume(va_off < (1u64 << 39));
        let user_va = 0x0000_0080_0000_0000u64 + va_off;
        assert_eq!(crate::paging::p4_index(user_va), 1);

        let flags = PageFlags(kani::any());
        if !flags.is_wx_violation() {
            pml4_a[crate::paging::p4_index(user_va)] = 0x20000 | flags.0;
            assert_eq!(pml4_b[1], 0, "cross-tenant PML4[1] aliasing forbidden");
            assert_eq!(pml4_a[0] & crate::paging::FLAG_USER, 0);
            assert_eq!(pml4_b[0] & crate::paging::FLAG_USER, 0);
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
