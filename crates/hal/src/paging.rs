//! x86_64 4-level paging (PML4 -> PDPT -> PD -> PT) and TLB invalidation.

use crate::mm::PhysFrame;

pub const FLAG_PRESENT: u64 = 1 << 0;
pub const FLAG_WRITABLE: u64 = 1 << 1;
pub const FLAG_USER: u64 = 1 << 2;
pub const FLAG_HUGE: u64 = 1 << 7;
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;

/// Page mapping flags with explicit W^X check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFlags(pub u64);

impl PageFlags {
    pub const KERNEL_RW: Self = Self(FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE);
    pub const KERNEL_RO: Self = Self(FLAG_PRESENT | FLAG_NO_EXECUTE);
    pub const USER_RX: Self = Self(FLAG_PRESENT | FLAG_USER);
    pub const USER_RW: Self = Self(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE);
    pub const USER_RO: Self = Self(FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE);

    /// Returns true if both writable and executable (violates W^X).
    #[inline]
    pub const fn is_wx_violation(self) -> bool {
        (self.0 & FLAG_WRITABLE) != 0 && (self.0 & FLAG_NO_EXECUTE) == 0
    }
}

#[inline]
pub const fn p4_index(vaddr: u64) -> usize {
    ((vaddr >> 39) & 0x1FF) as usize
}

#[inline]
pub const fn p3_index(vaddr: u64) -> usize {
    ((vaddr >> 30) & 0x1FF) as usize
}

#[inline]
pub const fn p2_index(vaddr: u64) -> usize {
    ((vaddr >> 21) & 0x1FF) as usize
}

#[inline]
pub const fn p1_index(vaddr: u64) -> usize {
    ((vaddr >> 12) & 0x1FF) as usize
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod x86_64 {
    use core::arch::asm;

    use super::*;
    use crate::boot::PAGE_SIZE;
    use crate::mm;

    const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    const IA32_EFER: u32 = 0xC000_0080;
    const EFER_NXE: u64 = 1 << 11;

    #[inline]
    fn read_cr3() -> u64 {
        let cr3: u64;
        // SAFETY: Reading CR3 in ring 0 is always valid.
        unsafe {
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        }
        cr3 & ADDR_MASK
    }

    #[inline]
    unsafe fn write_cr3(pml4_phys: u64) {
        // SAFETY: Caller guarantees `pml4_phys` is a valid, 4 KiB-aligned PML4 table.
        unsafe {
            asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
        }
    }

    #[inline]
    pub fn flush_tlb(vaddr: u64) {
        // SAFETY: `invlpg` safely invalidates the TLB entry for `vaddr`.
        unsafe {
            asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
        }
    }

    fn enable_nxe() {
        // SAFETY: Setting IA32_EFER.NXE (bit 11) in ring 0 enables the NX page-table bit.
        unsafe {
            let low: u32;
            let high: u32;
            asm!(
                "rdmsr",
                in("ecx") IA32_EFER,
                out("eax") low,
                out("edx") high,
                options(nomem, nostack, preserves_flags),
            );
            let efer = ((high as u64) << 32) | (low as u64) | EFER_NXE;
            asm!(
                "wrmsr",
                in("ecx") IA32_EFER,
                in("eax") efer as u32,
                in("edx") (efer >> 32) as u32,
                options(nomem, nostack, preserves_flags),
            );
        }
    }

    /// Enable NXE and clone the firmware PML4 into a kernel-owned writable frame.
    pub fn init() -> u64 {
        enable_nxe();
        let old_pml4 = read_cr3();
        let new_frame = mm::alloc_frame().expect("OOM cloning PML4");
        // SAFETY: Under UEFI identity mapping, both `old_pml4` and `new_frame.addr`
        // are valid 4 KiB physical pages.
        unsafe {
            core::ptr::copy_nonoverlapping(
                old_pml4 as *const u8,
                new_frame.addr as *mut u8,
                PAGE_SIZE as usize,
            );
            // Reserve PML4 slot 1 (0x0000_0080_0000_0000..0x0000_0100_0000_0000) cleanly for Ring 3.
            *(new_frame.addr as *mut u64).add(1) = 0;
            write_cr3(new_frame.addr);
        }
        new_frame.addr
    }

    unsafe fn next_table_or_alloc(
        table_phys: u64,
        index: usize,
        intermediate_flags: u64,
    ) -> Result<u64, &'static str> {
        // SAFETY: `table_phys` is a valid 4 KiB page table under identity mapping.
        let entries = unsafe { core::slice::from_raw_parts_mut(table_phys as *mut u64, 512) };
        let entry = entries[index];
        if (entry & FLAG_PRESENT) != 0 {
            if (entry & FLAG_HUGE) != 0 {
                return Err("cannot descend into huge page");
            }
            // Ensure intermediate permissions allow USER/WRITABLE if requested.
            entries[index] = entry | intermediate_flags;
            return Ok(entry & ADDR_MASK);
        }
        let frame = mm::alloc_frame().ok_or("OOM allocating page table")?;
        // SAFETY: Newly allocated 4 KiB frame is exclusively ours; zero it before linking.
        unsafe {
            core::ptr::write_bytes(frame.addr as *mut u8, 0, PAGE_SIZE as usize);
        }
        entries[index] = frame.addr | FLAG_PRESENT | FLAG_WRITABLE | intermediate_flags;
        Ok(frame.addr)
    }

    /// Map a 4 KiB virtual page to `frame` in the active address space.
    pub fn map_4k(vaddr: u64, frame: PhysFrame, flags: PageFlags) -> Result<(), &'static str> {
        if vaddr % PAGE_SIZE != 0 {
            return Err("vaddr not page-aligned");
        }
        if flags.is_wx_violation() {
            return Err("W^X violation: page cannot be both writable and executable");
        }
        let user_bit = flags.0 & FLAG_USER;
        let p4 = read_cr3();
        // SAFETY: Active CR3 is a valid kernel-owned PML4.
        unsafe {
            let p3 = next_table_or_alloc(p4, p4_index(vaddr), user_bit)?;
            let p2 = next_table_or_alloc(p3, p3_index(vaddr), user_bit)?;
            let p1 = next_table_or_alloc(p2, p2_index(vaddr), user_bit)?;
            let pt = core::slice::from_raw_parts_mut(p1 as *mut u64, 512);
            pt[p1_index(vaddr)] = (frame.addr & ADDR_MASK) | flags.0 | FLAG_PRESENT;
        }
        flush_tlb(vaddr);
        Ok(())
    }

    /// Unmap a 4 KiB virtual page in the active address space and return its mapped frame.
    pub fn unmap_4k(vaddr: u64) -> Option<PhysFrame> {
        if vaddr % PAGE_SIZE != 0 {
            return None;
        }
        let p4 = read_cr3();
        // SAFETY: Walking present entries of the active 4-level page table.
        unsafe {
            let e4 = *(p4 as *const u64).add(p4_index(vaddr));
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let e3 = *((e4 & ADDR_MASK) as *const u64).add(p3_index(vaddr));
            if (e3 & FLAG_PRESENT) == 0 || (e3 & FLAG_HUGE) != 0 {
                return None;
            }
            let e2 = *((e3 & ADDR_MASK) as *const u64).add(p2_index(vaddr));
            if (e2 & FLAG_PRESENT) == 0 || (e2 & FLAG_HUGE) != 0 {
                return None;
            }
            let p1_entry = ((e2 & ADDR_MASK) as *mut u64).add(p1_index(vaddr));
            let e1 = *p1_entry;
            if (e1 & FLAG_PRESENT) == 0 {
                return None;
            }
            *p1_entry = 0;
            flush_tlb(vaddr);
            PhysFrame::new(e1 & ADDR_MASK)
        }
    }

    /// Translate a 4 KiB virtual address in the active address space to its physical address.
    pub fn translate(vaddr: u64) -> Option<u64> {
        let p4 = read_cr3();
        // SAFETY: Walking present entries of the active 4-level page table.
        unsafe {
            let e4 = *(p4 as *const u64).add(p4_index(vaddr));
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let e3 = *((e4 & ADDR_MASK) as *const u64).add(p3_index(vaddr));
            if (e3 & FLAG_PRESENT) == 0 {
                return None;
            }
            if (e3 & FLAG_HUGE) != 0 {
                return Some((e3 & 0x000F_FFFF_C000_0000) | (vaddr & 0x3FFF_FFFF));
            }
            let e2 = *((e3 & ADDR_MASK) as *const u64).add(p2_index(vaddr));
            if (e2 & FLAG_PRESENT) == 0 {
                return None;
            }
            if (e2 & FLAG_HUGE) != 0 {
                return Some((e2 & 0x000F_FFFF_FFE0_0000) | (vaddr & 0x1F_FFFF));
            }
            let e1 = *((e2 & ADDR_MASK) as *const u64).add(p1_index(vaddr));
            if (e1 & FLAG_PRESENT) == 0 {
                return None;
            }
            Some((e1 & ADDR_MASK) | (vaddr & 0xFFF))
        }
    }

    /// Self-test: map a fresh frame at a high virtual address, write/read through it,
    /// verify translation, unmap it, and free the frame.
    pub fn selftest() -> Result<(), &'static str> {
        let test_vaddr: u64 = 0xFFFF_9000_0000_0000;
        let frame = mm::alloc_frame().ok_or("OOM in paging selftest")?;

        // W^X must be rejected.
        let wx = PageFlags(FLAG_PRESENT | FLAG_WRITABLE);
        if map_4k(test_vaddr, frame, wx).is_ok() {
            return Err("W^X check failed to reject writable+executable page");
        }

        map_4k(test_vaddr, frame, PageFlags::KERNEL_RW)?;
        if translate(test_vaddr) != Some(frame.addr) {
            return Err("translate() mismatch after map_4k");
        }

        // SAFETY: `test_vaddr` is freshly mapped to our exclusively owned `frame` with KERNEL_RW.
        let read_back = unsafe {
            let ptr = test_vaddr as *mut u64;
            core::ptr::write_volatile(ptr, 0xCAFE_BABE_1234_5678);
            core::ptr::read_volatile(ptr)
        };
        if read_back != 0xCAFE_BABE_1234_5678 {
            return Err("virtual memory read/write mismatch");
        }

        let unmapped = unmap_4k(test_vaddr).ok_or("unmap_4k returned None")?;
        if unmapped != frame {
            return Err("unmap_4k returned wrong frame");
        }
        if translate(test_vaddr).is_some() {
            return Err("translate() still Some after unmap_4k");
        }

        mm::dealloc_frame(frame);
        Ok(())
    }

    pub fn active_pml4() -> u64 {
        read_cr3() & ADDR_MASK
    }

    /// Allocate a fresh per-process PML4 that shares kernel PML4[0] (identity map)
    /// while leaving PML4[1] (Ring 3 user space `0x80_0000_0000..`) completely empty.
    pub fn create_user_pml4() -> Option<u64> {
        let new_frame = mm::alloc_frame()?;
        let cur_pml4 = read_cr3() & ADDR_MASK;
        // SAFETY: Both `cur_pml4` and `new_frame.addr` are valid 4 KiB-aligned
        // physical frames in the identity-mapped region.
        unsafe {
            let src = cur_pml4 as *const u64;
            let dst = new_frame.addr as *mut u64;
            core::ptr::write_bytes(dst, 0, 512);
            // Share kernel low-half identity mapping (PML4 slot 0) only.
            *dst = *src;
        }
        Some(new_frame.addr)
    }

    /// Switch the active CPU address space to `pml4_phys` (flushes non-global TLB).
    pub fn switch_pml4(pml4_phys: u64) {
        // SAFETY: `pml4_phys` is a valid 4 KiB-aligned PML4 frame sharing kernel PML4[0].
        unsafe {
            write_cr3(pml4_phys & ADDR_MASK);
        }
    }

    /// Deep-clone all present 4 KiB Ring 3 pages in PML4 slot 1 (`0x80_0000_0000..`)
    /// from `src_pml4` into a fresh isolated child PML4 for `fork()`.
    pub fn clone_user_pml4(src_pml4: u64) -> Option<u64> {
        let dst_pml4 = create_user_pml4()?;
        let saved_cr3 = read_cr3() & ADDR_MASK;
        // SAFETY: `src_pml4` is a valid identity-mapped PML4 frame.
        let pml4_e1 = unsafe { *((src_pml4 & ADDR_MASK) as *const u64).add(1) };
        if (pml4_e1 & FLAG_PRESENT) == 0 {
            return Some(dst_pml4);
        }
        let pdpt = (pml4_e1 & ADDR_MASK) as *const u64;
        for i3 in 0..512usize {
            // SAFETY: `pdpt` is a valid identity-mapped page table.
            let e3 = unsafe { *pdpt.add(i3) };
            if (e3 & FLAG_PRESENT) == 0 || (e3 & FLAG_HUGE) != 0 {
                continue;
            }
            let pd = (e3 & ADDR_MASK) as *const u64;
            for i2 in 0..512usize {
                // SAFETY: `pd` is a valid identity-mapped page table.
                let e2 = unsafe { *pd.add(i2) };
                if (e2 & FLAG_PRESENT) == 0 || (e2 & FLAG_HUGE) != 0 {
                    continue;
                }
                let pt = (e2 & ADDR_MASK) as *const u64;
                for i1 in 0..512usize {
                    // SAFETY: `pt` is a valid identity-mapped page table.
                    let e1 = unsafe { *pt.add(i1) };
                    if (e1 & FLAG_PRESENT) == 0 {
                        continue;
                    }
                    let src_frame = e1 & ADDR_MASK;
                    let flags = PageFlags(e1 & !ADDR_MASK);
                    let vaddr = (1u64 << 39)
                        | ((i3 as u64) << 30)
                        | ((i2 as u64) << 21)
                        | ((i1 as u64) << 12);
                    let new_frame = mm::alloc_frame()?;
                    // SAFETY: Both `src_frame` and `new_frame.addr` are valid 4 KiB frames.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src_frame as *const u8,
                            new_frame.addr as *mut u8,
                            4096,
                        );
                    }
                    switch_pml4(dst_pml4);
                    let _ = map_4k(vaddr, new_frame, flags);
                    switch_pml4(saved_cr3);
                }
            }
        }
        Some(dst_pml4)
    }
}

/// Enable NXE and switch to a kernel-owned writable PML4. Returns the PML4 physical address.
pub fn init() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::init()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// Map a 4 KiB virtual page to `frame` in the active address space.
pub fn map_4k(vaddr: u64, frame: PhysFrame, flags: PageFlags) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::map_4k(vaddr, frame, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (vaddr, frame, flags);
        Err("page mappings are unavailable on hosted targets")
    }
}

/// Unmap a 4 KiB virtual page in the active address space.
pub fn unmap_4k(vaddr: u64) -> Option<PhysFrame> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::unmap_4k(vaddr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = vaddr;
        None
    }
}

/// Translate a virtual address in the active address space to its physical address.
pub fn translate(vaddr: u64) -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::translate(vaddr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = vaddr;
        None
    }
}

/// Allocate a fresh per-process PML4 sharing kernel PML4[0] with an isolated Ring 3 space.
pub fn create_user_pml4() -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::create_user_pml4()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        None
    }
}

/// Switch the active address space (`CR3`) to `pml4_phys`.
pub fn switch_pml4(pml4_phys: u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::switch_pml4(pml4_phys);
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = pml4_phys;
    }
}

/// Deep-clone all present Ring 3 pages in `src_pml4` into a fresh isolated child PML4.
pub fn clone_user_pml4(src_pml4: u64) -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::clone_user_pml4(src_pml4)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = src_pml4;
        None
    }
}

/// Switch the active address space (`CR3`) to `pml4_phys` and execute hardware
/// cross-tenant side-channel barriers (`IBPB` + `VERW` when supported).
pub fn switch_tenant_pml4(pml4_phys: u64, caps: crate::mitigation::CpuMitigationCaps) {
    crate::mitigation::cross_tenant_barrier(caps);
    switch_pml4(pml4_phys);
}

/// Return the currently active PML4 physical address.
pub fn active_pml4() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::active_pml4()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// Run the live 4-level paging map/translate/R-W/unmap/W^X self-test.
pub fn selftest() -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::selftest()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        Err("live paging self-test is unavailable on hosted targets")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_table_indices() {
        let vaddr: u64 = 0xFFFF_9000_0040_2000;
        assert_eq!(p4_index(vaddr), 288);
        assert_eq!(p3_index(vaddr), 0);
        assert_eq!(p2_index(vaddr), 2);
        assert_eq!(p1_index(vaddr), 2);
    }

    #[test]
    fn wx_violation_detection() {
        assert!(!PageFlags::KERNEL_RW.is_wx_violation());
        assert!(!PageFlags::USER_RX.is_wx_violation());
        assert!(!PageFlags::USER_RW.is_wx_violation());
        assert!(PageFlags(FLAG_PRESENT | FLAG_WRITABLE).is_wx_violation());
        assert!(PageFlags(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER).is_wx_violation());
    }
}
