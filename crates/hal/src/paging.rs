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

/// Admission policy for the ordinary 4 KiB mapper, before any table mutation.
/// This prevents malformed addresses/flags from selecting an unintended leaf.
/// It does not establish physical ownership or the CPU's MAXPHYADDR capability.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
fn checked_leaf_4k(vaddr: u64, frame: PhysFrame, flags: PageFlags) -> Result<u64, &'static str> {
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
    const SUPPORTED: u64 = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE;
    if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
        return Err("noncanonical or unaligned 4K virtual address");
    }
    if frame.addr == 0 || frame.addr & ADDRESS != frame.addr {
        return Err("invalid 4K physical address encoding");
    }
    if flags.0 & !SUPPORTED != 0 || flags.is_wx_violation() {
        return Err("unsupported or W^X-violating 4K flags");
    }
    if flags.0 & FLAG_USER != 0 && !crate::uaccess::is_valid_user_range(vaddr, 4096) {
        return Err("user mapping outside supported user range");
    }
    Ok(frame.addr | flags.0 | FLAG_PRESENT)
}

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
const fn is_canonical_address(addr: u64) -> bool {
    addr <= 0x0000_7fff_ffff_ffff || addr >= 0xffff_8000_0000_0000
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
    pub(super) fn raw_cr3() -> u64 {
        let cr3: u64;
        // SAFETY: Reading CR3 in ring 0 is always valid.
        unsafe {
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        }
        cr3
    }

    #[inline]
    fn read_cr3() -> u64 {
        raw_cr3() & ADDR_MASK
    }

    #[inline]
    pub(super) unsafe fn write_cr3(pml4_phys: u64) {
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
        let leaf = checked_leaf_4k(vaddr, frame, flags)?;
        if mm::is_kernel_reserved_frame(frame) {
            return Err("kernel-reserved frame cannot be mapped");
        }
        if fork_mapping_locked(read_cr3()) {
            return Err("serialized child mappings are immutable");
        }
        let user_bit = flags.0 & FLAG_USER;
        let p4 = read_cr3();
        // SAFETY: Active CR3 is a valid kernel-owned PML4.
        unsafe {
            let p3 = next_table_or_alloc(p4, p4_index(vaddr), user_bit)?;
            let p2 = next_table_or_alloc(p3, p3_index(vaddr), user_bit)?;
            let p1 = next_table_or_alloc(p2, p2_index(vaddr), user_bit)?;
            let pt = core::slice::from_raw_parts_mut(p1 as *mut u64, 512);
            pt[p1_index(vaddr)] = leaf;
        }
        flush_tlb(vaddr);
        Ok(())
    }

    /// Unmap a 4 KiB virtual page in the active address space and return its mapped frame.
    pub fn unmap_4k(vaddr: u64) -> Option<PhysFrame> {
        if !is_canonical_address(vaddr) || vaddr % PAGE_SIZE != 0 || fork_mapping_locked(read_cr3())
        {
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
        if !is_canonical_address(vaddr) {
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

        for (addr, candidate, flags) in [
            (test_vaddr ^ (1 << 48), frame, PageFlags::KERNEL_RW),
            (
                test_vaddr,
                frame,
                PageFlags(PageFlags::KERNEL_RW.0 | 0x1000),
            ),
            (test_vaddr, frame, PageFlags::USER_RO),
            (
                test_vaddr,
                PhysFrame {
                    addr: frame.addr | 1,
                },
                PageFlags::KERNEL_RW,
            ),
        ] {
            if map_4k(addr, candidate, flags).is_ok() || translate(test_vaddr) != Some(frame.addr) {
                return Err("malformed mapping accepted or changed existing leaf");
            }
        }
        let noncanonical_alias = test_vaddr ^ (1 << 48);
        if translate(noncanonical_alias).is_some()
            || unmap_4k(noncanonical_alias).is_some()
            || translate(test_vaddr) != Some(frame.addr)
        {
            return Err("noncanonical lookup/unmap aliased live leaf");
        }
        crate::kprintln!(
            "[rust-kernel] P0 mapping admission: malformed requests preserve live leaf"
        );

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
        crate::uaccess::selftest()?;
        crate::heap_guard_selftest::run()?;
        crate::kprintln!(
            "[rust-kernel] P0 heap frame guard: forged heap frames rejected by write/zero/dealloc/map/reinit"
        );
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

    pub(super) struct Hardware;
    impl ForkMemory for Hardware {
        fn alloc_zero(&mut self) -> Result<u64, &'static str> {
            let f = mm::alloc_frame().ok_or("OOM cloning address space")?;
            mm::zero_frame(f);
            Ok(f.addr)
        }
        fn entry(&self, table: u64, index: usize) -> u64 {
            // SAFETY: the private walker supplies a live identity-mapped table and index < 512.
            unsafe { (table as *const u64).add(index).read_volatile() }
        }
        fn set(&mut self, table: u64, index: usize, entry: u64) {
            // SAFETY: clone construction or serialized insertion into an exclusively owned table.
            unsafe { (table as *mut u64).add(index).write(entry) }
        }
        fn copy_leaf(&mut self, src: u64, dst: u64) {
            // SAFETY: source is a present user RAM frame and destination a distinct fresh frame.
            unsafe {
                core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, PAGE_SIZE as usize)
            }
        }
        fn fill(&mut self, dst: u64, bytes: &[u8]) {
            // SAFETY: dst is an unpublished zeroed frame, and bytes fits within it.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst as *mut u8, bytes.len()) }
        }
        fn free(&mut self, frame: u64) {
            mm::dealloc_frame(PhysFrame { addr: frame });
        }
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

// The tree itself is the allocation journal. Every private allocation is linked before
// the next fallible operation. No table is shared except supervisor PML4[0].
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
mod fork_tree {
    use super::*;
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
    pub(super) trait ForkMemory {
        fn alloc_zero(&mut self) -> Result<u64, &'static str>;
        fn entry(&self, table: u64, index: usize) -> u64;
        fn set(&mut self, table: u64, index: usize, entry: u64);
        fn copy_leaf(&mut self, src: u64, dst: u64);
        fn free(&mut self, frame: u64);
        fn fill(&mut self, dst: u64, bytes: &[u8]);
    }
    pub(super) fn checked_slot(
        owner: u64,
        cpu: u64,
        root: u64,
        active: u64,
    ) -> Result<u64, &'static str> {
        if owner != cpu || owner == u64::MAX || root == 0 || root != active {
            return Err("serialized child not active on owner CPU");
        }
        Ok(root)
    }
    pub(super) fn insert(
        m: &mut impl ForkMemory,
        root: u64,
        va: u64,
        bytes: &[u8],
        flags: PageFlags,
    ) -> Result<(), &'static str> {
        if va >> 39 != 1
            || va & 4095 != 0
            || bytes.len() > 4096
            || !matches!(
                flags,
                PageFlags::USER_RW | PageFlags::USER_RX | PageFlags::USER_RO
            )
        {
            return Err("invalid serialized user mapping");
        }
        fn descend(
            m: &mut impl ForkMemory,
            table: u64,
            path: &[usize],
            bytes: &[u8],
            flags: PageFlags,
        ) -> Result<(), &'static str> {
            let index = path[0];
            let e = m.entry(table, index);
            if path.len() == 1 {
                if e != 0 {
                    return Err("serialized leaf already occupied");
                }
                let leaf = m.alloc_zero()?;
                m.fill(leaf, bytes);
                m.set(table, index, leaf | flags.0);
            } else if e == 0 {
                let sub = m.alloc_zero()?;
                if let Err(err) = descend(m, sub, &path[1..], bytes, flags) {
                    m.free(sub);
                    return Err(err);
                }
                m.set(table, index, sub | FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE);
            } else {
                if e & (FLAG_PRESENT | FLAG_USER | FLAG_HUGE) != FLAG_PRESENT | FLAG_USER
                    || (flags == PageFlags::USER_RW && e & FLAG_WRITABLE == 0)
                    || (flags == PageFlags::USER_RX && e & FLAG_NO_EXECUTE != 0)
                {
                    return Err("incompatible ancestor permissions");
                }
                descend(m, e & ADDRESS, &path[1..], bytes, flags)?;
            }
            Ok(())
        }
        descend(
            m,
            root,
            &[1, p3_index(va), p2_index(va), p1_index(va)],
            bytes,
            flags,
        )
    }
    pub(super) fn destroy(m: &mut impl ForkMemory, table: u64, level: usize) {
        if level != 0 {
            let indices = if level == 4 { 1..2 } else { 0..512 };
            for i in indices {
                let e = m.entry(table, i);
                if e & FLAG_PRESENT != 0 {
                    destroy(m, e & ADDRESS, level - 1);
                }
            }
        }
        m.free(table);
    }
    fn populate(
        m: &mut impl ForkMemory,
        src: u64,
        dst: u64,
        level: usize,
    ) -> Result<(), &'static str> {
        let indices = if level == 4 { 1..2 } else { 0..512 };
        for i in indices {
            let e = m.entry(src, i);
            if e & FLAG_PRESENT == 0 {
                continue;
            }
            if e & FLAG_USER == 0
                || (level > 1 && e & FLAG_HUGE != 0)
                || (level == 1 && (PageFlags(e).is_wx_violation() || e & (1 << 8) != 0))
            {
                return Err("unsupported user mapping in serialized fork");
            }
            let child = m.alloc_zero()?;
            m.set(dst, i, child | (e & !ADDRESS));
            if level == 1 {
                m.copy_leaf(e & ADDRESS, child);
            } else {
                populate(m, e & ADDRESS, child, level - 1)?;
            }
        }
        Ok(())
    }
    pub(super) fn clone_tree(m: &mut impl ForkMemory, src: u64) -> Result<u64, &'static str> {
        for i in 2..512 {
            if m.entry(src, i) & (FLAG_PRESENT | FLAG_USER) == FLAG_PRESENT | FLAG_USER {
                return Err("user mapping outside reserved fork slot");
            }
        }
        let dst = m.alloc_zero()?;
        // Firmware can set U/S on the top-level identity-map pointer. Slot 0 is
        // exclusively kernel space by contract: force supervisor access in the child.
        let kernel = m.entry(src, 0) & !FLAG_USER;
        m.set(dst, 0, kernel);
        if let Err(e) = populate(m, src, dst, 4) {
            destroy(m, dst, 4);
            return Err(e);
        }
        Ok(dst)
    }
}
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
use fork_tree::*;
static SERIAL_CHILD: AtomicU64 = AtomicU64::new(0);
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn fork_mapping_locked(root: u64) -> bool {
    SERIAL_CHILD.load(Ordering::Acquire) == root
}

/// CPU-local, single-live-child serialized fork. Private, non-aliased 4 KiB RAM only.
/// The parent must remain alive and quiescent. Never schedule this child on another CPU.
/// Child mapping mutations are rejected, including permission changes and unmapping.
#[must_use]
pub struct OwnedUserPml4 {
    parent: u64,
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    original_cr3: u64,
    child: u64,
    _local: core::marker::PhantomData<*mut ()>,
}
impl OwnedUserPml4 {
    pub fn activate(&self) -> Result<(), &'static str> {
        if active_pml4() != self.parent {
            return Err("fork parent not active");
        }
        switch_pml4(self.child);
        Ok(())
    }
    /// Restore original CR3 before releasing private leaves, tables and the root.
    pub fn restore_and_destroy(self) {
        drop(self)
    }
}
impl Drop for OwnedUserPml4 {
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        if active_pml4() == self.child {
            // SAFETY: saved intact from this CPU while the serialized parent was active.
            unsafe {
                x86_64::write_cr3(self.original_cr3);
            }
        }
        #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
        destroy(&mut x86_64::Hardware, self.child, 4);
        SERIAL_CHILD.store(0, Ordering::Release);
    }
}
/// Clone the current CPU's address space without ever switching CR3 during construction.
pub fn clone_active_user_pml4() -> Result<OwnedUserPml4, &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        SERIAL_CHILD
            .compare_exchange(0, u64::MAX, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "serialized fork already in progress")?;
        let original_cr3 = x86_64::raw_cr3();
        let parent = original_cr3 & 0x000f_ffff_ffff_f000;
        match clone_tree(&mut x86_64::Hardware, parent) {
            Ok(child) => {
                SERIAL_CHILD.store(child, Ordering::Release);
                Ok(OwnedUserPml4 {
                    parent,
                    original_cr3,
                    child,
                    _local: core::marker::PhantomData,
                })
            }
            Err(e) => {
                SERIAL_CHILD.store(0, Ordering::Release);
                Err(e)
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    Err("live fork is unavailable on hosted targets")
}
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod callback {
    use super::*;
    use core::sync::atomic::AtomicBool;
    // Nonblocking, including re-entry on the owner CPU. SERIAL_CHILD separately
    // arbitrates with the scoped API. No CPU-local Rust handle crosses threads.
    static BUSY: AtomicBool = AtomicBool::new(false);
    static PARENT: AtomicU64 = AtomicU64::new(0);
    static OWNER: AtomicU64 = AtomicU64::new(u64::MAX);
    struct Guard;
    impl Guard {
        fn enter() -> Result<Self, &'static str> {
            BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .map(|_| Self)
                .map_err(|_| "fork slot busy")
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            BUSY.store(false, Ordering::Release)
        }
    }
    fn cpu() -> Result<u64, &'static str> {
        use core::arch::x86_64::{__cpuid, __cpuid_count};
        let max = __cpuid(0).eax;
        for leaf in [0x1f, 0xb] {
            if max >= leaf {
                let r = __cpuid_count(leaf, 0);
                if r.ebx & 0xffff != 0 {
                    return Ok(r.edx.into());
                }
            }
        }
        if __cpuid(0x80000000).eax >= 0x8000001e && __cpuid(0x80000001).ecx & (1 << 22) != 0 {
            return Ok(__cpuid(0x8000001e).eax.into());
        }
        let features = __cpuid(1);
        // On xAPIC-only CPUs the initial 8-bit ID is the full hardware ID.
        if features.edx & (1 << 9) != 0 && features.ecx & (1 << 21) == 0 {
            return Ok((features.ebx >> 24).into());
        }
        Err("no full-width APIC ID")
    }
    pub(super) fn begin() -> Result<(), &'static str> {
        let _guard = Guard::enter()?;
        let id = cpu()?;
        let handle = clone_active_user_pml4()?;
        handle.activate()?;
        PARENT.store(handle.original_cr3, Ordering::Relaxed);
        OWNER.store(id, Ordering::Relaxed);
        core::mem::forget(handle); // ownership transferred to the guarded slot
        Ok(())
    }
    fn checked() -> Result<u64, &'static str> {
        let root = SERIAL_CHILD.load(Ordering::Acquire);
        checked_slot(OWNER.load(Ordering::Relaxed), cpu()?, root, active_pml4())
    }
    pub(super) fn end() -> Result<(), &'static str> {
        let _guard = Guard::enter()?;
        let root = checked()?;
        // SAFETY: slot holds this CPU's exact original CR3 and its quiescent parent is live.
        unsafe { x86_64::write_cr3(PARENT.load(Ordering::Relaxed)) };
        destroy(&mut x86_64::Hardware, root, 4);
        OWNER.store(u64::MAX, Ordering::Relaxed);
        SERIAL_CHILD.store(0, Ordering::Release);
        Ok(())
    }
    pub(super) fn map(va: u64, bytes: &[u8], flags: PageFlags) -> Result<(), &'static str> {
        let _guard = Guard::enter()?;
        insert(&mut x86_64::Hardware, checked()?, va, bytes, flags)?;
        x86_64::flush_tlb(va);
        Ok(())
    }
}
/// Activate a private clone and retain its ownership until end on this CPU.
pub fn begin_serialized_fork() -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        callback::begin()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    Err("live fork is unavailable on hosted targets")
}
/// Restore the parent and release the clone. Exec must switch back to the clone first.
pub fn end_serialized_fork() -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        callback::end()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    Err("live fork is unavailable on hosted targets")
}
/// Insert a new private, zero-padded user page into the active serialized child.
pub fn map_serialized_fork_page(
    vaddr: u64,
    bytes: &[u8],
    flags: PageFlags,
) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        callback::map(vaddr, bytes, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (vaddr, bytes, flags);
        Err("live fork is unavailable on hosted targets")
    }
}
/// Legacy unowned clone. Only the active source root is accepted.
pub fn clone_user_pml4(src_pml4: u64) -> Option<u64> {
    if src_pml4 != active_pml4() {
        return None;
    }
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        clone_tree(&mut x86_64::Hardware, src_pml4).ok()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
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
    fn mapping_admission_rejects_address_injection_and_invalid_inputs() {
        let va = crate::uaccess::USER_MIN;
        let frame = PhysFrame { addr: 0x2000 };
        assert_eq!(
            checked_leaf_4k(va, frame, PageFlags::USER_RW),
            Ok(0x2000 | PageFlags::USER_RW.0)
        );
        for flags in [0x1000, FLAG_HUGE, 1 << 8, 1 << 59, 1 << 62] {
            assert!(checked_leaf_4k(va, frame, PageFlags(PageFlags::USER_RW.0 | flags)).is_err());
        }
        for addr in [0, 1, 0x2001, 1 << 52, 1 << 63] {
            assert!(checked_leaf_4k(va, PhysFrame { addr }, PageFlags::USER_RW).is_err());
        }
        for addr in [
            va + 1,
            va | (1 << 48),
            0xffff_0000_0000_0000,
            0,
            crate::uaccess::USER_MAX,
        ] {
            assert!(checked_leaf_4k(addr, frame, PageFlags::USER_RW).is_err());
        }
        assert!(checked_leaf_4k(0xffff_8000_0000_0000, frame, PageFlags::KERNEL_RW).is_ok());
        assert!(
            checked_leaf_4k(crate::uaccess::USER_MAX - 4096, frame, PageFlags::USER_RX).is_ok()
        );
    }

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

#[cfg(kani)]
mod mapping_proofs {
    use super::*;

    #[kani::proof]
    fn prove_leaf_admission_exact_contract() {
        let va: u64 = kani::any();
        let pa: u64 = kani::any();
        let bits: u64 = kani::any();
        let canonical = va >> 47 == 0 || va >> 47 == 0x1ffff;
        let valid_pa = pa != 0 && pa < (1 << 52) && pa % 4096 == 0;
        let known_flags = bits & !(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE) == 0;
        let wx_ok = bits & FLAG_WRITABLE == 0 || bits & FLAG_NO_EXECUTE != 0;
        let user_ok = bits & FLAG_USER == 0
            || (va >= crate::uaccess::USER_MIN
                && va as u128 + 4096 <= crate::uaccess::USER_MAX as u128);
        let expected = canonical && va % 4096 == 0 && valid_pa && known_flags && wx_ok && user_ok;
        let result = checked_leaf_4k(va, PhysFrame { addr: pa }, PageFlags(bits));
        assert_eq!(result.is_ok(), expected);
        if let Ok(leaf) = result {
            assert_eq!(leaf, pa | bits | FLAG_PRESENT);
        }
    }

    #[kani::proof]
    fn prove_leaf_flags_cannot_change_physical_address() {
        let va: u64 = kani::any();
        let pa: u64 = kani::any();
        let flags = PageFlags(kani::any());
        if let Ok(leaf) = checked_leaf_4k(va, PhysFrame { addr: pa }, flags) {
            assert_eq!(leaf & 0x000f_ffff_ffff_f000, pa);
            assert_eq!(leaf & 7, flags.0 & 7 | FLAG_PRESENT);
            assert_eq!(leaf & FLAG_NO_EXECUTE, flags.0 & FLAG_NO_EXECUTE);
            assert_eq!(leaf & !(0x000f_ffff_ffff_f000 | 7 | FLAG_NO_EXECUTE), 0);
        }
    }
}

#[cfg(test)]
mod fork_tests {
    use super::{fork_tree::*, *};
    use std::collections::BTreeMap;
    #[derive(Default)]
    struct Memory {
        pages: BTreeMap<u64, Box<[u64; 512]>>,
        next: u64,
        remaining: usize,
    }
    impl ForkMemory for Memory {
        fn alloc_zero(&mut self) -> Result<u64, &'static str> {
            self.remaining = self.remaining.checked_sub(1).ok_or("oom")?;
            self.next += 4096;
            self.pages.insert(self.next, Box::new([0; 512]));
            Ok(self.next)
        }
        fn entry(&self, t: u64, i: usize) -> u64 {
            self.pages[&t][i]
        }
        fn set(&mut self, t: u64, i: usize, e: u64) {
            self.pages.get_mut(&t).unwrap()[i] = e;
        }
        fn copy_leaf(&mut self, s: u64, d: u64) {
            let bytes = *self.pages[&s];
            *self.pages.get_mut(&d).unwrap().as_mut() = bytes;
        }
        fn fill(&mut self, dst: u64, bytes: &[u8]) {
            for (i, b) in bytes.iter().enumerate() {
                self.pages.get_mut(&dst).unwrap()[i / 8] |= (*b as u64) << ((i % 8) * 8);
            }
        }
        fn free(&mut self, f: u64) {
            assert!(self.pages.remove(&f).is_some(), "double free");
        }
    }
    #[test]
    fn slot_rejects_foreign_cpu_and_exec_root() {
        assert!(checked_slot(1, 257, 4096, 4096).is_err());
        assert!(checked_slot(1, 1, 4096, 8192).is_err());
        assert!(checked_slot(u64::MAX, 1, 0, 0).is_err());
        assert_eq!(checked_slot(257, 257, 4096, 4096), Ok(4096));
    }
    #[test]
    fn private_insert_checks_and_rolls_back() {
        let mut m = Memory {
            remaining: 1,
            ..Default::default()
        };
        let r = m.alloc_zero().unwrap();
        let va = 1 << 39;
        let before = m.pages.clone();
        for n in 0..4 {
            m.remaining = n;
            assert!(insert(&mut m, r, va, &[], PageFlags::USER_RW).is_err());
            assert_eq!(m.pages, before);
        }
        m.remaining = 10;
        for (addr, flags) in [
            (va + 1, PageFlags::USER_RW),
            (va | (1 << 48), PageFlags::USER_RW),
            (0, PageFlags::USER_RO),
            (va, PageFlags(7)),
            (va, PageFlags::KERNEL_RW),
            (va, PageFlags(0x1005)),
        ] {
            assert!(insert(&mut m, r, addr, &[], flags).is_err());
        }
        assert!(insert(&mut m, r, va, &[0; 4097], PageFlags::USER_RO).is_err());
        insert(&mut m, r, va, &[9, 8], PageFlags::USER_RX).unwrap();
        assert!(insert(&mut m, r, va, &[], PageFlags::USER_RW).is_err());
        let mut t = r;
        for i in [1, 0, 0, 0] {
            t = m.entry(t, i) & 0x000f_ffff_ffff_f000;
        }
        assert_eq!(m.entry(t, 0), 0x809);
        assert!(m.pages[&t][1..].iter().all(|x| *x == 0));
        let e = m.entry(r, 1);
        m.set(r, 1, e & !FLAG_WRITABLE);
        assert!(insert(&mut m, r, va + 4096, &[], PageFlags::USER_RW).is_err());
        destroy(&mut m, r, 4);
        assert!(m.pages.is_empty());
    }
    #[test]
    fn fork_rollback_and_private_clone() {
        let mut m = Memory {
            remaining: 100,
            ..Default::default()
        };
        let root = m.alloc_zero().unwrap();
        m.set(root, 0, 0xabc001); // borrowed supervisor slot, deliberately absent from allocator
        let mut table = root;
        for _ in 0..3 {
            let sub = m.alloc_zero().unwrap();
            m.set(table, 1, sub | 7);
            table = sub;
        }
        let leaf = m.alloc_zero().unwrap();
        m.set(table, 1, leaf | PageFlags::USER_RW.0);
        m.set(leaf, 20, 123);
        let other = m.alloc_zero().unwrap();
        m.set(table, 2, other | PageFlags::USER_RX.0);
        let before = m.pages.clone();
        for budget in 0..6 {
            m.remaining = budget;
            assert!(clone_tree(&mut m, root).is_err());
            assert_eq!(before, m.pages);
        }
        m.remaining = 6;
        let child = clone_tree(&mut m, root).unwrap();
        assert_eq!(m.entry(child, 0), m.entry(root, 0));
        let mut ct = child;
        for _ in 0..3 {
            ct = m.entry(ct, 1) & !4095;
        }
        let e = m.entry(ct, 1);
        assert_eq!(e & PageFlags::USER_RW.0, PageFlags::USER_RW.0);
        let copy = e & 0x000f_ffff_ffff_f000;
        assert_ne!(copy, leaf);
        assert_eq!(m.entry(copy, 20), 123);
        m.set(copy, 20, 456);
        assert_eq!(m.entry(leaf, 20), 123);
        destroy(&mut m, child, 4);
        assert_eq!(m.pages, before);
        // A later unsupported global mapping must also unwind a previously copied leaf.
        m.set(table, 2, other | PageFlags::USER_RX.0 | (1 << 8));
        let before = m.pages.clone();
        m.remaining = 100;
        assert!(clone_tree(&mut m, root).is_err());
        assert_eq!(before, m.pages);
    }
}
