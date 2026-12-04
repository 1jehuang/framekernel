//! x86_64 4-level paging (PML4 -> PDPT -> PD -> PT) and TLB invalidation.

use crate::mm::PhysFrame;

pub const FLAG_PRESENT: u64 = 1 << 0;
pub const FLAG_WRITABLE: u64 = 1 << 1;
pub const FLAG_USER: u64 = 1 << 2;
pub const FLAG_HUGE: u64 = 1 << 7;
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;
/// Software (AVL) bit: leaf frame is owned by a cross-address-space cache, not
/// by this page table. Teardown and `unmap_owned_4k` never free such frames.
pub const FLAG_SHARED: u64 = 1 << 9;
/// Software (AVL) bit: a user leaf made inaccessible by `mprotect(PROT_NONE)`.
/// The hardware Present bit is clear (every user and kernel access faults and
/// `lookup_in` reports no translation, so usercopy returns EFAULT), but the
/// entry keeps its frame, which this table still owns: teardown, unmap, move,
/// fork and re-protect treat it as a live leaf. Never set on table entries.
pub const FLAG_PROT_NONE: u64 = 1 << 10;
/// Software (AVL) bit: fork copy-on-write (P2.4). The leaf's private frame
/// may be mapped by other address spaces too (`cowref` counts the extra
/// mappings), so the hardware Writable bit is clear. A write fault breaks the
/// share in [`cow_fault`]: reuse in place if no other mapping remains, else
/// copy. The frame is still owned by this table for teardown (freeing goes
/// through `cowref::put`). Never set together with `FLAG_SHARED`.
pub const FLAG_COW: u64 = 1 << 11;
/// Ignored bit 52: the logical (VMA) write permission of a `FLAG_COW` leaf,
/// whose hardware Writable bit is clear. Only meaningful with `FLAG_COW`.
pub const FLAG_COW_W: u64 = 1 << 52;
/// Ignored bit 52 on a `FLAG_SHARED` leaf. OVERLOADED: the same bit is
/// `FLAG_COW_W` on a `FLAG_COW` leaf. The two never coexist (`FLAG_COW` is
/// never set with `FLAG_SHARED`, see [`soft_bits_admitted`]), so readers must
/// test it together with `FLAG_SHARED` (here) or `FLAG_COW` (CoW). The frame is a writable
/// `MAP_SHARED` anonymous page ([`crate::mm::ShmOwner`]), not a read-only
/// CAS cache frame. Only such leaves may be `FLAG_SHARED` and writable; fork
/// aliases them (one more reference, W kept, never CoW-marked).
pub const FLAG_SHM: u64 = 1 << 52;

/// A leaf fork aliases (one more `shared_refs` reference) instead of copying
/// or CoW-marking: a read-only CAS frame, or a `FLAG_SHM` page (W allowed).
#[inline]
pub const fn is_alias_leaf(e: u64) -> bool {
    e & FLAG_SHARED != 0 && (e & FLAG_WRITABLE == 0 || e & FLAG_SHM != 0)
}

/// A level-1 entry live fork may CoW-mark: a present private user leaf
/// (never `FLAG_SHARED`, so never a CAS or `FLAG_SHM` page), not global, not
/// huge, not W+X.
#[inline]
pub const fn cow_candidate(e: u64) -> bool {
    e & (FLAG_PRESENT | FLAG_USER | FLAG_SHARED | FLAG_HUGE | (1 << 8)) == FLAG_PRESENT | FLAG_USER
        && !PageFlags(e).is_wx_violation()
}

/// Software leaf bits `map_4k_soft_in` admits for a leaf with hardware
/// `flags`: CoW never with `FLAG_SHARED` or W; `FLAG_SHM` only with
/// `FLAG_SHARED`; a writable `FLAG_SHARED` leaf only with `FLAG_SHM` (the CAS
/// read-only invariant).
#[inline]
pub const fn soft_bits_admitted(soft: u64, flags: u64) -> bool {
    let shared = soft & FLAG_SHARED != 0;
    if soft & !(FLAG_SHARED | COW_SOFT) != 0 {
        return false;
    }
    if shared {
        // FLAG_SHM aliases FLAG_COW_W; any other CoW bit is refused.
        soft & (FLAG_COW | COW_GEN_MASK) == 0
            && (flags & FLAG_WRITABLE == 0 || soft & FLAG_SHM != 0)
    } else {
        soft & FLAG_COW == 0 || flags & FLAG_WRITABLE == 0
    }
}
/// Ignored bits 53..=58: a generation bumped on every fork write-protect of a
/// `FLAG_COW` leaf, so a fault's compare-exchange against an entry read before
/// a concurrent fork shared the frame again fails instead of re-enabling W
/// (the ABA a no-op re-mark would allow).
pub const COW_GEN_MASK: u64 = 0x3f << 53;
const COW_GEN_ONE: u64 = 1 << 53;
/// All software bits a `FLAG_COW` leaf may carry.
pub const COW_SOFT: u64 = FLAG_COW | FLAG_COW_W | COW_GEN_MASK;

/// Write-protect a private leaf for fork CoW: clear W, set `FLAG_COW`, keep
/// the logical write permission in `FLAG_COW_W`, bump the generation.
#[inline]
pub const fn cow_mark_entry(e: u64) -> u64 {
    let w = if e & (FLAG_WRITABLE | FLAG_COW_W) != 0 {
        FLAG_COW_W
    } else {
        0
    };
    let generation = (e & COW_GEN_MASK).wrapping_add(COW_GEN_ONE) & COW_GEN_MASK;
    (e & !(FLAG_WRITABLE | COW_SOFT)) | FLAG_COW | w | generation
}

/// The writable private leaf that replaces a broken `FLAG_COW` leaf `e`,
/// mapping `frame` (the same frame when reused in place).
#[inline]
pub const fn cow_break_entry(e: u64, frame: u64) -> u64 {
    const ADDR: u64 = 0x000F_FFFF_FFFF_F000;
    (e & !(ADDR | COW_SOFT)) | (frame & ADDR) | FLAG_WRITABLE
}

/// Outcome of [`cow_fault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowFault {
    /// Not a writable CoW leaf: the fault is a genuine protection error.
    NotCow,
    /// The leaf is writable now (broken here or by a racing CPU): retry.
    Resolved,
    /// cgroup `memory.max` refused the copy (memcg OOM: SIGKILL).
    OverLimit,
    /// No free frame for the copy.
    NoMemory,
}

/// A live 4 KiB leaf: hardware-present, or a PROT_NONE leaf holding a frame.
/// Only meaningful for level-1 entries (tables never carry `FLAG_PROT_NONE`).
#[inline]
pub const fn leaf_live(e: u64) -> bool {
    e & (FLAG_PRESENT | FLAG_PROT_NONE) != 0
}

/// Page mapping flags with explicit W^X check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFlags(pub u64);

impl PageFlags {
    pub const KERNEL_RW: Self = Self(FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE);
    pub const KERNEL_RO: Self = Self(FLAG_PRESENT | FLAG_NO_EXECUTE);
    pub const USER_RX: Self = Self(FLAG_PRESENT | FLAG_USER);
    pub const USER_RW: Self = Self(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE);
    pub const USER_RO: Self = Self(FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE);
    /// PROT_NONE leaf: not present to the MMU, frame retained.
    pub const USER_NONE: Self = Self(FLAG_PROT_NONE | FLAG_USER | FLAG_NO_EXECUTE);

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
fn checked_leaf_4k(vaddr: u64, frame: u64, flags: PageFlags) -> Result<u64, &'static str> {
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
    const SUPPORTED: u64 = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE;
    if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
        return Err("noncanonical or unaligned 4K virtual address");
    }
    if frame == 0 || frame & ADDRESS != frame {
        return Err("invalid 4K physical address encoding");
    }
    if flags == PageFlags::USER_NONE {
        // The only admitted non-present leaf: exactly PROT_NONE|USER|NX.
        if !crate::uaccess::is_valid_user_range(vaddr, 4096) {
            return Err("user mapping outside supported user range");
        }
        return Ok(frame | flags.0);
    }
    if flags.0 & !SUPPORTED != 0 || flags.is_wx_violation() {
        return Err("unsupported or W^X-violating 4K flags");
    }
    if flags.0 & FLAG_USER != 0 && !crate::uaccess::is_valid_user_range(vaddr, 4096) {
        return Err("user mapping outside supported user range");
    }
    // P0.4 usercopy invariant: the lower half is user space only. A present
    // supervisor leaf there would let a CPL0 copy (no SMAP fault on U=0)
    // silently reach a kernel frame after the user-range walk validated it.
    if flags.0 & FLAG_USER == 0 && vaddr < 0x0000_8000_0000_0000 {
        return Err("supervisor mapping in the user half");
    }
    Ok(frame | flags.0 | FLAG_PRESENT)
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
        // Shootdown scope: mark this CPU before it can cache a user root.
        crate::tlb::note_cr3(pml4_phys & ADDR_MASK);
        crate::cost::add(crate::cost::Cost::Cr3Switch, 1);
        // SAFETY: Caller guarantees `pml4_phys` is a valid, 4 KiB-aligned PML4 table.
        unsafe {
            asm!("mov cr3, {}", in(reg) pml4_phys, options(nostack, preserves_flags));
        }
    }

    /// Median TSC cycles of one NOFLUSH reload of the live CR3 (same root and
    /// PCID), the unit cost KPTI pays twice per syscall round trip. `None`
    /// without CR4.PCIDE (a reload would then flush the TLB).
    pub(super) fn cr3_noflush_cycles() -> Option<u64> {
        if !pcide() {
            return None;
        }
        let v = raw_cr3() | pcid::CR3_NOFLUSH;
        let mut s = [0u64; 15];
        for x in s.iter_mut() {
            let t0 = crate::rng::rdtsc();
            for _ in 0..64 {
                // SAFETY: `v` is the live CR3 (same PML4, same PCID) with
                // NOFLUSH, so translations and cached TLB state are unchanged.
                unsafe {
                    asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags));
                }
            }
            *x = (crate::rng::rdtsc() - t0) / 64;
        }
        s.sort_unstable();
        Some(s[7])
    }

    /// Invalidate `vaddr` on every CPU (local `invlpg` + acknowledged IPI
    /// shootdown). `false` means some CPU may still cache the old translation:
    /// the old frame must then never be released.
    #[inline]
    pub fn flush_tlb(vaddr: u64) -> bool {
        // A user-half change of the active user root: only CPUs that may
        // cache that root (`tlb::rootset`) can hold the old translation.
        // Interrupting every CPU that ever ran user code cost ~43k cycles
        // per munmap/mprotect/madvise on an idle 2-vCPU KVM guest.
        if user_scope(vaddr) {
            crate::tlb::flush_page_root(vaddr, read_cr3())
        } else {
            crate::tlb::flush_page_scoped(vaddr, false)
        }
    }

    /// `vaddr` is in a user root's private half (PML4 slots 0..256, never
    /// shared with the kernel root) and the active root is a user root.
    #[inline]
    fn user_scope(vaddr: u64) -> bool {
        let k = crate::tlb::kernel_root();
        (crate::uaccess::USER_MIN..1u64 << 47).contains(&vaddr) && k != 0 && read_cr3() != k
    }

    /// Batched full flush for changes confined to the active user root's user half.
    fn flush_active_user_cpus(start: u64, pages: u64) -> bool {
        let end = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|len| start.checked_add(len))
            .unwrap_or(u64::MAX);
        if user_scope(start) && end <= 1u64 << 47 {
            // Same root scoping as `flush_tlb` (local full flush included).
            crate::tlb::flush_root_cpus(read_cr3())
        } else {
            crate::tlb::flush_all_cpus_scoped(false)
        }
    }

    pub(crate) fn enable_nxe() {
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
        enable_write_protect();
    }

    /// CR0.WP: ring 0 honours read-only user leaves, so a kernel usercopy
    /// write into a fork CoW page faults (and is broken) instead of silently
    /// writing a frame another address space still maps. APs come out of
    /// INIT-SIPI with WP=0, so every CPU sets it (via `enable_nxe`).
    fn enable_write_protect() {
        const CR0_WP: u64 = 1 << 16;
        let cr0: u64;
        // SAFETY: reading CR0 in ring 0 has no side effects.
        unsafe { asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags)) };
        if cr0 & CR0_WP == 0 {
            // SAFETY: setting WP only makes supervisor writes honour R/W in
            // the page tables; every kernel mapping the kernel writes is
            // writable (highhalf clears WP itself around its one exception).
            unsafe { asm!("mov cr0, {}", in(reg) cr0 | CR0_WP, options(nostack, preserves_flags)) };
        }
    }

    /// Whether this CPU has CR0.WP set (boot selftest / CoW precondition).
    pub fn write_protect_enabled() -> bool {
        let cr0: u64;
        // SAFETY: reading CR0 in ring 0 has no side effects.
        unsafe { asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags)) };
        cr0 & (1 << 16) != 0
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
                crate::phys::ptr::<u8>(old_pml4) as *const u8,
                crate::phys::ptr::<u8>(new_frame.addr()),
                PAGE_SIZE as usize,
            );
            // Reserve PML4 slot 1 (0x0000_0080_0000_0000..0x0000_0100_0000_0000) cleanly for Ring 3.
            *(crate::phys::ptr::<u64>(new_frame.addr())).add(1) = 0;
            // Kernel direct map: point slots 256..510 at the same (just split)
            // tables as identity slots 0..254, supervisor-only, so the alias
            // has the firmware's memory types and shares every later change
            // (stack guards). `highhalf::enter` already mirrored the firmware
            // tables, and we run on that alias: each rewrite is equivalent,
            // and the root is not live yet. Slot 1 was cleared for user space
            // above, so its alias (phys 512 GiB..1 TiB) keeps the firmware
            // entry. Slot 255 is not mirrored: slot 511 stays free for kernel
            // scratch mappings (`phys::KERNEL_SCRATCH_BASE`).
            let root = crate::phys::ptr::<u64>(new_frame.addr());
            for i in 0..crate::phys::KERNEL_HALF_SLOT - 1 {
                let e = root.add(i).read_volatile();
                let hi = root.add(crate::phys::KERNEL_HALF_SLOT + i);
                if i != 1 && e & FLAG_PRESENT != 0 {
                    hi.write_volatile(e & !FLAG_USER);
                }
            }
            crate::tlb::set_kernel_root(new_frame.addr());
            write_cr3(new_frame.addr());
        }
        install_stack_guards(new_frame.addr());
        // Drop the firmware identity map (PML4[0]) from the kernel root: the
        // kernel runs, and addresses memory, only through the kernel half
        // since `highhalf::enter`, and the APs were started (the only user of
        // the low trampoline page) before this root existed. Every CPU is on
        // this root or a user root copied from it after the shootdown below.
        // The legacy BIOS entry still runs from its low link address and
        // keeps the identity map until it moves to the kernel half too.
        let high = crate::highhalf::running_high();
        if high {
            // SAFETY: the live kernel root; nothing translates through slot 0.
            unsafe { crate::phys::ptr::<u64>(new_frame.addr()).write_volatile(0) };
            assert!(crate::tlb::flush_all_cpus(), "identity map TLB shootdown");
        }
        // install_stack_guards ended with an all-CPU shootdown; every AP adopts
        // the kernel root in its IPI handler, so the direct map is live on all
        // online CPUs and every later root copies the kernel half.
        crate::phys::enable_direct_map();
        // The low identity map is gone from every root.
        assert!(
            (translate(new_frame.addr()).is_none() || !high)
                && translate(crate::phys::p2v(new_frame.addr())) == Some(new_frame.addr()),
            "kernel root reachable only through the direct map"
        );
        // The AP trampoline page (and all of low memory) is unmapped: user
        // roots copy only the kernel half of this root.
        assert!(
            !high || (translate(0x8000).is_none() && translate(0).is_none()),
            "AP trampoline still mapped after SMP init"
        );
        crate::kprintln!(
            "[rust-kernel] direct map: physical memory at {:#x} (PML4[256..511]); low identity map {}",
            crate::phys::DIRECT_MAP_BASE,
            if high { "dropped" } else { "kept (BIOS entry)" }
        );
        let pcid = enable_pcid(true);
        crate::kprintln!(
            "[rust-kernel] PCID: {} (cpuid.1:ecx.pcid={} invpcid={} cr3[11:0]={:#x})",
            if pcid {
                "on (per-root NOFLUSH CR3 switches)"
            } else {
                "off"
            },
            core::arch::x86_64::__cpuid(1).ecx >> 17 & 1,
            core::arch::x86_64::__cpuid_count(7, 0).ebx >> 10 & 1,
            raw_cr3() & 0xfff
        );
        match kpti::build() {
            Ok(n) => {
                // The entry/exit stubs do not switch CR3 yet (KPTI 3/n):
                // shadows are built and checked, but Ring 3 still runs on
                // the full root.
                let on = option_env!("RK_NO_KPTI").is_none();
                kpti::ON.store(on, Ordering::Release);
                crate::kprintln!(
                    "[rust-kernel] KPTI: {} ({n} kernel pages in user page tables)",
                    if on { "on" } else { "off (RK_NO_KPTI)" }
                );
            }
            Err(e) => crate::kprintln!("[rust-kernel] KPTI: off ({e})"),
        }
        crate::boottime::mark(crate::boottime::Phase::Paging);
        new_frame.addr()
    }

    /// Unmap the guard page below every kernel syscall and IST stack in the
    /// kernel root's PML4[0] identity map. Runs once from `init`, before any
    /// user PML4 copies slot 0, so every later address space shares the
    /// guarded tables. Firmware tables are only read: the path to each guard
    /// is cloned (and huge leaves split) into kernel-owned frames.
    fn install_stack_guards(root: u64) {
        let syscall = crate::syscall::x86_64::guard_pages();
        let trap = crate::trap::x86_64::guard_pages();
        let mut buf = [0u64; 16 + crate::kstack::GUARD_CAP];
        let mut n = 0;
        for g in syscall.iter().chain(trap.iter()) {
            buf[n] = *g;
            n += 1;
        }
        crate::kstack::for_each_guard(|g| {
            if n < buf.len() {
                buf[n] = g;
                n += 1;
            }
        });
        // Stacks are addressed through the kernel-half alias; the walk below
        // indexes slot 0, which slot 256 aliases.
        for g in buf[..n].iter_mut() {
            *g = crate::phys::v2p(*g);
        }
        let guards = &buf[..n];
        let mut m = ActiveTables;
        let slot0 = walk::TableMemory::read(&m, root, 0);
        let new_pdpt = walk::guard_pages_in(&mut m, slot0 & walk::ADDR, guards)
            .expect("installing kernel stack guard pages");
        walk::TableMemory::write(&mut m, root, 0, (slot0 & !walk::ADDR) | new_pdpt);
        // Keep the kernel-half alias of slot 0 on the guarded tables too.
        walk::TableMemory::write(
            &mut m,
            root,
            crate::phys::KERNEL_HALF_SLOT,
            ((slot0 & !walk::ADDR) | new_pdpt) & !FLAG_USER,
        );
        // SAFETY: the new PML4[0] subtree translates every address exactly as
        // before except the guard pages, which no live frame uses (stacks grow
        // down from their tops). Toggling CR4.PGE flushes all TLB entries,
        // including global ones, so the guards take effect on this CPU now.
        unsafe {
            let cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            asm!("mov cr4, {}", in(reg) cr4 ^ (1 << 7), options(nostack, preserves_flags));
            asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        }
        // APs are already online and may hold a huge-page TLB entry covering
        // their guard; flush every CPU so no stale translation survives.
        assert!(crate::tlb::flush_all_cpus(), "stack guard TLB shootdown");
        for g in guards {
            assert!(
                translate(crate::phys::p2v(*g)).is_none(),
                "stack guard page still mapped"
            );
        }
        crate::kprintln!(
            "[rust-kernel] stack guards: {n} unmapped pages below syscall/IST/boot/AP stacks"
        );
    }

    /// Identity-mapped hardware page-table memory for the shared safe walker.
    pub(super) struct ActiveTables;
    impl walk::TableMemory for ActiveTables {
        fn read(&self, table: u64, index: usize) -> u64 {
            // SAFETY: the walker only passes the active root, a table taken from a
            // present non-huge entry, or a fresh table; index < 512 by construction.
            unsafe {
                (crate::phys::ptr::<u64>(table) as *const u64)
                    .add(index & 511)
                    .read_volatile()
            }
        }
        fn write(&mut self, table: u64, index: usize, entry: u64) {
            // SAFETY: as for `read`; the caller holds the only mutator of the active tree.
            unsafe {
                (crate::phys::ptr::<u64>(table))
                    .add(index & 511)
                    .write_volatile(entry)
            }
        }
        fn alloc_table(&mut self) -> Option<u64> {
            // `alloc_frame` already zeroed it (`scrub_before_exposure`,
            // Kani `cost_fresh_frame_zeroed_exactly_once`): a table page is
            // zeroed once, not twice.
            let frame = mm::alloc_frame()?;
            crate::cost::add(crate::cost::Cost::PtPageAlloc, 1);
            Some(frame.addr())
        }
    }

    /// Release a leaf replaced or removed from the active tree (after its
    /// shootdown). Private leaves return to the allocator; a `FLAG_SHARED`
    /// leaf drops its reference on the shared frame.
    /// Frames `move_range` leaked because a TLB shootdown was not acknowledged.
    pub(super) static MOVE_LEAKED_FRAMES: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);

    fn release_leaf(entry: u64) {
        if !leaf_live(entry) {
            return;
        }
        if entry & FLAG_SHARED == 0 {
            mm::dealloc_frame(PhysFrame::from_cleared_leaf(entry & ADDR_MASK));
        } else {
            mm::shared_dec(mm::SharedFrame::from_shared_leaf(entry & ADDR_MASK));
        }
    }

    /// HAL-internal mapping that borrows the frame: admission, walk and flush,
    /// returning the replaced leaf entry (0 if none) without releasing anything.
    pub(crate) fn map_4k_borrowed(
        vaddr: u64,
        frame: &PhysFrame,
        flags: PageFlags,
    ) -> Result<u64, &'static str> {
        if mm::is_kernel_reserved_frame(frame) {
            return Err("kernel-reserved frame cannot be mapped");
        }
        if fork_mapping_locked(read_cr3()) {
            return Err("serialized child mappings are immutable");
        }
        // P2.4: a DMA-pinned frame never becomes user-reachable (dmaguard).
        if flags.0 & FLAG_USER != 0
            && crate::dmaguard::claim_user(frame.addr()) == crate::dmaguard::Claim::Conflict
        {
            return Err("user mapping of a DMA-pinned frame");
        }
        let old = walk::map_4k_in(&mut ActiveTables, read_cr3(), vaddr, frame.addr(), flags)?;
        // x86 never caches a non-present translation (SDM 4.10.2.3), and a fresh
        // intermediate table only replaced a non-present parent: filling a hole
        // needs no invalidation, so demand faults never IPI other CPUs.
        if old & FLAG_PRESENT != 0 && !flush_tlb(vaddr) {
            // Stale translations may remain: leak the replaced leaf.
            return Ok(0);
        }
        Ok(old)
    }

    /// Map a 4 KiB virtual page to `frame`, consuming the owner token: the page
    /// table now owns the frame. On error the frame is returned to the allocator.
    /// A replaced private leaf is freed after the TLB flush.
    pub fn map_4k(vaddr: u64, frame: PhysFrame, flags: PageFlags) -> Result<(), &'static str> {
        match map_4k_borrowed(vaddr, &frame, flags) {
            Ok(old) => {
                if old & ADDR_MASK != frame.addr() {
                    release_leaf(old);
                }
                Ok(())
            }
            Err(e) => {
                if !mm::is_kernel_reserved_frame(&frame) {
                    mm::dealloc_frame(frame);
                }
                Err(e)
            }
        }
    }

    /// Map a live shared frame read-only; the leaf carries `FLAG_SHARED` and
    /// holds one reference on the frame (dropped when the leaf goes).
    pub fn map_4k_shared(
        vaddr: u64,
        frame: mm::SharedFrame,
        flags: PageFlags,
    ) -> Result<(), &'static str> {
        if flags.0 & FLAG_WRITABLE != 0 {
            return Err("shared frames are read-only");
        }
        if fork_mapping_locked(read_cr3()) {
            return Err("serialized child mappings are immutable");
        }
        if flags.0 & FLAG_USER != 0
            && crate::dmaguard::claim_user(frame.addr()) == crate::dmaguard::Claim::Conflict
        {
            return Err("user mapping of a DMA-pinned frame");
        }
        if !mm::shared_inc(frame) {
            return Err("shared frame is no longer live");
        }
        let old = match walk::map_4k_soft_in(
            &mut ActiveTables,
            read_cr3(),
            vaddr,
            frame.addr(),
            flags,
            FLAG_SHARED,
        ) {
            Ok(old) => old,
            Err(e) => {
                mm::shared_dec(frame);
                return Err(e);
            }
        };
        if old & FLAG_PRESENT == 0 || flush_tlb(vaddr) {
            release_leaf(old);
        }
        Ok(())
    }

    /// Map a `MAP_SHARED` page (writable if `flags` say so); the leaf carries
    /// `FLAG_SHARED | FLAG_SHM` and holds one reference on the frame, which
    /// fork aliases instead of CoW-marking.
    pub fn map_4k_shm(
        vaddr: u64,
        frame: &mm::ShmOwner,
        flags: PageFlags,
    ) -> Result<(), &'static str> {
        if fork_mapping_locked(read_cr3()) {
            return Err("serialized child mappings are immutable");
        }
        if flags.0 & FLAG_USER != 0
            && crate::dmaguard::claim_user(frame.addr()) == crate::dmaguard::Claim::Conflict
        {
            return Err("user mapping of a DMA-pinned frame");
        }
        let f = mm::SharedFrame::from_shared_leaf(frame.addr());
        if !mm::shared_inc(f) {
            return Err("shared memory frame is no longer live");
        }
        let old = match walk::map_4k_soft_in(
            &mut ActiveTables,
            read_cr3(),
            vaddr,
            frame.addr(),
            flags,
            FLAG_SHARED | FLAG_SHM,
        ) {
            Ok(old) => old,
            Err(e) => {
                mm::shared_dec(f);
                return Err(e);
            }
        };
        if old & FLAG_PRESENT == 0 || flush_tlb(vaddr) {
            release_leaf(old);
        }
        Ok(())
    }

    /// Unmap and return the leaf as an owned or shared frame. A shared leaf's
    /// reference is dropped here: the returned handle may already be freed.
    /// A `FLAG_SHM` leaf only drops its reference (`None`): a writable frame
    /// never becomes a [`mm::SharedFrame`] handle.
    pub fn unmap_4k_entry(vaddr: u64) -> Option<Unmapped> {
        if fork_mapping_locked(read_cr3()) {
            return None;
        }
        let e = walk::unmap_4k_entry_in(&mut ActiveTables, read_cr3(), vaddr)?;
        // Never hand back a frame another CPU may still reach: leak it.
        match super::reclaim_leaf(e, flush_tlb(vaddr)) {
            super::Reclaim::Leak => None,
            super::Reclaim::Shared(a) => {
                let f = mm::SharedFrame::from_shared_leaf(a);
                mm::shared_dec(f);
                super::hands_out_shared(e).then_some(Unmapped::Shared(f))
            }
            super::Reclaim::Owned(a) => Some(Unmapped::Owned(PhysFrame::from_cleared_leaf(a))),
        }
    }

    /// Clear a leaf without a shootdown (see [`super::StaleLeaf`]).
    pub fn unmap_4k_stale(vaddr: u64) -> Option<super::StaleLeaf> {
        let root = read_cr3();
        if fork_mapping_locked(root) {
            return None;
        }
        let e = walk::unmap_4k_entry_in(&mut ActiveTables, root, vaddr)?;
        Some(super::StaleLeaf {
            entry: e,
            root,
            seq: super::stale_tick(),
        })
    }

    /// Downgrade a leaf to read-only without a shootdown. Refuses writable
    /// flags (an upgrade may need a CoW/share break, which flushes first).
    pub fn protect_4k_stale(vaddr: u64, flags: PageFlags) -> bool {
        let root = read_cr3();
        if flags.0 & FLAG_WRITABLE != 0 || fork_mapping_locked(root) {
            return false;
        }
        walk::protect_page_in(&mut ActiveTables, root, vaddr, flags).is_some()
    }

    /// One shootdown covering every stale leaf of `root` cleared so far.
    pub fn flush_stale(root: u64) -> super::FlushAck {
        let seq = super::stale_tick();
        let ok = if root == read_cr3() {
            crate::tlb::flush_root_cpus(root)
        } else {
            crate::tlb::flush_all_cpus_scoped(false)
        };
        super::FlushAck { root, seq, ok }
    }

    pub fn retire_stale(leaf: super::StaleLeaf, ack: &super::FlushAck) -> Option<Unmapped> {
        let ok = super::may_retire(leaf.seq, leaf.root, ack.seq, ack.root, ack.ok);
        match super::reclaim_leaf(leaf.entry, ok) {
            super::Reclaim::Leak => None,
            super::Reclaim::Shared(a) => {
                let f = mm::SharedFrame::from_shared_leaf(a);
                mm::shared_dec(f);
                super::hands_out_shared(leaf.entry).then_some(Unmapped::Shared(f))
            }
            super::Reclaim::Owned(a) => Some(Unmapped::Owned(PhysFrame::from_cleared_leaf(a))),
        }
    }

    /// Free every user leaf (dropping `FLAG_SHARED` references), every user
    /// table and the root.
    pub fn destroy_user_pml4(root: u64) -> Result<(), &'static str> {
        let root = root & ADDR_MASK;
        if root == read_cr3() || SERIAL_CHILD.load(Ordering::Acquire) == root || root == 0 {
            return Err("cannot destroy active or serialized-fork address space");
        }
        // Paging-structure caches on other CPUs may still reference these
        // tables: free nothing until every CPU acknowledged a full flush.
        let user_root = root != crate::tlb::kernel_root() && crate::tlb::kernel_root() != 0;
        if !crate::tlb::flush_all_cpus_scoped(user_root) {
            return Err("TLB shootdown not acknowledged; address space leaked");
        }
        fn free_level(table: u64, level: usize) {
            for i in 0..512 {
                // SAFETY: `table` is a live, no-longer-active user page table frame.
                let e = unsafe {
                    (crate::phys::ptr::<u64>(table) as *const u64)
                        .add(i)
                        .read_volatile()
                };
                let live = if level == 1 {
                    leaf_live(e)
                } else {
                    e & FLAG_PRESENT != 0
                };
                if !live {
                    continue;
                }
                if level > 1 && e & FLAG_HUGE == 0 {
                    free_level(e & ADDR_MASK, level - 1);
                } else if level == 1 && e & FLAG_SHARED == 0 {
                    mm::dealloc_frame(PhysFrame::from_cleared_leaf(e & ADDR_MASK));
                } else if level == 1 {
                    mm::shared_dec(mm::SharedFrame::from_shared_leaf(e & ADDR_MASK));
                }
            }
            mm::dealloc_frame(PhysFrame::from_cleared_leaf(table));
        }
        // Every CPU dropped all PCIDs' entries above: the PCID may be reused.
        let shadow = pcid::TABLE.release(root);
        if shadow != 0 {
            // Borrowed lower half; only the shadow PML4 frame is owned.
            mm::dealloc_frame(PhysFrame::from_cleared_leaf(shadow));
        }
        // Slots 0..256 are user space (the kernel lives only in 256..511).
        for slot in 0..256 {
            // SAFETY: `root` is an inactive PML4 frame created by `create_user_pml4`.
            let e = unsafe {
                (crate::phys::ptr::<u64>(root) as *const u64)
                    .add(slot)
                    .read_volatile()
            };
            if e & (FLAG_PRESENT | FLAG_USER) == FLAG_PRESENT | FLAG_USER && e & FLAG_HUGE == 0 {
                free_level(e & ADDR_MASK, 3);
            }
        }
        mm::dealloc_frame(PhysFrame::from_cleared_leaf(root));
        Ok(())
    }

    /// Unmap a 4 KiB page; returns the frame only if this address space owned it.
    /// Unmap `pages` 4 KiB pages from `start`, batching invalidation per
    /// chunk of up to 512 present leaves (per-page shootdowns for <= 8, one
    /// full flush otherwise). Private frames go to `free` only after every CPU
    /// acknowledged; on a failed shootdown they are leaked, never reused.
    pub fn unmap_owned_range(start: u64, pages: u64, mut free: impl FnMut(PhysFrame)) {
        const PER_PAGE_LIMIT: usize = 8;
        const CHUNK: usize = 512;
        if fork_mapping_locked(read_cr3()) {
            return;
        }
        let mut cleared = [(0u64, 0u64); CHUNK];
        let mut i = 0;
        while i < pages {
            let mut n = 0;
            while i < pages && n < CHUNK {
                let va = start + i * PAGE_SIZE;
                if let Some(e) = walk::unmap_4k_entry_in(&mut ActiveTables, read_cr3(), va) {
                    cleared[n] = (va, e);
                    n += 1;
                    i += 1;
                } else {
                    i += walk::absent_span_pages(&ActiveTables, read_cr3(), va).max(1);
                }
            }
            if n == 0 {
                continue;
            }
            let ok = if n <= PER_PAGE_LIMIT {
                cleared[..n]
                    .iter()
                    .fold(true, |ok, &(va, _)| flush_tlb(va) && ok)
            } else {
                flush_active_user_cpus(start, pages)
            };
            for &(_, e) in &cleared[..n] {
                match super::reclaim_leaf(e, ok) {
                    super::Reclaim::Leak => {}
                    super::Reclaim::Owned(a) => free(PhysFrame::from_cleared_leaf(a)),
                    super::Reclaim::Shared(a) => {
                        mm::shared_dec(mm::SharedFrame::from_shared_leaf(a))
                    }
                }
            }
        }
    }

    /// Move every present 4 KiB leaf of `[old, old + pages)` to the same
    /// offset in `[new, ...)`, keeping frame, protection and `FLAG_SHARED`
    /// (Linux `move_page_tables`: no copy, no fault). One batched flush.
    pub fn move_range(old: u64, new: u64, pages: u64) -> Result<(), &'static str> {
        let len = pages.checked_mul(PAGE_SIZE).ok_or("length overflow")?;
        if !crate::uaccess::is_valid_user_range(old, len as usize)
            || !crate::uaccess::is_valid_user_range(new, len as usize)
            || (old < new + len && new < old + len)
        {
            return Err("invalid or overlapping move range");
        }
        if fork_mapping_locked(read_cr3()) {
            return Err("serialized child mappings are immutable");
        }
        // Pass 1: allocate every destination table a present source page
        // needs. Only this can fail (OOM), and it moves nothing, so pass 2
        // cannot fail and no rollback is required.
        let mut i = 0;
        while i < pages {
            let va = old + i * PAGE_SIZE;
            let skip = walk::absent_span_pages(&ActiveTables, read_cr3(), va);
            if skip > 0 {
                i += skip;
                continue;
            }
            if translate(va).is_some() {
                walk::ensure_leaf_table_in(&mut ActiveTables, read_cr3(), new + i * PAGE_SIZE)?;
            }
            i += 1;
        }
        // Pass 2: move leaves.
        let mut moved = 0u64;
        let mut i = 0;
        while i < pages {
            let va = old + i * PAGE_SIZE;
            let skip = walk::absent_span_pages(&ActiveTables, read_cr3(), va);
            if skip > 0 {
                i += skip;
                continue;
            }
            let dst = new + i * PAGE_SIZE;
            match walk::move_page_in(&mut ActiveTables, read_cr3(), va, dst) {
                Ok(None) => {}
                Ok(Some(prev)) => {
                    moved += 1;
                    if leaf_live(prev) {
                        if prev & FLAG_PRESENT == 0 || flush_tlb(dst) {
                            release_leaf(prev);
                        } else {
                            // Another CPU may still reach it: leak, but count.
                            MOVE_LEAKED_FRAMES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                Err(_) => debug_assert!(false, "move_range: tables were preallocated"),
            }
            i += 1;
        }
        if moved > 0 && moved <= 8 && pages <= 64 {
            for i in 0..pages {
                flush_tlb(old + i * PAGE_SIZE);
            }
        } else if moved > 0 {
            flush_active_user_cpus(old, pages);
        }
        Ok(())
    }

    /// Rewrite the protection of every present leaf in `pages` pages from
    /// `start` in place (frame and `FLAG_SHARED` kept), batching invalidation
    /// like `unmap_owned_range`. A shared leaf that `flags` would make writable
    /// is unmapped instead and handed to `break_share` after every CPU acked,
    /// so a cross-tenant cache frame is never writable.
    pub fn protect_range(
        start: u64,
        pages: u64,
        flags: PageFlags,
        mut break_share: impl FnMut(u64, mm::SharedFrame),
    ) {
        const PER_PAGE_LIMIT: usize = 8;
        const CHUNK: usize = 512;
        if fork_mapping_locked(read_cr3()) {
            return;
        }
        let mut touched = [(0u64, 0u64, false); CHUNK];
        let mut i = 0;
        while i < pages {
            let mut n = 0;
            while i < pages && n < CHUNK {
                let va = start + i * PAGE_SIZE;
                let root = read_cr3();
                if let Some(t) = walk::protect_page_in(&mut ActiveTables, root, va, flags) {
                    touched[n] = t;
                    i += 1;
                } else {
                    i += walk::absent_span_pages(&ActiveTables, root, va).max(1);
                    continue;
                }
                n += 1;
            }
            if n == 0 {
                continue;
            }
            let ok = if n <= PER_PAGE_LIMIT {
                touched[..n]
                    .iter()
                    .fold(true, |ok, &(va, _, _)| flush_tlb(va) && ok)
            } else {
                flush_active_user_cpus(start, pages)
            };
            if ok {
                for &(va, e, broken) in &touched[..n] {
                    if broken {
                        // The leaf's reference keeps the frame live for the copy.
                        let f = mm::SharedFrame::from_shared_leaf(e & ADDR_MASK);
                        break_share(va, f);
                        mm::shared_dec(f);
                    }
                }
            }
        }
    }

    pub fn unmap_4k(vaddr: u64) -> Option<PhysFrame> {
        match unmap_4k_entry(vaddr)? {
            Unmapped::Owned(f) => Some(f),
            Unmapped::Shared(_) => None,
        }
    }

    /// Translate a virtual address in the active address space to its physical address.
    pub fn translate(vaddr: u64) -> Option<u64> {
        walk::translate_in(&ActiveTables, read_cr3(), vaddr)
    }

    pub fn occupied_mask(start: u64, pages: u64) -> u64 {
        walk::occupied_mask_in(&ActiveTables, read_cr3(), start, pages)
    }

    pub fn absent_span_pages(vaddr: u64) -> u64 {
        walk::absent_span_pages(&ActiveTables, read_cr3(), vaddr)
    }

    pub fn for_each_user_page(f: &mut dyn FnMut(u64, PageFlags)) -> Result<(), &'static str> {
        const KEEP: u64 =
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE | FLAG_PROT_NONE;
        walk::for_each_user_leaf_in(&ActiveTables, read_cr3(), &mut |va, e| {
            // A CoW leaf reports its logical (VMA) write permission.
            let w = if e & (FLAG_COW | FLAG_COW_W) == FLAG_COW | FLAG_COW_W {
                FLAG_WRITABLE
            } else {
                0
            };
            f(va, PageFlags((e & KEEP) | w))
        })
    }

    /// Read the frame behind a PROT_NONE user leaf of the active address
    /// space (snapshot capture: usercopy correctly faults on it). Runs pinned
    /// so a concurrent unmap's shootdown cannot free the frame mid-read.
    pub fn read_prot_none_page(va: u64, buf: &mut [u8; 4096]) -> Result<(), &'static str> {
        crate::tlb::pinned_usercopy(|| {
            let e = walk::leaf_entry_in(&ActiveTables, read_cr3(), va).ok_or("no leaf")?;
            if e & (FLAG_PRESENT | FLAG_PROT_NONE | FLAG_USER) != FLAG_PROT_NONE | FLAG_USER {
                return Err("not a PROT_NONE user leaf");
            }
            // SAFETY: `e` is a live leaf of the active user table, so its frame
            // is an allocated 4 KiB frame owned (or shared-referenced) by this
            // address space. Interrupts are off and this CPU is pinned, so no
            // unmap can complete its shootdown and free it before the copy
            // ends. The kernel direct map covers all RAM.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::phys::ptr::<u8>(e & ADDR_MASK) as *const u8,
                    buf.as_mut_ptr(),
                    4096,
                );
            }
            Ok(())
        })
    }

    /// Self-test: map a fresh frame at a high virtual address, write/read through it,
    /// verify translation, unmap it, and free the frame.
    pub fn selftest() -> Result<(), &'static str> {
        // PML4 slot 511: kept out of the direct map for kernel scratch mappings.
        let test_vaddr: u64 = crate::phys::KERNEL_SCRATCH_BASE;
        let frame = mm::alloc_frame().ok_or("OOM in paging selftest")?;

        // W^X must be rejected.
        let wx = PageFlags(FLAG_PRESENT | FLAG_WRITABLE);
        if map_4k_borrowed(test_vaddr, &frame, wx).is_ok() {
            return Err("W^X check failed to reject writable+executable page");
        }

        map_4k_borrowed(test_vaddr, &frame, PageFlags::KERNEL_RW)?;
        if translate(test_vaddr) != Some(frame.addr()) {
            return Err("translate() mismatch after map_4k");
        }

        for (addr, candidate, flags) in [
            (
                test_vaddr ^ (1 << 48),
                PhysFrame::forged_for_selftest(frame.addr()),
                PageFlags::KERNEL_RW,
            ),
            (
                test_vaddr,
                PhysFrame::forged_for_selftest(frame.addr()),
                PageFlags(PageFlags::KERNEL_RW.0 | 0x1000),
            ),
            (
                test_vaddr,
                PhysFrame::forged_for_selftest(frame.addr()),
                PageFlags::USER_RO,
            ),
            (
                test_vaddr,
                PhysFrame::forged_for_selftest(frame.addr() | 1),
                PageFlags::KERNEL_RW,
            ),
        ] {
            if map_4k_borrowed(addr, &candidate, flags).is_ok()
                || translate(test_vaddr) != Some(frame.addr())
            {
                return Err("malformed mapping accepted or changed existing leaf");
            }
        }
        let noncanonical_alias = test_vaddr ^ (1 << 48);
        if translate(noncanonical_alias).is_some()
            || unmap_4k(noncanonical_alias).is_some()
            || translate(test_vaddr) != Some(frame.addr())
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
        mm::dma_pin_selftest()?;
        crate::kprintln!(
            "[rust-kernel] P0 heap frame guard: forged heap frames rejected by write/zero/dealloc/map/reinit"
        );
        Ok(())
    }

    pub fn active_pml4() -> u64 {
        read_cr3() & ADDR_MASK
    }

    /// Allocate a fresh per-process PML4 that shares the kernel half
    /// (PML4[256..511]) and leaves the lower half empty.
    pub fn create_user_pml4() -> Option<u64> {
        let new_frame = mm::alloc_frame()?;
        let cur_pml4 = read_cr3() & ADDR_MASK;
        // SAFETY: Both `cur_pml4` and `new_frame.addr` are valid 4 KiB-aligned
        // physical frames in the identity-mapped region.
        unsafe {
            let src = crate::phys::ptr::<u64>(cur_pml4) as *const u64;
            let dst = crate::phys::ptr::<u64>(new_frame.addr());
            // No zeroing: the frame is fresh from `alloc_frame` (already
            // zeroed) and the loop below writes all 512 entries anyway.
            // Share the kernel-half direct map (slots 256..511) and slot 0,
            // which is empty once the kernel runs from the kernel half (only
            // the legacy BIOS entry still keeps a low identity map there).
            for i in 0..512 {
                *dst.add(i) = super::user_root_entry(i, *src.add(i));
            }
        }
        // A fresh frame cannot still own a PCID: `destroy_user_pml4` releases
        // it before freeing the root, and leaked roots are never reissued.
        let root = new_frame.addr();
        if !register_user_root(root) {
            mm::dealloc_frame(new_frame);
            return None;
        }
        Some(root)
    }

    /// Give a fresh user root (never loaded on any CPU) its PCID and, with
    /// KPTI built, its shadow. False only on OOM (nothing left assigned).
    pub(super) fn register_user_root(root: u64) -> bool {
        pcid::TABLE.assign(root);
        if let Some(s) = kpti::new_shadow(root) {
            if !pcid::TABLE.set_shadow(root, s) {
                // PCIDs exhausted: no slot to hold it, run without KPTI
                // isolation is not allowed, so fail the allocation.
                mm::dealloc_frame(PhysFrame::from_cleared_leaf(s));
                return false;
            }
        } else if kpti::ON.load(Ordering::Acquire) {
            pcid::TABLE.release(root);
            return false;
        }
        true
    }

    /// Switch the active CPU address space to `pml4_phys`. A root with an
    /// assigned PCID is loaded with NOFLUSH (see `pcid` for why its cached
    /// entries are current); any other root flushes PCID 0's entries.
    pub fn switch_pml4(pml4_phys: u64) {
        let root = pml4_phys & ADDR_MASK;
        let on = pcide();
        let p = if on {
            pcid::TABLE.lookup(root).unwrap_or(0)
        } else {
            0
        };
        // SAFETY: `root` is a valid 4 KiB-aligned PML4 frame sharing the
        // kernel half; PCID bits and NOFLUSH are set only with CR4.PCIDE=1
        // and p <= MAX_KPCID.
        unsafe {
            write_cr3(pcid::cr3_value(root, p, on));
        }
        publish_cr3_pair(root, p, on);
    }

    /// Re-publish the KPTI CR3 pair for whatever root is live (after a raw
    /// `write_cr3` that bypassed `switch_pml4`).
    pub(super) fn sync_cr3_pair() {
        let root = raw_cr3() & ADDR_MASK;
        let on = pcide();
        let p = if on {
            pcid::TABLE.lookup(root).unwrap_or(0)
        } else {
            0
        };
        publish_cr3_pair(root, p, on);
    }

    /// Publish (kernel, user) CR3 for the entry/exit stubs: the root's
    /// shadow pair when KPTI is on and it has one, else (0, 0) = no switch.
    fn publish_cr3_pair(root: u64, p: u16, on: bool) {
        let shadow = if kpti::ON.load(Ordering::Relaxed) {
            pcid::TABLE.shadow(root)
        } else {
            0
        };
        if shadow != 0 {
            let u = if on {
                p | crate::tlb::KPTI_USER_PCID_BIT
            } else {
                0
            };
            // Bit 11 tags every user CR3 (with CR4.PCIDE=0 the MMU ignores
            // bits 11:5): Ring 0 entry stubs test it to refuse running
            // kernel code under a user root (`trap::kpti_enter`).
            crate::syscall::x86_64::set_cr3_pair(
                pcid::cr3_value(root, p, on),
                pcid::cr3_value(shadow, u, on) | crate::tlb::KPTI_USER_PCID_BIT as u64,
            );
        } else {
            crate::syscall::x86_64::set_cr3_pair(0, 0);
        }
    }

    const CR4_PCIDE: u64 = 1 << 17;
    static PCID_WANTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

    #[inline]
    fn read_cr4() -> u64 {
        let v: u64;
        // SAFETY: reading CR4 in ring 0 is always valid.
        unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    /// Live CR4.PCIDE on this CPU.
    #[inline]
    pub(super) fn pcide() -> bool {
        read_cr4() & CR4_PCIDE != 0
    }

    /// Set CR4.PCIDE if the CPU has PCID (CPUID.1:ECX[17]) and CR3[11:0]=0
    /// (else MOV CR4 #GPs). `bsp` decides for all CPUs; APs follow it.
    pub(crate) fn enable_pcid(bsp: bool) -> bool {
        use core::sync::atomic::Ordering;
        if bsp {
            let ecx = core::arch::x86_64::__cpuid(1).ecx;
            let off = option_env!("RK_NO_PCID").is_some();
            PCID_WANTED.store(ecx & (1 << 17) != 0 && !off, Ordering::Release);
        }
        if !PCID_WANTED.load(Ordering::Acquire) || raw_cr3() & 0xfff != 0 {
            return pcide();
        }
        let cr4 = read_cr4();
        if cr4 & CR4_PCIDE == 0 {
            // SAFETY: ring 0, long mode, PCID supported, CR3[11:0] = 0 (checked
            // above), so setting PCIDE cannot #GP. Existing TLB entries are
            // all tagged PCID 0, which is the current PCID.
            unsafe {
                asm!("mov cr4, {}", in(reg) cr4 | CR4_PCIDE, options(nostack, preserves_flags))
            };
        }
        true
    }

    /// KPTI user page tables ("shadow roots").
    ///
    /// Every PCID-tagged user root gets a shadow PML4 whose lower half
    /// (0..256) mirrors the root's user PML4 entries (the same PDPTs, so
    /// lower-level changes need no sync) and whose kernel half is a shared
    /// template mapping only what Ring 3 -> Ring 0 transitions touch before
    /// the entry stub switches to the full root: `.kentry` (entry/exit text,
    /// RX), `.kdata` (ENTRY_CPU, GDT/IDT/TSS, RW NX), and the top page of
    /// every TSS stack (RSP0, #DF/NMI IST), where the CPU pushes the frame.
    /// Ring 3 runs on the shadow with PCID `k | KPTI_USER_PCID_BIT`.
    pub(super) mod kpti {
        use super::*;
        use core::sync::atomic::AtomicBool;

        /// Root frame holding the template kernel half (0 = not built).
        static TEMPLATE: AtomicU64 = AtomicU64::new(0);
        /// Kernel pages `build` mapped (the allowlist size).
        static MAPPED: AtomicU64 = AtomicU64::new(0);

        // Verified (Verus, KP-1): exactly the pages overlapping the span.
        use crate::kpti_plan::in_span;

        /// The KPTI allowlist: `.kentry`, `.kdata`, each TSS stack top page.
        fn allowed(va: u64) -> bool {
            let sec =
                |n: &[u8]| crate::highhalf::section(n).is_some_and(|(s, l)| in_span(va, s, l));
            let mut top = false;
            crate::trap::x86_64::entry_stack_tops(|t| top |= in_span(va, t - PAGE_SIZE, PAGE_SIZE));
            sec(b".kentry") || sec(b".kdata") || top
        }

        /// Visit the VA of every present leaf (any size counted per 4 KiB
        /// page would hide huge leaves, so a huge leaf reports its base
        /// and is itself a violation: `build` maps only 4 KiB pages).
        fn for_each_kernel_leaf(root: u64, f: &mut impl FnMut(u64)) {
            fn rec(m: &ActiveTables, t: u64, level: u32, base: u64, f: &mut impl FnMut(u64)) {
                for i in 0..512usize {
                    let e = walk::TableMemory::read(m, t, i);
                    if e & FLAG_PRESENT == 0 {
                        continue;
                    }
                    let va = base | (i as u64) << (12 + 9 * (level - 1));
                    if level == 1 || e & FLAG_HUGE != 0 {
                        f(if level == 1 { va } else { u64::MAX });
                    } else {
                        rec(m, e & ADDR_MASK, level - 1, va, f);
                    }
                }
            }
            let m = ActiveTables;
            for i in crate::phys::KERNEL_HALF_SLOT..512 {
                let e = walk::TableMemory::read(&m, root, i);
                if e & FLAG_PRESENT != 0 {
                    let va = 0xffff_0000_0000_0000 | (i as u64) << 39;
                    rec(&m, e & ADDR_MASK, 3, va, f);
                }
            }
        }
        /// Whether entry/exit stubs switch CR3 (set once the template is
        /// built and the stubs are KPTI-aware).
        pub(in super::super) static ON: AtomicBool = AtomicBool::new(false);

        fn map_span(t: u64, start: u64, len: u64, flags: PageFlags) -> Result<u64, &'static str> {
            // Verified (Verus, KP-1): `[first, end)` holds exactly the pages
            // `in_span` (the allowlist check) accepts; a wrapping span is refused.
            let (first, end) =
                crate::kpti_plan::span_bounds(start, len).ok_or("KPTI span wraps")?;
            let mut va = first;
            while va < end {
                if va < 0xffff_8000_0000_0000 {
                    return Err("KPTI span outside the kernel half");
                }
                let pa = translate(va).ok_or("KPTI span not mapped")? & !(PAGE_SIZE - 1);
                walk::map_4k_in(&mut ActiveTables, t, va, pa, flags)?;
                va += PAGE_SIZE;
            }
            Ok((end - first) / PAGE_SIZE)
        }

        /// Build the shared kernel half once all TSS stacks exist (APs are
        /// prepared before `paging::init`). Returns the number of 4 KiB
        /// kernel pages mapped into every user address space.
        pub(in super::super) fn build() -> Result<u64, &'static str> {
            let t = mm::alloc_frame().ok_or("OOM building KPTI template")?;
            // Lives for the whole boot: every shadow copies its kernel half.
            let t = core::mem::ManuallyDrop::new(t).addr();
            let text = crate::highhalf::section(b".kentry").ok_or("no .kentry section")?;
            let data = crate::highhalf::section(b".kdata").ok_or("no .kdata section")?;
            let mut n = map_span(t, text.0, text.1, PageFlags(FLAG_PRESENT))?;
            n += map_span(t, data.0, data.1, PageFlags::KERNEL_RW)?;
            let mut err = None;
            crate::trap::x86_64::entry_stack_tops(|top| {
                match map_span(t, top - PAGE_SIZE, PAGE_SIZE, PageFlags::KERNEL_RW) {
                    Ok(k) => n += k,
                    Err(e) => err = Some(e),
                }
            });
            if let Some(e) = err {
                return Err(e);
            }
            // Distinct pages actually present (spans may share a page).
            let mut n = 0u64;
            for_each_kernel_leaf(t, &mut |_| n += 1);
            MAPPED.store(n, Ordering::Release);
            TEMPLATE.store(t, Ordering::Release);
            Ok(n)
        }

        /// A fresh shadow root for `root`: template kernel half, `root`'s
        /// user half. None before `build` or on OOM.
        pub(in super::super) fn new_shadow(root: u64) -> Option<u64> {
            let t = TEMPLATE.load(Ordering::Acquire);
            if t == 0 {
                return None;
            }
            let s = mm::alloc_frame()?;
            let s_addr = s.addr();
            core::mem::forget(s);
            // SAFETY: `s_addr` is a fresh exclusively owned frame; `root` and
            // `t` are live PML4 frames (read only). All are direct-mapped.
            unsafe {
                let dst = crate::phys::ptr::<u64>(s_addr);
                let tp = crate::phys::ptr::<u64>(t) as *const u64;
                let rp = crate::phys::ptr::<u64>(root) as *const u64;
                for i in 0..512 {
                    let e = if i < crate::phys::KERNEL_HALF_SLOT {
                        rp.add(i).read_volatile()
                    } else {
                        tp.add(i).read_volatile()
                    };
                    dst.add(i).write_volatile(e);
                }
            }
            Some(s_addr)
        }

        /// Copy `root`'s PML4 entry covering user `va` into `shadow` if they
        /// differ (a PDPT added or its USER bit promoted after the shadow
        /// was made). Returns whether anything changed (retry the access).
        pub(in super::super) fn sync_user_slot(root: u64, shadow: u64, va: u64) -> bool {
            let i = p4_index(va);
            if i >= crate::phys::KERNEL_HALF_SLOT || shadow == 0 {
                return false;
            }
            let mut m = ActiveTables;
            let want = walk::TableMemory::read(&m, root, i);
            if walk::TableMemory::read(&m, shadow, i) == want {
                return false;
            }
            walk::TableMemory::write(&mut m, shadow, i, want);
            true
        }

        /// Boot check of the shadow layout on a scratch user root: entry
        /// text/data and a stack top translate identically, kernel heap and
        /// the root's own frame do not, and a user page appears after sync.
        pub(in super::super) fn selftest() -> Result<(), &'static str> {
            if TEMPLATE.load(Ordering::Acquire) == 0 {
                return Ok(());
            }
            let root = super::create_user_pml4().ok_or("OOM in KPTI selftest")?;
            let shadow = pcid::TABLE.shadow(root);
            let res = (|| {
                if shadow == 0 {
                    return Err("user root has no KPTI shadow");
                }
                let m = ActiveTables;
                let text = crate::highhalf::section(b".kentry").ok_or("no .kentry")?;
                let slots = crate::syscall::x86_64::entry_slots();
                for va in [text.0, slots.0, slots.0 + slots.1 - 1] {
                    if walk::translate_in(&m, shadow, va) != walk::translate_in(&m, root, va) {
                        return Err("KPTI shadow misses entry text/data");
                    }
                }
                let mut top_ok = true;
                crate::trap::x86_64::entry_stack_tops(|top| {
                    top_ok &= walk::translate_in(&m, shadow, top - 8).is_some();
                });
                // Allowlist: every present kernel-half leaf of the shadow is
                // an entry text/data page or an entry stack top, and the
                // count equals what `build` mapped.
                let mut leaves = 0u64;
                let mut stray = None;
                for_each_kernel_leaf(shadow, &mut |va| {
                    leaves += 1;
                    if !allowed(va) {
                        stray = Some(va);
                    }
                });
                if let Some(va) = stray {
                    crate::kprintln!("[rust-kernel] KPTI: stray kernel page {va:#x} in shadow");
                    return Err("KPTI shadow maps a non-allowlisted kernel page");
                }
                if leaves != MAPPED.load(Ordering::Acquire) {
                    return Err("KPTI shadow kernel-page count mismatch");
                }
                let heap = crate::phys::p2v(root);
                if !top_ok || walk::translate_in(&m, shadow, heap).is_some() {
                    return Err("KPTI shadow maps the wrong kernel pages");
                }
                let va = 0x7f00_0000_0000u64;
                let f = mm::alloc_frame().ok_or("OOM in KPTI selftest")?;
                let pa = f.addr();
                core::mem::forget(f);
                walk::map_4k_in(&mut ActiveTables, root, va, pa, PageFlags::USER_RW)?;
                if walk::translate_in(&m, shadow, va).is_some()
                    || !sync_user_slot(root, shadow, va)
                    || walk::translate_in(&m, shadow, va) != Some(pa)
                    || sync_user_slot(root, shadow, va)
                {
                    return Err("KPTI shadow user-half sync");
                }
                // Test build: #UD in Ring 0 under this shadow (bit-11 tagged)
                // on a shadow-mapped entry stack top. Must end in the printed
                // `rk_kpti_ring0_fatal` panic; never returns.
                #[cfg(feature = "kpti-fatal-test")]
                {
                    let mut stack = 0u64;
                    crate::trap::x86_64::entry_stack_tops(|top| {
                        if stack == 0 {
                            stack = top & !0xf;
                        }
                    });
                    crate::kprintln!(
                        "[kpti-fatal-test] ud2 in Ring 0 under user CR3 {:#x}",
                        shadow | 0x800
                    );
                    // Guarded so the `-> !` call leaves `Ok(())` reachable.
                    if shadow != 0 {
                        crate::trap::x86_64::kpti_fatal_test(
                            shadow | crate::tlb::KPTI_USER_PCID_BIT as u64,
                            stack,
                        );
                    }
                }
                Ok(())
            })();
            super::destroy_user_pml4(root)?;
            res
        }
    }

    pub(super) struct Hardware;
    impl ForkMemory for Hardware {
        fn alloc_zero(&mut self) -> Result<u64, &'static str> {
            let f = mm::alloc_frame().ok_or("OOM cloning address space")?;
            Ok(f.addr())
        }
        fn alloc_leaf(&mut self) -> Result<u64, &'static str> {
            let f = mm::alloc_frame_charged().map_err(|e| match e {
                mm::ChargeErr::OverLimit => "memory.max exceeded cloning address space",
                mm::ChargeErr::NoMemory => "OOM cloning address space",
            })?;
            Ok(f.addr())
        }
        fn entry(&self, table: u64, index: usize) -> u64 {
            // SAFETY: the private walker supplies a live identity-mapped table and index < 512.
            unsafe {
                (crate::phys::ptr::<u64>(table) as *const u64)
                    .add(index)
                    .read_volatile()
            }
        }
        fn set(&mut self, table: u64, index: usize, entry: u64) {
            // SAFETY: clone construction or serialized insertion into an exclusively owned table.
            unsafe { (crate::phys::ptr::<u64>(table)).add(index).write(entry) }
        }
        fn copy_leaf(&mut self, src: u64, dst: u64) {
            // SAFETY: source is a present user RAM frame and destination a distinct fresh frame.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::phys::ptr::<u8>(src) as *const u8,
                    crate::phys::ptr::<u8>(dst),
                    PAGE_SIZE as usize,
                )
            }
        }
        fn fill(&mut self, dst: u64, bytes: &[u8]) {
            // SAFETY: dst is an unpublished zeroed frame, and bytes fits within it.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    crate::phys::ptr::<u8>(dst),
                    bytes.len(),
                )
            }
        }
        fn free(&mut self, frame: u64) {
            mm::dealloc_frame(PhysFrame::from_cleared_leaf(frame));
        }
        fn share(&mut self, frame: u64) -> bool {
            mm::shared_inc(mm::SharedFrame::from_shared_leaf(frame))
        }
        fn unshare(&mut self, frame: u64) {
            mm::shared_dec(mm::SharedFrame::from_shared_leaf(frame));
        }
        fn cow_share(&mut self, frame: u64) -> bool {
            // User-mapped frames are never DMA-pinned (dmaguard), so the
            // alias cannot hand a device-visible frame to a second tenant.
            crate::cowref::share(frame)
        }
        fn cow_mark(&mut self, table: u64, index: usize, expect: u64) -> Result<u64, u64> {
            let marked = cow_mark_entry(expect);
            // SAFETY: `table` is a live identity-mapped page-table frame of the
            // fork source and index < 512, so the slot is a valid, 8-byte
            // aligned u64 for the table's lifetime. The CPU's A/D updates to
            // it are locked RMWs, so an atomic compare-exchange is the only
            // sound way to rewrite a live entry without losing them.
            let slot = unsafe {
                core::sync::atomic::AtomicU64::from_ptr(crate::phys::ptr::<u64>(table).add(index))
            };
            slot.compare_exchange(expect, marked, Ordering::AcqRel, Ordering::Acquire)
                .map(|_| marked)
        }
    }

    /// The live level-1 slot mapping `va` in `root` (4 KiB leaves only).
    fn leaf_slot(root: u64, va: u64) -> Option<&'static core::sync::atomic::AtomicU64> {
        let mut table = root & ADDR_MASK;
        for shift in [39u32, 30, 21] {
            let i = ((va >> shift) & 511) as usize;
            // SAFETY: `table` is a live page-table frame reached from the
            // active root through present non-huge entries; i < 512.
            let e = unsafe {
                (crate::phys::ptr::<u64>(table) as *const u64)
                    .add(i)
                    .read_volatile()
            };
            if e & FLAG_PRESENT == 0 || e & FLAG_HUGE != 0 {
                return None;
            }
            table = e & ADDR_MASK;
        }
        let i = ((va >> 12) & 511) as usize;
        // SAFETY: as above; the level-1 table stays live while the active root
        // maps it (tables of a live root are only freed at teardown, after the
        // root stopped being active everywhere).
        Some(unsafe {
            core::sync::atomic::AtomicU64::from_ptr(crate::phys::ptr::<u64>(table).add(i))
        })
    }

    /// Break fork CoW on a write fault at `va` in the active address space.
    /// Lock-free: the leaf is replaced with a compare-exchange, so a racing
    /// fault or fork on another CPU makes this attempt retry, never double-map.
    pub fn cow_fault(va: u64) -> CowFault {
        let root = read_cr3();
        if fork_mapping_locked(root) || !(crate::uaccess::USER_MIN..1u64 << 47).contains(&va) {
            return CowFault::NotCow;
        }
        let va = va & !(PAGE_SIZE - 1);
        let Some(slot) = leaf_slot(root, va) else {
            return CowFault::NotCow;
        };
        loop {
            let e = slot.load(Ordering::Acquire);
            if e & (FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER)
                == FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
            {
                // Already broken by another CPU: a stale read-only TLB entry.
                flush_local(va);
                return CowFault::Resolved;
            }
            if e & (FLAG_PRESENT | FLAG_USER | FLAG_COW | FLAG_COW_W)
                != FLAG_PRESENT | FLAG_USER | FLAG_COW | FLAG_COW_W
            {
                return CowFault::NotCow;
            }
            let old = e & ADDR_MASK;
            if !crate::cowref::is_shared(old) {
                // Sole mapping left: re-enable W in place. Upgrading needs only
                // a local invalidation (other CPUs refault and see W).
                if slot
                    .compare_exchange(
                        e,
                        cow_break_entry(e, old),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    flush_local(va);
                    return CowFault::Resolved;
                }
                continue;
            }
            let new = match mm::alloc_frame_charged() {
                Ok(f) => f,
                Err(mm::ChargeErr::OverLimit) => return CowFault::OverLimit,
                Err(mm::ChargeErr::NoMemory) => return CowFault::NoMemory,
            };
            if crate::dmaguard::claim_user(new.addr()) != crate::dmaguard::Claim::Ok {
                mm::dealloc_frame(new);
                return CowFault::NoMemory;
            }
            // SAFETY: `old` is a live user frame (this leaf holds a reference)
            // and `new` a distinct, freshly allocated, unpublished frame; the
            // kernel direct map covers all RAM.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    crate::phys::ptr::<u8>(old) as *const u8,
                    crate::phys::ptr::<u8>(new.addr()),
                    PAGE_SIZE as usize,
                )
            };
            let ne = cow_break_entry(e, new.addr());
            if slot
                .compare_exchange(e, ne, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                mm::dealloc_frame(new);
                continue;
            }
            // The leaf owns `new` now. Other CPUs may still cache the old
            // read-only translation: drop this mapping's reference on `old`
            // only once every CPU acknowledged; otherwise leak it.
            core::mem::forget(new);
            cow_break_commit(va, old);
            return CowFault::Resolved;
        }
    }

    /// Release the broken leaf's old frame reference after a shootdown of
    /// `va`. `false`: not acknowledged, the reference is leaked (never freed
    /// while a stale TLB entry could still read it). chick owns hardening.
    pub(super) fn cow_break_commit(va: u64, old: u64) -> bool {
        if flush_tlb(va) {
            mm::dealloc_frame(PhysFrame::from_cleared_leaf(old));
            true
        } else {
            COW_LEAKED_FRAMES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            false
        }
    }

    /// After a CoW fork marked the active parent's leaves read-only: every
    /// CPU must drop cached writable translations before the share is relied
    /// on. `false` fails the fork. Scoped to CPUs that may cache `root`
    /// (`tlb::rootset`); 0 / the kernel root falls back to every user CPU.
    /// (Restores 7b14000, silently undone by the stale tree in b66c11e.)
    pub(super) fn cow_downgrade_flush(root: u64) -> bool {
        let k = crate::tlb::kernel_root();
        if root == 0 || k == 0 || root & ADDR_MASK == k {
            return crate::tlb::flush_all_cpus_scoped(true);
        }
        crate::tlb::flush_root_cpus(root & ADDR_MASK)
    }

    /// CoW-broken frames leaked because a TLB shootdown was not acknowledged.
    pub(super) static COW_LEAKED_FRAMES: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);

    #[inline]
    fn flush_local(va: u64) {
        crate::tlb::flush_page_local(va);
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

/// HAL-internal borrowed mapping for selftests (see `x86_64::map_4k_borrowed`).
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn map_4k_borrowed(
    vaddr: u64,
    frame: &PhysFrame,
    flags: PageFlags,
) -> Result<u64, &'static str> {
    x86_64::map_4k_borrowed(vaddr, frame, flags)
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

/// Map a frame owned by a cross-tenant cache (never freed by unmap/teardown).
pub fn map_4k_shared(
    vaddr: u64,
    frame: crate::mm::SharedFrame,
    flags: PageFlags,
) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::map_4k_shared(vaddr, frame, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (vaddr, frame, flags);
        Err("page mappings are unavailable on hosted targets")
    }
}

/// Whether unmapping the shared leaf `e` may return an [`Unmapped::Shared`]
/// handle: only for read-only CAS/vDSO leaves, never for a writable
/// `FLAG_SHM` frame (its reference is just dropped).
#[inline]
pub const fn hands_out_shared(e: u64) -> bool {
    e & FLAG_SHARED != 0 && e & FLAG_SHM == 0
}

/// Map a `MAP_SHARED` anonymous page (see `x86_64::map_4k_shm`).
pub fn map_4k_shm(
    vaddr: u64,
    frame: &crate::mm::ShmOwner,
    flags: PageFlags,
) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::map_4k_shm(vaddr, frame, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (vaddr, frame, flags);
        Err("page mappings are unavailable on hosted targets")
    }
}

/// A leaf removed from an address space: the owner token of a private frame,
/// or a (non-owning) shared cache frame.
#[derive(Debug)]
pub enum Unmapped {
    Owned(PhysFrame),
    Shared(crate::mm::SharedFrame),
}

/// What may happen to the frame of a cleared leaf (`entry`) once its TLB
/// shootdown finished (`acked`): nothing is reclaimed unless every CPU
/// acknowledged, so a frame that another CPU may still reach is leaked, never
/// reissued. Shared by every unmap path and the Kani lifecycle proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(any(kani, target_os = "uefi", target_os = "none")),
    allow(dead_code)
)]
pub(crate) enum Reclaim {
    Leak,
    Owned(u64),
    Shared(u64),
}

#[inline]
#[cfg_attr(
    not(any(kani, target_os = "uefi", target_os = "none")),
    allow(dead_code)
)]
pub(crate) const fn reclaim_leaf(entry: u64, acked: bool) -> Reclaim {
    const LEAF_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    if !acked || entry & FLAG_PRESENT == 0 {
        Reclaim::Leak
    } else if entry & FLAG_SHARED != 0 {
        Reclaim::Shared(entry & LEAF_ADDR_MASK)
    } else {
        Reclaim::Owned(entry & LEAF_ADDR_MASK)
    }
}

/// Unmap a 4 KiB page, returning its owned or cache-shared frame.
pub fn unmap_4k_entry(vaddr: u64) -> Option<Unmapped> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::unmap_4k_entry(vaddr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = vaddr;
        None
    }
}

/// A leaf cleared without a TLB shootdown (deferred flush, side door).
///
/// Linear: its frame is reclaimed only by [`retire_stale`] with a
/// [`FlushAck`] from a shootdown of the same root that *started after* the
/// clear. Dropping it leaks the frame (never reissued while a stale
/// translation may exist). Until retired, CPUs may still reach the old frame
/// through cached translations of the same address space only.
#[must_use = "dropping a StaleLeaf leaks its frame"]
#[derive(Debug)]
pub struct StaleLeaf {
    entry: u64,
    root: u64,
    seq: u64,
}

impl StaleLeaf {
    /// Root (CR3) whose leaf was cleared.
    pub fn root(&self) -> u64 {
        self.root
    }
}

/// Proof that every CPU that may cache `root` was flushed after `seq`.
/// Only [`flush_stale`] constructs one.
#[derive(Debug)]
pub struct FlushAck {
    root: u64,
    seq: u64,
    ok: bool,
}

impl FlushAck {
    /// Whether every CPU acknowledged.
    pub fn acked(&self) -> bool {
        self.ok
    }
}

static STALE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Totally ordered ticket. A leaf takes one *after* its clear; a flush
/// takes one *before* it starts, so `leaf.seq < ack.seq` implies the clear
/// happened before the flush began.
#[cfg_attr(
    not(any(kani, target_os = "uefi", target_os = "none")),
    allow(dead_code)
)]
fn stale_tick() -> u64 {
    STALE_SEQ.fetch_add(1, Ordering::SeqCst)
}

/// The retire rule (Kani `stale_leaf_never_reclaimed_early`).
#[inline]
pub(crate) const fn may_retire(
    leaf_seq: u64,
    leaf_root: u64,
    ack_seq: u64,
    ack_root: u64,
    ok: bool,
) -> bool {
    ok && leaf_root == ack_root && leaf_seq < ack_seq
}

/// Clear a 4 KiB leaf of the active root with no shootdown.
pub fn unmap_4k_stale(vaddr: u64) -> Option<StaleLeaf> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::unmap_4k_stale(vaddr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = vaddr;
        None
    }
}

/// Downgrade a leaf of the active root (no W) with no shootdown; the caller
/// must [`flush_stale`] before any Linux-visible point.
pub fn protect_4k_stale(vaddr: u64, flags: PageFlags) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::protect_4k_stale(vaddr, flags)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (vaddr, flags);
        false
    }
}

/// One shootdown of `root` (all CPUs that may cache it).
pub fn flush_stale(root: u64) -> FlushAck {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::flush_stale(root)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        FlushAck {
            root,
            seq: STALE_SEQ.fetch_add(1, Ordering::SeqCst),
            ok: false,
        }
    }
}

/// Reclaim a stale leaf's frame; `None` (leaked) unless `ack` covers it.
pub fn retire_stale(leaf: StaleLeaf, ack: &FlushAck) -> Option<Unmapped> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::retire_stale(leaf, ack)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (leaf, ack);
        None
    }
}

#[cfg(kani)]
mod stale_proofs {
    /// A stale leaf is reclaimed only after an acknowledged shootdown of its
    /// own root that began after the clear; any other ack leaks it.
    #[kani::proof]
    fn stale_leaf_never_reclaimed_early() {
        let (ls, lr, as_, ar, ok): (u64, u64, u64, u64, bool) = (
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        let entry: u64 = kani::any();
        let r = super::reclaim_leaf(entry, super::may_retire(ls, lr, as_, ar, ok));
        if !ok || lr != ar || ls >= as_ {
            assert!(r == super::Reclaim::Leak);
        }
    }
}

/// Unmap a 4 KiB page and return its frame only if this address space owns it.
pub fn unmap_owned_4k(vaddr: u64) -> Option<PhysFrame> {
    unmap_4k(vaddr)
}

/// Unmap a page range with batched TLB invalidation; private frames are passed
/// to `free` only after every CPU acknowledged.
pub fn unmap_owned_range(start: u64, pages: u64, mut free: impl FnMut(PhysFrame)) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::unmap_owned_range(start, pages, &mut free);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = (start, pages, &mut free);
}

/// Move present leaves of `[old, old + pages*4K)` to `new` without copying
/// (`mremap`). Ranges must be user, disjoint; the destination should be empty.
pub fn move_range(old: u64, new: u64, pages: u64) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::move_range(old, new, pages);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (old, new, pages);
        Err("page tables are unavailable on hosted targets")
    }
}

/// Change the protection of present leaves in a page range with batched TLB
/// invalidation. Shared leaves made writable are unmapped and passed to
/// `break_share(vaddr, frame)` after every CPU acknowledged.
pub fn protect_range(
    start: u64,
    pages: u64,
    flags: PageFlags,
    mut break_share: impl FnMut(u64, crate::mm::SharedFrame),
) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    x86_64::protect_range(start, pages, flags, &mut break_share);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = (start, pages, flags, &mut break_share);
}

/// Release an inactive user address space: private leaves, tables and root.
/// Frames mapped with `map_4k_shared` stay owned by their cache.
pub fn destroy_user_pml4(root: u64) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::destroy_user_pml4(root)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = root;
        Err("page tables are unavailable on hosted targets")
    }
}

/// Break fork copy-on-write for a write fault at `va` in the active address
/// space (see [`FLAG_COW`]). Lock-free; safe to call from the #PF path.
pub fn cow_fault(va: u64) -> CowFault {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::cow_fault(va)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = va;
        CowFault::NotCow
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

/// Occupancy bitmap of `pages` (<= 64) consecutive 4 KiB pages from `start`
/// in the active address space: bit `i` is set iff page `i` has a huge
/// mapping or a live leaf (present or PROT_NONE). A superset of
/// `translate(..).is_some()`, in one table walk for windows inside 2 MiB.
pub fn occupied_mask(start: u64, pages: u64) -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::occupied_mask(start, pages)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (start, pages);
        0
    }
}

/// Number of 4 KiB pages from page-aligned `vaddr` that are certainly
/// unmapped in the active address space because a whole PML4/PDPT/PD subtree
/// is absent (0 if `vaddr` may be mapped). Lets range walks over sparse user
/// space (`madvise`, `mprotect`) skip holes in O(levels) instead of O(pages).
pub fn absent_span_pages(vaddr: u64) -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::absent_span_pages(vaddr)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        // Hosted builds have no user page tables: the lower half is a hole.
        if vaddr & 4095 != 0 || vaddr >= 1 << 47 {
            0
        } else {
            ((1u64 << 47) - vaddr) / 4096
        }
    }
}

/// Contents of a PROT_NONE user leaf in the active address space.
pub fn read_prot_none_page(va: u64, buf: &mut [u8; 4096]) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    return x86_64::read_prot_none_page(va, buf);
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (va, buf);
        Err("paging unavailable on hosted targets")
    }
}

/// Visit every live 4 KiB user leaf (present, or PROT_NONE with
/// `FLAG_PROT_NONE` in the flags) of the active address space in
/// ascending order with its effective leaf flags (present/writable/user/NX).
/// Used to serialize a snapshot's address space (switch to it first).
pub fn for_each_user_page(f: &mut dyn FnMut(u64, PageFlags)) -> Result<(), &'static str> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        x86_64::for_each_user_page(f)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = f;
        Err("page tables are unavailable on hosted targets")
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

/// PML4 entry `i` of a fresh user root copied from kernel root entry `k`:
/// the kernel half (256..511) is shared supervisor-only (USER cleared, so
/// Ring 3 can never reach it), and the whole lower half 0..255 (user space
/// since USER_MIN = 0x10000, 4f54950) starts empty.
#[inline]
pub const fn user_root_entry(i: usize, k: u64) -> u64 {
    if i >= crate::phys::KERNEL_HALF_SLOT {
        k & !FLAG_USER
    } else {
        0
    }
}

/// AP bring-up: set IA32_EFER.NXE. INIT/SIPI resets EFER, so without this
/// every NX leaf (user stacks, data) is a reserved-bit #PF on the AP.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn ap_enable_nxe() {
    x86_64::enable_nxe();
}

/// AP: adopt the BSP's CR4.PCIDE decision (no-op until the BSP decided or
/// while this CPU's CR3 carries low bits). Idempotent; returns PCIDE.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn ap_enable_pcid() -> bool {
    x86_64::enable_pcid(false)
}

/// KPTI: on a Ring 3 #PF at `va`, refresh the active root's shadow PML4
/// slot if it lags the root. True if it changed (just retry the access).
pub fn kpti_sync_fault(va: u64) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let root = active_pml4();
        x86_64::kpti::sync_user_slot(root, pcid::TABLE.shadow(root), va)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = va;
        false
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

/// Safe, memory-model-generic 4-level walker used by the production `map_4k`,
/// `unmap_4k` and `translate`. The x86 backend supplies identity-mapped table
/// access, Kani harnesses supply a bounded model memory, and both run this exact code.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
#[cfg_attr(not(any(target_os = "uefi", target_os = "none")), allow(dead_code))]
pub(crate) mod walk {
    use super::*;
    pub(crate) const ADDR: u64 = 0x000f_ffff_ffff_f000;

    /// Page-table frame access. `read`/`write` are only called on `root` or on a
    /// table address taken from a present, non-huge entry, or returned by `alloc_table`.
    pub(crate) trait TableMemory {
        fn read(&self, table: u64, index: usize) -> u64;
        fn write(&mut self, table: u64, index: usize, entry: u64);
        /// A fresh, exclusively owned, zero-filled table frame.
        fn alloc_table(&mut self) -> Option<u64>;
    }

    fn next_or_alloc<M: TableMemory>(
        m: &mut M,
        table: u64,
        index: usize,
        user_bit: u64,
    ) -> Result<u64, &'static str> {
        let entry = m.read(table, index);
        if entry & FLAG_PRESENT != 0 {
            if entry & FLAG_HUGE != 0 {
                return Err("cannot descend into huge page");
            }
            // Promote USER on the ancestor if a user leaf is being installed.
            if entry & user_bit != user_bit {
                m.write(table, index, entry | user_bit);
            }
            return Ok(entry & ADDR);
        }
        let fresh = m.alloc_table().ok_or("OOM allocating page table")?;
        m.write(
            table,
            index,
            fresh | FLAG_PRESENT | FLAG_WRITABLE | user_bit,
        );
        Ok(fresh)
    }

    /// Admit and install a 4 KiB leaf under `root`. Replaces an existing 4K leaf.
    pub(crate) fn map_4k_in<M: TableMemory>(
        m: &mut M,
        root: u64,
        vaddr: u64,
        frame: u64,
        flags: PageFlags,
    ) -> Result<u64, &'static str> {
        map_4k_soft_in(m, root, vaddr, frame, flags, 0)
    }

    /// `map_4k_in` plus software-only leaf bits (`FLAG_SHARED`). Returns the
    /// replaced leaf entry (0 if the slot was empty) so the caller can release it.
    pub(crate) fn map_4k_soft_in<M: TableMemory>(
        m: &mut M,
        root: u64,
        vaddr: u64,
        frame: u64,
        flags: PageFlags,
        soft: u64,
    ) -> Result<u64, &'static str> {
        if !soft_bits_admitted(soft, flags.0) || flags.0 & (FLAG_SHARED | COW_SOFT) != 0 {
            return Err("unsupported software leaf bits");
        }
        let leaf = checked_leaf_4k(vaddr, frame, flags)? | soft;
        let user_bit = flags.0 & FLAG_USER;
        let p3 = next_or_alloc(m, root, p4_index(vaddr), user_bit)?;
        let p2 = next_or_alloc(m, p3, p3_index(vaddr), user_bit)?;
        let p1 = next_or_alloc(m, p2, p2_index(vaddr), user_bit)?;
        let old = m.read(p1, p1_index(vaddr));
        m.write(p1, p1_index(vaddr), leaf);
        Ok(if leaf_live(old) { old } else { 0 })
    }

    /// Allocate any missing intermediate tables (user-accessible) down to the
    /// page table covering `vaddr`, so a later leaf install there cannot fail.
    pub(crate) fn ensure_leaf_table_in<M: TableMemory>(
        m: &mut M,
        root: u64,
        vaddr: u64,
    ) -> Result<(), &'static str> {
        if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
            return Err("non-canonical or unaligned address");
        }
        let p3 = next_or_alloc(m, root, p4_index(vaddr), FLAG_USER)?;
        let p2 = next_or_alloc(m, p3, p3_index(vaddr), FLAG_USER)?;
        next_or_alloc(m, p2, p2_index(vaddr), FLAG_USER)?;
        Ok(())
    }

    /// One page of `move_range` (Linux `move_ptes`): move the present 4 KiB
    /// leaf at `src` to `dst`, keeping frame, protection and `FLAG_SHARED`.
    /// The destination is installed before the source is cleared, so a table
    /// allocation failure changes nothing and a leaf is never lost or doubled.
    /// `Ok(None)`: no leaf at `src`. `Ok(Some(prev))`: moved; `prev` is the
    /// replaced destination entry (0 if empty), to release after a flush.
    pub(crate) fn move_page_in<M: TableMemory>(
        m: &mut M,
        root: u64,
        src: u64,
        dst: u64,
    ) -> Result<Option<u64>, &'static str> {
        const KEEP: u64 =
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE | FLAG_PROT_NONE;
        if src == dst {
            return Err("move onto itself");
        }
        let Some(e) = leaf_entry_in(m, root, src) else {
            return Ok(None);
        };
        let prev = map_4k_soft_in(
            m,
            root,
            dst,
            e & ADDR,
            PageFlags(e & KEEP),
            e & (FLAG_SHARED | COW_SOFT),
        )?;
        let removed = unmap_4k_entry_in(m, root, src);
        debug_assert_eq!(removed, Some(e));
        Ok(Some(prev))
    }

    /// The present 4 KiB leaf entry mapping `vaddr`, if any (no mutation).
    pub(crate) fn leaf_entry_in<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> Option<u64> {
        if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
            return None;
        }
        let mut table = root;
        for idx in [p4_index(vaddr), p3_index(vaddr), p2_index(vaddr)] {
            let e = m.read(table, idx);
            if e & FLAG_PRESENT == 0 || e & FLAG_HUGE != 0 {
                return None;
            }
            table = e & ADDR;
        }
        let e1 = m.read(table, p1_index(vaddr));
        leaf_live(e1).then_some(e1)
    }

    /// One page of `protect_range`: rewrite a present 4 KiB leaf's protection
    /// in place. A `FLAG_SHARED` leaf (frame owned by the shared CAS cache) is
    /// never made writable: when write access is requested it is unmapped
    /// instead and reported as `broken = true` so the caller can CoW-break it
    /// after the TLB flush is acknowledged. Returns `(va, old_entry, broken)`.
    pub(crate) fn protect_page_in<M: TableMemory>(
        m: &mut M,
        root: u64,
        va: u64,
        flags: PageFlags,
    ) -> Option<(u64, u64, bool)> {
        // Reject flags the reinstall would refuse *before* unmapping, so a bad
        // request never silently drops (and leaks) a mapped frame.
        checked_leaf_4k(va, 0x1000, flags).ok()?;
        // One walk, one leaf store (cost contract `cost_protect_page_one_walk`):
        // the leaf is rewritten in place instead of unmap + remap (two walks).
        let mut anc = [(0u64, 0usize, 0u64); 3];
        let mut table = root;
        for (k, idx) in [p4_index(va), p3_index(va), p2_index(va)]
            .into_iter()
            .enumerate()
        {
            let a = m.read(table, idx);
            if a & FLAG_PRESENT == 0 || a & FLAG_HUGE != 0 {
                return None;
            }
            anc[k] = (table, idx, a);
            table = a & ADDR;
        }
        let e = m.read(table, p1_index(va));
        if !leaf_live(e) {
            return None;
        }
        let (fl, soft, broken) =
            if e & (FLAG_SHARED | FLAG_SHM) == FLAG_SHARED && flags.0 & FLAG_WRITABLE != 0 {
                (flags, 0, true)
            } else if e & FLAG_COW != 0 {
                // Fork CoW: the frame may still be shared, so W stays clear and
                // the new permission is recorded in `FLAG_COW_W`; a write breaks
                // the share in `cow_fault`.
                let w = if flags.0 & FLAG_WRITABLE != 0 {
                    FLAG_COW_W
                } else {
                    0
                };
                (
                    PageFlags(flags.0 & !FLAG_WRITABLE),
                    (e & (FLAG_COW | COW_GEN_MASK)) | w,
                    false,
                )
            } else if e & FLAG_SHARED != 0 {
                (flags, e & (FLAG_SHARED | FLAG_SHM), false)
            } else {
                (flags, 0, false)
            };
        // Same admission as `map_4k_soft_in`; a refused leaf ends unmapped,
        // exactly as the former unmap + failed reinstall did.
        let leaf =
            if broken || !soft_bits_admitted(soft, fl.0) || fl.0 & (FLAG_SHARED | COW_SOFT) != 0 {
                None
            } else {
                checked_leaf_4k(va, e & ADDR, fl).ok().map(|l| l | soft)
            };
        if let Some(l) = leaf {
            let user_bit = fl.0 & FLAG_USER;
            for (t, i, a) in anc {
                if a & user_bit != user_bit {
                    m.write(t, i, a | user_bit);
                }
            }
            m.write(table, p1_index(va), l);
        } else {
            m.write(table, p1_index(va), 0);
        }
        Some((va, e, broken))
    }

    /// Remove a present 4 KiB leaf and return its frame address.
    #[cfg_attr(not(any(test, kani)), allow(dead_code))]
    pub(crate) fn unmap_4k_in<M: TableMemory>(m: &mut M, root: u64, vaddr: u64) -> Option<u64> {
        unmap_4k_entry_in(m, root, vaddr).map(|e| e & ADDR)
    }

    /// Bit `i` set iff page `start + i*4K` (i < `n` <= 64) is occupied: a
    /// huge mapping, or a live 4 KiB leaf (present or PROT_NONE). A superset
    /// of `translate_in(..).is_some()`. One upper-level walk when the window
    /// lies in a single 2 MiB leaf table, else a per-page fallback.
    pub(crate) fn occupied_mask_in<M: TableMemory>(m: &M, root: u64, start: u64, n: u64) -> u64 {
        let n = n.min(64);
        if n == 0 {
            return 0;
        }
        let all = u64::MAX >> (64 - n);
        let last = start.wrapping_add((n - 1) * 0x1000);
        if start & 4095 != 0
            || last < start
            || !is_canonical_address(start)
            || !is_canonical_address(last)
            || start >> 21 != last >> 21
        {
            let mut mask = 0;
            for i in 0..n {
                let va = start.wrapping_add(i * 0x1000);
                if lookup_in(m, root, va).is_some() || leaf_entry_in(m, root, va).is_some() {
                    mask |= 1 << i;
                }
            }
            return mask;
        }
        let mut table = root;
        for (level, idx) in [p4_index(start), p3_index(start), p2_index(start)]
            .into_iter()
            .enumerate()
        {
            let e = m.read(table, idx);
            if e & FLAG_PRESENT == 0 {
                return 0;
            }
            if level > 0 && e & FLAG_HUGE != 0 {
                return all;
            }
            table = e & ADDR;
        }
        let first = p1_index(start);
        let mut mask = 0;
        for i in 0..n as usize {
            if leaf_live(m.read(table, first + i)) {
                mask |= 1 << i;
            }
        }
        mask
    }

    /// Pages from `vaddr` (4 KiB aligned) to the end of the absent
    /// upper-level entry covering it (a missing PML4E/PDPTE/PDE), or 0 if a
    /// leaf table covers `vaddr`. Range walkers use it to skip unpopulated
    /// 512 GiB / 1 GiB / 2 MiB spans instead of walking every 4 KiB page.
    pub(crate) fn absent_span_pages<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> u64 {
        if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
            return 0;
        }
        let mut table = root;
        for (idx, shift) in [
            (p4_index(vaddr), 39),
            (p3_index(vaddr), 30),
            (p2_index(vaddr), 21),
        ] {
            let e = m.read(table, idx);
            if e & FLAG_PRESENT == 0 {
                let size = 1u64 << shift;
                return ((vaddr | (size - 1)) - vaddr + 1) / 0x1000;
            }
            if e & FLAG_HUGE != 0 {
                return 0;
            }
            table = e & ADDR;
        }
        0
    }

    /// Entries of a new table reproducing huge leaf `e` one level down. A 1 GiB
    /// leaf becomes 512 2 MiB leaves (PS and PAT at bit 12 kept); a 2 MiB leaf
    /// becomes 512 4 KiB leaves (PS cleared, PAT moved from bit 12 to bit 7).
    /// Attribute bits 0..6, 8..11 and 52..63 (incl. NX) are copied verbatim.
    pub(crate) fn split_huge_entries(e: u64, gib: bool) -> [u64; 512] {
        const HIGH: u64 = 0xfff0_0000_0000_0000;
        let mut out = [0u64; 512];
        if gib {
            let base = e & 0x000f_ffff_c000_0000;
            let attrs = (e & 0x1fff) | (e & HIGH);
            for (i, o) in out.iter_mut().enumerate() {
                *o = (base + ((i as u64) << 21)) | attrs;
            }
        } else {
            let base = e & 0x000f_ffff_ffe0_0000;
            let pat = (e >> 12) & 1;
            let attrs = (e & 0xf7f) | (pat << 7) | (e & HIGH);
            for (i, o) in out.iter_mut().enumerate() {
                *o = (base + ((i as u64) << 12)) | attrs;
            }
        }
        out
    }

    /// Return a table at `index` of `table` that this batch owns: split a huge
    /// leaf, or clone a borrowed (firmware) table once. Never mutates a table
    /// it does not own, so read-only firmware tables are only read.
    fn owned_child<M: TableMemory>(
        m: &mut M,
        table: u64,
        index: usize,
        gib: bool,
        owned: &mut [u64; 64],
        n: &mut usize,
    ) -> Result<u64, &'static str> {
        let e = m.read(table, index);
        if e & FLAG_PRESENT == 0 {
            return Err("guard page is not mapped");
        }
        let next = e & ADDR;
        if e & FLAG_HUGE == 0 && owned[..*n].contains(&next) {
            return Ok(next);
        }
        if *n == owned.len() {
            return Err("too many guard tables");
        }
        let fresh = m.alloc_table().ok_or("OOM allocating guard table")?;
        let entries = if e & FLAG_HUGE != 0 {
            split_huge_entries(e, gib)
        } else {
            core::array::from_fn(|i| m.read(next, i))
        };
        for (i, &x) in entries.iter().enumerate() {
            m.write(fresh, i, x);
        }
        // Non-leaf entry: keep P/W/U/PWT/PCD/A and NX, drop PS/PAT/D/G.
        let link = (e & 0x3f) | (e & FLAG_NO_EXECUTE) | fresh;
        m.write(table, index, link);
        owned[*n] = fresh;
        *n += 1;
        Ok(fresh)
    }

    /// Build a copy of the PML4[0] subtree `pdpt` in which every page of
    /// `guards` is unmapped and every other address translates exactly as
    /// before. Only tables allocated here are written. Returns the new PDPT.
    pub(crate) fn guard_pages_in<M: TableMemory>(
        m: &mut M,
        pdpt: u64,
        guards: &[u64],
    ) -> Result<u64, &'static str> {
        let new_pdpt = m.alloc_table().ok_or("OOM allocating guard table")?;
        for i in 0..512 {
            let x = m.read(pdpt, i);
            m.write(new_pdpt, i, x);
        }
        let mut owned = [0u64; 64];
        let mut n = 0;
        for &va in guards {
            if va & 4095 != 0 || p4_index(va) != 0 || !is_canonical_address(va) {
                return Err("guard page outside the PML4[0] identity map");
            }
            let pd = owned_child(m, new_pdpt, p3_index(va), true, &mut owned, &mut n)?;
            let pt = owned_child(m, pd, p2_index(va), false, &mut owned, &mut n)?;
            if m.read(pt, p1_index(va)) & FLAG_PRESENT == 0 {
                return Err("guard page is not mapped");
            }
            m.write(pt, p1_index(va), 0);
        }
        Ok(new_pdpt)
    }

    /// Remove a present 4 KiB leaf and return the whole former entry.
    pub(crate) fn unmap_4k_entry_in<M: TableMemory>(
        m: &mut M,
        root: u64,
        vaddr: u64,
    ) -> Option<u64> {
        if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
            return None;
        }
        let mut table = root;
        for idx in [p4_index(vaddr), p3_index(vaddr), p2_index(vaddr)] {
            let e = m.read(table, idx);
            if e & FLAG_PRESENT == 0 || e & FLAG_HUGE != 0 {
                return None;
            }
            table = e & ADDR;
        }
        let e1 = m.read(table, p1_index(vaddr));
        if !leaf_live(e1) {
            return None;
        }
        m.write(table, p1_index(vaddr), 0);
        Some(e1)
    }

    /// Effective translation: physical address and permissions ANDed (U, W) or
    /// ORed (NX) across every level, as the MMU computes them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct Translation {
        pub phys: u64,
        pub user: bool,
        pub writable: bool,
        pub no_execute: bool,
    }

    pub(crate) fn lookup_in<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> Option<Translation> {
        if !is_canonical_address(vaddr) {
            return None;
        }
        let mut and_bits = FLAG_USER | FLAG_WRITABLE;
        let mut nx = false;
        let mut table = root;
        let idx = [
            p4_index(vaddr),
            p3_index(vaddr),
            p2_index(vaddr),
            p1_index(vaddr),
        ];
        for (level, &i) in idx.iter().enumerate() {
            let e = m.read(table, i);
            if e & FLAG_PRESENT == 0 {
                return None;
            }
            and_bits &= e;
            nx |= e & FLAG_NO_EXECUTE != 0;
            let huge_mask = match level {
                1 if e & FLAG_HUGE != 0 => Some(0x3FFF_FFFFu64),
                2 if e & FLAG_HUGE != 0 => Some(0x1F_FFFFu64),
                3 => Some(0xFFFu64),
                _ => None,
            };
            if let Some(off) = huge_mask {
                return Some(Translation {
                    phys: (e & ADDR & !off) | (vaddr & off),
                    user: and_bits & FLAG_USER != 0,
                    writable: and_bits & FLAG_WRITABLE != 0,
                    no_execute: nx,
                });
            }
            table = e & ADDR;
        }
        None
    }

    pub(crate) fn translate_in<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> Option<u64> {
        lookup_in(m, root, vaddr).map(|t| t.phys)
    }

    /// Visit every present 4 KiB user leaf of the lower half under `root` in
    /// ascending address order as `(vaddr, leaf entry)`. Supervisor-only
    /// subtrees are skipped; a huge user leaf is an error (never created for
    /// user space). Read-only: no table is modified.
    pub(crate) fn for_each_user_leaf_in<M: TableMemory>(
        m: &M,
        root: u64,
        f: &mut dyn FnMut(u64, u64),
    ) -> Result<(), &'static str> {
        fn rec<M: TableMemory>(
            m: &M,
            table: u64,
            level: usize,
            base: u64,
            f: &mut dyn FnMut(u64, u64),
        ) -> Result<(), &'static str> {
            let n = if level == 4 { 256 } else { 512 };
            let shift = 12 + 9 * (level as u64 - 1);
            for i in 0..n {
                let e = m.read(table, i);
                let live = if level == 1 {
                    leaf_live(e)
                } else {
                    e & FLAG_PRESENT != 0
                };
                if !live || e & FLAG_USER == 0 {
                    continue;
                }
                let va = base | ((i as u64) << shift);
                if level == 1 {
                    f(va, e);
                } else if e & FLAG_HUGE != 0 && level < 4 {
                    return Err("huge user leaf");
                } else {
                    rec(m, e & ADDR, level - 1, va, f)?;
                }
            }
            Ok(())
        }
        rec(m, root, 4, 0, f)
    }
}

// The tree itself is the allocation journal. Every private allocation is linked before
// the next fallible operation. No table is shared except supervisor PML4[0].
#[cfg(any(
    test,
    kani,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
mod fork_tree {
    use super::*;
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
    pub(super) trait ForkMemory {
        fn alloc_zero(&mut self) -> Result<u64, &'static str>;
        /// A zeroed frame for a user data leaf: charged against the cgroup
        /// `memory.max` (page tables are not).
        fn alloc_leaf(&mut self) -> Result<u64, &'static str> {
            self.alloc_zero()
        }
        fn entry(&self, table: u64, index: usize) -> u64;
        fn set(&mut self, table: u64, index: usize, entry: u64);
        fn copy_leaf(&mut self, src: u64, dst: u64);
        fn free(&mut self, frame: u64);
        fn fill(&mut self, dst: u64, bytes: &[u8]);
        /// Take a reference on a shared leaf's frame for an alias; `false`
        /// if it cannot (then the leaf is copied privately instead).
        fn share(&mut self, frame: u64) -> bool;
        /// Drop a shared leaf's reference (its table is being destroyed).
        fn unshare(&mut self, frame: u64);
        /// Take one more CoW mapping reference on a private leaf frame
        /// (`cowref::share`); `false` if it cannot (the leaf is copied).
        fn cow_share(&mut self, frame: u64) -> bool;
        /// Atomically replace `table[index]` with `cow_mark_entry(expect)` if
        /// it still equals `expect`. `Ok(marked)` or `Err(current)`.
        fn cow_mark(&mut self, table: u64, index: usize, expect: u64) -> Result<u64, u64> {
            let cur = self.entry(table, index);
            if cur != expect {
                return Err(cur);
            }
            let marked = cow_mark_entry(expect);
            self.set(table, index, marked);
            Ok(marked)
        }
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
                let leaf = m.alloc_leaf()?;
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
            let indices = if level == 4 { 0..2 } else { 0..512 };
            for i in indices {
                let e = m.entry(table, i);
                if level == 4 && e & FLAG_USER == 0 {
                    continue;
                }
                let live = if level == 1 {
                    leaf_live(e)
                } else {
                    e & FLAG_PRESENT != 0
                };
                if !live {
                    continue;
                }
                if level == 1 && is_alias_leaf(e) {
                    m.unshare(e & ADDRESS);
                } else {
                    destroy(m, e & ADDRESS, level - 1);
                }
            }
        }
        m.free(table);
    }
    pub(super) fn populate(
        m: &mut impl ForkMemory,
        src: u64,
        dst: u64,
        level: usize,
        cow: bool,
    ) -> Result<(), &'static str> {
        let indices = if level == 4 { 0..2 } else { 0..512 };
        for i in indices {
            populate_slot(m, src, dst, i, level, cow)?;
        }
        Ok(())
    }
    /// One slot of `populate` (split out so the Kani harness can check the
    /// per-leaf CoW/saturation logic without unrolling the 512-entry loop).
    #[inline]
    pub(super) fn populate_slot(
        m: &mut impl ForkMemory,
        src: u64,
        dst: u64,
        i: usize,
        level: usize,
        cow: bool,
    ) -> Result<(), &'static str> {
        {
            let mut e = m.entry(src, i);
            // Fork CoW (P2.4): alias a present private leaf in both trees,
            // write-protected, one more `cowref` reference, instead of
            // copying it. The source entry is re-marked with a compare-
            // exchange: a concurrent CoW break on another CPU of the parent
            // may have replaced its frame since `e` was read, in which case
            // the reference just taken is dropped and the new entry retried.
            // The caller flushes every CPU's TLB (`cow_downgrade_flush`)
            // before either side can rely on the write protection.
            if cow && level == 1 {
                let mut aliased = false;
                while cow_candidate(e) && m.cow_share(e & ADDRESS) {
                    match m.cow_mark(src, i, e) {
                        Ok(marked) => {
                            m.set(dst, i, marked);
                            aliased = true;
                            break;
                        }
                        Err(now) => {
                            // Drop the reference (frees it if a racing
                            // break already released the other mapping).
                            m.free(e & ADDRESS);
                            e = now;
                        }
                    }
                }
                if aliased {
                    return Ok(());
                }
            }
            let live = if level == 1 {
                leaf_live(e)
            } else {
                e & FLAG_PRESENT != 0
            };
            if !live || (level == 4 && e & FLAG_USER == 0) {
                return Ok(());
            }
            if e & FLAG_USER == 0
                || (level > 1 && e & FLAG_HUGE != 0)
                || (level == 1 && (PageFlags(e).is_wx_violation() || e & (1 << 8) != 0))
            {
                return Err("unsupported user mapping in serialized fork");
            }
            if level == 1 && is_alias_leaf(e) {
                // Immutable cross-tenant cache frame (never writable) or a
                // MAP_SHARED page: alias it (one more reference, W kept,
                // never CoW-marked) instead of copying 4 KiB per page.
                if m.share(e & ADDRESS) {
                    m.set(dst, i, e);
                    return Ok(());
                }
                if e & FLAG_SHM != 0 {
                    // A private copy would silently break MAP_SHARED.
                    return Err("shared memory frame reference saturated");
                }
            }
            let child = if level == 1 {
                m.alloc_leaf()?
            } else {
                m.alloc_zero()?
            };
            // A shared leaf that could not be aliased becomes a private copy.
            // A CoW leaf (from an earlier fork) copied eagerly is the child's
            // own frame: drop the CoW bits and restore its logical W.
            let entry = if level == 1 && e & FLAG_COW != 0 {
                cow_break_entry(e, child)
                    & if e & FLAG_COW_W != 0 {
                        !0
                    } else {
                        !FLAG_WRITABLE
                    }
            } else {
                // Never carry CoW soft bits (stale generation, or bit 52
                // overloaded by other leaf kinds) onto a private copy.
                child | (e & !(ADDRESS | if level == 1 { COW_SOFT } else { 0 }))
            };
            let keep = if level == 1 { !FLAG_SHARED } else { !0 };
            m.set(dst, i, entry & keep);
            if level == 1 {
                m.copy_leaf(e & ADDRESS, child);
            } else {
                populate(m, e & ADDRESS, child, level - 1, cow)?;
            }
        }
        Ok(())
    }
    /// `cow`: alias private leaves copy-on-write (live fork) instead of
    /// copying them (the serialized child, whose mappings are immutable).
    pub(super) fn clone_tree(
        m: &mut impl ForkMemory,
        src: u64,
        cow: bool,
    ) -> Result<u64, &'static str> {
        for i in 2..512 {
            if m.entry(src, i) & (FLAG_PRESENT | FLAG_USER) == FLAG_PRESENT | FLAG_USER {
                return Err("user mapping outside reserved fork slots");
            }
        }
        let dst = m.alloc_zero()?;
        // Slots 0 and 1 (user space, e.g. a 0x400000 ET_EXEC image) are
        // deep-copied by `populate`; nothing kernel lives below slot 256
        // once paging::init dropped the boot identity map. A root created
        // before that still carries it supervisor-only in slot 0: share it.
        let s0 = m.entry(src, 0);
        if s0 & (FLAG_PRESENT | FLAG_USER) == FLAG_PRESENT {
            m.set(dst, 0, s0);
        }
        // Kernel-half direct map (slots 256..511): shared, supervisor-only.
        for i in 256..512 {
            let e = m.entry(src, i);
            if e & FLAG_PRESENT != 0 {
                m.set(dst, i, e & !FLAG_USER);
            }
        }
        if let Err(e) = populate(m, src, dst, 4, cow) {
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
            x86_64::sync_cr3_pair();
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
        match clone_tree(&mut x86_64::Hardware, parent, false) {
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
        x86_64::sync_cr3_pair();
        // Free the child tables only after every CPU dropped cached walks.
        if crate::tlb::flush_all_cpus() {
            destroy(&mut x86_64::Hardware, root, 4);
        }
        OWNER.store(u64::MAX, Ordering::Relaxed);
        SERIAL_CHILD.store(0, Ordering::Release);
        Ok(())
    }
    pub(super) fn map(va: u64, bytes: &[u8], flags: PageFlags) -> Result<(), &'static str> {
        let _guard = Guard::enter()?;
        insert(&mut x86_64::Hardware, checked()?, va, bytes, flags)?;
        if !x86_64::flush_tlb(va) {
            return Err("TLB shootdown not acknowledged");
        }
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
        let child = match clone_tree(&mut x86_64::Hardware, src_pml4, true) {
            Ok(c) => c,
            Err(e) => {
                crate::kprintln!("[rust-kernel] fork clone failed: {e}");
                return None;
            }
        };
        // Fork CoW write-protected the parent's private leaves in place:
        // no CPU may keep a writable translation of a now-shared frame.
        if !x86_64::cow_downgrade_flush(src_pml4) {
            crate::kprintln!("[rust-kernel] fork CoW downgrade flush not acknowledged");
            destroy(&mut x86_64::Hardware, child, 4);
            return None;
        }
        if !x86_64::register_user_root(child) {
            destroy(&mut x86_64::Hardware, child, 4);
            return None;
        }
        Some(child)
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
        x86_64::selftest()?;
        x86_64::kpti::selftest()?;
        if x86_64::kpti::ON.load(core::sync::atomic::Ordering::Acquire) {
            crate::kprintln!(
                "[rust-kernel] KPTI selftest ok: shadow tables map only the entry allowlist; CR3 switch live"
            );
            if let Some(c) = x86_64::cr3_noflush_cycles() {
                crate::kprintln!(
                    "[bench] cr3_noflush_reload median={} cyc (KPTI pays 2 per syscall)",
                    c
                );
            }
        }
        Ok(())
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        Err("live paging self-test is unavailable on hosted targets")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Tables {
        t: std::collections::BTreeMap<u64, [u64; 512]>,
        next: u64,
    }
    impl walk::TableMemory for Tables {
        fn read(&self, table: u64, index: usize) -> u64 {
            self.t[&table][index]
        }
        fn write(&mut self, table: u64, index: usize, entry: u64) {
            self.t.get_mut(&table).unwrap()[index] = entry;
        }
        fn alloc_table(&mut self) -> Option<u64> {
            self.next += 0x1000;
            self.t.insert(self.next, [0; 512]);
            Some(self.next)
        }
    }

    #[test]
    fn prot_none_leaf_keeps_frame_but_is_not_translated() {
        use walk::TableMemory;
        let mut m = Tables::default();
        let root = m.alloc_table().unwrap();
        let (va, pa) = (0x40_0000u64, 0x30_0000u64);
        walk::map_4k_soft_in(&mut m, root, va, pa, PageFlags::USER_RW, 0).unwrap();
        let (_, old, broken) =
            walk::protect_page_in(&mut m, root, va, PageFlags::USER_NONE).unwrap();
        assert!(!broken && old & FLAG_PRESENT != 0);
        // MMU view: no translation, so usercopy and user access fault.
        assert_eq!(walk::translate_in(&m, root, va), None);
        assert!(walk::lookup_in(&m, root, va).is_none());
        // Ownership view: the frame is still held by the leaf.
        let e = walk::leaf_entry_in(&m, root, va).unwrap();
        assert_eq!(e & 0x000f_ffff_ffff_f000, pa);
        assert_eq!(e & !0x000f_ffff_ffff_f000, PageFlags::USER_NONE.0);
        let mut seen = std::vec::Vec::new();
        walk::for_each_user_leaf_in(&m, root, &mut |v, e| seen.push((v, e))).unwrap();
        assert_eq!(seen, [(va, pa | PageFlags::USER_NONE.0)]);
        // Re-protect restores the same frame and data.
        walk::protect_page_in(&mut m, root, va, PageFlags::USER_RW).unwrap();
        assert_eq!(walk::translate_in(&m, root, va), Some(pa));
        walk::protect_page_in(&mut m, root, va, PageFlags::USER_NONE).unwrap();
        // Unmap returns the frame for release.
        assert_eq!(walk::unmap_4k_in(&mut m, root, va), Some(pa));
        assert_eq!(walk::leaf_entry_in(&m, root, va), None);
        // Only the exact encoding is admitted, and never in the kernel half.
        for bad in [
            PageFlags::USER_NONE.0 | FLAG_PRESENT,
            PageFlags::USER_NONE.0 | FLAG_WRITABLE,
            FLAG_PROT_NONE | FLAG_NO_EXECUTE,
            FLAG_PROT_NONE | FLAG_USER,
        ] {
            assert!(checked_leaf_4k(va, pa, PageFlags(bad)).is_err());
        }
        assert!(checked_leaf_4k(0xffff_8000_0000_0000, pa, PageFlags::USER_NONE).is_err());
    }

    #[test]
    fn user_leaf_walk_is_ordered_and_skips_supervisor() {
        use walk::TableMemory;
        let mut m = Tables::default();
        let root = m.alloc_table().unwrap();
        let rw = PageFlags::USER_RW;
        for va in [0x7f_0000_1000u64, 0x40_0000, 0x40_1000, 0x80_0000_0000] {
            walk::map_4k_soft_in(&mut m, root, va, 0x10_0000 + (va & 0xfff_f000), rw, 0).unwrap();
        }
        // A supervisor leaf in the user half can no longer be admitted by the
        // mapper (P0.4), so forge one directly to test the walker's skip.
        walk::map_4k_soft_in(&mut m, root, 0x50_0000, 0x20_0000, rw, 0).unwrap();
        let mut t = root;
        for shift in [39, 30, 21] {
            t = m.read(t, ((0x50_0000u64 >> shift) & 511) as usize) & 0x000f_ffff_ffff_f000;
        }
        let i = ((0x50_0000u64 >> 12) & 511) as usize;
        let e = m.read(t, i);
        m.write(t, i, e & !FLAG_USER);
        let mut seen = std::vec::Vec::new();
        walk::for_each_user_leaf_in(&m, root, &mut |va, e| {
            seen.push((va, e & FLAG_WRITABLE != 0))
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                (0x40_0000, true),
                (0x40_1000, true),
                (0x7f_0000_1000, true),
                (0x80_0000_0000, true)
            ]
        );
    }

    #[test]
    fn move_page_in_moves_leaf_and_keeps_shared_bit() {
        use walk::TableMemory;
        let mut m = Tables::default();
        let root = m.alloc_table().unwrap();
        let (src, dst) = (0x80_0000_0000u64, 0x90_0020_0000u64);
        let fl = PageFlags(FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE);
        walk::map_4k_soft_in(&mut m, root, src, 0x4000_0000, fl, FLAG_SHARED).unwrap();
        assert_eq!(walk::move_page_in(&mut m, root, dst, src), Ok(None));
        let prev = walk::move_page_in(&mut m, root, src, dst).unwrap().unwrap();
        assert_eq!(prev, 0);
        assert!(walk::lookup_in(&m, root, src).is_none());
        let t = walk::lookup_in(&m, root, dst).unwrap();
        assert_eq!(
            (t.phys, t.user, t.writable, t.no_execute),
            (0x4000_0000, true, false, true)
        );
        let e = walk::unmap_4k_entry_in(&mut m, root, dst).unwrap();
        assert_ne!(e & FLAG_SHARED, 0);
        assert!(walk::move_page_in(&mut m, root, dst, dst).is_err());
    }

    /// Effective (phys, PWT, PCD, PAT, G, D, W, U, NX) of `va`, as the MMU sees it.
    fn effective(m: &Tables, root: u64, va: u64) -> Option<(u64, [bool; 8])> {
        use walk::TableMemory;
        let mut t = root;
        let (mut w, mut u, mut nx) = (true, true, false);
        for (lvl, idx) in [p4_index(va), p3_index(va), p2_index(va), p1_index(va)]
            .into_iter()
            .enumerate()
        {
            let e = m.read(t, idx);
            if e & FLAG_PRESENT == 0 {
                return None;
            }
            w &= e & FLAG_WRITABLE != 0;
            u &= e & FLAG_USER != 0;
            nx |= e & FLAG_NO_EXECUTE != 0;
            let (leaf, off, pat) = match lvl {
                1 | 2 if e & FLAG_HUGE != 0 => (
                    true,
                    if lvl == 1 { 0x3fff_ffff } else { 0x1f_ffff },
                    1 << 12,
                ),
                3 => (true, 0xfff, 1 << 7),
                _ => (false, 0, 0),
            };
            if leaf {
                // Bit 12 is PAT in huge leaves, an address bit in 4 KiB leaves.
                let addr_mask = if lvl == 3 {
                    walk::ADDR
                } else {
                    walk::ADDR & !(1 << 12)
                };
                let phys = (e & addr_mask & !off) + (va & off);
                let a = |b: u64| e & b != 0;
                return Some((
                    phys,
                    [a(1 << 3), a(1 << 4), a(pat), a(1 << 8), a(1 << 6), w, u, nx],
                ));
            }
            t = e & walk::ADDR;
        }
        None
    }

    #[test]
    fn guard_pages_split_huge_maps_without_changing_other_translations() {
        use walk::{TableMemory, guard_pages_in};
        let mut m = Tables::default();
        let root = m.alloc_table().unwrap();
        let pdpt = m.alloc_table().unwrap();
        m.write(root, 0, pdpt | 0x3);
        // [0] 1 GiB leaf: write-combining-ish PAT|PWT, global, dirty, NX.
        m.write(
            pdpt,
            0,
            0x0 | 0x1
                | 0x2
                | FLAG_HUGE
                | (1 << 12)
                | (1 << 3)
                | (1 << 8)
                | (1 << 6)
                | FLAG_NO_EXECUTE,
        );
        // [1] PD of 2 MiB leaves (uncached on odd entries).
        let pd = m.alloc_table().unwrap();
        m.write(pdpt, 1, pd | 0x3);
        for i in 0..512u64 {
            let pcd = if i % 2 == 1 { 1 << 4 } else { 0 };
            m.write(
                pd,
                i as usize,
                (0x4000_0000 + (i << 21)) | 0x3 | FLAG_HUGE | pcd,
            );
        }
        // [2] PD -> PT of 4 KiB leaves (borrowed firmware tables).
        let pd2 = m.alloc_table().unwrap();
        let pt2 = m.alloc_table().unwrap();
        m.write(pdpt, 2, pd2 | 0x3);
        m.write(pd2, 0, pt2 | 0x3);
        for i in 0..512u64 {
            m.write(pt2, i as usize, (0x9000_0000 + (i << 12)) | 0x1 | (1 << 7));
        }
        let before = m.t.clone();
        let guards = [
            0x0012_3000,
            0x0012_5000,
            0x4000_0000 + 0x20_0000 * 3 + 0x7000,
            0x8000_0000 + 0x1000,
        ];
        let new_pdpt = guard_pages_in(&mut m, pdpt, &guards).unwrap();
        // Borrowed (firmware) tables are never written.
        for (addr, table) in &before {
            assert_eq!(&m.t[addr], table, "borrowed table {addr:#x} mutated");
        }
        let root2 = m.alloc_table().unwrap();
        m.write(root2, 0, new_pdpt | 0x3);
        for &g in &guards {
            assert!(effective(&m, root, g).is_some());
            assert_eq!(effective(&m, root2, g), None, "guard {g:#x} still mapped");
        }
        // Every other page in the touched 2 MiB regions and a stride elsewhere.
        let mut probes = std::vec::Vec::new();
        for &g in &guards {
            let base = g & !0x1f_ffff;
            probes.extend((0..512).map(|i| base + i * 0x1000));
        }
        probes.extend((0..3 * 512).map(|i| i * 0x20_0000 + 0x3000));
        for va in probes {
            if guards.contains(&va) {
                continue;
            }
            assert_eq!(
                effective(&m, root, va),
                effective(&m, root2, va),
                "va {va:#x}"
            );
        }
        assert!(guard_pages_in(&mut m, pdpt, &[0x0012_3001]).is_err());
        assert!(guard_pages_in(&mut m, pdpt, &[0x80_0000_0000]).is_err());
        assert!(guard_pages_in(&mut m, pdpt, &[0xC000_0000]).is_err()); // unmapped
    }

    #[test]
    fn occupied_mask_matches_per_page_walk() {
        use walk::{
            TableMemory, leaf_entry_in, map_4k_in, occupied_mask_in, protect_page_in, translate_in,
        };
        let mut m = Tables::default();
        let root = m.alloc_table().unwrap();
        let base = 0x40_0000u64 - 8 * 4096; // window can straddle a 2 MiB boundary
        for (k, f) in [
            (0u64, PageFlags::USER_RO),
            (3, PageFlags::USER_RX),
            (9, PageFlags::USER_RW),
            (15, PageFlags::USER_RO),
        ] {
            map_4k_in(&mut m, root, base + k * 4096, 0x100_0000 + k * 4096, f).unwrap();
        }
        for start in [base, base + 4096, base + 8 * 4096, 0x40_0000, 0x7f00_0000] {
            for n in [1u64, 7, 16, 64] {
                let mask = occupied_mask_in(&m, root, start, n);
                for i in 0..n {
                    let va = start + i * 4096;
                    let want = translate_in(&m, root, va).is_some()
                        || leaf_entry_in(&m, root, va).is_some();
                    assert_eq!(mask >> i & 1 == 1, want, "start={start:#x} i={i}");
                }
                if n < 64 {
                    assert_eq!(mask >> n, 0);
                }
            }
        }
        // A PROT_NONE leaf counts as occupied (it is not `translate`-visible).
        let pn = base + 5 * 4096;
        map_4k_in(&mut m, root, pn, 0x200_0000, PageFlags::USER_RO).unwrap();
        assert!(protect_page_in(&mut m, root, pn, PageFlags::USER_NONE).is_some());
        assert_eq!(translate_in(&m, root, pn), None);
        assert_eq!(occupied_mask_in(&m, root, base, 16) >> 5 & 1, 1);
        assert_eq!(occupied_mask_in(&m, root, base, 0), 0);
    }

    #[test]
    fn absent_span_skips_exactly_the_unpopulated_region() {
        use walk::{TableMemory, absent_span_pages, map_4k_in};
        let mut m = Tables::default();
        let root = m.alloc_table().unwrap();
        let va = 0x4000_0000_0000u64 + 0x20_0000 * 3 + 0x5000;
        // Empty root: skip to the end of the 512 GiB PML4 slot.
        assert_eq!(
            absent_span_pages(&m, root, va),
            (0x80_0000_0000 - (va % 0x80_0000_0000)) / 4096
        );
        map_4k_in(&mut m, root, va, 0x9000_0000, PageFlags::USER_RW).unwrap();
        // Leaf table exists: never skip (even for absent leaves in it).
        assert_eq!(absent_span_pages(&m, root, va), 0);
        assert_eq!(absent_span_pages(&m, root, va + 0x1000), 0);
        // Next 2 MiB has no PDE: skip exactly to its end.
        let next = (va | 0x1f_ffff) + 1 + 0x3000;
        assert_eq!(absent_span_pages(&m, root, next), 512 - 3);
        // Skipping never passes a mapped page.
        let mut p = va - 0x20_0000 * 3;
        let mut seen = false;
        while p < va + 0x40_0000 {
            seen |= p == va;
            p += absent_span_pages(&m, root, p).max(1) * 4096;
        }
        assert!(seen);
        assert_eq!(absent_span_pages(&m, root, va + 1), 0);
    }

    #[test]
    fn mapping_admission_rejects_address_injection_and_invalid_inputs() {
        let va = crate::uaccess::USER_MIN;
        let frame = 0x2000;
        assert_eq!(
            checked_leaf_4k(va, frame, PageFlags::USER_RW),
            Ok(0x2000 | PageFlags::USER_RW.0)
        );
        for flags in [0x1000, FLAG_HUGE, 1 << 8, 1 << 59, 1 << 62] {
            assert!(checked_leaf_4k(va, frame, PageFlags(PageFlags::USER_RW.0 | flags)).is_err());
        }
        for addr in [0, 1, 0x2001, 1 << 52, 1 << 63] {
            assert!(checked_leaf_4k(va, addr, PageFlags::USER_RW).is_err());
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
        for addr in [
            0,
            0x1000,
            va,
            crate::uaccess::USER_MAX,
            0x0000_7fff_ffff_f000,
        ] {
            assert!(checked_leaf_4k(addr, frame, PageFlags::KERNEL_RW).is_err());
            assert!(checked_leaf_4k(addr, frame, PageFlags::KERNEL_RO).is_err());
        }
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
#[path = "paging_cost_proofs.rs"]
mod paging_cost_proofs;

#[cfg(kani)]
mod mapping_proofs {
    use super::walk::*;
    use super::*;

    /// Bounded model: `N` table frames at 0x1000*(k+1). Frame 0 is the root.
    /// Any access to a non-table address is a proof failure, so the walker is
    /// proved never to treat a data frame (or arbitrary entry bits) as a table.
    const N: usize = 7;
    const C: usize = 8;
    /// Sparse cells: unwritten entries read as zero (fresh tables are zeroed).
    struct Model {
        key: [(u64, usize); C],
        val: [u64; C],
        n: usize,
        used: usize,
    }
    impl Model {
        fn new() -> Self {
            Self {
                key: [(0, 0); C],
                val: [0; C],
                n: 0,
                used: 1,
            }
        }
        fn check(&self, table: u64, index: usize) {
            assert!(table % 4096 == 0 && table >= 0x1000);
            assert!(table / 0x1000 <= self.used as u64 && index < 512);
        }
    }
    impl TableMemory for Model {
        fn read(&self, table: u64, index: usize) -> u64 {
            self.check(table, index);
            let mut k = 0;
            while k < self.n {
                if self.key[k] == (table, index) {
                    return self.val[k];
                }
                k += 1;
            }
            0
        }
        fn write(&mut self, table: u64, index: usize, entry: u64) {
            self.check(table, index);
            let mut k = 0;
            while k < self.n {
                if self.key[k] == (table, index) {
                    self.val[k] = entry;
                    return;
                }
                k += 1;
            }
            assert!(self.n < C);
            self.key[self.n] = (table, index);
            self.val[self.n] = entry;
            self.n += 1;
        }
        fn alloc_table(&mut self) -> Option<u64> {
            if self.used == N || kani::any() {
                return None; // nondeterministic OOM at every allocation
            }
            self.used += 1;
            Some(0x1000 * self.used as u64)
        }
    }
    const ROOT: u64 = 0x1000;

    /// Data frames are outside the table pool (ownership precondition).
    fn any_data_frame() -> u64 {
        let pa: u64 = kani::any();
        kani::assume(pa > 0x1000 * N as u64);
        pa
    }

    fn any_page() -> u64 {
        let va: u64 = kani::any();
        kani::assume(va & 4095 == 0);
        va
    }

    /// @proves_module:paging
    /// Production `user_root_entry` (every slot of `create_user_pml4`): for
    /// any kernel root, a fresh user root has no USER bit in the kernel half
    /// (PML4[256..511]), so Ring 3 can never reach a kernel mapping through
    /// it, and the user half 0..255 starts empty (no kernel entry leaks in).
    /// Kernel-half entries are otherwise shared bit-for-bit.
    /// @proves_module:paging
    /// MAP_SHARED (`FLAG_SHM`) leaves: live fork never CoW-marks an alias
    /// leaf (it aliases it with W kept), and the soft-bit admission keeps
    /// the CAS invariant: a writable `FLAG_SHARED` leaf is always `FLAG_SHM`.
    /// (Freeing only at refcount 0 is `shared_refs::step`, proved there.)
    #[kani::proof]
    fn prove_shm_leaves_never_cow_marked() {
        let e: u64 = kani::any();
        if is_alias_leaf(e) {
            assert!(!cow_candidate(e));
        }
        let (soft, flags): (u64, u64) = (kani::any(), kani::any());
        if soft_bits_admitted(soft, flags) && soft & FLAG_SHARED != 0 {
            assert!(soft & FLAG_COW == 0);
            if flags & FLAG_WRITABLE != 0 {
                assert!(soft & FLAG_SHM != 0);
            }
            assert!(is_alias_leaf(soft | flags));
        }
    }

    /// @proves_module:paging
    /// `protect_page_in` keeps a `FLAG_SHM` leaf shared (never broken or
    /// CoW-marked) for any accepted request, and grants W when asked.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_protect_keeps_shm_leaf_shared() {
        let mut m = Model::new();
        let va = any_page();
        let frame = any_data_frame();
        let init = PageFlags(kani::any());
        kani::assume(map_4k_soft_in(&mut m, ROOT, va, frame, init, FLAG_SHARED | FLAG_SHM).is_ok());
        let flags = PageFlags(kani::any());
        if let Some(r) = protect_page_in(&mut m, ROOT, va, flags) {
            assert!(!r.2, "shm leaf must never be CoW-broken");
            let e = leaf_entry_in(&m, ROOT, va);
            if flags.0 & FLAG_PRESENT != 0 {
                let e = e.unwrap();
                assert!(e & (FLAG_SHARED | FLAG_SHM) == FLAG_SHARED | FLAG_SHM);
                assert!(e & FLAG_COW == 0);
                assert_eq!(e & FLAG_WRITABLE, flags.0 & FLAG_WRITABLE);
            }
        }
    }

    #[kani::proof]
    fn prove_user_root_kernel_half_supervisor_only() {
        let i: usize = kani::any();
        kani::assume(i < 512);
        let k: u64 = kani::any();
        let e = super::user_root_entry(i, k);
        if i >= 256 {
            assert!(e & FLAG_USER == 0);
            assert!(e == k & !FLAG_USER);
        } else {
            assert!(e == 0);
        }
    }

    /// @proves_module:paging
    /// Production `walk::move_page_in` (per-page body of `paging::move_range`,
    /// Linux `move_ptes`): frame conservation. On success the frame, flags and
    /// user/NX permissions appear at `dst` and `src` is unmapped; on any
    /// failure (nondeterministic table OOM) `src` is exactly as before.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_move_page_conserves_frame() {
        let mut m = Model::new();
        let src = any_page();
        let dst = any_page();
        let frame = any_data_frame();
        let init = PageFlags(kani::any());
        let soft: u64 = if kani::any() { FLAG_SHARED } else { 0 };
        kani::assume(map_4k_soft_in(&mut m, ROOT, src, frame, init, soft).is_ok());
        let before = lookup_in(&m, ROOT, src).unwrap();
        match move_page_in(&mut m, ROOT, src, dst) {
            Ok(Some(prev)) => {
                assert!(prev == 0); // dst was empty in this model
                assert!(lookup_in(&m, ROOT, src).is_none());
                assert!(lookup_in(&m, ROOT, dst) == Some(before));
            }
            Ok(None) => panic!("present source reported absent"),
            Err(_) => assert!(lookup_in(&m, ROOT, src) == Some(before)),
        }
    }

    /// @proves_module:paging
    /// Production `walk::protect_page_in` (the per-page body of
    /// `paging::protect_range`, boar ca7f275): a leaf installed by
    /// `map_4k_soft_in(.., FLAG_SHARED)` is never writable afterwards, for any
    /// requested flags. Write requests unmap it and report `broken`; other
    /// requests keep the frame and the shared bit. Unrelated pages are untouched.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_protect_range_never_makes_shared_leaf_writable() {
        let mut m = Model::new();
        let va = any_page();
        let frame = any_data_frame();
        let init = PageFlags(kani::any());
        // `map_4k_shared` refuses writable flags (inductive base case).
        kani::assume(init.0 & FLAG_WRITABLE == 0);
        kani::assume(map_4k_soft_in(&mut m, ROOT, va, frame, init, FLAG_SHARED).is_ok());
        let flags = PageFlags(kani::any());
        let before = leaf_entry_in(&m, ROOT, va).unwrap();
        let Some(r) = protect_page_in(&mut m, ROOT, va, flags) else {
            // Refused flags leave the leaf exactly as it was.
            assert_eq!(leaf_entry_in(&m, ROOT, va), Some(before));
            return;
        };
        assert_eq!(r.0, va);
        assert!(r.1 & FLAG_SHARED != 0);
        // Leaves may be PROT_NONE (non-present, invisible to `lookup_in`):
        // check the raw leaf, which must never carry hardware W.
        match leaf_entry_in(&m, ROOT, va) {
            Some(e) => {
                assert!(e & FLAG_WRITABLE == 0, "shared leaf became writable");
                assert_eq!(e & ADDR, frame);
                assert!(!r.2);
            }
            None => assert!(r.2 && flags.0 & FLAG_WRITABLE != 0),
        }
        if let Some(t) = lookup_in(&m, ROOT, va) {
            assert!(!t.writable);
        }
    }

    /// @proves_module:paging
    /// PROT_NONE round trip (574a619) on production `protect_page_in`: from any
    /// admitted private user leaf, `mprotect(PROT_NONE)` leaves an entry that
    /// is never hardware-present, still holds the same frame (live for
    /// fork/unmap/teardown), and is absent to `lookup_in`/`translate_in` (so
    /// usercopy, which walks through them, faults). Protecting back to the
    /// original flags restores the exact prior leaf entry and translation.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_user_none_round_trip() {
        let mut m = Model::new();
        let va = any_page();
        let frame = any_data_frame();
        let init = PageFlags(kani::any());
        kani::assume(init.0 & FLAG_USER != 0 && init != PageFlags::USER_NONE);
        kani::assume(map_4k_soft_in(&mut m, ROOT, va, frame, init, 0).is_ok());
        let e0 = leaf_entry_in(&m, ROOT, va).unwrap();
        let t0 = lookup_in(&m, ROOT, va).unwrap();
        let r = protect_page_in(&mut m, ROOT, va, PageFlags::USER_NONE).unwrap();
        assert_eq!((r.0, r.1, r.2), (va, e0, false));
        let e1 = leaf_entry_in(&m, ROOT, va).unwrap();
        assert!(e1 & FLAG_PRESENT == 0, "PROT_NONE leaf is hardware-present");
        assert_eq!(e1 & ADDR, frame, "PROT_NONE leaf lost its frame");
        assert_eq!(e1 & !ADDR, PageFlags::USER_NONE.0);
        let off: u64 = kani::any::<u64>() & 4095;
        assert!(lookup_in(&m, ROOT, va | off).is_none());
        assert!(translate_in(&m, ROOT, va | off).is_none());
        let back = protect_page_in(&mut m, ROOT, va, init).unwrap();
        assert_eq!((back.1, back.2), (e1, false));
        assert_eq!(leaf_entry_in(&m, ROOT, va), Some(e0));
        let t = lookup_in(&m, ROOT, va).unwrap();
        assert_eq!(
            (t.phys, t.user, t.writable, t.no_execute),
            (t0.phys, t0.user, t0.writable, t0.no_execute)
        );
    }

    /// @proves_module:paging
    /// Production `walk::map_4k_in` (used by `paging::map_4k`): on success the
    /// requested page translates to exactly the frame with effective W^X, U iff
    /// requested, and no other page becomes mapped. On failure nothing is mapped.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_map_4k_exact_effect_and_wx() {
        let mut m = Model::new();
        let va = any_page();
        let frame = any_data_frame();
        let flags = PageFlags(kani::any());
        let off: u64 = kani::any::<u64>() & 4095;
        let other: u64 = kani::any();
        kani::assume(other >> 12 != va >> 12);
        let r = map_4k_in(&mut m, ROOT, va, frame, flags);
        assert_eq!(lookup_in(&m, ROOT, other), None);
        match r {
            Ok(_) => {
                let t = lookup_in(&m, ROOT, va | off).unwrap();
                assert_eq!(t.phys, frame | off);
                assert!(!(t.writable && !t.no_execute), "effective W^X");
                assert_eq!(t.user, flags.0 & FLAG_USER != 0);
                assert_eq!(t.writable, flags.0 & FLAG_WRITABLE != 0);
                if t.user {
                    assert!(crate::uaccess::is_valid_user_range(va, 4096));
                }
            }
            Err(_) => assert_eq!(lookup_in(&m, ROOT, va | off), None),
        }
    }

    /// @proves_module:paging
    /// Non-interference: installing a second mapping (possibly sharing ancestor
    /// tables) never changes the frame or the W/NX permissions of an existing one,
    /// and a kernel mapping never becomes user-accessible because of a user map.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_map_4k_preserves_other_mappings() {
        let mut m = Model::new();
        let (va1, f1, fl1) = (any_page(), any_data_frame(), PageFlags(kani::any()));
        kani::assume(map_4k_in(&mut m, ROOT, va1, f1, fl1).is_ok());
        let before = lookup_in(&m, ROOT, va1).unwrap();
        let va2 = any_page();
        kani::assume(va2 != va1);
        let _ = map_4k_in(&mut m, ROOT, va2, any_data_frame(), PageFlags(kani::any()));
        let after = lookup_in(&m, ROOT, va1).unwrap();
        assert_eq!(after.phys, before.phys);
        assert_eq!(after.writable, before.writable);
        assert_eq!(after.no_execute, before.no_execute);
        // Kernel 4K leaves (U clear) stay supervisor-only regardless of ancestor promotion.
        assert_eq!(after.user, before.user);
    }

    /// @proves_module:paging
    /// `walk::unmap_4k_in` (same walk as `unmap_4k_entry_in`, used by `paging::unmap_4k`) returns exactly the mapped
    /// frame, removes only the target page, and leaves every other mapping intact.
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_unmap_4k_exact_effect() {
        let mut m = Model::new();
        let (va1, f1) = (any_page(), any_data_frame());
        let (va2, f2) = (any_page(), any_data_frame());
        kani::assume(va1 != va2);
        kani::assume(map_4k_in(&mut m, ROOT, va1, f1, PageFlags::USER_RW).is_ok());
        kani::assume(map_4k_in(&mut m, ROOT, va2, f2, PageFlags::USER_RO).is_ok());
        let target: u64 = kani::any();
        let r = unmap_4k_in(&mut m, ROOT, target);
        if target == va1 {
            assert_eq!(r, Some(f1));
            assert_eq!(lookup_in(&m, ROOT, va1), None);
            assert_eq!(translate_in(&m, ROOT, va2), Some(f2));
        } else if target == va2 {
            assert_eq!(r, Some(f2));
            assert_eq!(translate_in(&m, ROOT, va1), Some(f1));
        } else {
            assert_eq!(r, None);
            assert_eq!(translate_in(&m, ROOT, va1), Some(f1));
            assert_eq!(translate_in(&m, ROOT, va2), Some(f2));
        }
    }

    #[kani::proof]
    fn prove_leaf_admission_exact_contract() {
        let va: u64 = kani::any();
        let pa: u64 = kani::any();
        let bits: u64 = kani::any();
        let canonical = va >> 47 == 0 || va >> 47 == 0x1ffff;
        let valid_pa = pa != 0 && pa < (1 << 52) && pa % 4096 == 0;
        let known_flags = bits & !(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE) == 0;
        let wx_ok = bits & FLAG_WRITABLE == 0 || bits & FLAG_NO_EXECUTE != 0;
        let in_user_range =
            va >= crate::uaccess::USER_MIN && va as u128 + 4096 <= crate::uaccess::USER_MAX as u128;
        // USER iff lower half (and then within the supported user range).
        let user_ok = if bits & FLAG_USER != 0 {
            in_user_range
        } else {
            va >= 0x0000_8000_0000_0000
        };
        // The single non-present leaf: exactly PROT_NONE|USER|NX in user range.
        let prot_none = bits == PageFlags::USER_NONE.0;
        let expected = canonical
            && va % 4096 == 0
            && valid_pa
            && if prot_none {
                in_user_range
            } else {
                known_flags && wx_ok && user_ok
            };
        let result = checked_leaf_4k(va, pa, PageFlags(bits));
        assert_eq!(result.is_ok(), expected);
        if let Ok(leaf) = result {
            if prot_none {
                assert_eq!(leaf, pa | bits);
                assert!(leaf & FLAG_PRESENT == 0 && leaf & FLAG_WRITABLE == 0);
            } else {
                assert_eq!(leaf, pa | bits | FLAG_PRESENT);
            }
        }
    }

    #[kani::proof]
    fn prove_leaf_flags_cannot_change_physical_address() {
        let va: u64 = kani::any();
        let pa: u64 = kani::any();
        let flags = PageFlags(kani::any());
        if let Ok(leaf) = checked_leaf_4k(va, pa, flags) {
            assert_eq!(leaf & 0x000f_ffff_ffff_f000, pa);
            if flags == PageFlags::USER_NONE {
                assert_eq!(leaf, pa | PageFlags::USER_NONE.0);
            } else {
                assert_eq!(leaf & 7, flags.0 & 7 | FLAG_PRESENT);
                assert_eq!(leaf & FLAG_NO_EXECUTE, flags.0 & FLAG_NO_EXECUTE);
                assert_eq!(leaf & !(0x000f_ffff_ffff_f000 | 7 | FLAG_NO_EXECUTE), 0);
            }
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
        /// Extra references taken on shared frames by fork aliases.
        shared: BTreeMap<u64, u32>,
        /// Extra CoW mappings per private frame (`cowref` model).
        cow: BTreeMap<u64, u32>,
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
            // `cowref::put` in `mm::dealloc_frame`: drop an extra mapping first.
            if let Some(c) = self.cow.get_mut(&f) {
                *c -= 1;
                if *c == 0 {
                    self.cow.remove(&f);
                }
                return;
            }
            assert!(self.pages.remove(&f).is_some(), "double free");
        }
        fn cow_share(&mut self, f: u64) -> bool {
            *self.cow.entry(f).or_default() += 1;
            true
        }
        fn share(&mut self, f: u64) -> bool {
            *self.shared.entry(f).or_default() += 1;
            true
        }
        fn unshare(&mut self, f: u64) {
            let c = self
                .shared
                .get_mut(&f)
                .expect("unshare of an unshared frame");
            *c -= 1;
            if *c == 0 {
                self.shared.remove(&f);
            }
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
        m.set(root, 0, 0xabc001); // early-boot supervisor identity slot, absent from allocator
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
            assert!(clone_tree(&mut m, root, false).is_err());
            assert_eq!(before, m.pages);
        }
        m.remaining = 6;
        let child = clone_tree(&mut m, root, false).unwrap();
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
        // Shared read-only cache leaves are aliased (one more reference, no
        // copy); destroying the clone drops exactly that reference.
        m.remaining = 1;
        let shared = m.alloc_zero().unwrap();
        m.set(table, 3, shared | PageFlags::USER_RO.0 | FLAG_SHARED);
        let before = m.pages.clone();
        m.remaining = 6;
        let child = clone_tree(&mut m, root, false).unwrap();
        let mut ct = child;
        for _ in 0..3 {
            ct = m.entry(ct, 1) & !4095;
        }
        assert_eq!(m.entry(ct, 3), m.entry(table, 3));
        assert_eq!(m.shared.get(&shared), Some(&1));
        destroy(&mut m, child, 4);
        assert_eq!(m.pages, before);
        assert!(m.shared.is_empty());
        m.set(table, 3, 0);
        m.free(shared);
        // A later unsupported global mapping must also unwind a previously copied leaf.
        m.set(table, 2, other | PageFlags::USER_RX.0 | (1 << 8));
        let before = m.pages.clone();
        m.remaining = 100;
        assert!(clone_tree(&mut m, root, false).is_err());
        assert_eq!(before, m.pages);
    }
    #[test]
    fn cow_entries_never_writable_and_break_clears_soft_bits() {
        let rw = 0x5000 | PageFlags::USER_RW.0;
        let a = cow_mark_entry(rw);
        assert_eq!(
            a & (FLAG_WRITABLE | FLAG_COW | FLAG_COW_W),
            FLAG_COW | FLAG_COW_W
        );
        let b = cow_mark_entry(a);
        assert_ne!(a, b, "re-marking must bump the generation (ABA)");
        assert_eq!(b & !COW_GEN_MASK, a & !COW_GEN_MASK);
        let ro = cow_mark_entry(0x5000 | PageFlags::USER_RX.0);
        assert_eq!(ro & (FLAG_WRITABLE | FLAG_COW_W), 0);
        let mut g = a;
        for _ in 0..200 {
            g = cow_mark_entry(g);
            assert_eq!(g & FLAG_WRITABLE, 0);
            assert_eq!(g & 0x000f_ffff_ffff_f000, 0x5000);
        }
        let w = cow_break_entry(b, 0x9000);
        assert_eq!(w & COW_SOFT, 0);
        assert_eq!(w, 0x9000 | PageFlags::USER_RW.0);
    }
    #[test]
    fn fork_cow_aliases_private_leaves_without_copying() {
        let mut m = Memory {
            remaining: 100,
            ..Default::default()
        };
        let root = m.alloc_zero().unwrap();
        let mut table = root;
        for _ in 0..3 {
            let sub = m.alloc_zero().unwrap();
            m.set(table, 1, sub | 7);
            table = sub;
        }
        let leaf = m.alloc_zero().unwrap();
        m.set(table, 1, leaf | PageFlags::USER_RW.0);
        m.set(leaf, 20, 123);
        let text = m.alloc_zero().unwrap();
        m.set(table, 2, text | PageFlags::USER_RX.0);
        let none = m.alloc_zero().unwrap();
        m.set(
            table,
            3,
            none | FLAG_PROT_NONE | FLAG_USER | FLAG_NO_EXECUTE,
        );
        let pages_before = m.pages.len();
        // Root + 3 tables + one copy of the PROT_NONE leaf: no data copies.
        m.remaining = 5;
        let child = clone_tree(&mut m, root, true).unwrap();
        assert_eq!(m.pages.len(), pages_before + 5);
        let mut ct = child;
        for _ in 0..3 {
            ct = m.entry(ct, 1) & !4095;
        }
        for (i, f, w) in [(1, leaf, FLAG_COW_W), (2, text, 0)] {
            let (p, c) = (m.entry(table, i), m.entry(ct, i));
            assert_eq!(p, c, "parent and child share one marked entry");
            assert_eq!(p & 0x000f_ffff_ffff_f000, f);
            assert_eq!(p & (FLAG_WRITABLE | FLAG_COW | FLAG_COW_W), FLAG_COW | w);
            assert_eq!(m.cow.get(&f), Some(&1));
        }
        assert_ne!(m.entry(ct, 3) & 0x000f_ffff_ffff_f000, none);
        // Second fork of an already-CoW parent: one more reference each.
        m.remaining = 5;
        let child2 = clone_tree(&mut m, root, true).unwrap();
        assert_eq!(m.cow.get(&leaf), Some(&2));
        destroy(&mut m, child, 4);
        destroy(&mut m, child2, 4);
        assert!(m.cow.is_empty(), "destroy drops exactly the aliases");
        assert_eq!(m.pages.len(), pages_before);
        assert_eq!(m.entry(leaf, 20), 123);
    }
    #[test]
    fn fork_aliases_writable_shm_leaves_without_cow() {
        let mut m = Memory {
            remaining: 100,
            ..Default::default()
        };
        let root = m.alloc_zero().unwrap();
        let mut table = root;
        for _ in 0..3 {
            let sub = m.alloc_zero().unwrap();
            m.set(table, 1, sub | 7);
            table = sub;
        }
        let shm = m.alloc_zero().unwrap();
        let e = shm | PageFlags::USER_RW.0 | FLAG_SHARED | FLAG_SHM;
        m.set(table, 4, e);
        m.set(shm, 7, 42);
        let pages_before = m.pages.len();
        for cow in [true, false] {
            m.remaining = 4;
            let child = clone_tree(&mut m, root, cow).unwrap();
            let mut ct = child;
            for _ in 0..3 {
                ct = m.entry(ct, 1) & !4095;
            }
            // Same frame, still writable, never CoW-marked, parent untouched.
            assert_eq!(m.entry(table, 4), e);
            assert_eq!(m.entry(ct, 4), e);
            assert_eq!(m.shared.get(&shm), Some(&1));
            assert!(m.cow.is_empty());
            m.set(shm, 7, 43);
            destroy(&mut m, child, 4);
            assert!(m.shared.is_empty(), "destroy drops the alias reference");
            assert_eq!(m.pages.len(), pages_before);
        }
        assert_eq!(m.entry(shm, 7), 43);
        // Admission: writable FLAG_SHARED needs FLAG_SHM; FLAG_SHM never
        // with CoW; FLAG_COW_W alone (bit 52) still fine on a CoW leaf.
        let rw = PageFlags::USER_RW.0;
        assert!(!soft_bits_admitted(FLAG_SHARED, rw));
        assert!(soft_bits_admitted(FLAG_SHARED | FLAG_SHM, rw));
        assert!(!soft_bits_admitted(FLAG_SHARED | FLAG_SHM | FLAG_COW, 0));
        assert!(soft_bits_admitted(FLAG_COW | FLAG_COW_W, 0));
        assert!(!soft_bits_admitted(FLAG_COW, rw));
        assert!(is_alias_leaf(e) && !cow_candidate(e));
        // Unmapping an SHM leaf never yields a SharedFrame handle.
        assert!(!hands_out_shared(e));
        assert!(hands_out_shared(shm | PageFlags::USER_RO.0 | FLAG_SHARED));
        assert_eq!(reclaim_leaf(e, true), Reclaim::Shared(shm));
    }
}

/// PCID assignment for user roots (KPTI/PCID milestone).
///
/// Each root from `create_user_pml4` owns one kernel PCID `k` in
/// `1..=MAX_KPCID`; its KPTI user partner is `k | tlb::KPTI_USER_PCID_BIT`
/// (<= 0xfff, see tlb `prove_local_dual_covers_kpti_pair`). Every other root
/// (kernel root, serialized-fork child) uses PCID 0 and is always loaded
/// without NOFLUSH, so it never reuses stale entries.
///
/// NOFLUSH soundness: a root's PCID entries go stale only through (1) changes
/// to that root, which happen only while it is active and are shot down on
/// every CPU that ever loaded a user root with an all-PCID responder flush,
/// or (2) PCID reuse, which happens only after `destroy_user_pml4`'s
/// acknowledged all-PCID `flush_all_cpus_scoped` (`release` is called after
/// it; a failed shootdown leaks the root and keeps its PCID).
pub mod pcid {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// Highest kernel PCID (bit 11 is the KPTI user partner bit).
    pub const MAX_KPCID: u16 = crate::tlb::KPTI_USER_PCID_BIT - 1;
    const SLOTS: usize = MAX_KPCID as usize + 1;

    /// Open-addressed table: slot `p` (1..SLOTS) holds the root owning PCID `p`.
    pub struct Table {
        roots: [AtomicU64; SLOTS],
        /// KPTI shadow root of the root in the same slot (0 = none).
        shadows: [AtomicU64; SLOTS],
    }

    impl Table {
        pub const fn new() -> Self {
            Self {
                roots: [const { AtomicU64::new(0) }; SLOTS],
                shadows: [const { AtomicU64::new(0) }; SLOTS],
            }
        }

        fn home(root: u64) -> usize {
            1 + ((root >> 12) as usize).wrapping_mul(0x9E37_79B1) % (SLOTS - 1)
        }

        /// Probe order from `root`'s home slot over 1..SLOTS.
        fn probe(root: u64) -> impl Iterator<Item = usize> {
            let h = Self::home(root);
            (0..SLOTS - 1).map(move |i| 1 + (h - 1 + i) % (SLOTS - 1))
        }

        /// Give `root` a PCID (0 when all are taken: always-flush fallback).
        pub fn assign(&self, root: u64) -> u16 {
            if root == 0 {
                return 0;
            }
            if let Some(p) = self.lookup(root) {
                return p;
            }
            for s in Self::probe(root) {
                if self.roots[s]
                    .compare_exchange(0, root, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    return s as u16;
                }
            }
            0
        }

        /// PCID of `root`, if assigned.
        #[inline]
        pub fn lookup(&self, root: u64) -> Option<u16> {
            if root == 0 {
                return None;
            }
            Self::probe(root)
                .find(|&s| self.roots[s].load(Ordering::Acquire) == root)
                .map(|s| s as u16)
        }

        /// Attach KPTI shadow `s` to `root` (which must hold a PCID).
        pub fn set_shadow(&self, root: u64, s: u64) -> bool {
            match self.lookup(root) {
                Some(p) => {
                    self.shadows[p as usize].store(s, Ordering::Release);
                    true
                }
                None => false,
            }
        }

        /// KPTI shadow of `root` (0 = none).
        #[inline]
        pub fn shadow(&self, root: u64) -> u64 {
            self.lookup(root)
                .map_or(0, |p| self.shadows[p as usize].load(Ordering::Acquire))
        }

        /// Free `root`'s PCID, returning its KPTI shadow (0 = none) for the
        /// caller to free. Caller: after an acknowledged all-PCID flush.
        pub fn release(&self, root: u64) -> u64 {
            if let Some(p) = self.lookup(root) {
                let s = self.shadows[p as usize].swap(0, Ordering::AcqRel);
                let _ = self.roots[p as usize].compare_exchange(
                    root,
                    0,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
                return s;
            }
            0
        }
    }

    pub static TABLE: Table = Table::new();

    /// CR3 NOFLUSH bit (only legal with CR4.PCIDE=1).
    pub const CR3_NOFLUSH: u64 = 1 << 63;

    /// CR3 value loading `root` (4 KiB-aligned) with PCID `p`.
    #[inline]
    pub const fn cr3_value(root: u64, p: u16, pcide: bool) -> u64 {
        if !pcide || p == 0 {
            root
        } else {
            root | p as u64 | CR3_NOFLUSH
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        extern crate std;

        #[test]
        fn assign_lookup_release_reuse() {
            let t = std::boxed::Box::new(Table::new());
            let a = t.assign(0x1000);
            let b = t.assign(0x2000);
            assert!(a >= 1 && a <= MAX_KPCID && b >= 1 && b <= MAX_KPCID && a != b);
            assert_eq!(t.assign(0x1000), a);
            assert_eq!(t.lookup(0x2000), Some(b));
            assert_eq!(t.lookup(0x3000), None);
            t.release(0x1000);
            assert_eq!(t.lookup(0x1000), None);
            assert_eq!(t.lookup(0x2000), Some(b), "release keeps others findable");
            assert_eq!(t.assign(0), 0);
        }

        #[test]
        fn exhaustion_falls_back_to_zero_and_partners_fit() {
            let t = std::boxed::Box::new(Table::new());
            let mut seen = std::collections::HashSet::new();
            for i in 1..=MAX_KPCID as u64 {
                let p = t.assign(i << 12);
                assert!(p != 0 && seen.insert(p));
                assert!(p | crate::tlb::KPTI_USER_PCID_BIT <= 0xfff);
            }
            assert_eq!(t.assign(0xdead_0000), 0);
            t.release(5 << 12);
            assert_ne!(t.assign(0xdead_0000), 0);
        }

        #[test]
        fn cr3_values() {
            assert_eq!(cr3_value(0x5000, 7, false), 0x5000);
            assert_eq!(cr3_value(0x5000, 0, true), 0x5000);
            assert_eq!(cr3_value(0x5000, 7, true), 0x5007 | CR3_NOFLUSH);
        }
    }
}

#[cfg(kani)]
mod fork_cow_proofs {
    use super::fork_tree::*;
    use super::*;

    const SRC: u64 = 0x1000;
    const DST: u64 = 0x2000;
    const NEW: u64 = 0x3000;
    const ADDR: u64 = 0x000F_FFFF_FFFF_F000;

    /// One level-1 source table holding a single arbitrary entry at index 0
    /// (the rest empty), a zeroed child table, and a nondeterministic
    /// `cowref` (refusal = saturation) and allocator (OOM).
    struct Fork {
        // Only index 0 is modelled; every other slot of both tables is empty
        // (scalars keep the 512-step loop cheap for CBMC).
        src: u64,
        dst: u64,
        share_ok: bool,
        shared: u32,
        allocated: bool,
        copied: Option<(u64, u64)>,
        freed: u32,
    }
    impl ForkMemory for Fork {
        fn alloc_zero(&mut self) -> Result<u64, &'static str> {
            if self.allocated || kani::any() {
                return Err("oom");
            }
            self.allocated = true;
            Ok(NEW)
        }
        fn entry(&self, t: u64, i: usize) -> u64 {
            match (t, i) {
                (SRC, 0) => self.src,
                (DST, 0) => self.dst,
                (SRC | DST, _) => 0,
                _ => panic!("walk outside the model"),
            }
        }
        fn set(&mut self, t: u64, i: usize, e: u64) {
            match (t, i) {
                (SRC, 0) => self.src = e,
                (DST, 0) => self.dst = e,
                _ => panic!("write outside the model"),
            }
        }
        fn copy_leaf(&mut self, s: u64, d: u64) {
            self.copied = Some((s, d));
        }
        fn free(&mut self, _f: u64) {
            self.freed += 1;
        }
        fn fill(&mut self, _d: u64, _b: &[u8]) {}
        fn share(&mut self, _f: u64) -> bool {
            false
        }
        fn unshare(&mut self, _f: u64) {}
        fn cow_share(&mut self, _f: u64) -> bool {
            if self.share_ok {
                self.shared += 1;
            }
            self.share_ok
        }
    }

    /// @proves_module:paging
    /// Production `fork_tree::populate` (live fork, `cow = true`) on any leaf:
    /// when `cowref::share` refuses (refcount saturated) the leaf is never
    /// aliased. It falls back to the eager copy: the child maps a fresh
    /// frame holding a copy of the parent's, with no CoW bits, and the
    /// parent's entry is unchanged and no reference was taken. When `share`
    /// succeeds both sides map the same frame, CoW-marked and not writable.
    /// No outcome ever leaves a writable alias of one frame in two tables.
    #[kani::proof]
    #[kani::unwind(4)]
    fn prove_fork_cow_saturation_falls_back_to_copy() {
        let e: u64 = kani::any();
        let mut m = Fork {
            src: e,
            dst: 0,
            share_ok: kani::any(),
            shared: 0,
            allocated: false,
            copied: None,
            freed: 0,
        };
        let r = populate_slot(&mut m, SRC, DST, 0, 1, true);
        let child = m.dst;
        let parent = m.src;
        if m.shared == 1 {
            // Aliased copy-on-write.
            assert!(r.is_ok());
            assert_eq!(parent, cow_mark_entry(e));
            assert_eq!(child, parent);
            assert_eq!(parent & FLAG_WRITABLE, 0);
            assert_ne!(parent & FLAG_COW, 0);
            assert!(m.copied.is_none() && !m.allocated);
        } else {
            // Saturated (or ineligible): never aliased, parent untouched.
            assert_eq!(m.shared, 0);
            assert_eq!(parent, e);
            assert_eq!(m.freed, 0);
            if child != 0 {
                assert!(r.is_ok());
                assert_eq!(child & ADDR, NEW);
                assert_eq!(child & COW_SOFT, 0);
                // W only from the parent's real or logical write permission.
                if child & FLAG_WRITABLE != 0 {
                    assert_ne!(e & (FLAG_WRITABLE | FLAG_COW_W), 0);
                }
                assert_eq!(m.copied, Some((e & ADDR, NEW)));
            }
        }
    }
}
