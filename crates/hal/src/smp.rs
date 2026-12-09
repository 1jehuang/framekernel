//! x86_64 SMP Application Processor (AP) bring-up via Local APIC INIT-SIPI-SIPI.
//!
//! Copies a minimal 16-bit -> 64-bit long-mode trampoline to physical `0x8000`
//! (SIPI vector `0x08`) and wakes each AP discovered in the ACPI MADT.

use core::sync::atomic::{AtomicU32, Ordering};

/// Number of CPUs online (starts at 1 for the BSP).
static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);

/// Return the count of currently online CPUs.
pub fn online_cpu_count() -> u32 {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Physical address of the AP boot page (SIPI vector = page number).
pub const TRAMPOLINE_ADDR: u64 = 0x8000;
pub(crate) const SIPI_VECTOR: u32 = (TRAMPOLINE_ADDR >> 12) as u32;
/// Mailbox offsets inside the boot page.
pub(crate) const MB_CR3: usize = 0xF00;
pub(crate) const MB_ENTRY: usize = 0xF08;
pub(crate) const MB_STACK: usize = 0xF10;
const MB_CLAIM: usize = 0xF18;
const MB_X2: usize = 0xF4C;
pub(crate) const MB_GDT: usize = 0xF20;
pub(crate) const MB_GDTR: usize = 0xF38;
pub(crate) const MB_PROGRESS: usize = 0xF48;
pub(crate) const CODE64_OFF: usize = 0x80;
pub(crate) const BOOT_GDT: [u64; 3] = [0, 0x00AF_9A00_0000_FFFF, 0x00CF_9200_0000_FFFF];

// 16-bit real mode -> 64-bit long mode trampoline at 0x8000:
//   cli; xor ax, ax; mov ds, ax; mov es, ax; mov ss, ax
//   lgdt [0x8F38]
//   mov eax, cr4; or eax, 0x20 (PAE); mov cr4, eax
//   mov eax, [0x8F00]; mov cr3, eax
//   mov ecx, 0xC0000080; rdmsr; or eax, 0x100 (LME); wrmsr
//   mov eax, cr0; or eax, 0x80000001 (PG|PE); mov cr0, eax
//   jmp 0x08:0x8080
#[rustfmt::skip]
    const CODE16: [u8; 69] = [
        0xFA,                               // cli
        0x31, 0xC0,                         // xor ax, ax
        0x8E, 0xD8,                         // mov ds, ax
        0xC6, 0x06, 0x48, 0x8F, 0x01,       // mov byte [0x8F48], 1 (progress)
        0x8E, 0xC0,                         // mov es, ax
        0x8E, 0xD0,                         // mov ss, ax
        0x0F, 0x01, 0x16, 0x38, 0x8F,       // lgdt [0x8F38]
        0x0F, 0x20, 0xE0,                   // mov eax, cr4
        0x66, 0x83, 0xC8, 0x20,             // or eax, 0x20 (PAE)
        0x0F, 0x22, 0xE0,                   // mov cr4, eax
        0x66, 0xA1, 0x00, 0x8F,             // mov eax, [0x8F00]
        0x0F, 0x22, 0xD8,                   // mov cr3, eax
        0x66, 0xB9, 0x80, 0x00, 0x00, 0xC0, // mov ecx, 0xC0000080 (EFER)
        0x0F, 0x32,                         // rdmsr
        0x66, 0x0D, 0x00, 0x01, 0x00, 0x00, // or eax, 0x100 (LME)
        0x0F, 0x30,                         // wrmsr
        0x0F, 0x20, 0xC0,                   // mov eax, cr0
        0x66, 0x0D, 0x01, 0x00, 0x00, 0x80, // or eax, 0x80000001 (PG|PE)
        0x0F, 0x22, 0xC0,                   // mov cr0, eax
        0xEA, 0x80, 0x80, 0x08, 0x00,       // jmp 0x08:0x8080
    ];

// First long-mode instructions. IF is clear and no stack exists. Read this
// AP's actual LAPIC, not CPUID. In BSP x2 mode promote an INIT-reset xAPIC
// before reading its full ID. Legacy MMIO uses the firmware identity map.
// Only a successful one-shot claim can fall through to the stack load.
#[rustfmt::skip]
const GUARD: [u8; 91] = [
    0xb9, 0x1b, 0x00, 0x00, 0x00,                   // mov ecx,0x1b
    0x0f, 0x32,                                     // rdmsr
    0xa9, 0x00, 0x08, 0x00, 0x00,                   // test eax,0x800
    0x74, 0x4a,                                     // jz park
    0xa9, 0x00, 0x04, 0x00, 0x00,                   // test eax,0x400
    0x75, 0x11,                                     // jnz x2
    0x80, 0x3c, 0x25, 0x4c, 0x8f, 0x00, 0x00, 0x00, // cmp byte ptr [0x8f4c],0
    0x74, 0x10,                                     // je legacy
    0x0d, 0x00, 0x04, 0x00, 0x00,                   // or eax,0x400
    0x0f, 0x30,                                     // wrmsr
    0xb9, 0x02, 0x08, 0x00, 0x00,                   // x2: mov ecx,0x802
    0x0f, 0x32,                                     // rdmsr
    0xeb, 0x12,                                     // jmp claim
    0x48, 0xc1, 0xe2, 0x20,                         // legacy: shl rdx,32
    0x25, 0x00, 0xf0, 0xff, 0xff,                   // and eax,0xfffff000
    0x48, 0x09, 0xd0,                               // or rax,rdx
    0x8b, 0x40, 0x20,                               // mov eax,[rax+0x20]
    0xc1, 0xe8, 0x18,                               // shr eax,24
    0x3d, 0xff, 0x00, 0x00, 0x00,                   // claim: cmp eax,255
    0x73, 0x10,                                     // jae park
    0xba, 0xff, 0xff, 0xff, 0xff,                   // mov edx,-1
    0xf0, 0x0f, 0xb1, 0x14, 0x25, 0x18, 0x8f, 0x00, 0x00, // lock cmpxchg dword ptr [0x8f18],edx
    0x74, 0x03,                                     // je ok
    0xf4,                                           // park: hlt
    0xeb, 0xfd,                                     // jmp park
];

// After the guard: progress=2, data selectors, rsp/rax from the
// mailbox, jmp rax.
#[rustfmt::skip]
    const CODE64: [u8; 37] = [
        0xC6, 0x04, 0x25, 0x48, 0x8F, 0x00, 0x00, 0x02, // mov byte [0x8F48], 2
        0x66, 0xB8, 0x10, 0x00,                         // mov ax, 0x10
        0x8E, 0xD8,                                     // mov ds, ax
        0x8E, 0xC0,                                     // mov es, ax
        0x8E, 0xD0,                                     // mov ss, ax
        0x48, 0x8B, 0x24, 0x25, 0x10, 0x8F, 0x00, 0x00, // mov rsp, [0x8F10]
        0x48, 0x8B, 0x04, 0x25, 0x08, 0x8F, 0x00, 0x00, // mov rax, [0x8F08]
        0xFF, 0xE0,                                     // jmp rax
        0x90,                                           // nop
    ];

/// Build the 4 KiB AP boot page (trampoline code + mailbox). `None` if `cr3`
/// does not fit the 32-bit slot the real-mode code loads.
pub(crate) fn build_boot_page(cr3: u64, entry: u64) -> Option<[u8; 4096]> {
    if cr3 > u32::MAX as u64 {
        return None;
    }
    let mut p = [0u8; 4096];
    p[..CODE16.len()].copy_from_slice(&CODE16);
    p[CODE64_OFF..CODE64_OFF + GUARD.len()].copy_from_slice(&GUARD);
    let body = CODE64_OFF + GUARD.len();
    p[body..body + CODE64.len()].copy_from_slice(&CODE64);
    p[MB_CR3..MB_CR3 + 4].copy_from_slice(&(cr3 as u32).to_le_bytes());
    p[MB_ENTRY..MB_ENTRY + 8].copy_from_slice(&entry.to_le_bytes());
    p[MB_CLAIM..MB_CLAIM + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    p[MB_STACK..MB_STACK + 8].copy_from_slice(&0x9FF0u64.to_le_bytes());
    let mut i = 0;
    while i < 3 {
        p[MB_GDT + 8 * i..MB_GDT + 8 * i + 8].copy_from_slice(&BOOT_GDT[i].to_le_bytes());
        i += 1;
    }
    p[MB_GDTR..MB_GDTR + 2].copy_from_slice(&23u16.to_le_bytes());
    p[MB_GDTR + 2..MB_GDTR + 6]
        .copy_from_slice(&((TRAMPOLINE_ADDR as u32) + MB_GDT as u32).to_le_bytes());
    Some(p)
}

// 16-byte-aligned AP stack top: Verus-proved for every page-aligned base and
// page count (root `crates/hal/verus/smp_stack.rs`).
#[path = "smp_stack.rs"]
mod stack;
#[allow(unused_imports)] // used by the bare-metal `imp` and Kani `proofs`
pub(crate) use stack::ap_stack_top;

/// Accept only unambiguous unicast destinations in the supported 8-bit topology.
#[cfg(any(test, target_os = "uefi", target_os = "none"))]
fn startup_bsp(current: u32, ids: &[u8]) -> Option<u8> {
    let bsp = u8::try_from(current).ok()?;
    let mut seen = [false; 256];
    for &id in ids {
        if id == u8::MAX || seen[id as usize] {
            return None;
        }
        seen[id as usize] = true;
    }
    seen[bsp as usize].then_some(bsp)
}

// Only 8-bit unicast IDs are admitted, so this value cannot name a target.
#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
const NO_INVITATION: u32 = u32::MAX;

#[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
fn claim_invitation(invited: &AtomicU32, actual: u32) -> bool {
    actual < u8::MAX as u32
        && invited
            .compare_exchange(actual, NO_INVITATION, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::*;

    use core::arch::asm;

    /// 64-bit AP entry point jumped to from the low-memory trampoline.
    extern "C" fn ap_entry64() -> ! {
        crate::paging::ap_enable_nxe();
        let want = AP_CR4.load(Ordering::Acquire);
        // SAFETY: `want` holds only CR4 feature bits the BSP already runs
        // with on identical hardware (PGE, OSFXSR, OSXMMEXCPT, UMIP,
        // FSGSBASE); setting them in Ring 0 changes no memory mapping.
        unsafe {
            let cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            asm!("mov cr4, {}", in(reg) cr4 | want, options(nostack, preserves_flags));
        }
        if X2APIC_BSP.load(Ordering::Acquire) {
            crate::lapic::enable_x2apic();
        }
        assert!(
            claim_invitation(&INVITED, crate::lapic::current_apic_id()),
            "unexpected AP before logical CPU registration"
        );
        crate::trap::ap_load_tables();
        crate::xstate::init_cpu(false);
        crate::debugreg::init_cpu(false);
        crate::syscall::ap_disable_syscall();
        crate::uaccess::init_access_protection(false);
        let base = AP_LAPIC.load(Ordering::Acquire);
        crate::lapic::software_enable(base, 0xFF);
        let index = ONLINE_CPUS.load(Ordering::Acquire) as usize;
        // Online for shootdowns (then full local flush) before checking in.
        crate::tlb::register_cpu(index, base);
        crate::percpu::init_cpu(index, false);
        crate::syscall::ap_claim_syscall_stack();
        crate::trap::ap_install_tss(index);
        ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
        // Test build: CPU 1 sends the BSP an NMI about every 200 us for the
        // whole run, so NMIs land in Ring 3 and in kernel code alike.
        #[cfg(feature = "nmi-user-test")]
        if index == 1 {
            // SAFETY: same IDT/IPI state as the `sti; hlt` park below; with
            // IF set this AP still takes shootdown and resched IPIs.
            unsafe { asm!("sti", options(nomem, nostack)) };
            while !crate::trap::x86_64::NMI_SELFTEST_DONE
                .load(core::sync::atomic::Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            loop {
                crate::boottime::delay_us(200);
                crate::tlb::send_nmi(0);
                // This CPU is also eligible for posted Ring 3 probe work.
                // As in the normal idle loop, enter the hook with IF clear.
                unsafe { asm!("cli", options(nostack)) };
                crate::percpu::ap_idle_step();
                unsafe { asm!("sti", options(nostack)) };
            }
        }
        loop {
            // SAFETY: AP is parked in Ring 0 with interrupts enabled only to
            // take shootdown/resched IPIs (IDT loaded above); `sti; hlt` is
            // atomic. `cli` after the wake: the idle hook checks the run
            // queue with IF=0, so a resched IPI sent after that check stays
            // latched and ends the next `hlt` instead of being consumed
            // before it (a missed kick; modelcheck `kernel_idle_kick`).
            unsafe {
                asm!("sti", "hlt", "cli", options(nomem, nostack));
            }
            crate::percpu::ap_idle_step();
        }
    }

    static INVITED: AtomicU32 = AtomicU32::new(NO_INVITATION);
    static AP_LAPIC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    /// BSP CR4 feature bits every AP must replay: the trampoline sets only
    /// PAE, and without OSFXSR/OSXMMEXCPT any user SSE instruction on an AP
    /// raises #UD. PGE/UMIP/FSGSBASE keep the CPUs identical. (OSXSAVE is
    /// set by `xstate::init_cpu`, SMEP/SMAP by `uaccess`, PCIDE by paging.)
    static AP_CR4: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    const AP_CR4_INHERIT: u64 = (1 << 7) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 16);
    static X2APIC_BSP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    /// Pages per AP stack.
    // The boot AP stack also runs dispatched kernel work. A 16 KiB stack
    // overflowed in __rust_probestack with the kernel root guard active.
    const AP_STACK_PAGES: u64 = 16;

    /// Wake all APs listed in `apic_ids` (excluding the executing CPU) using INIT-SIPI-SIPI.
    /// Returns the total number of online CPUs (BSP + woken APs).
    pub fn start_aps(lapic_base: u64, apic_ids: &[u8]) -> u32 {
        let bsp_apic_id = startup_bsp(crate::lapic::current_apic_id(), apic_ids)
            .expect("ambiguous or unsupported AP startup topology");
        AP_LAPIC.store(lapic_base, Ordering::Release);
        X2APIC_BSP.store(crate::lapic::is_x2apic(), Ordering::Release);
        crate::tlb::register_cpu(0, lapic_base);
        // The BSP must pick the XSAVE mode before any AP replays it: an AP
        // woken earlier keeps CR4.OSXSAVE clear, and the first XSAVEC in a
        // context switch on that AP raises #UD. Idempotent with the later
        // call from `syscall::init`.
        crate::xstate::init_cpu(true);
        // APs apply the BSP's SMEP/SMAP decision before reporting online.
        // Do not depend on the later paging selftest or lazy syscall init.
        crate::uaccess::init_access_protection(true);
        crate::percpu::init_cpu(0, true);
        // Kernel GS invariant on the BSP before any AP can send it an NMI.
        crate::syscall::x86_64::install_entry_cpu();
        let cr3: u64;
        let bsp_cr4: u64;
        // SAFETY: Reading CR3/CR4 in Ring 0 is always valid.
        unsafe {
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
            asm!("mov {}, cr4", out(reg) bsp_cr4, options(nomem, nostack));
        }
        AP_CR4.store(bsp_cr4 & AP_CR4_INHERIT, Ordering::Release);

        // Refuse to start APs if CR3 does not fit the 32-bit mailbox slot
        // (the real-mode trampoline loads CR3 with a 32-bit `mov`).
        let Some(mut page) = build_boot_page(cr3, ap_entry64 as *const () as u64) else {
            crate::kprintln!("[rust-kernel] SMP: CR3 {cr3:#x} above 4 GiB; APs not started");
            return 1;
        };
        page[MB_X2] = u8::from(crate::lapic::is_x2apic());
        // SAFETY: Low memory 0x8000..0x9000 is identity-mapped and unused after
        // ExitBootServices; the page image is validated by `proofs`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                page.as_ptr(),
                crate::phys::ptr::<u8>(TRAMPOLINE_ADDR),
                page.len(),
            );
        }

        // INIT every AP up front and pay the MP-spec 10 ms INIT->SIPI delay
        // once, not per AP: an INITed AP waits for its SIPI indefinitely.
        // All delays are TSC-timed (PAUSE loops trap under KVM and vary
        // 10x across CPU generations).
        for &apic_id in apic_ids {
            if apic_id != bsp_apic_id {
                crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4500);
            }
        }
        crate::boottime::delay_us(10_000);
        let mut expected = 1u32;
        for &apic_id in apic_ids {
            if apic_id == bsp_apic_id {
                continue;
            }
            expected += 1;
            // Private stack per AP (the IPI handler runs on it).
            // One extra lowest page becomes an unmapped guard (paging::init).
            let Some(stack) = crate::mm::alloc_contiguous(AP_STACK_PAGES + 1) else {
                break;
            };
            crate::kstack::register_ap_guard(stack.addr());
            // Private guarded syscall stack, claimed by the AP at check-in.
            crate::syscall::ap_prepare_syscall_stack();
            crate::trap::ap_prepare_trap_stacks();
            // SAFETY: 0x8F10 is the mailbox stack slot; the previous AP has
            // checked in and no longer reads it. A timeout stops boot.
            unsafe {
                core::ptr::write_volatile(
                    crate::phys::ptr::<u64>(TRAMPOLINE_ADDR + MB_STACK as u64),
                    crate::phys::p2v(ap_stack_top(stack.addr(), AP_STACK_PAGES + 1)),
                )
            };
            core::mem::forget(stack);
            INVITED.store(u32::from(apic_id), Ordering::Release);
            // SAFETY: naturally aligned atomic in the reserved trampoline page.
            // Pairs with the locked CMPXCHG, publishing the initialized stack.
            unsafe { AtomicU32::from_ptr(crate::phys::ptr(TRAMPOLINE_ADDR + MB_CLAIM as u64)) }
                .store(u32::from(apic_id), Ordering::Release);
            let online = || ONLINE_CPUS.load(Ordering::Acquire) >= expected;
            let wait_us = |micros: u64| {
                let t0 = crate::rng::rdtsc();
                let cycles = micros * (crate::boottime::hz() / 1_000_000).max(1);
                while !online() && crate::rng::rdtsc().wrapping_sub(t0) < cycles {
                    core::hint::spin_loop();
                }
            };
            // SIPI #1
            crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4600 | SIPI_VECTOR);
            wait_us(200);
            // SIPI #2 (Intel MP spec) if the AP has not checked in yet; real
            // hardware and Nitro vCPUs may miss or be slow to act on the first.
            if !online() {
                crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4600 | SIPI_VECTOR);
            }
            // Wait (up to 1 s) for this AP to check in.
            wait_us(1_000_000);
            // A late AP can still consume the shared mailbox and prepared stacks.
            // Do not publish another AP’s resources or admit tenant workloads.
            assert!(
                online(),
                "AP {apic_id} did not check in; stopping before mailbox reuse"
            );
        }
        let online = ONLINE_CPUS.load(Ordering::Acquire);
        if online < expected {
            // SAFETY: 0x8F48 is the trampoline progress byte in the mailbox page.
            let stage = unsafe {
                core::ptr::read_volatile(crate::phys::ptr::<u8>(
                    TRAMPOLINE_ADDR + MB_PROGRESS as u64,
                ))
            };
            crate::kprintln!(
                "[rust-kernel] SMP: {online}/{expected} online; AP trampoline progress byte={stage} (0=never ran real-mode code, 1=real mode, 2=reached long mode)"
            );
        }
        crate::boottime::mark(crate::boottime::Phase::Smp);
        online
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
mod imp {
    pub fn start_aps(_lapic_base: u64, _apic_ids: &[u8]) -> u32 {
        1
    }
}

pub use imp::start_aps;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_invited_ap_can_claim_once() {
        let invited = AtomicU32::new(7);
        for other in [0, 6, 8, 255, 263, u32::MAX] {
            assert!(!claim_invitation(&invited, other));
        }
        assert!(claim_invitation(&invited, 7));
        assert!(!claim_invitation(&invited, 7));
        assert!(!claim_invitation(&invited, NO_INVITATION));
    }

    #[test]
    fn startup_requires_unique_unicast_ids_including_actual_bsp() {
        assert_eq!(startup_bsp(3, &[8, 3, 1]), Some(3));
        for ids in [&[8, 1][..], &[3, 3], &[3, 8, 8], &[3, 255], &[]] {
            assert_eq!(startup_bsp(3, ids), None);
        }
        assert_eq!(startup_bsp(259, &[3]), None);
    }

    #[test]
    fn bsp_starts_online() {
        assert_eq!(online_cpu_count(), 1);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:smp
    #[kani::proof]
    fn prove_invitation_claim_exact() {
        let before: u32 = kani::any();
        let actual: u32 = kani::any();
        let state = AtomicU32::new(before);
        let accepted = claim_invitation(&state, actual);
        assert_eq!(accepted, actual < 255 && actual == before);
        assert_eq!(
            state.load(Ordering::Acquire),
            if accepted { NO_INVITATION } else { before }
        );
        if accepted {
            assert!(!claim_invitation(&state, kani::any()));
        }
    }

    fn u16_at(p: &[u8], i: usize) -> u64 {
        u16::from_le_bytes([p[i], p[i + 1]]) as u64
    }
    fn u32_at(p: &[u8], i: usize) -> u64 {
        u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]) as u64
    }
    fn u64_at(p: &[u8], i: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&p[i..i + 8]);
        u64::from_le_bytes(b)
    }

    /// @proves_module:smp
    /// Production `build_boot_page`: every absolute operand in the trampoline
    /// machine code (progress byte, LGDT, CR3 load, far jump, RSP/RAX loads)
    /// points at the mailbox slot holding the intended value; code and mailbox
    /// do not overlap; the GDTR covers the 3-entry GDT whose selector 0x08 is a
    /// present DPL0 64-bit code segment and 0x10 a present writable data
    /// segment; SIPI targets the page; CR3 above 4 GiB is refused instead of
    /// being truncated.
    #[kani::proof]
    #[kani::unwind(100)]
    fn prove_boot_page_consistent() {
        let cr3: u64 = kani::any();
        let entry: u64 = kani::any();
        let Some(p) = build_boot_page(cr3, entry) else {
            assert!(cr3 > u32::MAX as u64);
            return;
        };
        let t = TRAMPOLINE_ADDR;
        assert!(t % 4096 == 0 && t < 0x10_0000 && SIPI_VECTOR as u64 == t >> 12);
        assert!(SIPI_VECTOR <= 0xFF);
        // Layout: code16 < code64 < mailbox, all within the page.
        assert!(CODE16.len() <= CODE64_OFF);
        assert!(CODE64_OFF + GUARD.len() + CODE64.len() <= MB_CR3);
        assert!(MB_PROGRESS < 4096);
        // code16 operands.
        assert_eq!(&CODE16[5..7], &[0xC6, 0x06]);
        assert_eq!(u16_at(&CODE16, 7), t + MB_PROGRESS as u64);
        assert_eq!(&CODE16[14..17], &[0x0F, 0x01, 0x16]);
        assert_eq!(u16_at(&CODE16, 17), t + MB_GDTR as u64);
        assert_eq!(&CODE16[29..31], &[0x66, 0xA1]);
        assert_eq!(u16_at(&CODE16, 31), t + MB_CR3 as u64);
        assert_eq!(CODE16[64], 0xEA);
        assert_eq!(u16_at(&CODE16, 65), t + CODE64_OFF as u64);
        assert_eq!(u16_at(&CODE16, 67), 0x08);
        // code64 operands.
        assert_eq!(&CODE64[0..3], &[0xC6, 0x04, 0x25]);
        assert_eq!(u32_at(&CODE64, 3), t + MB_PROGRESS as u64);
        assert_eq!(&CODE64[8..12], &[0x66, 0xB8, 0x10, 0x00]);
        assert_eq!(&CODE64[18..22], &[0x48, 0x8B, 0x24, 0x25]);
        assert_eq!(u32_at(&CODE64, 22), t + MB_STACK as u64);
        assert_eq!(&CODE64[26..30], &[0x48, 0x8B, 0x04, 0x25]);
        assert_eq!(u32_at(&CODE64, 30), t + MB_ENTRY as u64);
        assert_eq!(&CODE64[34..36], &[0xFF, 0xE0]);
        // Image carries the code and the mailbox values.
        assert_eq!(&p[..CODE16.len()], &CODE16[..]);
        let body = CODE64_OFF + GUARD.len();
        assert_eq!(&p[CODE64_OFF..body], &GUARD[..]);
        assert_eq!(u32_at(&GUARD, 24), t + MB_X2 as u64);
        assert_eq!(u32_at(&GUARD, 82), t + MB_CLAIM as u64);
        assert_eq!(u32_at(&p, MB_CLAIM), u32::MAX as u64);
        assert_eq!(&p[body..body + CODE64.len()], &CODE64[..]);
        assert_eq!(u32_at(&p, MB_CR3), cr3);
        assert_eq!(u64_at(&p, MB_ENTRY), entry);
        assert_eq!(u64_at(&p, MB_STACK) % 16, 0);
        assert_eq!(p[MB_PROGRESS], 0);
        // GDTR -> GDT; descriptors.
        assert_eq!(u16_at(&p, MB_GDTR), 3 * 8 - 1);
        assert_eq!(u32_at(&p, MB_GDTR + 2), t + MB_GDT as u64);
        assert_eq!(u64_at(&p, MB_GDT), 0);
        let code = u64_at(&p, MB_GDT + 8);
        let data = u64_at(&p, MB_GDT + 16);
        let access = |d: u64| (d >> 40) & 0xFF;
        assert!(access(code) & 0x80 != 0 && (access(code) >> 5) & 3 == 0);
        assert!(access(code) & 0x18 == 0x18); // code segment
        assert!((code >> 53) & 1 == 1 && (code >> 54) & 1 == 0); // L=1, D=0
        assert!(access(data) & 0x80 != 0 && access(data) & 0x18 == 0x10 && access(data) & 2 != 0);
    }

    /// @proves_module:smp
    /// AP stack top is 16-byte aligned and inside the allocation.
    #[kani::proof]
    fn prove_ap_stack_top_in_allocation() {
        let base: u64 = kani::any();
        let pages: u64 = kani::any();
        kani::assume(base % 4096 == 0 && pages >= 1 && pages <= 64 && base < 1 << 52);
        let top = ap_stack_top(base, pages);
        assert!(top % 16 == 0 && top >= base && top + 16 <= base + pages * 4096);
    }
}
