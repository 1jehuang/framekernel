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

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::*;
    const TRAMPOLINE_ADDR: u64 = 0x8000;
    const SIPI_VECTOR: u32 = (TRAMPOLINE_ADDR >> 12) as u32;

    use core::arch::asm;

    /// 64-bit AP entry point jumped to from the low-memory trampoline.
    extern "C" fn ap_entry64() -> ! {
        crate::trap::ap_load_tables();
        let base = AP_LAPIC.load(Ordering::Acquire);
        if X2APIC_BSP.load(Ordering::Acquire) {
            crate::lapic::enable_x2apic();
        }
        crate::lapic::software_enable(base, 0xFF);
        let index = ONLINE_CPUS.load(Ordering::Acquire) as usize;
        // Online for shootdowns (then full local flush) before checking in.
        crate::tlb::register_cpu(index, base);
        ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
        loop {
            // SAFETY: AP is parked in Ring 0 with interrupts enabled only to
            // take shootdown IPIs (IDT loaded above); `sti; hlt` is atomic.
            unsafe {
                asm!("sti", "hlt", options(nomem, nostack));
            }
        }
    }

    static AP_LAPIC: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static X2APIC_BSP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    /// Pages per AP stack.
    const AP_STACK_PAGES: u64 = 4;

    #[inline]
    fn spin_delay(iters: u32) {
        for _ in 0..iters {
            core::hint::spin_loop();
        }
    }

    /// Wake all APs listed in `apic_ids` (excluding `bsp_apic_id`) using INIT-SIPI-SIPI.
    /// Returns the total number of online CPUs (BSP + woken APs).
    pub fn start_aps(lapic_base: u64, bsp_apic_id: u8, apic_ids: &[u8]) -> u32 {
        crate::lapic::detect();
        AP_LAPIC.store(lapic_base, Ordering::Release);
        X2APIC_BSP.store(crate::lapic::is_x2apic(), Ordering::Release);
        crate::tlb::register_cpu(0, lapic_base);
        let cr3: u64;
        // SAFETY: Reading CR3 in Ring 0 is always valid.
        unsafe {
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
        }

        // Write shared boot mailbox at 0x8F00:
        //   0x8F00: u32 cr3
        //   0x8F08: u64 ap_entry64
        //   0x8F10: u64 ap_stack_top (0x9FF0)
        //   0x8F20: 3-entry GDT (null, 64-bit code 0x08, data 0x10)
        //   0x8F38: 6-byte GDTR (limit=23, base=0x8F20)
        // SAFETY: Low memory 0x8000..0xA000 is identity-mapped and unused after ExitBootServices.
        unsafe {
            core::ptr::write_volatile(0x8F00 as *mut u32, cr3 as u32);
            core::ptr::write_volatile(0x8F08 as *mut u64, ap_entry64 as *const () as u64);
            core::ptr::write_volatile(0x8F10 as *mut u64, 0x9FF0u64);

            let gdt = 0x8F20 as *mut u64;
            core::ptr::write_volatile(gdt.add(0), 0);
            core::ptr::write_volatile(gdt.add(1), 0x00AF_9A00_0000_FFFF); // 64-bit code
            core::ptr::write_volatile(gdt.add(2), 0x00CF_9200_0000_FFFF); // data

            core::ptr::write_volatile(0x8F48 as *mut u8, 0);
            core::ptr::write_volatile(0x8F38 as *mut u16, 23u16);
            core::ptr::write_unaligned(0x8F3A as *mut u32, 0x8F20u32);

            // 16-bit real mode -> 64-bit long mode trampoline at 0x8000:
            //   cli; xor ax, ax; mov ds, ax; mov es, ax; mov ss, ax
            //   lgdt [0x8F38]
            //   mov eax, cr4; or eax, 0x20 (PAE); mov cr4, eax
            //   mov eax, [0x8F00]; mov cr3, eax
            //   mov ecx, 0xC0000080; rdmsr; or eax, 0x100 (LME); wrmsr
            //   mov eax, cr0; or eax, 0x80000001 (PG|PE); mov cr0, eax
            //   jmp 0x08:0x8040
            #[rustfmt::skip]
            let code16: [u8; 69] = [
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
            core::ptr::copy_nonoverlapping(
                code16.as_ptr(),
                TRAMPOLINE_ADDR as *mut u8,
                code16.len(),
            );

            // 64-bit trampoline at 0x8080:
            //   mov ax, 0x10; mov ds, ax; mov es, ax; mov ss, ax
            //   mov rsp, [0x8F10]
            //   mov rax, [0x8F08]
            //   jmp rax
            #[rustfmt::skip]
            let code64: [u8; 37] = [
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
            core::ptr::copy_nonoverlapping(
                code64.as_ptr(),
                (TRAMPOLINE_ADDR + 0x80) as *mut u8,
                code64.len(),
            );
        }

        let mut expected = 1u32;
        for &apic_id in apic_ids {
            if apic_id == bsp_apic_id {
                continue;
            }
            expected += 1;
            // Private stack per AP (the IPI handler runs on it).
            let Some(stack) = crate::mm::alloc_contiguous(AP_STACK_PAGES) else {
                break;
            };
            // SAFETY: 0x8F10 is the mailbox stack slot; the previous AP has
            // checked in (or timed out) and no longer reads it.
            unsafe {
                core::ptr::write_volatile(
                    0x8F10 as *mut u64,
                    stack.addr + AP_STACK_PAGES * 4096 - 16,
                )
            };
            core::mem::forget(stack);
            // INIT IPI
            crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4500);
            // MP spec: wait >=10 ms after INIT before SIPI (~1-2M PAUSEs on
            // current Xeons). Legacy-BIOS hosts leave APs in a fresh INIT
            // state, so this delay matters there (UEFI MP services hide it).
            spin_delay(2_000_000);
            // SIPI #1
            crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4600 | SIPI_VECTOR);
            spin_delay(200_000);
            // SIPI #2 (Intel MP spec) if the AP has not checked in yet; real
            // hardware and Nitro vCPUs may miss or be slow to act on the first.
            if ONLINE_CPUS.load(Ordering::Acquire) < expected {
                crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4600 | SIPI_VECTOR);
            }
            // Wait for this AP to check in
            for _ in 0..50_000_000 {
                if ONLINE_CPUS.load(Ordering::Acquire) >= expected {
                    break;
                }
                core::hint::spin_loop();
            }
        }
        let online = ONLINE_CPUS.load(Ordering::Acquire);
        if online < expected {
            // SAFETY: 0x8F48 is the trampoline progress byte in the mailbox page.
            let stage = unsafe { core::ptr::read_volatile(0x8F48 as *const u8) };
            crate::kprintln!(
                "[rust-kernel] SMP: {online}/{expected} online; AP trampoline progress byte={stage} (0=never ran real-mode code, 1=real mode, 2=reached long mode)"
            );
        }
        online
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
mod imp {
    pub fn start_aps(_lapic_base: u64, _bsp_apic_id: u8, _apic_ids: &[u8]) -> u32 {
        1
    }
}

pub use imp::start_aps;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bsp_starts_online() {
        assert_eq!(online_cpu_count(), 1);
    }
}
