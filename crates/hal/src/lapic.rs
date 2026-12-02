//! Local APIC register access in either xAPIC (MMIO) or x2APIC (MSR) mode.
//!
//! Legacy-BIOS firmware on AWS Sapphire Rapids and newer `.metal` hosts hands
//! off with the LAPIC in x2APIC mode, and those CPUs may lock it there
//! (`IA32_XAPIC_DISABLE_STATUS.LEGACY_XAPIC_DISABLED`): clearing `EXTD` then
//! raises `#GP`. So the kernel never leaves x2APIC once firmware enabled it and
//! instead routes every register access through this module.

use core::sync::atomic::{AtomicBool, Ordering};

static X2APIC: AtomicBool = AtomicBool::new(false);

/// `true` once [`detect`] has observed `IA32_APIC_BASE.EXTD`.
pub fn is_x2apic() -> bool {
    X2APIC.load(Ordering::Relaxed)
}

/// x2APIC MSR index for an xAPIC MMIO register offset (SDM Vol. 3 Table 11-6).
pub const fn x2apic_msr(offset: usize) -> u32 {
    0x800 + (offset as u32 >> 4)
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::*;
    use core::arch::asm;

    const IA32_APIC_BASE: u32 = 0x1b;
    const EN: u64 = 1 << 11;
    const EXTD: u64 = 1 << 10;

    #[inline]
    fn rdmsr(msr: u32) -> u64 {
        let (lo, hi): (u32, u32);
        // SAFETY: only called with IA32_APIC_BASE (architectural on x86_64)
        // or x2APIC MSRs after EXTD was observed set. Ring 0.
        unsafe {
            asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack))
        };
        (hi as u64) << 32 | lo as u64
    }

    #[inline]
    fn wrmsr(msr: u32, v: u64) {
        // SAFETY: only called for x2APIC MSRs while x2APIC mode is active
        // (checked by callers via `is_x2apic`), or IA32_APIC_BASE with EN set.
        unsafe {
            asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack))
        };
    }

    /// Read `IA32_APIC_BASE`, record the active mode and ensure the LAPIC is
    /// globally enabled. Never transitions x2APIC -> xAPIC. Returns the MSR value
    /// observed at entry.
    pub fn detect() -> u64 {
        let orig = rdmsr(IA32_APIC_BASE);
        if orig & EN == 0 {
            wrmsr(IA32_APIC_BASE, orig | EN);
        }
        X2APIC.store(orig & EXTD != 0, Ordering::Relaxed);
        orig
    }

    /// Switch xAPIC -> x2APIC (the legal direction) if the CPU supports it
    /// (CPUID.1:ECX[21]). Used to emulate x2APIC-handoff firmware in QEMU.
    pub fn enable_x2apic() -> bool {
        let ecx = core::arch::x86_64::__cpuid(1).ecx;
        if ecx & (1 << 21) == 0 {
            return false;
        }
        let v = rdmsr(IA32_APIC_BASE);
        wrmsr(IA32_APIC_BASE, v | EN | EXTD);
        true
    }

    #[inline]
    pub fn read(base: u64, offset: usize) -> u32 {
        if is_x2apic() {
            rdmsr(x2apic_msr(offset)) as u32
        } else {
            // SAFETY: `base` is the identity-mapped UC LAPIC MMIO page and
            // `offset` a 16-byte-aligned register inside it.
            unsafe { core::ptr::read_volatile((base as usize + offset) as *const u32) }
        }
    }

    #[inline]
    pub fn write(base: u64, offset: usize, val: u32) {
        if is_x2apic() {
            wrmsr(x2apic_msr(offset), val as u64);
        } else {
            // SAFETY: as in `read`.
            unsafe { core::ptr::write_volatile((base as usize + offset) as *mut u32, val) }
        }
    }

    /// Send an IPI: `low` is the ICR low dword, `dest` the destination APIC ID.
    pub fn send_ipi(base: u64, dest: u32, low: u32) {
        if is_x2apic() {
            wrmsr(0x830, (dest as u64) << 32 | low as u64);
        } else {
            write(base, 0x310, dest << 24);
            write(base, 0x300, low);
        }
    }

    /// Software-enable the LAPIC with the given spurious vector (SVR bit 8).
    pub fn software_enable(base: u64, spurious: u8) {
        let v = read(base, 0xF0);
        write(base, 0xF0, (v & !0xff) | 0x100 | spurious as u32);
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
mod imp {
    pub fn detect() -> u64 {
        0
    }
    pub fn read(_base: u64, _offset: usize) -> u32 {
        0
    }
    pub fn write(_base: u64, _offset: usize, _val: u32) {}
    pub fn send_ipi(_base: u64, _dest: u32, _low: u32) {}
    pub fn software_enable(_base: u64, _spurious: u8) {}
    pub fn enable_x2apic() -> bool {
        false
    }
}

pub use imp::{detect, enable_x2apic, read, send_ipi, software_enable, write};

#[cfg(test)]
mod tests {
    use super::x2apic_msr;

    #[test]
    fn x2apic_msr_mapping_matches_sdm() {
        assert_eq!(x2apic_msr(0x020), 0x802); // ID
        assert_eq!(x2apic_msr(0x0B0), 0x80B); // EOI
        assert_eq!(x2apic_msr(0x0F0), 0x80F); // SVR
        assert_eq!(x2apic_msr(0x300), 0x830); // ICR
        assert_eq!(x2apic_msr(0x320), 0x832); // LVT timer
        assert_eq!(x2apic_msr(0x380), 0x838); // initial count
        assert_eq!(x2apic_msr(0x3E0), 0x83E); // divide config
    }
}
