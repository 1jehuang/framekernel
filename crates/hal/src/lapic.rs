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

// Pure access decisions, Verus-proved for every input (root
// `crates/hal/verus/lapic_plan.rs`); the functions below only execute them.
#[path = "lapic_plan.rs"]
pub mod plan;
use plan::Access;
pub use plan::x2apic_msr;

/// Raw LAPIC access primitives. Production: `rdmsr`/`wrmsr`/volatile MMIO
/// (`imp::Hw`). Kani: a recording model.
pub(crate) trait ApicPort {
    fn rdmsr(&mut self, msr: u32) -> u64;
    fn wrmsr(&mut self, msr: u32, v: u64);
    fn mmio_read(&mut self, addr: usize) -> u32;
    fn mmio_write(&mut self, addr: usize, v: u32);
}

#[allow(unused_imports)] // used by the bare-metal `imp` and Kani `proofs`
pub(crate) use plan::{APIC_EN, APIC_EXTD, IA32_APIC_BASE};

/// Globally enable the LAPIC without ever leaving x2APIC. Returns
/// `(original IA32_APIC_BASE, x2apic active)`.
pub(crate) fn detect_with<P: ApicPort>(p: &mut P) -> (u64, bool) {
    let orig = p.rdmsr(IA32_APIC_BASE);
    let (w, x2) = plan::detect_plan(orig);
    if let Some(v) = w {
        p.wrmsr(IA32_APIC_BASE, v);
    }
    (orig, x2)
}

#[inline]
pub(crate) fn read_with<P: ApicPort>(p: &mut P, x2: bool, base: u64, offset: usize) -> u32 {
    match plan::access(x2, base, offset) {
        Access::Msr(m) => p.rdmsr(m) as u32,
        Access::Mmio(a) => p.mmio_read(a),
    }
}

#[inline]
pub(crate) fn write_with<P: ApicPort>(p: &mut P, x2: bool, base: u64, offset: usize, val: u32) {
    match plan::access(x2, base, offset) {
        Access::Msr(m) => p.wrmsr(m, val as u64),
        Access::Mmio(a) => p.mmio_write(a, val),
    }
}

/// ICR send: xAPIC writes the destination (ICR high) before ICR low, whose
/// write triggers delivery; x2APIC uses one 64-bit ICR MSR write.
#[inline]
pub(crate) fn send_ipi_with<P: ApicPort>(p: &mut P, x2: bool, base: u64, dest: u32, low: u32) {
    // Order and values proved by Verus in `plan::ipi_plan`.
    let (ops, n) = plan::ipi_plan(x2, base, dest, low);
    for &(t, v) in &ops[..n] {
        match t {
            Access::Msr(m) => p.wrmsr(m, v),
            Access::Mmio(a) => p.mmio_write(a, v as u32),
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod imp {
    use super::*;
    use core::arch::asm;

    struct Hw;
    impl ApicPort for Hw {
        #[inline]
        fn rdmsr(&mut self, msr: u32) -> u64 {
            let (lo, hi): (u32, u32);
            // SAFETY: the proved generic callers only pass IA32_APIC_BASE
            // (architectural on x86_64) or x2APIC MSRs 0x800..=0x83F while EXTD
            // was observed set. Ring 0.
            unsafe {
                asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack))
            };
            (hi as u64) << 32 | lo as u64
        }
        #[inline]
        fn wrmsr(&mut self, msr: u32, v: u64) {
            // SAFETY: x2APIC MSRs only while x2APIC is active, or IA32_APIC_BASE
            // with EN set and EXTD never cleared (Kani-proved in `proofs`).
            unsafe {
                asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nomem, nostack))
            };
        }
        #[inline]
        fn mmio_read(&mut self, addr: usize) -> u32 {
            // SAFETY: `addr` = identity-mapped UC LAPIC page + 16-byte-aligned
            // register offset below 0x400 (proved in-page by `proofs`).
            unsafe { core::ptr::read_volatile(crate::phys::ptr::<u32>(addr as u64) as *const u32) }
        }
        #[inline]
        fn mmio_write(&mut self, addr: usize, v: u32) {
            // SAFETY: as in `mmio_read`.
            unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(addr as u64), v) }
        }
    }

    /// Read `IA32_APIC_BASE`, record the active mode and ensure the LAPIC is
    /// globally enabled. Never transitions x2APIC -> xAPIC. Returns the MSR value
    /// observed at entry.
    pub fn detect() -> u64 {
        let (orig, x2) = detect_with(&mut Hw);
        X2APIC.store(x2, Ordering::Relaxed);
        orig
    }

    /// Switch xAPIC -> x2APIC (the legal direction) if the CPU supports it
    /// (CPUID.1:ECX[21]). Used to emulate x2APIC-handoff firmware in QEMU.
    pub fn enable_x2apic() -> bool {
        let ecx = core::arch::x86_64::__cpuid(1).ecx;
        if ecx & (1 << 21) == 0 {
            return false;
        }
        let v = Hw.rdmsr(IA32_APIC_BASE);
        Hw.wrmsr(IA32_APIC_BASE, v | APIC_EN | APIC_EXTD);
        true
    }

    #[inline]
    pub fn read(base: u64, offset: usize) -> u32 {
        read_with(&mut Hw, is_x2apic(), base, offset)
    }

    #[inline]
    pub fn write(base: u64, offset: usize, val: u32) {
        write_with(&mut Hw, is_x2apic(), base, offset, val)
    }

    /// Send an IPI: `low` is the ICR low dword, `dest` the destination APIC ID.
    pub fn send_ipi(base: u64, dest: u32, low: u32) {
        crate::cost::add(crate::cost::Cost::Ipi, 1);
        send_ipi_with(&mut Hw, is_x2apic(), base, dest, low)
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

/// IDT vector for device MSI/MSI-X messages (ENA admin + IO queue vectors). The
/// handler only EOIs: drivers poll, but devices may require deliverable vectors.
pub const DEVICE_IRQ_VECTOR: u8 = 0xF3;

/// Physical LAPIC MMIO base from `IA32_APIC_BASE` (also refreshes x2APIC mode).
pub fn base() -> u64 {
    detect() & 0x000F_FFFF_FFFF_F000
}

/// APIC ID of the calling CPU.
pub fn current_apic_id() -> u32 {
    let raw = read(base(), 0x20);
    if is_x2apic() { raw } else { raw >> 24 }
}

/// Signal end-of-interrupt on the calling CPU's LAPIC.
pub fn eoi() {
    write(base(), 0xB0, 0);
}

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

#[cfg(kani)]
mod proofs {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Op {
        None,
        Msr(u32, u64),
        Mmio(usize, u32),
    }

    struct Rec {
        apic_base: u64,
        base: u64,
        x2: bool,
        ops: [Op; 2],
        n: usize,
        bad: bool,
    }

    impl ApicPort for Rec {
        fn rdmsr(&mut self, msr: u32) -> u64 {
            if msr == IA32_APIC_BASE {
                self.apic_base
            } else {
                if !(self.x2 && (0x800..=0x83F).contains(&msr)) {
                    self.bad = true;
                }
                kani::any()
            }
        }
        fn wrmsr(&mut self, msr: u32, v: u64) {
            if msr == IA32_APIC_BASE {
                // Never clear EXTD once set, never clear EN.
                if (self.apic_base & APIC_EXTD != 0 && v & APIC_EXTD == 0) || v & APIC_EN == 0 {
                    self.bad = true;
                }
                self.apic_base = v;
            } else if !(self.x2 && (0x800..=0x83F).contains(&msr)) {
                self.bad = true;
            }
            self.push(Op::Msr(msr, v));
        }
        fn mmio_read(&mut self, addr: usize) -> u32 {
            self.check_mmio(addr);
            kani::any()
        }
        fn mmio_write(&mut self, addr: usize, v: u32) {
            self.check_mmio(addr);
            self.push(Op::Mmio(addr, v));
        }
    }

    impl Rec {
        fn check_mmio(&mut self, addr: usize) {
            let b = self.base as usize;
            if self.x2 || addr < b || addr + 4 > b + 0x1000 || addr % 16 != 0 {
                self.bad = true;
            }
        }
        fn push(&mut self, o: Op) {
            if self.n < 2 {
                self.ops[self.n] = o;
            }
            self.n += 1;
        }
    }

    fn rec(x2: bool) -> Rec {
        let base: u64 = kani::any();
        kani::assume(base % 0x1000 == 0 && base < 1 << 40);
        Rec {
            apic_base: kani::any(),
            base,
            x2,
            ops: [Op::None; 2],
            n: 0,
            bad: false,
        }
    }

    /// @proves_module:lapic
    /// Production `detect_with`: the LAPIC ends globally enabled, mode is
    /// reported from EXTD, and IA32_APIC_BASE is never written with EXTD
    /// cleared after firmware set it (that would #GP on locked x2APIC).
    #[kani::proof]
    fn prove_detect_never_leaves_x2apic() {
        let mut r = rec(false);
        let orig = r.apic_base;
        let (o, x2) = detect_with(&mut r);
        assert!(!r.bad);
        assert_eq!(o, orig);
        assert_eq!(x2, orig & APIC_EXTD != 0);
        assert!(r.apic_base & APIC_EN != 0);
        assert_eq!(r.apic_base & APIC_EXTD, orig & APIC_EXTD);
    }

    /// @proves_module:lapic
    /// Production `read_with`/`write_with` for every architectural register
    /// offset (16-byte aligned, < 0x400): xAPIC MMIO stays inside the 4 KiB
    /// LAPIC page and aligned; x2APIC uses only MSRs 0x800..=0x83F.
    #[kani::proof]
    fn prove_register_access_in_bounds() {
        let x2: bool = kani::any();
        let mut r = rec(x2);
        let off: usize = kani::any();
        kani::assume(off < 0x400 && off % 16 == 0);
        let v: u32 = kani::any();
        let base = r.base;
        if kani::any() {
            let _ = read_with(&mut r, x2, base, off);
        } else {
            write_with(&mut r, x2, base, off, v);
        }
        assert!(!r.bad);
    }

    /// @proves_module:lapic
    /// Production `send_ipi_with`: xAPIC writes ICR high (dest << 24) strictly
    /// before ICR low (the delivery trigger); x2APIC issues exactly one ICR MSR
    /// write carrying dest in the high dword.
    #[kani::proof]
    fn prove_ipi_icr_ordering() {
        let x2: bool = kani::any();
        let mut r = rec(x2);
        let (dest, low): (u32, u32) = (kani::any(), kani::any());
        kani::assume(x2 || dest < 256);
        let base = r.base;
        send_ipi_with(&mut r, x2, base, dest, low);
        assert!(!r.bad);
        let b = base as usize;
        if x2 {
            assert_eq!(r.n, 1);
            assert_eq!(r.ops[0], Op::Msr(0x830, (dest as u64) << 32 | low as u64));
        } else {
            assert_eq!(r.n, 2);
            assert_eq!(r.ops[0], Op::Mmio(b + 0x310, dest << 24));
            assert_eq!(r.ops[1], Op::Mmio(b + 0x300, low));
        }
    }
}
