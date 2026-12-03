//! Boot-time memory-type diagnostics: CR0.CD/NW, `IA32_PAT`, and MTRRs.
//!
//! Legacy-BIOS boots inherit firmware MTRRs; if RAM used by the kernel heap
//! or page tables is not write-back, every kernel memory access is slow while
//! user code (hot in cache) looks normal. This reports the effective MTRR
//! type for given physical addresses so metal runs can confirm WB.

/// MTRR memory types (Intel SDM Vol. 3A 12.11).
pub const UC: u8 = 0;
pub const WC: u8 = 1;
pub const WT: u8 = 4;
pub const WP: u8 = 5;
pub const WB: u8 = 6;

pub fn type_name(t: u8) -> &'static str {
    match t {
        UC => "UC",
        WC => "WC",
        WT => "WT",
        WP => "WP",
        WB => "WB",
        _ => "??",
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MtrrState {
    pub cr0: u64,
    pub pat: u64,
    pub cap: u64,
    pub def_type: u64,
    pub var: [(u64, u64); 16],
    pub nvar: usize,
}

impl MtrrState {
    /// Effective MTRR type for `phys` (ignores fixed-range MTRRs below 1 MiB).
    pub fn type_of(&self, phys: u64) -> u8 {
        if self.def_type & (1 << 11) == 0 {
            return UC; // MTRRs disabled: all memory UC.
        }
        let mut found: Option<u8> = None;
        for &(base, mask) in &self.var[..self.nvar] {
            if mask & (1 << 11) == 0 {
                continue;
            }
            let m = mask & !0xFFF;
            if (phys & m) != (base & m) {
                continue;
            }
            let t = (base & 0xFF) as u8;
            found = Some(match (found, t) {
                (None, t) => t,
                (Some(UC), _) | (_, UC) => UC,
                (Some(WT), WB) | (Some(WB), WT) => WT,
                (Some(a), b) if a == b => a,
                (Some(a), _) => a.min(t), // undefined overlap: pick the stricter
            });
        }
        found.unwrap_or((self.def_type & 0xFF) as u8)
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn read() -> MtrrState {
    use core::arch::asm;
    fn rdmsr(msr: u32) -> u64 {
        let (lo, hi): (u32, u32);
        // SAFETY: Only architectural MSRs gated by CPUID (MTRR, PAT are baseline
        // on every x86_64 CPU) are read; rdmsr has no side effects.
        unsafe {
            asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }
    let cr0: u64;
    // SAFETY: Reading CR0 at CPL0 has no side effects.
    unsafe { asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack)) };
    let mut s = MtrrState {
        cr0,
        pat: rdmsr(0x277),
        cap: rdmsr(0xFE),
        def_type: rdmsr(0x2FF),
        ..Default::default()
    };
    s.nvar = ((s.cap & 0xFF) as usize).min(16);
    for i in 0..s.nvar {
        s.var[i] = (rdmsr(0x200 + 2 * i as u32), rdmsr(0x201 + 2 * i as u32));
    }
    s
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn read() -> MtrrState {
    MtrrState::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtrr_decode_default_and_overlap() {
        let mut s = MtrrState {
            def_type: (1 << 11) | UC as u64,
            nvar: 2,
            ..Default::default()
        };
        let mask_2g = (0xF_FFFF_FFFFu64 & !(0x8000_0000 - 1)) | (1 << 11);
        s.var[0] = (WB as u64, mask_2g); // 0..2 GiB WB
        s.var[1] = (
            0x4000_0000 | UC as u64,
            (0xF_FFFF_FFFF & !(0x4000_0000 - 1)) | (1 << 11),
        ); // 1..2 GiB UC
        assert_eq!(s.type_of(0x1000), WB);
        assert_eq!(s.type_of(0x4000_1000), UC);
        assert_eq!(s.type_of(0x9000_0000), UC); // default
        s.def_type = WB as u64; // MTRRs disabled
        assert_eq!(s.type_of(0x1000), UC);
    }
}
