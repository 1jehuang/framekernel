//! Boot-time memory-type diagnostics: CR0.CD/NW, `IA32_PAT`, and MTRRs.
//!
//! Legacy-BIOS boots inherit firmware MTRRs; if RAM used by the kernel heap
//! or page tables is not write-back, every kernel memory access is slow while
//! user code (hot in cache) looks normal. This reports the effective MTRR
//! type for given physical addresses so metal runs can confirm WB.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// MTRR memory types (Intel SDM Vol. 3A 12.11).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const UC: u8 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WC: u8 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WT: u8 = 4;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WP: u8 = 5;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WB: u8 = 6;
/// Variable MTRRs read (and the most `type_of` will ever index).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_VAR: usize = 16;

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
    pub var: [(u64, u64); MAX_VAR],
    pub nvar: usize,
}

impl MtrrState {
    /// Effective MTRR type for `phys` (ignores fixed-range MTRRs below 1 MiB).
    /// `nvar` is a public field: anything above [`MAX_VAR`] is clamped (it
    /// used to index `var[..nvar]` and panic).
    pub fn type_of(&self, phys: u64) -> u8 {
        let n = if self.nvar < MAX_VAR {
            self.nvar
        } else {
            MAX_VAR
        };
        mtrr_type(self.def_type, &self.var[..n], phys)
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Variable MTRR pair `(PHYSBASE, PHYSMASK)` is valid and covers `phys`.
pub open spec fn hit(e: (u64, u64), phys: u64) -> bool {
    e.1 & 0x800u64 != 0 && phys & (e.1 & !0xFFFu64) == e.0 & (e.1 & !0xFFFu64)
}

pub open spec fn mtype(e: (u64, u64)) -> u8 {
    (e.0 & 0xFFu64) as u8
}

} // verus!

/// Overlap rule for a further matching range of type `t` (SDM 12.11.4.1):
/// UC wins, WT+WB is WT, equal types stay, any other (undefined) overlap
/// takes the numerically stricter type.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == t || (a.is_some() && r == a.unwrap()),
        (a == Some(UC) || t == UC) ==> r == UC,
        (a.is_none() || a == Some(WB)) && t == WB ==> r == WB,
        (a == Some(WT) && t == WB) || (a == Some(WB) && t == WT) ==> r == WT,
        a.is_some() && a.unwrap() != UC && t != UC
            && !((a == Some(WT) && t == WB) || (a == Some(WB) && t == WT))
            ==> r == (if a.unwrap() < t { a.unwrap() } else { t }),
))]
fn combine(a: Option<u8>, t: u8) -> u8 {
    match a {
        None => t,
        Some(a) => {
            if a == UC || t == UC {
                UC
            } else if (a == WT && t == WB) || (a == WB && t == WT) {
                WT
            } else if a == t {
                a
            } else if a < t {
                a
            } else {
                t
            }
        }
    }
}

/// Effective variable-MTRR type of `phys` given `IA32_MTRR_DEF_TYPE` and the
/// `(PHYSBASE, PHYSMASK)` pairs. Verus (root `crates/hal/verus/memtype.rs`,
/// any number of ranges, every input): MTRRs disabled -> UC; no valid range
/// covers `phys` -> the default type; otherwise the result is the type of
/// some covering range, UC whenever any covering range is UC, and WB when
/// every covering range is WB. Never panics.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        def_type & 0x800 == 0 ==> r == UC,
        def_type & 0x800 != 0 && (forall|j: int| 0 <= j < var.len() ==> !hit(#[trigger] var[j], phys))
            ==> r == (def_type & 0xFF) as u8,
        def_type & 0x800 != 0 && (exists|j: int| 0 <= j < var.len() && hit(#[trigger] var[j], phys))
            ==> (exists|j: int| 0 <= j < var.len() && hit(#[trigger] var[j], phys) && mtype(var[j]) == r),
        def_type & 0x800 != 0 && (exists|j: int| 0 <= j < var.len() && hit(#[trigger] var[j], phys) && mtype(var[j]) == UC)
            ==> r == UC,
        def_type & 0x800 != 0 && (exists|j: int| 0 <= j < var.len() && hit(#[trigger] var[j], phys))
            && (forall|j: int| 0 <= j < var.len() && hit(#[trigger] var[j], phys) ==> mtype(var[j]) == WB)
            ==> r == WB,
))]
pub fn mtrr_type(def_type: u64, var: &[(u64, u64)], phys: u64) -> u8 {
    if def_type & 0x800 == 0 {
        return UC; // MTRRs disabled: all memory UC.
    }
    let mut found: Option<u8> = None;
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= var.len(),
            def_type & 0x800 != 0,
            found.is_none() == (forall|j: int| 0 <= j < i ==> !hit(#[trigger] var[j], phys)),
            found.is_some() ==> (exists|j: int| 0 <= j < i && hit(#[trigger] var[j], phys)
                && mtype(var[j]) == found.unwrap()),
            (exists|j: int| 0 <= j < i && hit(#[trigger] var[j], phys) && mtype(var[j]) == UC)
                ==> found == Some(UC),
            found.is_some() && (forall|j: int| 0 <= j < i && hit(#[trigger] var[j], phys) ==> mtype(var[j]) == WB)
                ==> found == Some(WB),
        decreases var.len() - i,
    ))]
    while i < var.len() {
        let (base, mask) = var[i];
        if mask & 0x800 != 0 {
            let m = mask & !0xFFF;
            if (phys & m) == (base & m) {
                let t = (base & 0xFF) as u8;
                found = Some(combine(found, t));
            }
        }
        i += 1;
    }
    match found {
        Some(t) => t,
        None => (def_type & 0xFF) as u8,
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
    s.nvar = ((s.cap & 0xFF) as usize).min(MAX_VAR);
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

    #[test]
    fn nvar_above_capacity_is_clamped_not_a_panic() {
        let mut s = MtrrState {
            def_type: (1 << 11) | WB as u64,
            nvar: 255, // IA32_MTRRCAP.VCNT is 8 bits; used to panic on var[..255]
            ..Default::default()
        };
        assert_eq!(s.type_of(0x1000), WB); // all 16 pairs invalid: default type
        s.def_type = (1 << 11) | WT as u64;
        assert_eq!(s.type_of(0x1000), WT);
    }
}
