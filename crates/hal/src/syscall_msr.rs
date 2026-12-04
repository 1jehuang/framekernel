//! Spec for the SYSCALL MSR state every CPU must hold before Ring 3 runs.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/syscall_msr.rs`).
//! `syscall::x86_64::{init, ap_enable_syscall}` read back `IA32_EFER`,
//! `IA32_STAR`, `IA32_LSTAR` and `IA32_FMASK` after programming them and
//! refuse to continue unless [`msrs_ok`] accepts the values. The spec is
//! written with literal architectural numbers, independently of
//! `privilege::STAR`/`SYSCALL_FMASK`, so a drift in either is caught at boot.
//!
//! [`msrs_ok`] holds exactly when (Verus, every input):
//! * EFER has SCE (SYSCALL enabled), LME+LMA (long mode) and NXE set;
//! * STAR[31:0] = 0, STAR[47:32] = 0x08 (kernel CS, SS = 0x10) and
//!   STAR[63:48] = 0x13 (sysretq: user CS 0x23, SS 0x1B; RPL 3 for AMD);
//! * FMASK clears IF (no interrupt before the stack switch), TF, DF, AC
//!   (SMAP cannot be bypassed from user RFLAGS) and NT on entry;
//! * LSTAR lies inside the `.kentry` span `[lo, hi)`, the only code the
//!   KPTI user page tables map.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EFER_REQUIRED: u64 = (1 << 0) | (1 << 8) | (1 << 10) | (1 << 11);
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const STAR_SPEC: u64 = (0x13u64 << 48) | (0x08u64 << 32);
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FMASK_REQUIRED: u64 = (1 << 9) | (1 << 8) | (1 << 10) | (1 << 18) | (1 << 14);

/// Whether the read-back SYSCALL MSRs match the spec above.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (
            efer & 1 != 0 && efer & 0x100 != 0 && efer & 0x400 != 0 && efer & 0x800 != 0
            && star & 0xffff_ffff == 0
            && (star >> 32) & 0xffff == 0x08
            && star >> 48 == 0x13
            && fmask & 0x200 != 0 && fmask & 0x100 != 0 && fmask & 0x400 != 0
            && fmask & 0x4_0000 != 0 && fmask & 0x4000 != 0
            && lo <= lstar && lstar < hi
        ),
))]
pub fn msrs_ok(efer: u64, star: u64, lstar: u64, fmask: u64, lo: u64, hi: u64) -> bool {
    let e = efer & EFER_REQUIRED == EFER_REQUIRED;
    let s = star == STAR_SPEC;
    let f = fmask & FMASK_REQUIRED == FMASK_REQUIRED;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(EFER_REQUIRED == 0xd01u64) by (compute_only);
        assert(STAR_SPEC == 0x0013_0008_0000_0000u64) by (compute_only);
        assert(FMASK_REQUIRED == 0x4_4700u64) by (compute_only);
        assert(e == (efer & 1 != 0 && efer & 0x100 != 0 && efer & 0x400 != 0
            && efer & 0x800 != 0)) by (bit_vector)
            requires e == (efer & 0xd01u64 == 0xd01u64);
        assert(s == (star & 0xffff_ffff == 0 && (star >> 32) & 0xffff == 0x08
            && star >> 48 == 0x13)) by (bit_vector)
            requires s == (star == 0x0013_0008_0000_0000u64);
        assert(f == (fmask & 0x200 != 0 && fmask & 0x100 != 0 && fmask & 0x400 != 0
            && fmask & 0x4_0000 != 0 && fmask & 0x4000 != 0)) by (bit_vector)
            requires f == (fmask & 0x4_4700u64 == 0x4_4700u64);
    }
    e && s && f && lo <= lstar && lstar < hi
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_values_pass_spec() {
        let efer = 0xd01;
        let lstar = 0x1000;
        assert!(msrs_ok(
            efer,
            crate::privilege::STAR,
            lstar,
            crate::privilege::SYSCALL_FMASK,
            0x1000,
            0x2000
        ));
        assert!(!msrs_ok(
            efer & !1,
            crate::privilege::STAR,
            lstar,
            crate::privilege::SYSCALL_FMASK,
            0x1000,
            0x2000
        ));
        // Pre-fix RPL-0 SYSRET base (AMD #GP bug) is rejected.
        assert!(!msrs_ok(
            efer,
            (0x10u64 << 48) | (0x08 << 32),
            lstar,
            crate::privilege::SYSCALL_FMASK,
            0x1000,
            0x2000
        ));
        // FMASK without AC lets user RFLAGS.AC disable SMAP in the kernel.
        assert!(!msrs_ok(
            efer,
            crate::privilege::STAR,
            lstar,
            crate::privilege::SYSCALL_FMASK & !(1 << 18),
            0x1000,
            0x2000
        ));
        // LSTAR outside .kentry is unmapped under the user CR3.
        assert!(!msrs_ok(
            efer,
            crate::privilege::STAR,
            0x2000,
            crate::privilege::SYSCALL_FMASK,
            0x1000,
            0x2000
        ));
    }
}
