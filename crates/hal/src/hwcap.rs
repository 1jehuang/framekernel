//! ELF auxv hardware capability words (`AT_HWCAP`, `AT_HWCAP2`), Linux x86_64.
//!
//! Linux reports `AT_HWCAP` as CPUID leaf 1 EDX and `AT_HWCAP2` as kernel
//! enabled features: bit 0 `HWCAP2_RING3MWAIT` (never enabled here) and bit 1
//! `HWCAP2_FSGSBASE`, set only when CR4.FSGSBASE is actually on, since user
//! `rdfsbase`/`wrgsbase` #UD otherwise.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// `HWCAP2_FSGSBASE`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HWCAP2_FSGSBASE: u64 = 1 << 1;
/// CR4.FSGSBASE (bit 16).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CR4_FSGSBASE: u64 = 1 << 16;

/// Pure `AT_HWCAP2` from the live CR4 value. Verus (root
/// `crates/hal/verus/hwcap.rs`, every input): only bit 1 can be reported
/// (never RING3MWAIT or any other bit), and it is reported exactly when
/// CR4.FSGSBASE is set, so user `rdfsbase` never #UDs after the probe.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r & !2u64 == 0,
        (r == 2u64) == (cr4 & 0x1_0000u64 != 0),
        (r == 0u64) == (cr4 & 0x1_0000u64 == 0),
))]
pub const fn hwcap2_from_cr4(cr4: u64) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(2u64 & !2u64 == 0u64) by (bit_vector);
        assert(0u64 & !2u64 == 0u64) by (bit_vector);
        assert(1u64 << 16u64 == 0x1_0000u64) by (bit_vector);
        assert(1u64 << 1u64 == 2u64) by (bit_vector);
    }
    if cr4 & CR4_FSGSBASE != 0 {
        HWCAP2_FSGSBASE
    } else {
        0
    }
}

/// `AT_HWCAP`: CPUID.1:EDX.
pub fn elf_hwcap() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        u64::from(core::arch::x86_64::__cpuid(1).edx)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

/// `AT_HWCAP2` for the running CPU.
pub fn elf_hwcap2() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let cr4: u64;
        // SAFETY: Ring 0 read of CR4; no memory access or side effects.
        unsafe {
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        }
        hwcap2_from_cr4(cr4)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsgsbase_only_when_cr4_enabled() {
        assert_eq!(hwcap2_from_cr4(0), 0);
        assert_eq!(hwcap2_from_cr4(!CR4_FSGSBASE), 0);
        assert_eq!(hwcap2_from_cr4(CR4_FSGSBASE | 0x20), HWCAP2_FSGSBASE);
    }
}
