//! Hardware entropy source (`RDRAND` / `RDTSC` fallback) for CSPRNG seeding and fork re-seeding.

/// Read the x86_64 Time-Stamp Counter (`RDTSC`) for cycle-accurate benchmarking.
#[inline]
pub fn rdtsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: `rdtsc` is always available on x86_64 and has no memory side effects.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

/// Read 64 bits of hardware entropy from `RDRAND` (with `RDTSC` mixing fallback).
pub fn hardware_entropy_u64() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::arch::asm;
        let tsc_lo: u32;
        let tsc_hi: u32;
        // SAFETY: `rdtsc` is always available on x86_64.
        unsafe {
            asm!(
                "rdtsc",
                out("eax") tsc_lo,
                out("edx") tsc_hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        let tsc = ((tsc_hi as u64) << 32) | (tsc_lo as u64);

        // Try RDRAND up to 8 times if CPUID.01H:ECX.RDRAND[bit 30] is set.
        let ecx: u32;
        // SAFETY: `cpuid` with EAX=1 is standard on x86_64; save/restore rbx via llvm.
        unsafe {
            asm!(
                "push rbx",
                "mov eax, 1",
                "cpuid",
                "pop rbx",
                out("ecx") ecx,
                out("eax") _,
                out("edx") _,
                options(nomem, preserves_flags),
            );
        }
        if (ecx & (1 << 30)) != 0 {
            for _ in 0..8 {
                let val: u64;
                let ok: u8;
                // SAFETY: CPUID confirmed RDRAND support.
                unsafe {
                    asm!(
                        "rdrand {val}",
                        "setc {ok}",
                        val = out(reg) val,
                        ok = out(reg_byte) ok,
                        options(nomem, nostack),
                    );
                }
                if ok != 0 {
                    return val ^ tsc.rotate_left(17);
                }
            }
        }
        tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15)
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        use core::sync::atomic::{AtomicU64, Ordering};
        static HOST_CTR: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);
        HOST_CTR
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
            .wrapping_mul(0xBF58_476D_1CE4_E5B9)
    }
}
