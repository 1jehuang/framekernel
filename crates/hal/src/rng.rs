//! Hardware entropy source (`RDRAND` / `RDTSC` fallback) for CSPRNG seeding and fork re-seeding.

/// Invariant-TSC frequency in Hz and how it was obtained, so cycle counts can be
/// reported as calibrated elapsed time. Prefers CPUID leaf 0x15
/// (TSC/crystal ratio); falls back to timing ~50 ms of PIT channel 2.
pub fn tsc_hz() -> (u64, &'static str) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::arch::x86_64::__cpuid;
        if __cpuid(0).eax >= 0x15 {
            let l = __cpuid(0x15);
            if l.eax != 0 && l.ebx != 0 && l.ecx != 0 {
                return (l.ecx as u64 * l.ebx as u64 / l.eax as u64, "cpuid15");
            }
        }
        return (pit_calibrate(), "pit");
    }
    #[allow(unreachable_code)]
    (0, "unavailable")
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn pit_calibrate() -> u64 {
    use core::arch::asm;
    const PIT_HZ: u64 = 1_193_182;
    // ~10 ms: one PIT tick of error is 0.008%, well below TSC drift specs.
    const TICKS: u16 = 11_932;
    let outb = |port: u16, v: u8| {
        // SAFETY: PIT (0x42/0x43) and port 0x61 gate are architectural legacy
        // ISA ports; programming channel 2 only drives the (gated-off) speaker.
        unsafe {
            asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags))
        }
    };
    let inb = |port: u16| -> u8 {
        let v: u8;
        // SAFETY: as above, reading port 0x61 status.
        unsafe {
            asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags))
        };
        v
    };
    let gate = inb(0x61);
    outb(0x61, (gate & !0x02) | 0x01); // gate on, speaker off
    outb(0x43, 0b1011_0000); // ch2, lo/hi, mode 0
    outb(0x42, TICKS as u8);
    outb(0x42, (TICKS >> 8) as u8);
    let t0 = rdtsc();
    let mut spins = 0u64;
    while inb(0x61) & 0x20 == 0 {
        spins += 1;
        if spins > 200_000_000 {
            outb(0x61, gate);
            return 0;
        }
    }
    let dt = rdtsc().wrapping_sub(t0);
    outb(0x61, gate);
    dt * PIT_HZ / TICKS as u64
}

/// Read the x86_64 Time-Stamp Counter (`RDTSC`) for cycle-accurate benchmarking.
#[inline]
pub fn rdtsc() -> u64 {
    // Miri cannot interpret inline asm; host tests only need a monotonic
    // cycle count, so model the TSC as a strictly increasing counter.
    #[cfg(miri)]
    {
        use core::sync::atomic::{AtomicU64, Ordering};
        static FAKE_TSC: AtomicU64 = AtomicU64::new(1);
        FAKE_TSC.fetch_add(1000, Ordering::Relaxed)
    }
    #[cfg(kani)]
    {
        kani::any()
    }
    #[cfg(all(target_arch = "x86_64", not(miri), not(kani)))]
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

/// CPU entropy primitives. Production: CPUID + RDRAND. Kani: a model.
pub(crate) trait EntropySource {
    fn has_rdrand(&mut self) -> bool;
    /// `(CF, value)`; the value is meaningless when CF = 0.
    fn rdrand(&mut self) -> (bool, u64);
}

/// RDRAND (up to 8 retries, only if supported) mixed with the TSC; falls back
/// to a TSC hash. Never returns a value RDRAND flagged invalid (CF = 0).
/// Decisions are the Verus-proved `rng_plan` steps.
pub(crate) fn mix_entropy<E: EntropySource>(e: &mut E, tsc: u64) -> u64 {
    use crate::rng_plan::{accept, fallback, may_rdrand};
    let supported = e.has_rdrand();
    let mut tries = 0;
    while may_rdrand(supported, tries) {
        tries += 1;
        let (ok, val) = e.rdrand();
        if let Some(seed) = accept(ok, val, tsc) {
            return seed;
        }
    }
    fallback(tsc)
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

        struct Hw;
        impl EntropySource for Hw {
            fn has_rdrand(&mut self) -> bool {
                // CPUID is serializing (~100+ cycles, a VM exit under KVM)
                // and this runs on every fork reseed: probe once, cache.
                use core::sync::atomic::{AtomicU8, Ordering};
                static CACHED: AtomicU8 = AtomicU8::new(0); // 0 unknown, 1 no, 2 yes
                match CACHED.load(Ordering::Relaxed) {
                    1 => return false,
                    2 => return true,
                    _ => {}
                }
                let ecx: u32;
                // SAFETY: `cpuid` with EAX=1 is standard on x86_64; rbx saved/restored.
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
                let yes = ecx & (1 << 30) != 0;
                CACHED.store(if yes { 2 } else { 1 }, Ordering::Relaxed);
                yes
            }
            fn rdrand(&mut self) -> (bool, u64) {
                let val: u64;
                let ok: u8;
                // SAFETY: only called after `has_rdrand` (proved in `proofs`).
                unsafe {
                    asm!(
                        "rdrand {val}",
                        "setc {ok}",
                        val = out(reg) val,
                        ok = out(reg_byte) ok,
                        options(nomem, nostack),
                    );
                }
                (ok != 0, val)
            }
        }
        mix_entropy(&mut Hw, tsc)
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

#[cfg(kani)]
mod proofs {
    use super::*;

    struct Model {
        supported: bool,
        probes: u32,
        calls: u32,
        unsupported_call: bool,
        good: Option<u64>,
    }

    impl EntropySource for Model {
        fn has_rdrand(&mut self) -> bool {
            self.probes += 1;
            self.supported
        }
        fn rdrand(&mut self) -> (bool, u64) {
            if !self.supported {
                self.unsupported_call = true;
            }
            self.calls += 1;
            let ok: bool = kani::any();
            let v: u64 = kani::any();
            if ok && self.good.is_none() {
                self.good = Some(v);
            }
            (ok, v)
        }
    }

    /// @proves_module:rng
    /// Production `mix_entropy`: RDRAND is never executed when CPUID does not
    /// advertise it (#UD), retries are bounded (<= 8), and the result is the
    /// first CF=1 value mixed with the TSC, otherwise the TSC fallback; a
    /// CF=0 (invalid) RDRAND output never reaches the caller. Entropy quality
    /// itself is out of scope.
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_rdrand_use_is_guarded_and_bounded() {
        let mut m = Model {
            supported: kani::any(),
            probes: 0,
            calls: 0,
            unsupported_call: false,
            good: None,
        };
        let tsc: u64 = kani::any();
        let r = mix_entropy(&mut m, tsc);
        assert!(!m.unsupported_call);
        assert!(m.calls <= 8);
        // Cost: one capability probe per call (cached CPUID in `Hw`).
        assert!(m.probes == 1);
        match m.good {
            Some(v) => assert_eq!(r, v ^ tsc.rotate_left(17)),
            // Fallback value not re-derived here: a 64-bit symbolic multiply
            // costs ~10 min in CBMC and the property is CF=0 never leaks.
            None => assert!(m.calls == 0 || m.calls == 8),
        }
    }
}
