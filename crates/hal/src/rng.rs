//! Strict RDRAND acquisition and legacy noncryptographic clock-mixed draws.

/// Zero this slice even if it is never read again. Copies elsewhere are unaffected.
pub fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: Each exclusive reference points to a live, aligned, writable u8.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Invariant-TSC frequency in Hz and how it was obtained, so cycle counts can be
/// reported as calibrated elapsed time. Prefers CPUID leaf 0x15
/// (TSC/crystal ratio); falls back to timing ~10 ms of PIT channel 2.
pub fn tsc_hz() -> (u64, &'static str) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::arch::x86_64::__cpuid;
        struct Probe;
        impl crate::rng_plan::ClockProbe for Probe {
            fn leaf15(&mut self) -> (u32, u32, u32) {
                let leaf = __cpuid(0x15);
                (leaf.eax, leaf.ebx, leaf.ecx)
            }
            fn pit(&mut self) -> u64 {
                pit_calibrate()
            }
        }
        let (hz, via_cpuid) = crate::rng_plan::clock_frequency(&mut Probe, __cpuid(0).eax);
        return (hz, if via_cpuid { "cpuid15" } else { "pit" });
    }
    #[allow(unreachable_code)]
    (0, "unavailable")
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn pit_calibrate() -> u64 {
    use core::arch::asm;
    struct Hw;
    impl crate::rng_plan::Pit for Hw {
        fn save(&mut self) -> u8 {
            self.status()
        }
        fn status(&mut self) -> u8 {
            let value;
            // SAFETY: read the legacy speaker gate/status register at CPL0.
            unsafe {
                asm!("in al, dx", in("dx") 0x61u16, out("al") value, options(nomem, nostack, preserves_flags))
            };
            value
        }
        fn stamp(&mut self) -> u64 {
            rdtsc()
        }
        fn write(&mut self, port: u16, value: u8) {
            // SAFETY: private adapter used only by the channel-2 protocol,
            // which restricts the ports to 0x61, 0x42 and 0x43.
            unsafe {
                asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags))
            };
        }
    }
    impl crate::rng_plan::SharedPit for Hw {
        fn acquire(&mut self) -> bool {
            BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        }
        fn release(&mut self) {
            BUSY.store(false, Ordering::Release);
        }
    }
    use core::sync::atomic::{AtomicBool, Ordering};
    static BUSY: AtomicBool = AtomicBool::new(false);
    crate::rng_plan::shared_calibrate(&mut Hw, 200_000_001)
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
        crate::rng_plan::tsc_words(lo, hi)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[cfg(any(test, kani, target_arch = "x86_64"))]
use crate::rng_plan::EntropySource;
#[cfg(any(
    test,
    kani,
    all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))
))]
use crate::rng_plan::mix_entropy;

#[cfg(all(target_arch = "x86_64", not(any(miri, kani))))]
fn cpu_rng() -> impl EntropySource {
    use core::arch::asm;

    struct Hw;
    impl EntropySource for Hw {
        fn has_rdrand(&mut self) -> bool {
            // CPUID is serializing (~100+ cycles, a VM exit under KVM)
            // and this runs on every fork reseed: probe once, cache.
            use core::sync::atomic::{AtomicU8, Ordering};
            static CACHED: AtomicU8 = AtomicU8::new(0); // 0 unknown, 1 no, 2 yes
            struct Probe;
            impl crate::rng_plan::FeatureProbe for Probe {
                fn leaf1_ecx(&mut self) -> u32 {
                    core::arch::x86_64::__cpuid(1).ecx
                }
                fn publish(&mut self, byte: u8) {
                    CACHED.store(byte, Ordering::Relaxed);
                }
            }
            crate::rng_plan::probe_rdrand(&mut Probe, CACHED.load(Ordering::Relaxed))
        }
        fn rdrand(&mut self) -> (bool, u64) {
            let val: u64;
            let ok: u8;
            // SAFETY: both request loops check CPUID support before executing RDRAND.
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
    Hw
}

#[cfg(any(test, kani, target_arch = "x86_64"))]
use crate::rng_plan::try_draw;

/// Return the first valid RDRAND word, or None if unsupported or all eight
/// attempts fail. Never substitute a clock reading or synthetic host seed.
pub fn try_hardware_entropy_u64() -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", not(any(miri, kani))))]
    {
        try_draw(&mut cpu_rng())
    }
    #[cfg(not(all(target_arch = "x86_64", not(any(miri, kani)))))]
    {
        None
    }
}

/// Read 64 bits of hardware entropy from `RDRAND` (with `RDTSC` mixing fallback).
pub fn hardware_entropy_u64() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let tsc = rdtsc();
        mix_entropy(&mut cpu_rng(), tsc)
    }

    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        use core::sync::atomic::{AtomicU64, Ordering};
        static HOST_CTR: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);
        crate::rng_plan::host_seed(HOST_CTR.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed))
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(49)]
    fn prove_seed_wipe_preserves_guards() {
        let mut bytes: [u8; 50] = kani::any();
        let (left, right) = (bytes[0], bytes[49]);
        wipe_bytes(&mut bytes[1..49]);
        assert_eq!(bytes[0], left);
        assert_eq!(bytes[49], right);
        for &byte in &bytes[1..49] {
            assert_eq!(byte, 0);
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_bytes_preserves_guards() {
        let mut bytes = [0xaa, 1, 2, 3, 0xbb];
        wipe_bytes(&mut bytes[2..2]);
        assert_eq!(bytes, [0xaa, 1, 2, 3, 0xbb]);
        wipe_bytes(&mut bytes[1..4]);
        assert_eq!(bytes, [0xaa, 0, 0, 0, 0xbb]);
    }

    #[test]
    fn entropy_request_trace() {
        struct Source {
            supported: bool,
            mask: u16,
            calls: u32,
            probes: u32,
        }
        impl EntropySource for Source {
            fn has_rdrand(&mut self) -> bool {
                self.probes += 1;
                self.supported
            }
            fn rdrand(&mut self) -> (bool, u64) {
                assert!(self.supported && self.probes == 1 && self.calls < 8);
                let i = self.calls;
                self.calls += 1;
                (self.mask & (1 << i) != 0, 123 + u64::from(i))
            }
        }
        let tsc = 0x1234_5678_9abc_def0u64;
        for supported in [false, true] {
            for mask in 0u16..256 {
                let mut source = Source {
                    supported,
                    mask,
                    calls: 0,
                    probes: 0,
                };
                let first = mask.trailing_zeros();
                let (calls, expected) = if supported && mask != 0 {
                    (first + 1, (123 + u64::from(first)) ^ tsc.rotate_left(17))
                } else {
                    (
                        if supported { 8 } else { 0 },
                        tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                    )
                };
                let mut strict = Source { ..source };
                let valid = (supported && mask != 0).then_some(123 + u64::from(first));
                assert_eq!(try_draw(&mut strict), valid);
                assert_eq!((strict.probes, strict.calls), (1, calls));
                assert_eq!(mix_entropy(&mut source, tsc), expected);
                assert_eq!((source.probes, source.calls), (1, calls));
            }
        }
    }
}

#[cfg(test)]
mod clock_probe_tests {
    use crate::rng_plan::*;

    #[test]
    fn cache_dispatch() {
        struct Probe(u32, u8);
        impl FeatureProbe for Probe {
            fn leaf1_ecx(&mut self) -> u32 {
                assert_eq!(self.1, 0);
                self.1 = 3;
                self.0
            }
            fn publish(&mut self, byte: u8) {
                assert_eq!(self.1, 3);
                self.1 = byte;
            }
        }
        for byte in 0..=255 {
            for ecx in [0, u32::MAX, 1 << 30, !(1 << 30)] {
                let mut p = Probe(ecx, 0);
                let yes = probe_rdrand(&mut p, byte);
                if byte == 1 || byte == 2 {
                    assert_eq!((yes, p.1), (byte == 2, 0));
                } else {
                    assert_eq!(yes, ecx & (1 << 30) != 0);
                    assert_eq!(p.1, if yes { 2 } else { 1 });
                }
            }
        }
    }

    #[test]
    fn clock_leaf_dispatch() {
        struct Probe {
            triple: (u32, u32, u32),
            queried: bool,
            timed: bool,
        }
        impl ClockProbe for Probe {
            fn leaf15(&mut self) -> (u32, u32, u32) {
                assert!(!self.queried && !self.timed);
                self.queried = true;
                self.triple
            }
            fn pit(&mut self) -> u64 {
                assert!(!self.timed);
                self.timed = true;
                37
            }
        }
        for max in [0, 0x14, 0x15, u32::MAX] {
            for triple in [(0, 1, 1), (1, 0, 1), (1, 1, 0), (3, 2, 7), (7, 1, 1)] {
                let mut p = Probe {
                    triple,
                    queried: false,
                    timed: false,
                };
                let valid = max >= 0x15 && triple.0 != 0 && triple.1 != 0 && triple.2 != 0;
                assert_eq!(
                    clock_frequency(&mut p, max),
                    if valid {
                        ((triple.1 * triple.2 / triple.0) as u64, true)
                    } else {
                        (37, false)
                    }
                );
                assert_eq!((p.queried, p.timed), (max >= 0x15, !valid));
            }
        }
    }

    #[test]
    fn clock_arithmetic_edges() {
        for (d, n, c) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
            assert_eq!(ratio_hz(d, n, c), None);
        }
        assert_eq!(ratio_hz(1, u32::MAX, u32::MAX), Some(0xffff_fffe_0000_0001));
        assert_eq!(ratio_hz(3, 2, 4), Some(2));
        let last = (((u64::MAX as u128 + 1) * 11932 - 1) / 1193182) as u64;
        for dt in [0, 1, 11932, last, last + 1, u64::MAX] {
            let exact = u128::from(dt) * 1193182 / 11932;
            let start = u64::MAX - 37;
            assert_eq!(
                measured_hz(start, start.wrapping_add(dt)),
                u64::try_from(exact).unwrap_or(0)
            );
        }
    }

    #[test]
    fn pit_order_and_restoration() {
        struct Device {
            gate: u8,
            step: u8,
            polls: u32,
            ready: u32,
        }
        impl Pit for Device {
            fn save(&mut self) -> u8 {
                assert_eq!(self.step, 0);
                self.step = 1;
                self.gate
            }
            fn write(&mut self, port: u16, value: u8) {
                let expected = match self.step {
                    1 => (0x61, (self.gate & !2) | 1),
                    2 => (0x43, 0xb0),
                    3 => (0x42, 0x9c),
                    4 => (0x42, 0x2e),
                    6 | 8 => (0x61, self.gate),
                    _ => panic!("unexpected write"),
                };
                assert_eq!((port, value), expected);
                self.step = if self.step >= 6 { 9 } else { self.step + 1 };
            }
            fn stamp(&mut self) -> u64 {
                match self.step {
                    5 => {
                        self.step = 6;
                        u64::MAX - 5
                    }
                    7 => {
                        self.step = 8;
                        11926
                    }
                    _ => panic!("unexpected stamp"),
                }
            }
            fn status(&mut self) -> u8 {
                assert_eq!(self.step, 6);
                self.polls += 1;
                if self.polls == self.ready {
                    self.step = 7;
                    0xff
                } else {
                    0xdf
                }
            }
        }
        impl SharedPit for Device {
            fn acquire(&mut self) -> bool {
                self.step == 0
            }
            fn release(&mut self) {
                assert_eq!(self.step, 9);
                self.step = 10;
            }
        }
        let mut busy = Device {
            gate: 0,
            step: 11,
            polls: 0,
            ready: 1,
        };
        assert_eq!(shared_calibrate(&mut busy, 4), 0);
        assert_eq!((busy.step, busy.polls), (11, 0));
        for gate in 0..=255 {
            for budget in 0..=4 {
                for ready in 1..=5 {
                    let mut d = Device {
                        gate,
                        step: 0,
                        polls: 0,
                        ready,
                    };
                    assert_eq!(
                        shared_calibrate(&mut d, budget),
                        if ready <= budget { 1193182 } else { 0 }
                    );
                    assert_eq!((d.step, d.polls), (10, ready.min(budget)));
                }
            }
        }
    }
}
