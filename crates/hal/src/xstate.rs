//! XSAVE-managed user FPU/SIMD state (x87 | SSE | AVX).
//!
//! Userspace (glibc ifuncs, rustc, LLVM) selects AVX/AVX2 code paths only when
//! CPUID reports OSXSAVE and XCR0 enables the YMM component. This module
//! enables exactly x87|SSE|AVX when the CPU supports it and the standard-format
//! XSAVE area for that mask fits in [`crate::syscall::FxState`]. AVX-512 and
//! every other component stay disabled, so no ZMM/opmask/AMX state exists that
//! could leak between tenants.
//!
//! Lazy FP: the kernel is soft-float (enforced by
//! `scripts/check-kernel-softfloat.sh`), so the live registers hold the user
//! state for the whole syscall and are neither saved nor restored on the
//! syscall hot path. They are saved with `XSAVE64` only when the kernel needs
//! an image (`current_user_regs` for fork/clone/thread switch, and nested Ring
//! 3 entry, which restores the parent's state on exit) and loaded with
//! `XRSTOR64` only on a thread switch or first entry to Ring 3. Fresh tasks and
//! execs restore [`crate::syscall::FxState::new`], whose XSTATE_BV leaves the
//! AVX bit clear, so the processor loads the architectural init state (zero
//! upper YMM halves). Fork copies the saved image. The kernel itself never
//! executes VEX instructions, so traps that only `FXSAVE` (page fault) cannot
//! disturb the live user YMM upper halves.

/// XCR0 components this kernel manages: x87 (0), SSE (1), AVX (2).
pub const XCR0_MANAGED: u64 = 0b111;
/// Size of the standard-format XSAVE area for [`XCR0_MANAGED`]:
/// 512 legacy + 64 header + 256 YMM_Hi128 at architectural offset 576.
pub const XSAVE_AVX_BYTES: usize = 832;
/// Byte offset of the XSAVE header (XSTATE_BV) in the save area.
pub const XSAVE_HEADER_OFFSET: usize = 512;
/// Architectural offset of the AVX (YMM_Hi128) component in standard format.
pub const XSAVE_AVX_OFFSET: u32 = 576;

/// 0: FXSAVE. 1: CR4.OSXSAVE set and XCR0 = [`XCR0_MANAGED`], save with
/// XSAVE64. 2: as 1, but save with XSAVEC64 (read by entry asm).
///
/// XSAVEC (CPUID 0xD.1 EAX[1]) writes the compacted format and skips
/// components in their init state (no AVX upper halves for a thread that
/// never touched YMM, no x87 block for SSE-only code), so context switches
/// and fork move less state. XRSTOR64 accepts both formats (XCOMP_BV[63]),
/// so the standard-format `FxState::new` image stays valid. XSAVEC has no
/// "modified" optimization (unlike XSAVEOPT), so it never relies on a save
/// area still matching the last XRSTOR: every save is self-contained.
pub(crate) static XSAVE_ON: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Pure enable decision from CPUID values: leaf 1 ECX, leaf 0xD sub-leaf 0 EAX
/// (supported XCR0 low bits), and leaf 0xD sub-leaf 2 EAX/EBX (AVX size and
/// offset). Returns the XCR0 value to program, or `None` to stay on FXSAVE.
pub fn plan_xcr0(
    leaf1_ecx: u32,
    d0_eax: u32,
    d2_eax: u32,
    d2_ebx: u32,
    area: usize,
) -> Option<u64> {
    const XSAVE: u32 = 1 << 26;
    const AVX: u32 = 1 << 28;
    if leaf1_ecx & XSAVE == 0 || leaf1_ecx & AVX == 0 {
        return None;
    }
    if u64::from(d0_eax) & XCR0_MANAGED != XCR0_MANAGED {
        return None;
    }
    // The AVX component must sit where the standard format puts it and fit.
    if d2_ebx != XSAVE_AVX_OFFSET || (d2_ebx as usize).checked_add(d2_eax as usize)? > area {
        return None;
    }
    Some(XCR0_MANAGED)
}

/// [`XSAVE_ON`] value selecting XSAVEC64 saves.
pub const XSAVE_MODE_XSAVEC: u8 = 2;

/// Whether saves use the compacted XSAVEC64 form.
#[inline]
pub fn compacted() -> bool {
    XSAVE_ON.load(core::sync::atomic::Ordering::Relaxed) == XSAVE_MODE_XSAVEC
}

/// Pure save-instruction choice from CPUID 0xD sub-leaf 1 EAX.
pub fn plan_save_mode(d1_eax: u32) -> u8 {
    if d1_eax & (1 << 1) != 0 {
        XSAVE_MODE_XSAVEC
    } else {
        1
    }
}

/// Whether user YMM state is XSAVE-managed on this CPU.
pub fn enabled() -> bool {
    XSAVE_ON.load(core::sync::atomic::Ordering::Acquire) != 0
}

/// Linux's default when FXSAVE reports MXCSR_MASK = 0 (no DAZ).
pub const MXCSR_DEFAULT_MASK: u32 = 0xffbf;

/// Writable MXCSR bits (FXSAVE MXCSR_MASK, Linux `mxcsr_feature_mask`).
/// A user image setting any other bit would #GP FXRSTOR/XRSTOR in Ring 0.
pub fn mxcsr_mask() -> u32 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use core::sync::atomic::{AtomicU32, Ordering};
        static MASK: AtomicU32 = AtomicU32::new(0);
        let m = MASK.load(Ordering::Relaxed);
        if m != 0 {
            return m;
        }
        #[repr(C, align(16))]
        struct Area([u8; 512]);
        let mut a = Area([0; 512]);
        // SAFETY: FXSAVE64 stores 512 bytes into a 16-byte aligned local area;
        // it only reads FPU state, which the soft-float kernel never owns.
        unsafe {
            core::arch::asm!("fxsave64 [{}]", in(reg) a.0.as_mut_ptr(), options(nostack, preserves_flags));
        }
        let raw = u32::from_le_bytes([a.0[28], a.0[29], a.0[30], a.0[31]]);
        let m = if raw == 0 { MXCSR_DEFAULT_MASK } else { raw };
        MASK.store(m, Ordering::Relaxed);
        m
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        MXCSR_DEFAULT_MASK
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
static BSP_DECIDED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Enable XSAVE/AVX on the calling CPU. The BSP decides; APs replay the same
/// XCR0 so every CPU agrees with the entry code's static choice.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn init_cpu(bsp: bool) {
    use core::arch::asm;
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    use core::sync::atomic::Ordering;
    if bsp {
        BSP_DECIDED.store(true, Ordering::Release);
    } else {
        // Regression guard: an AP woken before the BSP picks the save mode
        // keeps OSXSAVE clear and later #UDs on XSAVEC. Fail at bring-up.
        assert!(
            BSP_DECIDED.load(Ordering::Acquire),
            "AP xstate init before the BSP chose the XSAVE mode"
        );
    }
    let xcr0 = if bsp {
        // CPUID leaf 0xD is only queried after leaf 1 reports XSAVE.
        let l1 = __cpuid(1);
        if l1.ecx & (1 << 26) == 0 {
            return;
        }
        let (d0, d2) = (__cpuid_count(0xD, 0), __cpuid_count(0xD, 2));
        let area = core::mem::size_of::<crate::syscall::FxState>();
        let Some(x) = plan_xcr0(l1.ecx, d0.eax, d2.eax, d2.ebx, area) else {
            return;
        };
        x
    } else if enabled() {
        XCR0_MANAGED
    } else {
        return;
    };
    // SAFETY: CPUID reported XSAVE and AVX, so CR4.OSXSAVE (bit 18) is a valid
    // CR4 bit and XSETBV with XCR0 = x87|SSE|AVX is a supported value (bits 0
    // and 1 together with 2 as required by the SDM). Ring 0, interrupts on this
    // CPU cannot observe a half-written state because no FP code runs between.
    unsafe {
        asm!(
            "mov {t}, cr4",
            "or {t}, {osx}",
            "mov cr4, {t}",
            t = out(reg) _,
            osx = const 1u64 << 18,
            options(nostack, preserves_flags),
        );
        asm!(
            "xsetbv",
            in("ecx") 0u32,
            in("eax") xcr0 as u32,
            in("edx") (xcr0 >> 32) as u32,
            options(nostack, preserves_flags),
        );
    }
    if bsp {
        // CPUID 0xD.0 EBX now reports the area size for the new XCR0.
        let need = __cpuid_count(0xD, 0).ebx as usize;
        assert!(need <= core::mem::size_of::<crate::syscall::FxState>());
        XSAVE_ON.store(plan_save_mode(__cpuid_count(0xD, 1).eax), Ordering::Release);
    } else {
        // Regression guard: an AP that missed OSXSAVE/XCR0 #UDs on its first
        // XSAVE/XSAVEC in a context switch. Fail loudly at bring-up instead.
        let cr4: u64;
        let (lo, hi): (u32, u32);
        // SAFETY: Ring 0 CR4 read; XGETBV(0) is valid since OSXSAVE was set above.
        unsafe {
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            asm!("xgetbv", in("ecx") 0u32, out("eax") lo, out("edx") hi,
                options(nomem, nostack, preserves_flags));
        }
        let got = (u64::from(hi) << 32) | u64::from(lo);
        assert!(
            cr4 & (1 << 18) != 0 && got == XCR0_MANAGED,
            "AP xstate mismatch: CR4={cr4:#x} XCR0={got:#x} want {XCR0_MANAGED:#x}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECX: u32 = (1 << 26) | (1 << 28);

    #[test]
    fn xsavec_only_when_cpuid_reports_it() {
        assert_eq!(plan_save_mode(0b0010), XSAVE_MODE_XSAVEC);
        assert_eq!(plan_save_mode(0b1111), XSAVE_MODE_XSAVEC);
        assert_eq!(plan_save_mode(0b0001), 1);
        assert_eq!(plan_save_mode(0), 1);
    }

    #[test]
    fn enables_avx_only_with_full_support() {
        assert_eq!(plan_xcr0(ECX, 0xe7, 256, 576, 1024), Some(0b111));
        assert_eq!(plan_xcr0(ECX & !(1 << 28), 7, 256, 576, 1024), None);
        assert_eq!(plan_xcr0(ECX & !(1 << 26), 7, 256, 576, 1024), None);
        assert_eq!(plan_xcr0(ECX, 3, 256, 576, 1024), None);
        assert_eq!(plan_xcr0(ECX, 7, 256, 640, 1024), None);
        assert_eq!(plan_xcr0(ECX, 7, 256, 576, 800), None);
    }

    #[test]
    fn avx512_is_never_enabled() {
        // Even when the CPU supports opmask/ZMM (bits 5..7), only 0b111 is set.
        assert_eq!(plan_xcr0(ECX, 0x2e7, 256, 576, 1024), Some(XCR0_MANAGED));
        assert_eq!(XSAVE_AVX_OFFSET as usize + 256, XSAVE_AVX_BYTES);
        assert!(XSAVE_AVX_BYTES <= core::mem::size_of::<crate::syscall::FxState>());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:xstate
    /// For any CPUID values, `init_cpu` only ever programs XCR0 = x87|SSE|AVX
    /// (never AVX-512 or other components), only when CPUID advertises XSAVE,
    /// AVX and all three components, and only when the AVX component lies
    /// inside the 1024-byte `FxState` save area that entry asm uses.
    #[kani::proof]
    fn prove_xcr0_plan_is_supported_and_fits_save_area() {
        let (ecx, d0, d2a, d2b): (u32, u32, u32, u32) =
            (kani::any(), kani::any(), kani::any(), kani::any());
        let area = core::mem::size_of::<crate::syscall::FxState>();
        if let Some(x) = plan_xcr0(ecx, d0, d2a, d2b, area) {
            assert!(x == 0b111);
            assert!(ecx & (1 << 26) != 0 && ecx & (1 << 28) != 0);
            assert!(d0 & 0b111 == 0b111);
            assert!(d2b as usize == 576 && d2b as usize + d2a as usize <= area);
            assert!(XSAVE_HEADER_OFFSET + 64 <= area);
        }
    }
}
