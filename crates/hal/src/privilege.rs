//! Pure privilege-transition policy shared by the GDT, `IA32_STAR` setup and
//! every Ring 3 return path (`iretq` entry, `sysretq` after `SwitchThread`).
//!
//! These functions contain no `unsafe` code. They are the single source of the
//! selector/descriptor constants and the user-return admission policy so the
//! Kani harnesses below check the exact values and decisions used by the
//! hardware-facing code in `trap.rs` and `syscall.rs`.

use crate::uaccess::USER_MAX;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Kernel 64-bit code selector (GDT index 1, RPL 0).
pub const KERNEL_CS: u16 = 0x08;
/// Kernel data selector (GDT index 2, RPL 0).
pub const KERNEL_DS: u16 = 0x10;
/// User data selector (GDT index 3, RPL 3).
pub const USER_DS: u16 = 0x18 | 3;
/// User 64-bit code selector (GDT index 4, RPL 3).
pub const USER_CS: u16 = 0x20 | 3;
/// TSS selector (GDT indices 5..6).
pub const TSS_SEL: u16 = 0x28;

/// Static GDT image: null, kcode, kdata, udata, ucode, tss_low, tss_high.
/// The TSS slots are filled at runtime by `trap::init`.
pub const GDT_TEMPLATE: [u64; 7] = [
    0,
    0x00AF_9A00_0000_FFFF, // 64-bit kernel code: P, DPL0, S, type 0xA, L
    0x00CF_9200_0000_FFFF, // kernel data: P, DPL0, S, type 0x2
    0x00CF_F200_0000_FFFF, // user data: P, DPL3, S, type 0x2
    0x00AF_FA00_0000_FFFF, // 64-bit user code: P, DPL3, S, type 0xA, L
    0,
    0,
];

/// `IA32_STAR` value. `syscall` loads CS=STAR[47:32], SS=STAR[47:32]+8.
/// `sysretq` loads CS=STAR[63:48]+16 | 3 and SS=STAR[63:48]+8 | 3.
///
/// The SYSRET base carries RPL 3 (0x13, like Linux's `__USER32_CS` base): Intel
/// forces RPL 3 on both selectors, but AMD loads `SS.sel = STAR[63:48] + 8`
/// verbatim. With an RPL-0 base, AMD left user SS = 0x18 after `sysretq`; the
/// next user fault pushed SS = 0x18 with CS = 0x23 and its `iretq` raised
/// #GP(0x18) (first seen on c8a.metal-24xl, `isr_page_fault`'s `iretq`).
pub const STAR: u64 = (((KERNEL_DS | 3) as u64) << 48) | ((KERNEL_CS as u64) << 32);

/// `IA32_FMASK`: clear IF, TF, DF, AC and NT on `syscall` entry.
pub const SYSCALL_FMASK: u64 = RFLAGS_IF | RFLAGS_TF | RFLAGS_DF | RFLAGS_AC | RFLAGS_NT;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_CF: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_FIXED1: u64 = 1 << 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_PF: u64 = 1 << 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_AF: u64 = 1 << 4;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_ZF: u64 = 1 << 6;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_SF: u64 = 1 << 7;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_TF: u64 = 1 << 8;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_IF: u64 = 1 << 9;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_DF: u64 = 1 << 10;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_OF: u64 = 1 << 11;
pub const RFLAGS_IOPL: u64 = 3 << 12;
pub const RFLAGS_NT: u64 = 1 << 14;
pub const RFLAGS_RF: u64 = 1 << 16;
pub const RFLAGS_VM: u64 = 1 << 17;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_AC: u64 = 1 << 18;
pub const RFLAGS_VIF: u64 = 1 << 19;
pub const RFLAGS_VIP: u64 = 1 << 20;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RFLAGS_ID: u64 = 1 << 21;

/// Flags userspace may control (same set Linux accepts from `sigreturn`):
/// arithmetic flags, TF, DF, OF, AC and ID. IOPL, NT, RF, VM, VIF, VIP and all
/// reserved bits are never user-controlled.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_RFLAGS_MASK: u64 = RFLAGS_CF
    | RFLAGS_PF
    | RFLAGS_AF
    | RFLAGS_ZF
    | RFLAGS_SF
    | RFLAGS_TF
    | RFLAGS_DF
    | RFLAGS_OF
    | RFLAGS_AC
    | RFLAGS_ID;

/// Initial Ring 3 RFLAGS for `iretq` entry.
pub const USER_ENTRY_RFLAGS: u64 = RFLAGS_IF | RFLAGS_FIXED1;

/// Force a kernel-supplied or user-restored RFLAGS image to a Ring 3-safe value:
/// IF and bit 1 set, IOPL 0, no NT/VM/RF/VIF/VIP, reserved bits clear.
/// Verus (every u64): exactly the user-controllable bits are kept, IF and
/// bit 1 forced, every other bit (IOPL, NT, RF, VM, VIF, VIP, reserved)
/// clear; idempotent.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (rflags & 0x24_0DD5u64) | 0x202u64,
        r & 0x3000u64 == 0u64,
        r & 0x1b_4000u64 == 0u64,
        r & 0x200u64 != 0u64 && r & 2u64 != 0u64,
        r & !(0x24_0DD5u64 | 0x202u64) == 0u64,
        r & 0x24_0DD5u64 == rflags & 0x24_0DD5u64,
        (r & 0x24_0DD5u64) | 0x202u64 == r,
))]
pub const fn sanitize_user_rflags(rflags: u64) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_rflags_consts();
        assert(((rflags & 0x24_0DD5u64) | 0x200u64) | 2u64 == (rflags & 0x24_0DD5u64) | 0x202u64) by (bit_vector);
        lemma_sanitized_bits(rflags);
    }
    (rflags & USER_RFLAGS_MASK) | RFLAGS_IF | RFLAGS_FIXED1
}

#[cfg(verus_keep_ghost)]
verus! {

/// Values of the production RFLAGS constants (IOPL = 0x3000; NT|RF|VM|VIF|VIP
/// = 0x1b_4000).
pub proof fn lemma_rflags_consts()
    ensures
        USER_RFLAGS_MASK == 0x24_0DD5u64,
        RFLAGS_IF == 0x200u64,
        RFLAGS_FIXED1 == 2u64,
{
    assert(1u64 << 0u64 | 1u64 << 2u64 | 1u64 << 4u64 | 1u64 << 6u64 | 1u64 << 7u64 | 1u64 << 8u64
        | 1u64 << 10u64 | 1u64 << 11u64 | 1u64 << 18u64 | 1u64 << 21u64 == 0x24_0DD5u64) by (bit_vector);
    assert(1u64 << 9u64 == 0x200u64 && 1u64 << 1u64 == 2u64) by (bit_vector);
}

/// Bit facts of the sanitized image `(f & mask) | IF | bit1`.
pub proof fn lemma_sanitized_bits(f: u64)
    ensures ({
        let r = (f & 0x24_0DD5u64) | 0x202u64;
        r & 0x3000u64 == 0u64 && r & 0x1b_4000u64 == 0u64
            && r & 0x200u64 != 0u64 && r & 2u64 != 0u64
            && r & !(0x24_0DD5u64 | 0x202u64) == 0u64
            && r & 0x24_0DD5u64 == f & 0x24_0DD5u64
            && (r & 0x24_0DD5u64) | 0x202u64 == r
    }),
{
    assert(((f & 0x24_0DD5u64) | 0x202u64) & 0x3000u64 == 0u64) by (bit_vector);
    assert(((f & 0x24_0DD5u64) | 0x202u64) & 0x1b_4000u64 == 0u64) by (bit_vector);
    assert(((f & 0x24_0DD5u64) | 0x202u64) & 0x200u64 != 0u64) by (bit_vector);
    assert(((f & 0x24_0DD5u64) | 0x202u64) & 2u64 != 0u64) by (bit_vector);
    assert(((f & 0x24_0DD5u64) | 0x202u64) & !(0x24_0DD5u64 | 0x202u64) == 0u64) by (bit_vector);
    assert(((f & 0x24_0DD5u64) | 0x202u64) & 0x24_0DD5u64 == f & 0x24_0DD5u64) by (bit_vector);
    assert((((f & 0x24_0DD5u64) | 0x202u64) & 0x24_0DD5u64) | 0x202u64 == (f & 0x24_0DD5u64) | 0x202u64) by (bit_vector);
}

/// Below `USER_MAX` (0x7FFF_FFFF_F000) means canonical lower half with the
/// top guard page still above `a + 4096`.
pub proof fn lemma_user_max_lower_half(a: u64)
    requires a < USER_MAX,
    ensures a >> 47 == 0, a + 4096 < 0x8000_0000_0000u64, (a + 4096) as u64 >> 47 == 0,
{
    assert(a < 0x0000_7FFF_FFFF_F000u64 ==> a >> 47u64 == 0u64) by (bit_vector);
    let b = (a + 4096) as u64;
    assert(b < 0x8000_0000_0000u64 ==> b >> 47u64 == 0u64) by (bit_vector);
}

} // verus!

/// A Ring 3 instruction pointer or TLS base is admissible only below
/// `USER_MAX`. This excludes every noncanonical address (so `sysretq` cannot
/// take a #GP in Ring 0 on a user RSP, the Intel SYSRET erratum) and the top
/// guard page (so `syscall` at the last user bytes cannot yield RCX = 2^47).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (rip < USER_MAX)))]
pub const fn is_user_return_rip(rip: u64) -> bool {
    rip < USER_MAX
}

/// Initial/restored user stack pointer: may equal `USER_MAX` (empty stack at
/// the top of user space) but never exceed it.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (rsp <= USER_MAX)))]
pub const fn is_user_return_rsp(rsp: u64) -> bool {
    rsp <= USER_MAX
}

/// `FS.base` written by `wrmsr`: must be canonical lower-half user address so
/// the WRMSR cannot #GP in Ring 0. Matches `arch_prctl(ARCH_SET_FS)` policy.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (base < USER_MAX)))]
pub const fn is_user_fs_base(base: u64) -> bool {
    base < USER_MAX
}

/// Paranoid (IST: NMI, #DF) entry decision. The kernel's GS.base is always
/// one of the per-CPU entry slots `[slots_lo, slots_lo + slots_bytes)`, so a
/// GS.base outside that range is a live user value: `swapgs` on entry (and
/// again on exit). Mirrored instruction for instruction by `isr_nmi`.
/// Verus (every u64 triple with a non-wrapping slot range): swap exactly
/// when `gs_base` lies outside `[slots_lo, slots_lo + slots_bytes)`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires slots_lo + slots_bytes <= u64::MAX,
    ensures r == !(slots_lo <= gs_base && gs_base < slots_lo + slots_bytes),
))]
pub const fn paranoid_needs_swapgs(gs_base: u64, slots_lo: u64, slots_bytes: u64) -> bool {
    gs_base.wrapping_sub(slots_lo) >= slots_bytes
}

/// User `GS.base` (`arch_prctl(ARCH_SET_GS)`): FS policy, plus never inside
/// the entry-slot range, so paranoid entry cannot mistake it for the kernel's.
/// Verus: admitted exactly when below `USER_MAX` and outside the slot range,
/// so an admitted user GS is always swapped by paranoid entry.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires slots_lo + slots_bytes <= u64::MAX,
    ensures r == (base < USER_MAX && !(slots_lo <= base && base < slots_lo + slots_bytes)),
))]
pub const fn is_user_gs_base(base: u64, slots_lo: u64, slots_bytes: u64) -> bool {
    is_user_fs_base(base) && paranoid_needs_swapgs(base, slots_lo, slots_bytes)
}

/// Register state admitted for a `sysretq` return. Exactly the fields that the
/// privilege transition consumes are checked or rewritten.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReturnState {
    pub rip: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub fs_base: u64,
}

/// Admit a register image for a Ring 3 return, or reject it (the caller must
/// then terminate the thread rather than execute a privileged return).
/// Verus (every register image): admitted exactly when RIP and FS.base are
/// below `USER_MAX` (canonical lower half, bits 47..63 clear, outside the top
/// guard page) and RSP is at most `USER_MAX`; admitted images are unchanged
/// except RFLAGS = `sanitize_user_rflags(rflags)`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (rip < USER_MAX && rsp <= USER_MAX && fs_base < USER_MAX),
        match r {
            Some(st) => st.rip == rip && st.rsp == rsp && st.fs_base == fs_base
                && st.rflags == (rflags & 0x24_0DD5u64) | 0x202u64
                && st.rip >> 47 == 0 && st.fs_base >> 47 == 0 && st.rip + 4096 < 0x8000_0000_0000u64,
            None => true,
        },
))]
pub const fn checked_return_state(
    rip: u64,
    rflags: u64,
    rsp: u64,
    fs_base: u64,
) -> Option<ReturnState> {
    if !is_user_return_rip(rip) || !is_user_return_rsp(rsp) || !is_user_fs_base(fs_base) {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_user_max_lower_half(rip);
        lemma_user_max_lower_half(fs_base);
    }
    Some(ReturnState {
        rip,
        rflags: sanitize_user_rflags(rflags),
        rsp,
        fs_base,
    })
}

/// Admit an initial `iretq` entry, returning Linux `-EFAULT` on rejection.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.is_ok() == (entry_rip < USER_MAX && user_rsp <= USER_MAX), r.is_err() ==> r == Err::<(), i32>(-14i32),
))]
pub const fn checked_user_entry(entry_rip: u64, user_rsp: u64) -> Result<(), i32> {
    if is_user_return_rip(entry_rip) && is_user_return_rsp(user_rsp) {
        Ok(())
    } else {
        Err(-14)
    }
}

/// Decoded fields of a code/data segment descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentBits {
    pub present: bool,
    pub dpl: u8,
    pub system: bool, // S bit: 1 = code/data
    pub code: bool,
    pub long: bool,
    pub default32: bool,
}

#[inline]
pub const fn decode_segment(desc: u64) -> SegmentBits {
    SegmentBits {
        present: desc & (1 << 47) != 0,
        dpl: ((desc >> 45) & 3) as u8,
        system: desc & (1 << 44) != 0,
        code: desc & (1 << 43) != 0,
        long: desc & (1 << 53) != 0,
        default32: desc & (1 << 54) != 0,
    }
}

/// Selectors loaded by `sysretq` for a given STAR value: (CS, SS).
#[inline]
pub const fn sysret_selectors(star: u64) -> (u16, u16) {
    let base = (star >> 48) as u16;
    (base.wrapping_add(16) | 3, base.wrapping_add(8) | 3)
}

/// Selectors loaded by `sysretq` on AMD (APM vol. 3 SYSRET): SS is
/// `STAR[63:48] + 8` without forcing RPL 3, so the STAR base must carry it.
#[inline]
pub const fn sysret_selectors_amd(star: u64) -> (u16, u16) {
    let base = (star >> 48) as u16;
    (base.wrapping_add(16) | 3, base.wrapping_add(8))
}

/// Selectors loaded by `syscall` for a given STAR value: (CS, SS).
#[inline]
pub const fn syscall_selectors(star: u64) -> (u16, u16) {
    let base = (star >> 32) as u16;
    (base & !3, base.wrapping_add(8) & !3)
}

const _: () = {
    let (cs, ss) = sysret_selectors(STAR);
    assert!(cs == USER_CS && ss == USER_DS);
    // Vendor-independent: AMD's verbatim SS must equal the RPL-3 user selector.
    let (acs, ass) = sysret_selectors_amd(STAR);
    assert!(acs == USER_CS && ass == USER_DS);
    let (kcs, kss) = syscall_selectors(STAR);
    assert!(kcs == KERNEL_CS && kss == KERNEL_DS);
    assert!(USER_MAX < (1 << 47));
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_noncanonical_and_guard_page_returns() {
        assert!(checked_return_state(0x40_0000, 0, 0x7fff_0000_0000, 0).is_some());
        assert!(checked_return_state(USER_MAX, 0, 0, 0).is_none());
        assert!(checked_return_state(0x0000_8000_0000_0000, 0, 0, 0).is_none());
        assert!(checked_return_state(0xffff_8000_0000_0000, 0, 0, 0).is_none());
        assert!(checked_return_state(0x1000, 0, USER_MAX + 1, 0).is_none());
        assert!(checked_return_state(0x1000, 0, 0, 0xffff_ffff_ffff_f000).is_none());
        assert_eq!(checked_user_entry(USER_MAX, 0), Err(-14));
    }

    /// Regression (c8a.metal #GP(0x18) at `iretq`): both vendors' `sysretq`
    /// must leave SS/CS selectors that a later `iretq` frame accepts (RPL 3).
    #[test]
    fn sysret_ss_has_rpl3_on_intel_and_amd() {
        assert_eq!(sysret_selectors(STAR), (USER_CS, USER_DS));
        assert_eq!(sysret_selectors_amd(STAR), (USER_CS, USER_DS));
        // The pre-fix STAR (RPL-0 base) reproduces the AMD failure mode.
        let old = ((KERNEL_DS as u64 & !3) << 48) | ((KERNEL_CS as u64) << 32);
        assert_eq!(sysret_selectors_amd(old).1, 0x18);
        assert_eq!(syscall_selectors(STAR), (KERNEL_CS, KERNEL_DS));
    }

    #[test]
    fn rflags_never_grant_iopl_or_mask_interrupts() {
        let r = sanitize_user_rflags(u64::MAX);
        assert_eq!(r & RFLAGS_IOPL, 0);
        assert_ne!(r & RFLAGS_IF, 0);
        assert_eq!(r & (RFLAGS_NT | RFLAGS_VM | RFLAGS_RF), 0);
        assert_eq!(sanitize_user_rflags(0), 0x202);
    }

    #[test]
    fn paranoid_swapgs_decision_edges() {
        let (lo, b) = (0x1000, 4 * 64);
        assert!(!paranoid_needs_swapgs(lo, lo, b));
        assert!(!paranoid_needs_swapgs(lo + b - 1, lo, b));
        assert!(paranoid_needs_swapgs(lo + b, lo, b));
        assert!(paranoid_needs_swapgs(lo - 1, lo, b));
        assert!(paranoid_needs_swapgs(0, lo, b));
        assert!(is_user_gs_base(0, lo, b));
        assert!(!is_user_gs_base(lo + 64, lo, b));
        assert!(!is_user_gs_base(USER_MAX, lo, b));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:privilege
    /// Production `STAR` and `GDT_TEMPLATE`: `sysretq` lands on DPL3 64-bit
    /// code/data descriptors; `syscall` lands on DPL0 64-bit kernel code/data.
    #[kani::proof]
    fn prove_star_gdt_privilege_levels() {
        let (ucs, uss) = sysret_selectors(STAR);
        let (kcs, kss) = syscall_selectors(STAR);
        let uc = decode_segment(GDT_TEMPLATE[(ucs >> 3) as usize]);
        let ud = decode_segment(GDT_TEMPLATE[(uss >> 3) as usize]);
        let kc = decode_segment(GDT_TEMPLATE[(kcs >> 3) as usize]);
        let kd = decode_segment(GDT_TEMPLATE[(kss >> 3) as usize]);
        assert!(ucs & 3 == 3 && uss & 3 == 3);
        let (acs, ass) = sysret_selectors_amd(STAR);
        assert!(acs == ucs && ass == uss);
        assert!(uc.present && uc.system && uc.code && uc.long && !uc.default32 && uc.dpl == 3);
        assert!(ud.present && ud.system && !ud.code && ud.dpl == 3);
        assert!(kcs & 3 == 0 && kss & 3 == 0);
        assert!(kc.present && kc.system && kc.code && kc.long && !kc.default32 && kc.dpl == 0);
        assert!(kd.present && kd.system && !kd.code && kd.dpl == 0);
        // Only the two kernel descriptors are DPL0 code/data in the template.
        let mut i = 1;
        while i < 5 {
            let d = decode_segment(GDT_TEMPLATE[i]);
            assert!(
                d.dpl == 0 || (i as u16) << 3 == USER_DS & !3 || (i as u16) << 3 == USER_CS & !3
            );
            i += 1;
        }
        assert!(SYSCALL_FMASK & RFLAGS_IF != 0 && SYSCALL_FMASK & RFLAGS_AC != 0);
    }

    /// Arbitrary RFLAGS: the sanitized value never raises IOPL, never disables
    /// interrupts, never enables NT/VM/RF/VIF/VIP or reserved bits, preserves
    /// every user-controllable bit, and is idempotent.
    #[kani::proof]
    fn prove_rflags_sanitization_exact() {
        let r: u64 = kani::any();
        let s = sanitize_user_rflags(r);
        assert_eq!(s & RFLAGS_IOPL, 0);
        assert!(s & RFLAGS_IF != 0 && s & RFLAGS_FIXED1 != 0);
        assert_eq!(
            s & (RFLAGS_NT | RFLAGS_VM | RFLAGS_RF | RFLAGS_VIF | RFLAGS_VIP),
            0
        );
        assert_eq!(s & !(USER_RFLAGS_MASK | RFLAGS_IF | RFLAGS_FIXED1), 0);
        assert_eq!(s & USER_RFLAGS_MASK, r & USER_RFLAGS_MASK);
        assert_eq!(sanitize_user_rflags(s), s);
    }

    /// Arbitrary register image: admitted states have canonical lower-half
    /// RIP/FS.base outside the top guard page and RSP at most `USER_MAX`, so
    /// neither `sysretq` nor `wrmsr FS_BASE` can fault in Ring 0. Every
    /// in-policy image is admitted unchanged except for RFLAGS sanitization.
    #[kani::proof]
    fn prove_return_state_admission_exact() {
        let rip: u64 = kani::any();
        let fl: u64 = kani::any();
        let rsp: u64 = kani::any();
        let fs: u64 = kani::any();
        let ok = rip < USER_MAX && rsp <= USER_MAX && fs < USER_MAX;
        match checked_return_state(rip, fl, rsp, fs) {
            Some(st) => {
                assert!(ok);
                // Canonical lower half: bits 47..63 clear.
                assert_eq!(st.rip >> 47, 0);
                assert_eq!(st.fs_base >> 47, 0);
                assert!(st.rip.wrapping_add(4096) >> 47 == 0);
                assert_eq!((st.rip, st.rsp, st.fs_base), (rip, rsp, fs));
                assert_eq!(st.rflags, sanitize_user_rflags(fl));
            }
            None => assert!(!ok),
        }
        assert_eq!(
            checked_user_entry(rip, rsp).is_ok(),
            rip < USER_MAX && rsp <= USER_MAX
        );
    }

    /// Paranoid entry over arbitrary GS pairs and slot layouts: the kernel
    /// GS (any slot) is never swapped; any admitted user GS always is; after
    /// that swap the kernel slot is live and a second decision says no swap.
    #[kani::proof]
    fn prove_paranoid_swapgs_decision() {
        let lo: u64 = kani::any();
        let n: u64 = kani::any();
        kani::assume(n >= 1 && n <= 64);
        kani::assume(lo.checked_add(n * 64).is_some());
        let bytes = n * 64;
        let i: u64 = kani::any();
        kani::assume(i < n);
        let slot = lo + i * 64;
        let user: u64 = kani::any();
        assert!(!paranoid_needs_swapgs(slot, lo, bytes));
        if is_user_gs_base(user, lo, bytes) {
            // (GS, KERNEL_GS) = (user, slot): swap, then the kernel slot is live.
            assert!(paranoid_needs_swapgs(user, lo, bytes));
            let (gs, _kgs) = (slot, user);
            assert!(!paranoid_needs_swapgs(gs, lo, bytes));
        }
        assert_eq!(
            paranoid_needs_swapgs(user, lo, bytes),
            !(lo <= user && user < lo + bytes)
        );
    }
}
