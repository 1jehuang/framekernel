//! Pure XCR0 / save-instruction decisions for [`crate::xstate`] (re-exported
//! there unchanged).
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/xstate_plan.rs`).
//!
//! Proved for all CPUID values and save-area sizes:
//! - [`plan_xcr0`] only ever returns XCR0 = x87|SSE|AVX (never AVX-512, AMX
//!   or any other component), and only when CPUID advertises XSAVE, AVX and
//!   all three components and the 256-byte AVX component sits at offset 576 inside
//!   the save area (so the XSAVE header at 512..576 fits too). Conversely it
//!   enables whenever all of that holds (no silent fallback to FXSAVE).
//! - [`plan_save_mode`] picks XSAVEC exactly when CPUID 0xD.1 EAX[1] is set.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// XCR0 components this kernel manages: x87 (0), SSE (1), AVX (2).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const XCR0_MANAGED: u64 = 0b111;
/// Size of the standard-format XSAVE area for [`XCR0_MANAGED`]:
/// 512 legacy + 64 header + 256 YMM_Hi128 at architectural offset 576.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const XSAVE_AVX_BYTES: usize = 832;
/// Byte offset of the XSAVE header (XSTATE_BV) in the save area.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const XSAVE_HEADER_OFFSET: usize = 512;
/// Architectural offset of the AVX (YMM_Hi128) component in standard format.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const XSAVE_AVX_OFFSET: u32 = 576;
/// [`crate::xstate::XSAVE_ON`] value selecting XSAVEC64 saves.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const XSAVE_MODE_XSAVEC: u8 = 2;

/// Pure enable decision from CPUID values: leaf 1 ECX, leaf 0xD sub-leaf 0 EAX
/// (supported XCR0 low bits), and leaf 0xD sub-leaf 2 EAX/EBX (AVX size and
/// offset). Returns the XCR0 value to program, or `None` to stay on FXSAVE.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (r is Some) == (leaf1_ecx & (1u32 << 26) != 0 && leaf1_ecx & (1u32 << 28) != 0
            && d0_eax & 7u32 == 7u32 && d2_ebx == 576u32 && d2_eax == 256u32
            && d2_ebx as int + d2_eax as int <= area as int),
        r is Some ==> r->Some_0 == 7u64
            && XSAVE_HEADER_OFFSET + 64 == d2_ebx as int
            && d2_ebx as int + d2_eax as int == XSAVE_AVX_BYTES
            && XSAVE_AVX_BYTES <= area,
))]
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
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((d0_eax as u64) & 7u64 == 7u64 <==> d0_eax & 7u32 == 7u32) by (bit_vector);
    }
    if (d0_eax as u64) & XCR0_MANAGED != XCR0_MANAGED {
        return None;
    }
    // The AVX component must sit where the standard format puts it and fit.
    if d2_ebx != XSAVE_AVX_OFFSET {
        return None;
    }
    // Every task image must cover all sixteen YMM upper halves, even if
    // CPUID reports a shorter component that would fit a smaller buffer.
    if d2_eax != 256 {
        return None;
    }
    match (d2_ebx as usize).checked_add(d2_eax as usize) {
        Some(end) if end <= area => Some(XCR0_MANAGED),
        _ => None,
    }
}

/// Pure save-instruction choice from CPUID 0xD sub-leaf 1 EAX.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if d1_eax & 2u32 != 0 { 2u8 } else { 1u8 }),
))]
pub fn plan_save_mode(d1_eax: u32) -> u8 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(1u32 << 1u32 == 2u32) by (bit_vector);
    }
    if d1_eax & (1 << 1) != 0 {
        XSAVE_MODE_XSAVEC
    } else {
        1
    }
}
