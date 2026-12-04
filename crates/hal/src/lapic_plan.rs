//! Pure LAPIC access decisions used by `lapic.rs` (`detect_with`,
//! `read_with`/`write_with`, `send_ipi_with`).
//!
//! Verus (root `crates/hal/verus/lapic_plan.rs`, every input):
//! - `detect_plan`: the IA32_APIC_BASE write (if any) sets EN and keeps EXTD
//!   exactly as firmware left it (never leaves x2APIC: clearing EXTD on a
//!   locked x2APIC raises #GP); mode is reported from EXTD.
//! - `access`: for every architectural register offset (16-byte aligned,
//!   < 0x400) x2APIC touches only MSRs 0x800..=0x83F and xAPIC MMIO stays
//!   16-byte aligned inside the 4 KiB LAPIC page.
//! - `icr_x2` / `icr_xapic_high`: the x2APIC ICR carries dest in the high
//!   dword and low unchanged; the xAPIC ICR high holds dest in bits 24..31.
//! The ordering (ICR high before the triggering ICR low) stays Kani-proved on
//! the production `send_ipi_with` in `lapic.rs`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

// x86_64 only: LAPIC addresses fit in usize.
#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

pub const IA32_APIC_BASE: u32 = 0x1b;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const APIC_EN: u64 = 1 << 11;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const APIC_EXTD: u64 = 1 << 10;

/// Register target: an x2APIC MSR or an xAPIC MMIO address.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Msr(u32),
    Mmio(usize),
}

/// `(value to write to IA32_APIC_BASE if any, x2apic active)` for the
/// IA32_APIC_BASE value `orig` read at entry.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.1 == (orig & 0x400u64 != 0u64),
        (orig & 0x800u64 != 0u64) ==> r.0.is_none(),
        (orig & 0x800u64 == 0u64) ==> r.0 == Some(orig | 0x800u64),
        match r.0 {
            Some(v) => v & 0x800u64 != 0u64 && v & 0x400u64 == orig & 0x400u64,
            None => true,
        },
))]
pub fn detect_plan(orig: u64) -> (Option<u64>, bool) {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((orig | 0x800u64) & 0x800u64 != 0u64) by (bit_vector);
        assert((orig | 0x800u64) & 0x400u64 == orig & 0x400u64) by (bit_vector);
        assert(1u64 << 11u64 == 0x800u64) by (bit_vector);
        assert(1u64 << 10u64 == 0x400u64) by (bit_vector);
    }
    let w = if orig & APIC_EN == 0 {
        Some(orig | APIC_EN)
    } else {
        None
    };
    (w, orig & APIC_EXTD != 0)
}

/// x2APIC MSR index for an xAPIC MMIO register offset (SDM Vol. 3 Table 11-6).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires offset < 0x400,
    ensures 0x800 <= r <= 0x83F, r == 0x800 + offset / 16,
))]
pub const fn x2apic_msr(offset: usize) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        let o = offset as u32;
        assert(o < 0x400u32 ==> o >> 4u32 < 0x40u32) by (bit_vector);
        assert(o >> 4u32 == o / 16u32) by (bit_vector);
    }
    0x800 + (offset as u32 >> 4)
}

/// Target of a register access at `offset`, LAPIC page at `base`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        offset < 0x400,
        offset % 16 == 0,
        base % 0x1000 == 0,
        base < 0x100_0000_0000u64,
    ensures
        x2 ==> (match r { Access::Msr(m) => 0x800 <= m <= 0x83F, Access::Mmio(_) => false }),
        !x2 ==> (match r {
            Access::Mmio(a) => base <= a && a + 4 <= base + 0x1000 && a % 16 == 0,
            Access::Msr(_) => false,
        }),
))]
pub fn access(x2: bool, base: u64, offset: usize) -> Access {
    if x2 {
        Access::Msr(x2apic_msr(offset))
    } else {
        Access::Mmio(base as usize + offset)
    }
}

/// x2APIC ICR MSR (0x830) value.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r >> 32 == dest as u64, r & 0xffff_ffffu64 == low as u64,
))]
pub fn icr_x2(dest: u32, low: u32) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        let (d, l) = (dest as u64, low as u64);
        assert(d < 0x1_0000_0000u64 && l < 0x1_0000_0000u64 ==>
            (d << 32u64 | l) >> 32u64 == d && (d << 32u64 | l) & 0xffff_ffffu64 == l) by (bit_vector);
    }
    (dest as u64) << 32 | low as u64
}

/// xAPIC ICR high dword (destination field bits 24..31).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires dest < 256,
    ensures r >> 24 == dest, r & 0x00ff_ffffu32 == 0,
))]
pub fn icr_xapic_high(dest: u32) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(dest < 256u32 ==> (dest << 24u32) >> 24u32 == dest && (dest << 24u32) & 0x00ff_ffffu32 == 0u32) by (bit_vector);
    }
    dest << 24
}

/// Ordered register writes for one IPI: `(target, value)` pairs, the first
/// `n` of which are performed in order. xAPIC writes ICR high (destination)
/// strictly before ICR low, whose write triggers delivery; x2APIC issues a
/// single 64-bit ICR MSR write.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        x2 || dest < 256,
        base % 0x1000 == 0,
        base < 0x100_0000_0000u64,
    ensures
        x2 ==> r.1 == 1 && r.0[0].0 == Access::Msr(0x830)
            && r.0[0].1 >> 32 == dest as u64 && r.0[0].1 & 0xffff_ffffu64 == low as u64,
        !x2 ==> r.1 == 2
            && r.0[0].0 == Access::Mmio((base + 0x310) as usize) && r.0[0].1 >> 24 == dest as u64
            && r.0[0].1 & 0x00ff_ffffu64 == 0
            && r.0[1].0 == Access::Mmio((base + 0x300) as usize) && r.0[1].1 == low as u64,
))]
pub fn ipi_plan(x2: bool, base: u64, dest: u32, low: u32) -> ([(Access, u64); 2], usize) {
    if x2 {
        let v = icr_x2(dest, low);
        ([(Access::Msr(0x830), v), (Access::Msr(0x830), v)], 1)
    } else {
        let hi = icr_xapic_high(dest);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(hi >> 24u32 == dest ==> (hi as u64) >> 24u64 == dest as u64) by (bit_vector);
            assert(hi & 0x00ff_ffffu32 == 0u32 ==> (hi as u64) & 0x00ff_ffffu64 == 0u64) by (bit_vector);
        }
        (
            [
                (Access::Mmio(base as usize + 0x310), hi as u64),
                (Access::Mmio(base as usize + 0x300), low as u64),
            ],
            2,
        )
    }
}
