//! PCI CONFIG_ADDRESS encoding for `pci.rs`.
//!
//! Verus (root `crates/hal/verus/pci_cfg.rs`, every input): the enable bit is
//! set, reserved bits 24..30 and the low two bits are clear, and the encoding
//! is injective over (bus, dev < 32, func < 8, dword offset).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Arithmetic eligibility only; the platform must map the BAR aperture.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ok =>
    ensures ok <==> (base > 0 && base % 8 == 0 && 1 <= count && count <= 2048
        && base as int + 16 * count as int <= limit as int),
))]
pub(crate) const fn msix_fits(base: u64, count: u16, limit: u64) -> bool {
    base != 0
        && base % 8 == 0
        && count != 0
        && count <= 2048
        && base <= limit
        && 16 * (count as u64) <= limit - base
}

/// CONFIG_ADDRESS (port 0xCF8) value for a dword of `bus:dev.func` config space.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(a =>
    ensures
        a & 0x8000_0000 != 0,
        a & 0x7F00_0003 == 0,
        a == config_address_spec(bus, dev, func, offset),
))]
#[inline]
pub(crate) const fn config_address(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        let (b, d, f, o) = (bus as u32, dev as u32, func as u32, offset as u32);
        assert(b <= 255 && d <= 255 && f <= 255 && o <= 255);
        assert((0x8000_0000u32 | (b << 16u32) | ((d & 0x1F) << 11u32) | ((f & 0x7) << 8u32) | (o & 0xFC)) & 0x8000_0000u32 != 0
            && (0x8000_0000u32 | (b << 16u32) | ((d & 0x1F) << 11u32) | ((f & 0x7) << 8u32) | (o & 0xFC)) & 0x7F00_0003u32 == 0)
            by (bit_vector) requires b <= 255, d <= 255, f <= 255, o <= 255;
    }
    0x8000_0000
        | ((bus as u32) << 16)
        | (((dev & 0x1F) as u32) << 11)
        | (((func & 0x7) as u32) << 8)
        | ((offset as u32) & 0xFC)
}

#[cfg(verus_keep_ghost)]
verus! {
pub open spec fn config_address_spec(bus: u8, dev: u8, func: u8, offset: u8) -> u32 {
    0x8000_0000u32
        | ((bus as u32) << 16u32)
        | (((dev & 0x1F) as u32) << 11u32)
        | (((func & 0x7) as u32) << 8u32)
        | ((offset as u32) & 0xFC)
}

/// Injective over (bus, dev < 32, func < 8, dword): distinct functions or
/// dwords never alias the same configuration register.
pub proof fn lemma_config_address_injective(
    b1: u8, d1: u8, f1: u8, o1: u8, b2: u8, d2: u8, f2: u8, o2: u8,
)
    requires
        d1 < 32, d2 < 32, f1 < 8, f2 < 8,
        config_address_spec(b1, d1, f1, o1) == config_address_spec(b2, d2, f2, o2),
    ensures
        b1 == b2, d1 == d2, f1 == f2, o1 & 0xFC == o2 & 0xFC,
{
    let (xb1, xd1, xf1, xo1) = (b1 as u32, d1 as u32, f1 as u32, o1 as u32);
    let (xb2, xd2, xf2, xo2) = (b2 as u32, d2 as u32, f2 as u32, o2 as u32);
    assert(xb1 == xb2 && xd1 == xd2 && xf1 == xf2 && xo1 & 0xFC == xo2 & 0xFC) by (bit_vector)
        requires
            xb1 <= 255, xb2 <= 255, xd1 < 32, xd2 < 32, xf1 < 8, xf2 < 8, xo1 <= 255, xo2 <= 255,
            0x8000_0000u32 | (xb1 << 16u32) | ((xd1 & 0x1F) << 11u32) | ((xf1 & 0x7) << 8u32) | (xo1 & 0xFC)
                == 0x8000_0000u32 | (xb2 << 16u32) | ((xd2 & 0x1F) << 11u32) | ((xf2 & 0x7) << 8u32) | (xo2 & 0xFC);
    assert(o1 & 0xFC == o2 & 0xFC) by (bit_vector)
        requires (o1 as u32) & 0xFC == (o2 as u32) & 0xFC;
}
}

/// Command register with I/O and Memory decode off, every other bit kept
/// (BAR sizing/programming must never decode a half-written BAR).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r & 0x3 == 0, r & !0x3u32 == cmd & !0x3u32,
))]
#[inline]
pub(crate) const fn decode_off(cmd: u32) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((cmd & !0x3u32) & 0x3u32 == 0 && (cmd & !0x3u32) & !0x3u32 == cmd & !0x3u32) by (bit_vector);
    }
    cmd & !0x3
}

/// Low BAR dword for address `addr`: only the address bits change, the
/// read-only type/prefetch nibble of `raw` is kept.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r & 0xF == raw & 0xF, r & !0xFu32 == (addr as u32) & !0xFu32,
))]
#[inline]
pub(crate) const fn bar_lo(addr: u64, raw: u32) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        let a = addr as u32;
        assert(((a & !0xFu32) | (raw & 0xFu32)) & 0xFu32 == raw & 0xFu32
            && ((a & !0xFu32) | (raw & 0xFu32)) & !0xFu32 == a & !0xFu32) by (bit_vector);
    }
    (addr as u32 & !0xF) | (raw & 0xF)
}

/// MSI-X capability dword with Enable (bit 31) and Function Mask (bit 30)
/// added and nothing else changed.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r & 0x3FFF_FFFF == hdr & 0x3FFF_FFFF, r & 0xC000_0000 == 0xC000_0000,
))]
#[inline]
pub(crate) const fn msix_enable_masked(hdr: u32) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((hdr | 0xC000_0000u32) & 0x3FFF_FFFFu32 == hdr & 0x3FFF_FFFFu32
            && (hdr | 0xC000_0000u32) & 0xC000_0000u32 == 0xC000_0000u32) by (bit_vector);
        assert(0xC000u32 << 16u32 == 0xC000_0000u32) by (bit_vector);
    }
    hdr | (0xC000 << 16)
}

/// MSI-X table size (Message Control bits 0..10, encoded N-1): 1..=2048.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures 1 <= r <= 2048,
))]
#[inline]
pub(crate) const fn msix_table_size(hdr: u32) -> u16 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((hdr >> 16u32) & 0x7FFu32 <= 0x7FFu32) by (bit_vector);
    }
    (((hdr >> 16) & 0x7FF) + 1) as u16
}

/// Next capability pointer from a capability header: dword aligned.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r % 4 == 0,
))]
#[inline]
pub(crate) const fn cap_next(hdr: u32) -> u8 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((hdr >> 8u32) & 0xFCu32) % 4 == 0 && (hdr >> 8u32) & 0xFCu32 <= 0xFCu32) by (bit_vector);
    }
    ((hdr >> 8) & 0xFC) as u8
}
