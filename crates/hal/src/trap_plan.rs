//! Pure IDT gate and TSS descriptor encodings for `trap.rs`.
//!
//! Verus (root `crates/hal/verus/trap_plan.rs`): for every handler address
//! the split gate offset recombines exactly; the IST index is at most 7 and
//! equal to the request when in range; the gate attribute byte is a present,
//! DPL 0, 64-bit interrupt gate with reserved bit 4 clear (user `int n` gets #GP and IF is cleared on
//! entry); for every TSS base and 20-bit limit the descriptor round-trips the
//! base and limit, is a present 64-bit available TSS at DPL 0, and has a zero
//! upper reserved dword.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Present, DPL 0, 64-bit interrupt gate.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const GATE_TYPE_ATTR: u8 = 0x8E;

#[cfg(verus_keep_ghost)]
verus! {
pub proof fn lemma_gate_type_attr()
    ensures
        GATE_TYPE_ATTR & 0x80 == 0x80,
        (GATE_TYPE_ATTR >> 5u8) & 3 == 0,
        GATE_TYPE_ATTR & 0x1F == 0xE,
{
    assert(0x8Eu8 & 0x80 == 0x80 && (0x8Eu8 >> 5u8) & 3 == 0 && 0x8Eu8 & 0x1F == 0xE) by (bit_vector);
}
}

/// Split a 64-bit handler address into the gate's low/mid/high offset fields.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r.0 as u64 | (r.1 as u64) << 16 | (r.2 as u64) << 32 == h,
))]
pub const fn gate_offsets(h: u64) -> (u16, u16, u32) {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((h as u16) as u64 | ((h >> 16u64) as u16 as u64) << 16u64
            | ((h >> 32u64) as u32 as u64) << 32u64 == h) by (bit_vector);
    }
    (h as u16, (h >> 16) as u16, (h >> 32) as u32)
}

/// IST index field: 3 bits, the request itself when it fits.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <= 7, ist <= 7 ==> r == ist,
))]
pub const fn gate_ist(ist: u8) -> u8 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((ist & 7u8) <= 7 && (ist <= 7 ==> ist & 7u8 == ist)) by (bit_vector);
    }
    ist & 0x7
}

/// 16-byte 64-bit available-TSS system descriptor for `addr`/`limit`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        ((r.0 >> 16) & 0xFF_FFFF) | ((r.0 >> 56) & 0xFF) << 24 | r.1 << 32 == addr,
        limit < 1u64 << 20 ==> (r.0 & 0xFFFF) | ((r.0 >> 48) & 0xF) << 16 == limit,
        (r.0 >> 40) & 0xFF == 0x89,
        r.1 >> 32 == 0,
))]
pub const fn tss_descriptor(addr: u64, limit: u64) -> (u64, u64) {
    let low = (limit & 0xFFFF)
        | ((addr & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40) // Present, 64-bit available TSS
        | (((limit >> 16) & 0xF) << 48)
        | (((addr >> 24) & 0xFF) << 56);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((low >> 16u64) & 0xFF_FFFFu64) | ((low >> 56u64) & 0xFFu64) << 24u64 | (addr >> 32u64) << 32u64 == addr
            && (limit < 1u64 << 20u64 ==> (low & 0xFFFFu64) | ((low >> 48u64) & 0xFu64) << 16u64 == limit)
            && (low >> 40u64) & 0xFFu64 == 0x89u64
            && (addr >> 32u64) >> 32u64 == 0) by (bit_vector)
            requires low == (limit & 0xFFFFu64) | ((addr & 0x00FF_FFFFu64) << 16u64) | (0x89u64 << 40u64)
                | (((limit >> 16u64) & 0xFu64) << 48u64) | (((addr >> 24u64) & 0xFFu64) << 56u64);
    }
    (low, addr >> 32)
}
