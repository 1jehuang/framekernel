//! Hardware debug-register hygiene (P0.5 register isolation).
//!
//! The kernel exposes no ptrace/perf breakpoint interface, so DR0-DR3 and
//! DR7 must stay at their architectural reset values on every CPU. Firmware
//! (or a previous kernel via kexec) may leave breakpoints armed. An armed
//! DR7 would fire #DB on addresses chosen by whoever set it: in the kernel,
//! or across tenants on a shared address. Each CPU therefore resets its debug
//! registers during bring-up, before it can run user code.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// DR7 architectural reset value: all breakpoints disabled, bit 10 set.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DR7_RESET: u64 = 0x400;
/// DR6 architectural reset value (all status bits clear, reserved ones set).
pub const DR6_RESET: u64 = 0xFFFF_0FF0;
/// DR7 local/global enable bits L0..L3 / G0..G3 and GD (general detect).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DR7_ENABLE_MASK: u64 = 0xff | (1 << 13);

/// True iff a DR7 value arms no breakpoint and no general-detect trap.
/// Verus (root `crates/hal/verus/debugreg.rs`, every u64): true exactly
/// when none of L0..L3/G0..G3 (bits 0..7) or GD (bit 13) is set; the reset
/// value is disarmed and setting any one enable bit on top of it is not
/// (`lemma_reset_disarmed_and_any_enable_armed`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (forall|b: u64| #![auto] (b < 8 || b == 13) ==> (dr7 >> b) & 1u64 == 0u64),
))]
pub const fn dr7_disarmed(dr7: u64) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(0xffu64 | (1u64 << 13u64) == 0x20ffu64) by (bit_vector);
        lemma_mask_bits(dr7);
    }
    dr7 & DR7_ENABLE_MASK == 0
}

#[cfg(verus_keep_ghost)]
verus! {

/// `dr7 & 0x20ff == 0` iff every enable bit (0..7, 13) is clear.
pub proof fn lemma_mask_bits(dr7: u64)
    ensures (dr7 & 0x20ffu64 == 0u64) == (forall|b: u64| #![auto] (b < 8 || b == 13) ==> (dr7 >> b) & 1u64 == 0u64),
{
    if dr7 & 0x20ffu64 == 0u64 {
        assert forall|b: u64| #![auto] (b < 8 || b == 13) implies (dr7 >> b) & 1u64 == 0u64 by {
            assert((dr7 & 0x20ffu64 == 0u64 && (b < 8 || b == 13)) ==> (dr7 >> b) & 1u64 == 0u64) by (bit_vector);
        }
    } else {
        assert(dr7 & 0x20ffu64 != 0u64 ==> (
            (dr7 >> 0u64) & 1u64 != 0u64 || (dr7 >> 1u64) & 1u64 != 0u64 || (dr7 >> 2u64) & 1u64 != 0u64 ||
            (dr7 >> 3u64) & 1u64 != 0u64 || (dr7 >> 4u64) & 1u64 != 0u64 || (dr7 >> 5u64) & 1u64 != 0u64 ||
            (dr7 >> 6u64) & 1u64 != 0u64 || (dr7 >> 7u64) & 1u64 != 0u64 || (dr7 >> 13u64) & 1u64 != 0u64)) by (bit_vector);
    }
}

/// Reset DR7 is disarmed; setting any single enable bit on it arms it.
pub proof fn lemma_reset_disarmed_and_any_enable_armed(bit: u64)
    requires bit < 8 || bit == 13,
    ensures
        0x400u64 & 0x20ffu64 == 0u64,
        (0x400u64 | (1u64 << bit)) & 0x20ffu64 != 0u64,
{
    assert(0x400u64 & 0x20ffu64 == 0u64) by (bit_vector);
    assert((bit < 8 || bit == 13) ==> (0x400u64 | (1u64 << bit)) & 0x20ffu64 != 0u64) by (bit_vector);
}

} // verus!

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod hw {
    use core::arch::asm;

    /// Reset DR0-DR3, DR6 and DR7 on the calling CPU; returns the DR7 read
    /// back afterwards.
    pub fn reset_cpu() -> u64 {
        let zero = 0u64;
        let dr6 = super::DR6_RESET;
        let dr7 = super::DR7_RESET;
        let out: u64;
        // SAFETY: Ring 0 bring-up. DR7 is written first with all enables
        // clear, so the address registers can be zeroed with nothing armed;
        // MOV to DRn has no memory effects and CR4.DE does not affect
        // DR0-3/6/7. The written values are the architectural reset values.
        unsafe {
            asm!(
                "mov dr7, {dr7}",
                "mov dr0, {z}",
                "mov dr1, {z}",
                "mov dr2, {z}",
                "mov dr3, {z}",
                "mov dr6, {dr6}",
                "mov {out}, dr7",
                dr7 = in(reg) dr7,
                z = in(reg) zero,
                dr6 = in(reg) dr6,
                out = out(reg) out,
                options(nostack, preserves_flags, nomem),
            );
        }
        out
    }
}

/// Reset this CPU's debug registers. `bsp` logs the result once.
pub fn init_cpu(bsp: bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let dr7 = hw::reset_cpu();
        if bsp {
            crate::kprintln!(
                "[rust-kernel] P0.5 debug registers reset: DR7={:#x} disarmed={}",
                dr7,
                dr7_disarmed(dr7)
            );
        }
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = bsp;
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:debugreg
    /// The reset value is disarmed, and setting any enable bit (L/G 0..3 or
    /// GD) is detected as armed.
    #[kani::proof]
    fn prove_dr7_reset_disarmed() {
        assert!(dr7_disarmed(DR7_RESET));
        let bit: u32 = kani::any();
        kani::assume(bit < 8 || bit == 13);
        assert!(!dr7_disarmed(DR7_RESET | (1u64 << bit)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reset_disarmed() {
        assert!(dr7_disarmed(DR7_RESET));
        assert!(!dr7_disarmed(DR7_RESET | 1));
        assert!(!dr7_disarmed(DR7_RESET | (1 << 13)));
    }
}
