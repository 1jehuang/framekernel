//! Pure RDRAND retry/accept decisions for `rng::mix_entropy` (the hardware
//! entropy behind the kernel CSPRNG seed and every fork reseed).
//!
//! Verus (root `crates/hal/verus/rng_plan.rs`), for all inputs: RDRAND is
//! attempted only when CPUID advertised it (else #UD) and at most
//! `RDRAND_TRIES` times; a draw is accepted iff the CPU flagged it valid
//! (CF = 1), so a CF = 0 value never reaches the seed; an accepted draw is
//! the value XOR the TSC rotated left by 17; the fallback is the TSC hash.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// RDRAND attempts per entropy request (Intel's recommended retry bound).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RDRAND_TRIES: u32 = 8;

/// May the `tries + 1`-th RDRAND execute? Only if supported and in bound.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (supported && tries < RDRAND_TRIES),
))]
#[inline]
pub const fn may_rdrand(supported: bool, tries: u32) -> bool {
    supported && tries < RDRAND_TRIES
}

/// `tsc` rotated left by 17 (`u64::rotate_left(17)`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (tsc << 17u64) | (tsc >> 47u64),
))]
#[inline]
pub const fn tsc_mix(tsc: u64) -> u64 {
    (tsc << 17) | (tsc >> 47)
}

/// Seed from one RDRAND draw: only a CF = 1 (valid) value is used.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        ok ==> r == Some(val ^ ((tsc << 17u64) | (tsc >> 47u64))),
        !ok ==> r.is_none(),
))]
#[inline]
pub const fn accept(ok: bool, val: u64, tsc: u64) -> Option<u64> {
    if ok { Some(val ^ tsc_mix(tsc)) } else { None }
}

/// No valid RDRAND draw: hash the TSC.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15u64),
))]
#[inline]
pub const fn fallback(tsc: u64) -> u64 {
    tsc.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}
