//! Noncryptographic arithmetic of the legacy per-sandbox PRNG (`rng::SandboxRng`): the
//! xoshiro256** state step and the fork/thaw reseed mix. `rng.rs` calls only
//! these for legacy state changes, not getrandom output, so Verus (`crates/kernel/verus/rng_core.rs`)
//! checks the exact production code. Proved for all inputs:
//! - `reseed_mix` is injective in the drawn entropy: two forks/thaws of the
//!   same parent (same state, same epoch) that draw different hardware
//!   entropy get different states;
//! - `step` returns the exact xoshiro256** scramble of the old second word;
//! - `step` is injective on the 256-bit state, so two
//!   different states stay different after ANY number of outputs (unbounded,
//!   by induction): forked children never converge onto one stream.
//! What is not proved: RDRAND/RDSEED returning distinct values (hardware
//! trust), and output (not state) inequality.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

pub type St = (u64, u64, u64, u64);

/// Both products wrap modulo 2^64, with a seven-bit rotation between them.
pub open spec fn output_spec(word: u64) -> u64 {
    let modulus = 0x1_0000_0000_0000_0000int;
    let product = ((word as int * 5) % modulus) as u64;
    let rotated = (product << 7u64) | (product >> 57u64);
    ((rotated as int * 9) % modulus) as u64
}

/// xoshiro256** state transition (output is a function of the old s1).
pub open spec fn step_spec(s: St) -> St {
    let (s0, s1, s2, s3) = s;
    let c1 = s2 ^ s0;
    let d1 = s3 ^ s1;
    let b1 = s1 ^ c1;
    let a1 = s0 ^ d1;
    (a1, b1, c1 ^ (s1 << 17u64), (d1 << 45u64) | (d1 >> 19u64))
}

pub open spec fn iter(s: St, k: nat) -> St
    decreases k,
{
    if k == 0 { s } else { step_spec(iter(s, (k - 1) as nat)) }
}

pub proof fn lemma_step_injective(x: St, y: St)
    requires step_spec(x) == step_spec(y),
    ensures x == y,
{
    let (x0, x1, x2, x3) = x;
    let (y0, y1, y2, y3) = y;
    // b ^ c recovers s1 ^ (s1 << 17), which is invertible.
    assert(x1 == y1) by (bit_vector)
        requires
            (x1 ^ (x2 ^ x0)) == (y1 ^ (y2 ^ y0)),
            ((x2 ^ x0) ^ (x1 << 17u64)) == ((y2 ^ y0) ^ (y1 << 17u64));
    assert(x3 ^ x1 == y3 ^ y1) by (bit_vector)
        requires
            ((x3 ^ x1) << 45u64) | ((x3 ^ x1) >> 19u64) == ((y3 ^ y1) << 45u64) | ((y3 ^ y1) >> 19u64);
    assert(x0 == y0 && x2 == y2 && x3 == y3) by (bit_vector)
        requires
            x1 == y1,
            x3 ^ x1 == y3 ^ y1,
            x0 ^ (x3 ^ x1) == y0 ^ (y3 ^ y1),
            x1 ^ (x2 ^ x0) == y1 ^ (y2 ^ y0);
}

/// Different states never converge, after any number of steps.
pub proof fn lemma_never_converge(x: St, y: St, k: nat)
    requires x != y,
    ensures iter(x, k) != iter(y, k),
    decreases k,
{
    if k > 0 {
        lemma_never_converge(x, y, (k - 1) as nat);
        if iter(x, k) == iter(y, k) {
            lemma_step_injective(iter(x, (k - 1) as nat), iter(y, (k - 1) as nat));
        }
    }
}

pub open spec fn mix_spec(s: St, e: St, epoch: u64) -> St {
    (
        s.0 ^ wadd(e.0, epoch),
        s.1 ^ wadd(e.1, epoch),
        s.2 ^ wadd(e.2, epoch),
        s.3 ^ wadd(e.3, epoch),
    )
}

/// Wrapping u64 addition as integers mod 2^64 (`u64::wrapping_add`).
pub open spec fn wadd(a: u64, b: u64) -> u64 {
    ((a as int + b as int) % 0x1_0000_0000_0000_0000) as u64
}

pub proof fn lemma_xor_add_injective(s: u64, a: u64, b: u64, epoch: u64)
    ensures (s ^ wadd(a, epoch) == s ^ wadd(b, epoch)) == (a == b),
{
    let (x, y) = (wadd(a, epoch), wadd(b, epoch));
    assert((s ^ x == s ^ y) == (x == y)) by (bit_vector);
}

/// Same parent, same epoch, different entropy => different child state,
/// and still different after any number of outputs.
pub proof fn lemma_mix_injective(s: St, e: St, f: St, epoch: u64, k: nat)
    requires e != f,
    ensures iter(mix_spec(s, e, epoch), k) != iter(mix_spec(s, f, epoch), k),
{
    lemma_xor_add_injective(s.0, e.0, f.0, epoch);
    lemma_xor_add_injective(s.1, e.1, f.1, epoch);
    lemma_xor_add_injective(s.2, e.2, f.2, epoch);
    lemma_xor_add_injective(s.3, e.3, f.3, epoch);
    lemma_never_converge(mix_spec(s, e, epoch), mix_spec(s, f, epoch), k);
}

/// The single entropy vector whose reseed is a no-op at `epoch`: every word
/// is `0 - epoch` (wrapping), so `wadd(word, epoch) == 0`.
pub open spec fn cancel(epoch: u64) -> St {
    let z = ((0x1_0000_0000_0000_0000 - epoch as int) % 0x1_0000_0000_0000_0000) as u64;
    (z, z, z, z)
}

/// A reseeded fork/thaw child never replays its parent: unless the drawn
/// entropy is exactly `cancel(epoch)` (probability 2^-256), the child's state
/// differs from the parent's after ANY equal number of steps.
/// (`RkProofs/RustSnapshot.lean` `child_differs_parent` mirrors this.)
pub proof fn lemma_child_differs(s: St, e: St, epoch: u64, k: nat)
    requires e != cancel(epoch),
    ensures iter(mix_spec(s, e, epoch), k) != iter(s, k),
{
    let z = cancel(epoch).0;
    assert(wadd(z, epoch) == 0);
    let (s0, s1, s2, s3) = s;
    assert(s0 ^ 0u64 == s0 && s1 ^ 0u64 == s1 && s2 ^ 0u64 == s2 && s3 ^ 0u64 == s3) by (bit_vector);
    assert(mix_spec(s, cancel(epoch), epoch) == s);
    lemma_mix_injective(s, e, cancel(epoch), epoch, k);
}

} // verus!

/// One xoshiro256** step: returns the output and advances `s`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == output_spec(old(s)[1]),
        (final(s)[0], final(s)[1], final(s)[2], final(s)[3]) == step_spec((old(s)[0], old(s)[1], old(s)[2], old(s)[3])),
))]
pub fn step(s: &mut [u64; 4]) -> u64 {
    let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
    let t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = s[3].rotate_left(45);
    result
}

/// Fork/thaw reseed: fold fresh entropy words `e` (offset by the new epoch)
/// into the copied state.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(
    ensures
        (final(s)[0], final(s)[1], final(s)[2], final(s)[3]) == mix_spec(
            (old(s)[0], old(s)[1], old(s)[2], old(s)[3]), (e[0], e[1], e[2], e[3]), epoch),
))]
pub fn reseed_mix(s: &mut [u64; 4], e: [u64; 4], epoch: u64) {
    s[0] ^= e[0].wrapping_add(epoch);
    s[1] ^= e[1].wrapping_add(epoch);
    s[2] ^= e[2].wrapping_add(epoch);
    s[3] ^= e[3].wrapping_add(epoch);
}
