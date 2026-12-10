//! Per-sandbox CSPRNG with mandatory re-seeding on snapshot fork (100% safe Rust).
//!
//! Security invariant: every snapshot fork MUST call `reseed_on_fork()` before
//! returning to userspace so forked sandboxes never produce identical nonces or UUIDs.
//!
//! Enforced by the type system: `SandboxRng` is deliberately not `Clone`,
//! and its fields are private to this module. The only ways to obtain one
//! are [`SandboxRng::from_hardware`] (fresh entropy), [`SandboxRng::fork`]
//! (copy + reseed) and [`FrozenRng::thaw`] (copy + reseed). A frozen copy
//! ([`FrozenRng`]) cannot produce output. So no fork, clone, thaw or restore
//! path can hand userspace a replayed stream; `scripts/verify-ring3-gate.py`
//! checks the construction rules and `proofs::prove_rng_fork_and_thaw_reseed`
//! (Kani) that both copy paths advance the epoch and change the state.

#[path = "rng_core.rs"]
pub(crate) mod rng_core;

#[derive(Debug)]
pub struct SandboxRng {
    state: [u64; 4],
    fork_epoch: u64,
    /// Ghost provenance (proofs/tests only): hardware entropy words mixed
    /// into `state` since it was last copied from another generator.
    #[cfg(any(test, kani))]
    fresh_words: u8,
}

// Structural: `SandboxRng` must never be `Clone`/`Copy` (the only copies are
// `fork`/`thaw`, which reseed). If either impl is ever added, the trait
// method below becomes ambiguous and the crate fails to compile.
const _: fn() = || {
    trait AmbiguousIfClone<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    struct IsClone;
    impl<T: ?Sized + Clone> AmbiguousIfClone<IsClone> for T {}
    struct IsCopy;
    impl<T: ?Sized + Copy> AmbiguousIfClone<IsCopy> for T {}
    let _ = <SandboxRng as AmbiguousIfClone<_>>::some_item;
};

impl SandboxRng {
    /// Create a freshly seeded CSPRNG from hardware entropy.
    pub fn from_hardware() -> Self {
        let mut rng = Self {
            state: [
                hal::rng::hardware_entropy_u64(),
                hal::rng::hardware_entropy_u64(),
                hal::rng::hardware_entropy_u64(),
                hal::rng::hardware_entropy_u64(),
            ],
            fork_epoch: 0,
            #[cfg(any(test, kani))]
            fresh_words: 4,
        };
        // Mix initial state thoroughly.
        let _ = rng.next_u64();
        rng
    }

    /// The child's generator: a reseeded copy (the only way to copy one).
    #[must_use]
    pub fn fork(&self) -> Self {
        let mut c = Self {
            state: self.state,
            fork_epoch: self.fork_epoch,
            #[cfg(any(test, kani))]
            fresh_words: 0,
        };
        c.reseed_on_fork();
        c
    }

    /// Frozen copy for a snapshot; it produces output only after `thaw`.
    pub fn freeze(&self) -> FrozenRng {
        FrozenRng {
            state: self.state,
            fork_epoch: self.fork_epoch,
        }
    }

    /// Mandatory re-seed on snapshot fork / restore.
    pub fn reseed_on_fork(&mut self) {
        self.fork_epoch = self.fork_epoch.wrapping_add(1);
        let e = [
            hal::rng::hardware_entropy_u64(),
            hal::rng::hardware_entropy_u64(),
            hal::rng::hardware_entropy_u64(),
            hal::rng::hardware_entropy_u64(),
        ];
        rng_core::reseed_mix(&mut self.state, e, self.fork_epoch);
        #[cfg(any(test, kani))]
        {
            self.fresh_words = self.fresh_words.saturating_add(4);
        }
        let _ = self.next_u64();
    }

    /// Generate 64 bits of pseudorandom output (xoshiro256** core).
    pub fn next_u64(&mut self) -> u64 {
        rng_core::step(&mut self.state)
    }

    /// Fill `buf` with random bytes (backs Linux `getrandom(2)`).
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut chunks = buf.chunks_exact_mut(8);
        for c in &mut chunks {
            c.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }

    pub fn fork_epoch(&self) -> u64 {
        self.fork_epoch
    }

    /// Ghost: entropy words mixed in since the last state copy (proofs/tests).
    #[cfg(any(test, kani))]
    pub(crate) fn fresh_words(&self) -> u8 {
        self.fresh_words
    }

    /// Raw state (proofs/tests only).
    #[cfg(any(test, kani))]
    pub(crate) fn state(&self) -> [u64; 4] {
        self.state
    }
}

/// A generator image held by a snapshot. Not a generator: `thaw` reseeds.
#[derive(Debug, Clone)]
pub struct FrozenRng {
    state: [u64; 4],
    fork_epoch: u64,
}

impl FrozenRng {
    /// Live generator for a thawed/forked clone, always reseeded.
    #[must_use]
    pub fn thaw(&self) -> SandboxRng {
        let mut r = SandboxRng {
            state: self.state,
            fork_epoch: self.fork_epoch,
            #[cfg(any(test, kani))]
            fresh_words: 0,
        };
        r.reseed_on_fork();
        r
    }

    pub fn fork_epoch(&self) -> u64 {
        self.fork_epoch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forked_sandboxes_diverge_immediately_after_reseed() {
        let parent = SandboxRng::from_hardware();
        let mut child_a = parent.fork();
        let mut child_b = parent.fork();
        // `fork` itself reseeds (12abb5a): epoch 1 with no explicit call.

        assert_eq!(child_a.fork_epoch(), 1);
        assert_eq!(child_b.fork_epoch(), 1);

        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        child_a.fill_bytes(&mut out_a);
        child_b.fill_bytes(&mut out_b);
        assert_ne!(out_a, out_b, "forked sandboxes must never share RNG output");
    }
}

#[cfg(kani)]
mod reseed_proofs {
    use super::*;

    /// Structural: over ANY interleaving of the only ways to obtain a
    /// generator (`from_hardware`, `fork`, `freeze` + `thaw`) and of output
    /// draws, every generator that exists (and so every one a process can
    /// hold when it returns to userspace) has mixed at least a full 256 bits
    /// of hardware entropy since its state was last copied. Privacy plus the
    /// compile-time `!Clone`/`!Copy` assertion make these the only producers,
    /// so there is no unreseeded fork/thaw path left to miss.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_every_generator_reseeded_after_copy() {
        let mut pool = [
            SandboxRng::from_hardware(),
            SandboxRng::from_hardware(),
            SandboxRng::from_hardware(),
        ];
        let mut frozen = pool[0].freeze();
        for _ in 0..4 {
            let (op, a, b): (u8, usize, usize) = (kani::any(), kani::any(), kani::any());
            kani::assume(a < 3 && b < 3);
            match op % 5 {
                0 => pool[a] = pool[b].fork(),
                1 => frozen = pool[b].freeze(),
                2 => pool[a] = frozen.thaw(),
                3 => pool[a] = SandboxRng::from_hardware(),
                _ => {
                    let _ = pool[a].next_u64();
                }
            }
            for g in pool.iter() {
                assert!(g.fresh_words() >= 4);
            }
        }
    }
}
