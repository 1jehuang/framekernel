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

#[derive(Debug)]
pub struct SandboxRng {
    state: [u64; 4],
    fork_epoch: u64,
}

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
        for slot in &mut self.state {
            *slot ^= hal::rng::hardware_entropy_u64().wrapping_add(self.fork_epoch);
        }
        let _ = self.next_u64();
    }

    /// Generate 64 bits of pseudorandom output (xoshiro256** core).
    pub fn next_u64(&mut self) -> u64 {
        let result = self.state[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = self.state[1] << 17;
        self.state[2] ^= self.state[0];
        self.state[3] ^= self.state[1];
        self.state[1] ^= self.state[2];
        self.state[0] ^= self.state[3];
        self.state[2] ^= t;
        self.state[3] = self.state[3].rotate_left(45);
        result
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
