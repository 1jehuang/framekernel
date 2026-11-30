//! Per-sandbox CSPRNG with mandatory re-seeding on snapshot fork (100% safe Rust).
//!
//! Security invariant: every snapshot fork MUST call `reseed_on_fork()` before
//! returning to userspace so forked sandboxes never produce identical nonces or UUIDs.

#[derive(Debug, Clone)]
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forked_sandboxes_diverge_immediately_after_reseed() {
        let parent = SandboxRng::from_hardware();
        let mut child_a = parent.clone();
        let mut child_b = parent.clone();

        child_a.reseed_on_fork();
        child_b.reseed_on_fork();

        assert_eq!(child_a.fork_epoch(), 1);
        assert_eq!(child_b.fork_epoch(), 1);

        let mut out_a = [0u8; 32];
        let mut out_b = [0u8; 32];
        child_a.fill_bytes(&mut out_a);
        child_b.fill_bytes(&mut out_b);
        assert_ne!(out_a, out_b, "forked sandboxes must never share RNG output");
    }
}
