//! Per-sandbox random sources. The legacy xoshiro state is noncryptographic.
//! `getrandom` uses only a separately seeded HMAC generator. Its state is
//! neither cloned nor frozen. If fresh CPU entropy is unavailable, output
//! is disabled until a complete new instantiation succeeds. Arithmetic and
//! provenance proofs about xoshiro do not prove entropy or HMAC security.

#[path = "drbg_budget.rs"]
mod drbg_budget;
#[path = "drbg_seed.rs"]
mod drbg_seed;
#[path = "sandbox_drbg.rs"]
mod sandbox_drbg;
use sandbox_drbg::Drbg;

#[path = "rng_core.rs"]
pub(crate) mod rng_core;

/// Wipe the owned storage on all normal exits, including partial seed failure
/// and failed usercopy. Does not cover compiler temporaries or registers.
pub(crate) struct SecretBytes<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        hal::rng::wipe_bytes(&mut self.0);
    }
}

pub struct SandboxRng {
    output: Option<Drbg>,
    remaining: u32,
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

impl core::fmt::Debug for SandboxRng {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SandboxRng").finish_non_exhaustive()
    }
}

impl SandboxRng {
    // Never retain an inherited or expired key after a failed reseed.
    fn reset_output(&mut self, mut draw: impl FnMut() -> Option<u64>) -> Option<()> {
        self.output = None;
        self.remaining = 0;
        let mut seed = SecretBytes([0u8; 48]);
        for word in seed.0.chunks_exact_mut(8) {
            word.copy_from_slice(&drbg_seed::encode(draw())?);
        }
        self.output = Some(Drbg::new(&seed.0));
        self.remaining = 1 << 20;
        Some(())
    }

    /// Attempt to seed the output generator. Failed seeding disables output.
    pub fn from_hardware() -> Self {
        let mut rng = Self {
            output: None,
            remaining: 0,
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
        let _ = rng.reset_output(hal::rng::try_hardware_entropy_u64);
        let _ = rng.next_u64();
        rng
    }

    /// The child's generator: a reseeded copy (the only way to copy one).
    #[must_use]
    pub fn fork(&self) -> Self {
        let mut c = Self {
            output: None,
            remaining: 0,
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
        let _ = self.reset_output(hal::rng::try_hardware_entropy_u64);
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

    /// One bounded getrandom request. Failure publishes no bytes.
    pub(crate) fn fill_bytes(&mut self, buf: &mut [u8]) -> Option<()> {
        self.fill_with(buf, hal::rng::try_hardware_entropy_u64)
    }

    fn fill_with(&mut self, buf: &mut [u8], draw: impl FnMut() -> Option<u64>) -> Option<()> {
        let (reseed, next) = drbg_budget::plan(self.remaining, buf.len())?;
        if buf.is_empty() {
            return Some(());
        }
        if reseed {
            self.reset_output(draw)?;
        }
        self.output.as_mut()?.generate(buf);
        self.remaining = next;
        Some(())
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
            output: None,
            remaining: 0,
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
    fn exhaustion_replaces_key_before_next_nonempty_request() {
        let mut rng = SandboxRng::from_hardware();
        rng.reset_output(|| Some(1)).unwrap();
        rng.remaining = 1;
        let mut bytes = [0; 32];
        rng.fill_with(&mut bytes, || panic!("early reseed"))
            .unwrap();
        assert_eq!(rng.remaining, 0);
        rng.fill_with(&mut [], || panic!("empty reseed")).unwrap();
        assert!(
            rng.fill_with(&mut [0; 257], || panic!("oversize reseed"))
                .is_none()
        );
        let mut n = 0;
        rng.fill_with(&mut bytes, || {
            n += 1;
            Some(2)
        })
        .unwrap();
        assert_eq!(n, 6);
        assert_eq!(rng.remaining, (1 << 20) - 1);
        let mut expected = [0; 32];
        let mut fresh = SandboxRng::from_hardware();
        fresh.reset_output(|| Some(2)).unwrap();
        fresh.fill_with(&mut expected, || None).unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn ordered_seed_words_reach_generator_exactly_once() {
        let mut rng = SandboxRng::from_hardware();
        let mut draws = 0;
        rng.reset_output(|| {
            let offset = draws * 8;
            draws += 1;
            Some(u64::from_le_bytes(core::array::from_fn(|i| {
                (offset + i) as u8
            })))
        })
        .unwrap();
        assert_eq!(draws, 6);
        let mut out = [0; 33];
        rng.fill_with(&mut out, || panic!("unexpected reseed"))
            .unwrap();
        // Same independent Python HMAC vector as sandbox_drbg, now through reset_output.
        assert_eq!(
            out,
            [
                15, 251, 128, 135, 90, 62, 144, 34, 164, 148, 26, 63, 161, 176, 211, 97, 29, 241,
                78, 28, 246, 81, 167, 60, 233, 34, 155, 159, 58, 213, 104, 135, 104
            ]
        );
    }

    #[test]
    fn unavailable_entropy_invalidates_output_even_after_partial_draws() {
        let mut rng = SandboxRng::from_hardware();
        let mut bytes = [0xa5; 256];
        for fail_at in 0..6 {
            rng.reset_output(|| Some(1)).unwrap();
            let mut n = 0;
            assert!(
                rng.reset_output(|| {
                    n += 1;
                    (n <= fail_at).then_some(2)
                })
                .is_none()
            );
            assert_eq!(n, fail_at + 1);
            assert_eq!(rng.remaining, 0);
            assert!(rng.output.is_none());
            assert_eq!(rng.fill_with(&mut bytes, || None), None);
            assert_eq!(bytes, [0xa5; 256]);
        }
        rng.fill_with(&mut bytes, || Some(3)).unwrap();
        assert_ne!(bytes, [0xa5; 256]);
        rng.remaining = 0;
        let prior = bytes;
        assert_eq!(rng.fill_with(&mut bytes, || None), None);
        assert_eq!(bytes, prior);
        assert!(rng.output.is_none());
    }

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
        child_a.fill_bytes(&mut out_a).unwrap();
        child_b.fill_bytes(&mut out_b).unwrap();
        assert_ne!(out_a, out_b, "forked sandboxes must never share RNG output");
    }
}

#[cfg(kani)]
mod reseed_proofs {
    use super::*;

    /// Lose any of the six seed draws while replacing an existing key.
    #[kani::proof]
    #[kani::unwind(49)]
    fn prove_partial_seed_revokes_output() {
        let mut rng = SandboxRng::from_hardware();
        rng.output = Some(Drbg::arbitrary_prior_state());
        rng.remaining = kani::any();
        let missing: usize = kani::any();
        kani::assume(missing < 6);
        let mut draws = 0;
        let result = rng.reset_output(|| {
            let index = draws;
            draws += 1;
            if index == missing { None } else { Some(kani::any()) }
        });
        assert!(result.is_none());
        assert_eq!(draws, missing + 1);
        assert!(rng.output.is_none());
        assert_eq!(rng.remaining, 0);
    }

    // The HAL proof checks the full seed slice and both canaries. Here
    // summarize that postcondition only for the seed temporary. An unexpected
    // wipe width is a failure, not an assumption about reachable paths.
    fn summarize_seed_wipe(bytes: &mut [u8]) {
        assert_eq!(bytes.len(), 48);
        bytes.copy_from_slice(&[0; 48]);
    }

    /// Compare the summary with the actual volatile loop on arbitrary
    /// seed storage. Only the post-state is modeled, not compiler fences.
    #[kani::proof]
    #[kani::unwind(49)]
    fn prove_seed_wipe_summary_exact() {
        let mut actual: [u8; 48] = kani::any();
        let mut modeled = actual;
        hal::rng::wipe_bytes(&mut actual);
        summarize_seed_wipe(&mut modeled);
        assert_eq!(actual, modeled);
    }

    /// Four operations on three generators. Count fresh word draws since
    /// each copy, not entropy quality or successful DRBG instantiation.
    #[kani::proof]
    #[kani::stub(hal::rng::wipe_bytes, summarize_seed_wipe)]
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
