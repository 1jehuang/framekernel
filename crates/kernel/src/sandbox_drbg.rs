//! SHA-256 HMAC_DRBG (SP 800-90A Rev. 1, §10.1.2), without additional input.
//! The caller supplies fresh entropy and nonce, tracks the reseed interval,
//! and replaces the generator on fork or restore.

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub(super) struct Drbg {
    key: [u8; 32],
    value: [u8; 32],
}

impl Drop for Drbg {
    fn drop(&mut self) {
        hal::rng::wipe_bytes(&mut self.key);
        hal::rng::wipe_bytes(&mut self.value);
    }
}

impl Drbg {
    #[cfg(kani)]
    pub(super) fn arbitrary_prior_state() -> Self {
        Self {
            key: kani::any(),
            value: kani::any(),
        }
    }

    pub(super) fn new(seed: &[u8; 48]) -> Self {
        let mut state = Self {
            key: [0; 32],
            value: [1; 32],
        };
        state.update_round(0, seed);
        state.update_round(1, seed);
        state
    }

    fn keyed(&self) -> Hmac<Sha256> {
        Hmac::new_from_slice(&self.key).expect("HMAC accepts any key length")
    }

    fn update_round(&mut self, separator: u8, data: &[u8]) {
        let mut mac = self.keyed();
        mac.update(&self.value);
        mac.update(&[separator]);
        mac.update(data);
        self.key = mac.finalize().into_bytes().into();
        self.value = self
            .keyed()
            .chain_update(self.value)
            .finalize()
            .into_bytes()
            .into();
    }

    /// Caller must bound each request to 2^19 bits before entering the DRBG.
    pub(super) fn generate(&mut self, out: &mut [u8]) {
        assert!(out.len() <= 65_536);
        let keyed = self.keyed();
        for chunk in out.chunks_mut(32) {
            self.value = keyed
                .clone()
                .chain_update(self.value)
                .finalize()
                .into_bytes()
                .into();
            chunk.copy_from_slice(&self.value[..chunk.len()]);
        }
        // Update with Null stops after the first round, even for a partial block.
        self.update_round(0, &[]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn consecutive_partial_and_maximum_requests() {
        // Independent Python hmac.digest(key, message, 'sha256') reference,
        // seed bytes(range(48)), consecutive Generate lengths 33, 17, 65536.
        let mut drbg = Drbg::new(&core::array::from_fn(|i| i as u8));
        let mut first = [0; 33];
        drbg.generate(&mut first);
        assert_eq!(
            first,
            [
                15, 251, 128, 135, 90, 62, 144, 34, 164, 148, 26, 63, 161, 176, 211, 97, 29, 241,
                78, 28, 246, 81, 167, 60, 233, 34, 155, 159, 58, 213, 104, 135, 104
            ]
        );
        let mut second = [0; 17];
        drbg.generate(&mut second);
        assert_eq!(
            second,
            [
                202, 200, 73, 11, 169, 178, 63, 252, 22, 241, 79, 155, 5, 212, 42, 219, 171
            ]
        );
        let mut maximum = [0; 65_536];
        drbg.generate(&mut maximum);
        let digest: [u8; 32] = Sha256::digest(&maximum).into();
        assert_eq!(
            digest,
            [
                184, 2, 255, 236, 32, 130, 177, 81, 5, 77, 47, 255, 73, 71, 73, 162, 44, 160, 91,
                58, 216, 214, 35, 229, 14, 253, 200, 85, 29, 90, 228, 164
            ]
        );
    }
}
