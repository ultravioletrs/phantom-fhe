//! Binary LWE secret key.

use core::fmt;

use rand_core::{CryptoRng, RngCore};

use crate::lwe::LweParams;

/// LWE secret key with coefficients in `{0, 1}`.
#[derive(Clone)]
pub struct LweSecretKey {
    bits: Vec<u32>,
}

impl LweSecretKey {
    /// Samples a uniformly random binary key.
    pub fn generate<R: RngCore + CryptoRng>(params: LweParams, rng: &mut R) -> Self {
        Self {
            bits: (0..params.dimension())
                .map(|_| rng.next_u32() & 1)
                .collect(),
        }
    }

    /// Returns the dimension.
    pub fn dimension(&self) -> usize {
        self.bits.len()
    }

    pub(crate) fn bits(&self) -> &[u32] {
        &self.bits
    }
}

impl fmt::Debug for LweSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LweSecretKey")
            .field("bits", &"<redacted>")
            .finish()
    }
}

impl Drop for LweSecretKey {
    fn drop(&mut self) {
        self.bits.fill(0);
    }
}
