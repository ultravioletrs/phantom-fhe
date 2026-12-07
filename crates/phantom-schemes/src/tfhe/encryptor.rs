//! TFHE encryption.

use phantom_lattice::lwe::LweCiphertext;
use phantom_lattice::rlwe::{self, PublicKey};
use rand_core::{CryptoRng, RngCore};

use super::{Ciphertext, Plaintext, TfheParams, TfheSecretKey};
use crate::Result;

/// TFHE encryptor.
#[derive(Clone, Debug)]
pub struct Encryptor {
    params: TfheParams,
    inner: rlwe::Encryptor,
}

impl Encryptor {
    /// Creates a public-key encryptor.
    pub fn with_public_key(params: TfheParams, public_key: PublicKey) -> Self {
        let inner = rlwe::Encryptor::with_public_key(params.rlwe_params().clone(), public_key);
        Self { params, inner }
    }

    /// Creates a secret-key encryptor.
    pub fn with_secret_key(params: TfheParams, secret_key: &TfheSecretKey) -> Self {
        let inner =
            rlwe::Encryptor::with_secret_key(params.rlwe_params().clone(), secret_key.rlwe.clone());
        Self { params, inner }
    }

    /// Encrypts a plaintext.
    pub fn encrypt<R: RngCore + CryptoRng>(
        &self,
        plaintext: &Plaintext,
        rng: &mut R,
    ) -> Result<Ciphertext> {
        let ring = self.params.ring();
        let mut message = ring.zero();
        message.coeffs_mut()[0][0] = plaintext.value();
        let ciphertext = self.inner.encrypt(&rlwe::Plaintext::new(message), rng)?;
        Ok(Ciphertext {
            inner: LweCiphertext::extract_constant(ring, &ciphertext)?,
            max_value: self.params.message_modulus() - 1,
            noise_weight: 1,
        })
    }
}
