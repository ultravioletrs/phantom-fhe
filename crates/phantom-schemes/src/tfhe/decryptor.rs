//! TFHE decryption.

use phantom_lattice::lwe::LweCiphertext;
use phantom_ring::reduce::add_mod;

use super::{BitCiphertext, Ciphertext, IntegerEncoder, Plaintext, TfheParams, TfheSecretKey};
use crate::Result;

/// TFHE decryptor.
#[derive(Clone, Debug)]
pub struct Decryptor {
    params: TfheParams,
    secret_key: TfheSecretKey,
}

impl Decryptor {
    /// Creates a decryptor.
    pub const fn new(params: TfheParams, secret_key: TfheSecretKey) -> Self {
        Self { params, secret_key }
    }

    /// Decrypts a ciphertext to its noisy encoded plaintext.
    pub fn decrypt(&self, ciphertext: &Ciphertext) -> Result<Plaintext> {
        Ok(Plaintext::new(
            self.phase(&ciphertext.inner)?,
            ciphertext.max_value,
        ))
    }

    /// Decrypts a bit ciphertext.
    pub fn decrypt_bit(&self, ciphertext: &BitCiphertext) -> Result<bool> {
        let phase = self.phase(ciphertext.inner())?;
        let q = self.params.ciphertext_modulus();
        Ok(BitCiphertext::decode_phase(phase, q))
    }

    /// Returns the signed distance of the phase from the nearest encoded
    /// value, for measuring noise.
    pub fn decrypt_phase_error(&self, ciphertext: &Ciphertext) -> Result<f64> {
        let plaintext = self.decrypt(ciphertext)?;
        let phase = plaintext.value();
        let value = IntegerEncoder::new(self.params.clone()).decode_u64(&plaintext);
        let q = i128::from(self.params.ciphertext_modulus());
        let error = (i128::from(phase) - i128::from(self.params.scale(value))).rem_euclid(q);
        Ok(if error > q / 2 { error - q } else { error } as f64)
    }

    fn phase(&self, ciphertext: &LweCiphertext) -> Result<u64> {
        let product = ciphertext.mask_product(self.params.ring(), &self.secret_key.rlwe)?;
        let q = self.params.ciphertext_modulus();
        Ok(add_mod(ciphertext.body(), product, q))
    }
}
