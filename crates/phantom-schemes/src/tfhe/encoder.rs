//! TFHE integer encoding.

use super::{Plaintext, TfheParams};
use crate::{Result, SchemesError};

/// Encoder for small unsigned integers.
#[derive(Clone, Debug)]
pub struct IntegerEncoder {
    params: TfheParams,
}

impl IntegerEncoder {
    /// Creates an encoder.
    pub const fn new(params: TfheParams) -> Self {
        Self { params }
    }

    /// Encodes a message below the message modulus.
    pub fn encode_u64(&self, message: u64) -> Result<Plaintext> {
        if message >= self.params.message_modulus() {
            return Err(SchemesError::InvalidParameters(
                "TFHE message must be below the message modulus",
            ));
        }
        Ok(Plaintext::new(
            self.params.scale(message),
            self.params.message_modulus() - 1,
        ))
    }

    /// Encodes a value that may fill the whole plaintext space, such as a
    /// table index. It leaves no carry room for additions.
    pub fn encode_full(&self, value: u64) -> Result<Plaintext> {
        if value >= self.params.plaintext_modulus() {
            return Err(SchemesError::InvalidParameters(
                "TFHE value must be below the plaintext modulus",
            ));
        }
        Ok(Plaintext::new(
            self.params.scale(value),
            self.params.plaintext_modulus() - 1,
        ))
    }

    /// Decodes the full value, including anything in the carry space.
    pub fn decode_u64(&self, plaintext: &Plaintext) -> u64 {
        let q = u128::from(self.params.ciphertext_modulus());
        let steps = 2 * u128::from(self.params.plaintext_modulus());
        let rounded = (u128::from(plaintext.value()) * steps + q / 2) / q;
        (rounded % steps) as u64
    }

    /// Decodes the value modulo the message modulus.
    pub fn decode_message(&self, plaintext: &Plaintext) -> u64 {
        self.decode_u64(plaintext) % self.params.message_modulus()
    }
}
