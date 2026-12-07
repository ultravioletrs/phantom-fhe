//! TFHE ciphertexts.

use phantom_lattice::lwe::LweCiphertext;

/// Encryption of one small integer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ciphertext {
    pub(crate) inner: LweCiphertext,
    /// Public upper bound on the encrypted value.
    pub(crate) max_value: u64,
    /// Noise in multiples of a fresh bootstrap output's.
    pub(crate) noise_weight: u64,
}

impl Ciphertext {
    /// Returns the underlying LWE ciphertext.
    pub const fn inner(&self) -> &LweCiphertext {
        &self.inner
    }

    /// Returns the public upper bound on the encrypted value.
    pub const fn max_value(&self) -> u64 {
        self.max_value
    }
}

/// Encryption of one bit scaled by `Q/2`, with no carry or padding space.
///
/// This form has the widest possible noise margin, which collective
/// decryption spends on smudging. It cannot be computed on further.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BitCiphertext {
    inner: LweCiphertext,
}

impl BitCiphertext {
    pub(crate) const fn new(inner: LweCiphertext) -> Self {
        Self { inner }
    }

    /// Returns the underlying LWE ciphertext.
    pub const fn inner(&self) -> &LweCiphertext {
        &self.inner
    }

    /// Decodes a decrypted phase modulo `q`.
    pub const fn decode_phase(phase: u64, q: u64) -> bool {
        phase > q / 4 && phase < q - q / 4
    }
}
