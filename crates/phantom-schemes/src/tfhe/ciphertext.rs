//! TFHE ciphertexts.

use phantom_lattice::lwe::LweCiphertext;
use phantom_lattice::rlwe;

/// Encryption of one small integer.
#[derive(Clone, Debug, PartialEq)]
pub struct Ciphertext {
    pub(crate) inner: LweCiphertext,
    /// Public upper bound on the encrypted value.
    pub(crate) max_value: u64,
    /// Estimated noise standard deviation, in units of a fresh bootstrap's.
    pub(crate) noise_weight: f64,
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

    /// Returns the estimated noise standard deviation, in units of a fresh
    /// bootstrap output's. Operations fail once it would exceed
    /// [`super::TfheParams::max_noise_weight`]. It depends only on the
    /// operations performed, never on encrypted values.
    pub const fn noise_weight(&self) -> f64 {
        self.noise_weight
    }
}

/// Encryptions of `index == 0`, `index == 1`, ... for one encrypted index,
/// from [`super::Evaluator::one_hot`].
#[derive(Clone, Debug, PartialEq)]
pub struct OneHot {
    pub(crate) bits: Vec<Ciphertext>,
}

impl OneHot {
    /// Returns the encrypted bits, one per value of the plaintext space.
    pub fn bits(&self) -> &[Ciphertext] {
        &self.bits
    }
}

/// Encrypted lookup table of up to `plaintext_modulus` entries, read at an
/// encrypted index by [`super::Evaluator::lookup`].
#[derive(Clone, Debug, PartialEq)]
pub struct EncryptedTable {
    pub(crate) polynomial: rlwe::Ciphertext,
    pub(crate) max_value: u64,
    pub(crate) noise_weight: f64,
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
