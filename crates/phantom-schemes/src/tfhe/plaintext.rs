//! TFHE plaintext.

/// Encoded TFHE plaintext: an integer scaled to the ciphertext modulus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plaintext {
    value: u64,
    max_value: u64,
}

impl Plaintext {
    pub(crate) const fn new(value: u64, max_value: u64) -> Self {
        Self { value, max_value }
    }

    /// Public bound on the integer, fixed by how it was encoded.
    pub(crate) const fn max_value(self) -> u64 {
        self.max_value
    }

    pub(crate) const fn value(self) -> u64 {
        self.value
    }
}
