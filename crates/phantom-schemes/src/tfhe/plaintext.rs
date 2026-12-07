//! TFHE plaintext.

/// Encoded TFHE plaintext: an integer scaled to the ciphertext modulus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plaintext {
    value: u64,
}

impl Plaintext {
    pub(crate) const fn new(value: u64) -> Self {
        Self { value }
    }

    pub(crate) const fn value(self) -> u64 {
        self.value
    }
}
