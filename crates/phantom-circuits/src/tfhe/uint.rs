//! Encrypted integers and booleans.

use phantom_schemes::tfhe::{Ciphertext, Decryptor, Encryptor, IntegerEncoder};
use rand_core::{CryptoRng, RngCore};

use crate::{CircuitsError, Result};

/// Largest noise weight of a digit. Every operation of the evaluator stays
/// within the parameters' noise limit for digits up to this.
pub(super) const MAX_NOISE_WEIGHT: f64 = 4.0;

/// Encrypted 8-bit unsigned integer.
pub type FheUint8 = FheUint<8>;
/// Encrypted 16-bit unsigned integer.
pub type FheUint16 = FheUint<16>;
/// Encrypted 32-bit unsigned integer.
pub type FheUint32 = FheUint<32>;
/// Encrypted 64-bit unsigned integer.
pub type FheUint64 = FheUint<64>;

/// Encrypted unsigned integer of `BITS` bits, an even number from 2 to 64.
#[derive(Clone, Debug, PartialEq)]
pub struct FheUint<const BITS: u32> {
    /// Base-4 digits, least significant first.
    digits: Vec<Ciphertext>,
}

impl<const BITS: u32> FheUint<BITS> {
    /// Number of base-4 digits.
    pub const DIGITS: usize = {
        assert!(BITS >= 2 && BITS <= 64 && BITS % 2 == 0);
        BITS as usize / 2
    };

    /// Encrypts `value`, which must fit into `BITS` bits. The encoder and
    /// encryptor must come from the same context.
    pub fn encrypt<R: RngCore + CryptoRng>(
        value: u64,
        encoder: &IntegerEncoder,
        encryptor: &Encryptor,
        rng: &mut R,
    ) -> Result<Self> {
        let digits = Self::split(value)?
            .map(|digit| Ok(encryptor.encrypt(&encoder.encode_u64(digit)?, rng)?))
            .collect::<Result<_>>()?;
        Self::from_digits(digits)
    }

    /// Decrypts the integer.
    pub fn decrypt(&self, encoder: &IntegerEncoder, decryptor: &Decryptor) -> Result<u64> {
        self.digits.iter().rev().try_fold(0, |value, digit| {
            let digit = encoder.decode_message(&decryptor.decrypt(digit)?);
            Ok(value << 2 | digit)
        })
    }

    /// Returns the base-4 digits, least significant first, for transport.
    pub fn digits(&self) -> &[Ciphertext] {
        &self.digits
    }

    /// Assembles an integer from its base-4 digits, least significant first.
    pub fn from_digits(digits: Vec<Ciphertext>) -> Result<Self> {
        if digits.len() != Self::DIGITS {
            return Err(CircuitsError::DimensionMismatch);
        }
        for digit in &digits {
            check_digit(digit)?;
        }
        Ok(Self { digits })
    }

    /// Returns the base-4 digits of a public value.
    pub(super) fn split(value: u64) -> Result<impl Iterator<Item = u64>> {
        if BITS < 64 && value >> BITS != 0 {
            return Err(CircuitsError::InvalidParameters(
                "value does not fit into the encrypted integer",
            ));
        }
        Ok((0..Self::DIGITS).map(move |i| value >> (2 * i) & 3))
    }
}

/// Encrypted boolean.
#[derive(Clone, Debug, PartialEq)]
pub struct FheBool {
    bit: Ciphertext,
}

impl FheBool {
    /// Encrypts `value`. The encoder and encryptor must come from the same
    /// context.
    pub fn encrypt<R: RngCore + CryptoRng>(
        value: bool,
        encoder: &IntegerEncoder,
        encryptor: &Encryptor,
        rng: &mut R,
    ) -> Result<Self> {
        let plaintext = encoder.encode_u64(value.into())?;
        Ok(Self {
            bit: encryptor.encrypt(&plaintext, rng)?,
        })
    }

    /// Decrypts the boolean.
    pub fn decrypt(&self, encoder: &IntegerEncoder, decryptor: &Decryptor) -> Result<bool> {
        Ok(encoder.decode_message(&decryptor.decrypt(&self.bit)?) != 0)
    }

    /// Returns the ciphertext, which holds zero or one, for transport.
    pub const fn ciphertext(&self) -> &Ciphertext {
        &self.bit
    }

    /// Wraps a ciphertext that holds zero or one.
    pub fn from_ciphertext(bit: Ciphertext) -> Result<Self> {
        check_digit(&bit)?;
        Ok(Self { bit })
    }
}

fn check_digit(digit: &Ciphertext) -> Result<()> {
    if digit.max_value() > 3 || digit.noise_weight() > MAX_NOISE_WEIGHT {
        return Err(CircuitsError::InvalidParameters(
            "digit has carries or too much noise, so reduce it first",
        ));
    }
    Ok(())
}
