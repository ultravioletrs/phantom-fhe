//! LWE ciphertexts.

use phantom_ring::reduce::{add_mod, mul_mod, neg_mod};
use phantom_ring::Ring;

use crate::rlwe;
use crate::{LatticeError, Result};

/// LWE ciphertext under the coefficients of an RLWE secret key, modulo that
/// ring's single ciphertext modulus.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LweCiphertext {
    mask: Vec<u64>,
    body: u64,
}

impl LweCiphertext {
    /// Creates a ciphertext from its mask `a` and body `b`.
    pub const fn new(mask: Vec<u64>, body: u64) -> Self {
        Self { mask, body }
    }

    /// Creates the noiseless, keyless encryption of `value`.
    pub fn trivial(dimension: usize, value: u64) -> Self {
        Self::new(vec![0; dimension], value)
    }

    /// Extracts the constant coefficient of an RLWE ciphertext.
    pub fn extract_constant(ring: &Ring, ciphertext: &rlwe::Ciphertext) -> Result<Self> {
        Self::extract(ring, ciphertext, 0)
    }

    /// Extracts the coefficient of `X^index` of an RLWE ciphertext.
    pub fn extract(ring: &Ring, ciphertext: &rlwe::Ciphertext, index: usize) -> Result<Self> {
        let ([modulus], [c0, c1]) = (ring.moduli(), ciphertext.value()) else {
            return Err(LatticeError::DimensionMismatch);
        };
        ring.check_poly(c0)?;
        ring.check_poly(c1)?;
        if index >= ring.degree() {
            return Err(LatticeError::DimensionMismatch);
        }
        let q = modulus.value();
        // (c1*s)[k] = sum_{j<=k} c1[k-j]*s[j] - sum_{j>k} c1[N+k-j]*s[j]
        let (low, high) = c1.coeffs()[0].split_at(index + 1);
        let mask = low
            .iter()
            .rev()
            .copied()
            .chain(high.iter().rev().map(|&c| neg_mod(c, q)))
            .collect();
        Ok(Self {
            mask,
            body: c0.coeffs()[0][index],
        })
    }

    /// Returns the mask.
    pub fn mask(&self) -> &[u64] {
        &self.mask
    }

    /// Returns the body.
    pub const fn body(&self) -> u64 {
        self.body
    }

    /// Returns `<a, s>` for the coefficients of `secret`, the part of the
    /// phase only a key holder can compute.
    pub fn mask_product(&self, ring: &Ring, secret: &rlwe::SecretKey) -> Result<u64> {
        let [modulus] = ring.moduli() else {
            return Err(LatticeError::DimensionMismatch);
        };
        ring.check_poly(secret.value())?;
        if self.mask.len() != ring.degree() {
            return Err(LatticeError::DimensionMismatch);
        }
        let q = modulus.value();
        Ok(self
            .mask
            .iter()
            .zip(&secret.value().coeffs()[0])
            .fold(0, |sum, (&a, &s)| add_mod(sum, mul_mod(a, s, q), q)))
    }

    /// Adds `scalar * other` to `self` modulo `q`.
    pub fn add_scaled_assign(&mut self, other: &Self, scalar: u64, q: u64) -> Result<()> {
        if self.mask.len() != other.mask.len() {
            return Err(LatticeError::DimensionMismatch);
        }
        for (lhs, &rhs) in self.mask.iter_mut().zip(&other.mask) {
            *lhs = add_mod(*lhs, mul_mod(rhs, scalar, q), q);
        }
        self.body = add_mod(self.body, mul_mod(other.body, scalar, q), q);
        Ok(())
    }

    /// Adds a plaintext value to the phase modulo `q`.
    pub fn add_plain_assign(&mut self, value: u64, q: u64) {
        self.body = add_mod(self.body, value, q);
    }
}

/// LWE ciphertext after key switching: small dimension, power-of-two modulus.
/// Only blind rotation consumes it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwitchedLweCiphertext {
    pub(crate) mask: Vec<u32>,
    pub(crate) body: u32,
}
