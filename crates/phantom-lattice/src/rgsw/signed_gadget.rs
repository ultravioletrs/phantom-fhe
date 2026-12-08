//! Approximate signed gadget decomposition for a single modulus.
//!
//! Unlike [`super::GadgetDecomposition`], which represents every bit of a
//! coefficient with unsigned digits, this keeps only the most significant
//! `base_log * levels` bits as digits in `[-B/2, B/2)`. Blind rotation
//! tolerates the rounding error and needs far fewer digits this way.

use crate::rgsw::GadgetDecompositionParams;
use crate::{LatticeError, Result};

/// Signed decomposition against the gadget `round(q / B^(j+1))`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignedGadget {
    params: GadgetDecompositionParams,
    q: u64,
    /// `floor(2^(64 + base_log*levels) / q)`.
    scale: u64,
}

impl SignedGadget {
    /// Creates a gadget for modulus `q`, which must exceed `B^levels`.
    pub fn new(params: GadgetDecompositionParams, q: u64) -> Result<Self> {
        let bits = params.base_log() as usize * params.levels();
        if bits >= 63 || q <= 1 << bits {
            return Err(LatticeError::InvalidParameters(
                "signed gadget needs base^levels to be smaller than the modulus",
            ));
        }
        Ok(Self {
            params,
            q,
            scale: ((1u128 << (64 + bits)) / u128::from(q)) as u64,
        })
    }

    /// Returns the base and number of digits.
    pub const fn params(&self) -> GadgetDecompositionParams {
        self.params
    }

    /// Returns `floor(2^(64 + base_log*levels) / q)`, the factor by which
    /// coefficients are scaled before rounding.
    pub const fn scale(&self) -> u64 {
        self.scale
    }

    /// Returns the number of digits.
    pub const fn levels(&self) -> usize {
        self.params.levels()
    }

    /// Returns the gadget entry for digit `level`.
    pub fn factor(&self, level: usize) -> u64 {
        let shift = self.params.base_log() * (level as u32 + 1);
        ((u128::from(self.q) + (1u128 << (shift - 1))) >> shift) as u64
    }

    /// Returns `round(value * 2^log_modulus / q)`.
    pub(crate) fn rescale(&self, value: u64, log_modulus: u32) -> u64 {
        let numerator = (u128::from(value) << log_modulus) + u128::from(self.q / 2);
        (numerator / u128::from(self.q)) as u64
    }

    #[inline(always)]
    fn round(&self, value: u64) -> u64 {
        ((u128::from(value) * u128::from(self.scale) + (1 << 63)) >> 64) as u64
    }

    /// Writes the digits of `value`, most significant first.
    #[inline(always)]
    pub fn decompose(&self, value: u64, digits: &mut [i64]) {
        let mut state = self.round(value);
        for digit in digits.iter_mut().rev() {
            (*digit, state) = self.next_digit(state);
        }
    }

    /// Decomposes a polynomial into `levels` consecutive digit polynomials,
    /// with negative digits represented modulo `q`.
    pub(crate) fn decompose_poly(&self, poly: &[u64], state: &mut [u64], digits: &mut [u64]) {
        for (state, &coefficient) in state.iter_mut().zip(poly) {
            *state = self.round(coefficient);
        }
        for level in digits.chunks_exact_mut(poly.len()).rev() {
            for (out, state) in level.iter_mut().zip(state.iter_mut()) {
                let (digit, rest) = self.next_digit(*state);
                *state = rest;
                *out = (digit as u64).wrapping_add(self.q & ((digit >> 63) as u64));
            }
        }
    }

    #[inline(always)]
    fn next_digit(&self, state: u64) -> (i64, u64) {
        let base_log = self.params.base_log();
        let low = state & (self.params.base() - 1);
        let carry = low >> (base_log - 1);
        let digit = low as i64 - ((carry << base_log) as i64);
        (digit, (state >> base_log) + carry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};

    const Q: u64 = 18_014_398_509_309_953;

    #[test]
    fn digits_are_small_and_recompose_to_the_input() {
        let mut rng = ChaCha20Rng::from_seed([71; 32]);
        for (base_log, levels) in [(25, 1), (15, 2), (10, 4), (2, 8)] {
            let params = GadgetDecompositionParams::new(base_log, levels).unwrap();
            let gadget = SignedGadget::new(params, Q).unwrap();
            let half_base = 1i64 << (base_log - 1);
            let bound = (Q >> (base_log as usize * levels)) as i128
                + levels as i128 * i128::from(half_base);
            let edges = [0, 1, Q / 2, Q / 2 + 1, Q - 1];
            for value in edges
                .into_iter()
                .chain((0..2000).map(|_| rng.next_u64() % Q))
            {
                let mut digits = vec![0; levels];
                gadget.decompose(value, &mut digits);
                assert!(digits.iter().all(|d| (-half_base..half_base).contains(d)));
                let recomposed: i128 = digits
                    .iter()
                    .enumerate()
                    .map(|(j, &d)| i128::from(d) * i128::from(gadget.factor(j)))
                    .sum();
                let error = (recomposed - i128::from(value)).rem_euclid(i128::from(Q));
                assert!(error.min(i128::from(Q) - error) <= bound);
            }
        }
    }

    #[test]
    fn polynomial_and_scalar_decompositions_agree() {
        let params = GadgetDecompositionParams::new(10, 4).unwrap();
        let gadget = SignedGadget::new(params, Q).unwrap();
        let mut rng = ChaCha20Rng::from_seed([72; 32]);
        let poly: Vec<u64> = (0..16).map(|_| rng.next_u64() % Q).collect();
        let mut digits = vec![0; 64];
        gadget.decompose_poly(&poly, &mut [0; 16], &mut digits);
        for (i, &value) in poly.iter().enumerate() {
            let mut expected = [0; 4];
            gadget.decompose(value, &mut expected);
            for (level, &digit) in expected.iter().enumerate() {
                let reduced = i128::from(digit).rem_euclid(i128::from(Q)) as u64;
                assert_eq!(digits[level * 16 + i], reduced);
            }
        }
    }

    #[test]
    fn rejects_a_gadget_finer_than_the_modulus() {
        let params = GadgetDecompositionParams::new(18, 3).unwrap();
        assert!(SignedGadget::new(params, Q).is_err());
    }
}
