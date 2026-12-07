//! Single-modulus negacyclic NTT engine for blind rotation.
//!
//! Programmable bootstrapping spends almost all of its time in thousands of
//! consecutive small-degree transforms against one modulus, so this engine
//! trades generality for speed relative to [`super::CpuNttBackend`]: twiddles
//! are fully precomputed with Shoup quotients, butterflies use Harvey's lazy
//! reduction (values stay below `4q` between stages), the negacyclic twist is
//! merged into the butterflies, and no bit-reversal permutation is done.
//!
//! Transformed values are therefore in bit-reversed order: position `k` holds
//! the evaluation at `psi^(2*bitrev(k)+1)`. They are only meaningful to this
//! engine and must not be mixed with [`super::negacyclic_forward`]'s output.

use super::NttTable;
use crate::reduce::{inv_mod, mul_mod};
use crate::{Degree, Modulus, Result, RingError};

/// Exclusive upper bound on the modulus: lazy butterflies need `4q < 2^64`,
/// and [`HarveyNtt::montgomery_reduce`] needs headroom to accumulate several
/// products before reducing.
const MAX_MODULUS: u64 = 1 << 60;

/// A constant multiplicand with its precomputed Shoup quotient.
#[derive(Clone, Copy, Debug)]
struct ShoupFactor {
    value: u64,
    quotient: u64,
}

impl ShoupFactor {
    fn new(value: u64, q: u64) -> Self {
        let quotient = ((u128::from(value) << 64) / u128::from(q)) as u64;
        Self { value, quotient }
    }

    /// Returns `x * value mod q`, in `[0, 2q)`, for any `x`.
    #[inline(always)]
    fn mul_lazy(self, x: u64, q: u64) -> u64 {
        let estimate = ((u128::from(x) * u128::from(self.quotient)) >> 64) as u64;
        x.wrapping_mul(self.value)
            .wrapping_sub(estimate.wrapping_mul(q))
    }
}

/// Precomputed negacyclic NTT for one degree and one modulus.
#[derive(Clone, Debug)]
pub struct HarveyNtt {
    q: u64,
    degree: usize,
    roots: Vec<ShoupFactor>,
    inverse_roots: Vec<ShoupFactor>,
    inverse_degree: ShoupFactor,
    /// `-q^-1 mod 2^64`.
    montgomery_factor: u64,
    /// `2^128 mod q`.
    montgomery_r2: u64,
    /// `psi^e` in Montgomery form for `e` in `0..2N`.
    psi_powers: Vec<u64>,
    /// `2*bitrev(k)+1` for every transformed position `k`.
    exponents: Vec<u32>,
}

impl HarveyNtt {
    /// Builds an engine. The modulus must be below `2^60` and support the NTT.
    pub fn new(degree: Degree, modulus: Modulus) -> Result<Self> {
        let q = modulus.value();
        let n = degree.get();
        if q >= MAX_MODULUS {
            return Err(RingError::ModulusTooLargeForReducer {
                modulus: q,
                max: MAX_MODULUS - 1,
            });
        }
        if n < 2 {
            return Err(RingError::InvalidDegree(n));
        }
        let psi = NttTable::new(n, modulus)?.psi();
        let inv_psi = inv_mod(psi, q);

        let powers = powers(psi, 2 * n, q);
        let inverse_powers = self::powers(inv_psi, n, q);
        let bits = n.trailing_zeros();
        let reversed = |k: usize| k.reverse_bits() >> (usize::BITS - bits);

        let mut montgomery_factor = 1u64;
        for _ in 0..6 {
            let correction = 2u64.wrapping_sub(q.wrapping_mul(montgomery_factor));
            montgomery_factor = montgomery_factor.wrapping_mul(correction);
        }
        let r = ((1u128 << 64) % u128::from(q)) as u64;

        let mut engine = Self {
            q,
            degree: n,
            roots: (0..n)
                .map(|k| ShoupFactor::new(powers[reversed(k)], q))
                .collect(),
            inverse_roots: (0..n)
                .map(|k| ShoupFactor::new(inverse_powers[reversed(k)], q))
                .collect(),
            inverse_degree: ShoupFactor::new(inv_mod(n as u64, q), q),
            montgomery_factor: montgomery_factor.wrapping_neg(),
            montgomery_r2: mul_mod(r, r, q),
            psi_powers: Vec::new(),
            exponents: (0..n).map(|k| 2 * reversed(k) as u32 + 1).collect(),
        };
        engine.psi_powers = powers.iter().map(|&p| engine.to_montgomery(p)).collect();
        Ok(engine)
    }

    /// Returns the modulus.
    pub const fn modulus(&self) -> u64 {
        self.q
    }

    /// Returns the degree.
    pub const fn degree(&self) -> usize {
        self.degree
    }

    /// Transforms reduced coefficients in place; outputs are reduced.
    ///
    /// # Panics
    ///
    /// Panics if `values` does not have exactly [`Self::degree`] entries.
    pub fn forward(&self, values: &mut [u64]) {
        assert_eq!(values.len(), self.degree);
        let q = self.q;
        let two_q = 2 * q;
        let mut half = self.degree;
        let mut blocks = 1;
        while blocks < self.degree {
            half /= 2;
            let roots = &self.roots[blocks..2 * blocks];
            for (block, &root) in values.chunks_exact_mut(2 * half).zip(roots) {
                let (low, high) = block.split_at_mut(half);
                for (x, y) in low.iter_mut().zip(high) {
                    let u = reduce_once(*x, two_q);
                    let v = root.mul_lazy(*y, q);
                    *x = u + v;
                    *y = u + two_q - v;
                }
            }
            blocks *= 2;
        }
        for value in values {
            *value = reduce_once(reduce_once(*value, two_q), q);
        }
    }

    /// Inverts [`Self::forward`] in place. Inputs may be anywhere in
    /// `[0, 2q)`; outputs are reduced.
    ///
    /// # Panics
    ///
    /// Panics if `values` does not have exactly [`Self::degree`] entries.
    pub fn inverse(&self, values: &mut [u64]) {
        assert_eq!(values.len(), self.degree);
        let q = self.q;
        let two_q = 2 * q;
        let mut half = 1;
        let mut blocks = self.degree / 2;
        while blocks >= 1 {
            let roots = &self.inverse_roots[blocks..2 * blocks];
            for (block, &root) in values.chunks_exact_mut(2 * half).zip(roots) {
                let (low, high) = block.split_at_mut(half);
                for (x, y) in low.iter_mut().zip(high) {
                    let sum = reduce_once(*x + *y, two_q);
                    let difference = *x + two_q - *y;
                    *x = sum;
                    *y = root.mul_lazy(difference, q);
                }
            }
            half *= 2;
            blocks /= 2;
        }
        for value in values {
            *value = reduce_once(self.inverse_degree.mul_lazy(*value, q), q);
        }
    }

    /// Converts a reduced value to Montgomery form (`x * 2^64 mod q`).
    pub fn to_montgomery(&self, value: u64) -> u64 {
        let product = u128::from(value) * u128::from(self.montgomery_r2);
        reduce_once(self.montgomery_reduce(product), self.q)
    }

    /// Returns `value * 2^-64 mod q`, in `[0, 2q)`, for `value < q * 2^64`.
    ///
    /// With one factor of each product in Montgomery form this reduces a sum
    /// of up to 16 products of reduced values in one step.
    #[inline(always)]
    pub fn montgomery_reduce(&self, value: u128) -> u64 {
        let m = (value as u64).wrapping_mul(self.montgomery_factor);
        ((value + u128::from(m) * u128::from(self.q)) >> 64) as u64
    }

    /// Multiplies transformed values by the transform of `X^exponent - 1`.
    /// Inputs may be in `[0, 2q)`; outputs are in `[0, 2q)`.
    ///
    /// # Panics
    ///
    /// Panics if `values` does not have exactly [`Self::degree`] entries.
    pub fn mul_monomial_minus_one(&self, values: &mut [u64], exponent: usize) {
        assert_eq!(values.len(), self.degree);
        let q = self.q;
        let mask = 2 * self.degree - 1;
        let exponent = exponent & mask;
        for (value, &position) in values.iter_mut().zip(&self.exponents) {
            let power = self.psi_powers[(exponent * position as usize) & mask];
            let product = self.montgomery_reduce(u128::from(*value) * u128::from(power));
            *value = reduce_once(product + 2 * q - *value, 2 * q);
        }
    }
}

/// Subtracts `bound` if `value >= bound`, without a data-dependent branch.
#[inline(always)]
fn reduce_once(value: u64, bound: u64) -> u64 {
    value.min(value.wrapping_sub(bound))
}

fn powers(root: u64, count: usize, q: u64) -> Vec<u64> {
    core::iter::successors(Some(1u64), |&power| Some(mul_mod(power, root, q)))
        .take(count)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Poly, Ring};
    use rand_chacha::ChaCha20Rng;
    use rand_core::{RngCore, SeedableRng};

    /// Largest prime below `2^60` congruent to 1 modulo 8192.
    const Q: u64 = 1_152_921_504_606_830_593;

    fn random_coeffs(rng: &mut ChaCha20Rng, n: usize) -> Vec<u64> {
        (0..n).map(|_| rng.next_u64() % Q).collect()
    }

    fn multiply(engine: &HarveyNtt, lhs: &[u64], rhs: &[u64]) -> Vec<u64> {
        let mut x = lhs.to_vec();
        let mut y = rhs.to_vec();
        engine.forward(&mut x);
        engine.forward(&mut y);
        let mut out: Vec<u64> = x
            .iter()
            .zip(&y)
            .map(|(&a, &b)| {
                engine.montgomery_reduce(u128::from(a) * u128::from(engine.to_montgomery(b)))
            })
            .collect();
        engine.inverse(&mut out);
        out
    }

    #[test]
    fn round_trip_and_products_match_the_schoolbook_oracle() {
        let mut rng = ChaCha20Rng::from_seed([61; 32]);
        for log_n in 1..=9 {
            let n = 1usize << log_n;
            let degree = Degree::new(n).unwrap();
            let modulus = Modulus::new(Q).unwrap();
            let engine = HarveyNtt::new(degree, modulus).unwrap();
            let ring = Ring::new(degree, vec![modulus]).unwrap();
            let a = random_coeffs(&mut rng, n);
            let b = random_coeffs(&mut rng, n);

            let mut round_trip = a.clone();
            engine.forward(&mut round_trip);
            engine.inverse(&mut round_trip);
            assert_eq!(round_trip, a, "round trip, n={n}");

            let expected = ring
                .schoolbook_mul(
                    &Poly::from_coeffs(vec![a.clone()]).unwrap(),
                    &Poly::from_coeffs(vec![b.clone()]).unwrap(),
                )
                .unwrap();
            assert_eq!(
                multiply(&engine, &a, &b),
                expected.coeffs()[0],
                "product, n={n}"
            );
        }
    }

    #[test]
    fn monomial_multiplication_matches_negacyclic_rotation() {
        let n = 32;
        let engine = HarveyNtt::new(Degree::new(n).unwrap(), Modulus::new(Q).unwrap()).unwrap();
        let a = random_coeffs(&mut ChaCha20Rng::from_seed([62; 32]), n);
        for exponent in 0..2 * n {
            let mut expected: Vec<u64> = a.iter().map(|&c| (Q - c) % Q).collect();
            for (i, &c) in a.iter().enumerate() {
                let target = (i + exponent) % (2 * n);
                let signed = if target < n { c } else { (Q - c) % Q };
                expected[target % n] = (expected[target % n] + signed) % Q;
            }
            let mut actual = a.clone();
            engine.forward(&mut actual);
            engine.mul_monomial_minus_one(&mut actual, exponent);
            engine.inverse(&mut actual);
            assert_eq!(actual, expected, "exponent={exponent}");
        }
    }

    #[test]
    fn rejects_moduli_that_are_too_large_or_not_ntt_friendly() {
        let degree = Degree::new(8).unwrap();
        // (2^60 + 1) and 23 respectively.
        assert!(HarveyNtt::new(degree, Modulus::new((1 << 60) + 1).unwrap()).is_err());
        assert!(HarveyNtt::new(degree, Modulus::new(23).unwrap()).is_err());
    }
}
