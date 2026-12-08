//! NTT table generation.

use crate::reduce::{inv_mod, mul_mod, pow_mod, sub_mod, BarrettReducer};
use crate::{Modulus, Result, RingError};

/// Roots needed for the initial CPU negacyclic NTT.
#[derive(Clone, Debug)]
pub struct NttTable {
    modulus: Modulus,
    factors: Vec<u64>,
    degree: usize,
    psi: u64,
    omega: u64,
    inv_psi: u64,
    inv_omega: u64,
    inv_degree: u64,
    /// `psi_powers[j] = psi^j mod modulus`, precomputed once here instead of
    /// recomputing each `pow_mod(psi, j, q)` (an `O(log j)` computation) on
    /// every forward/inverse transform call - this turns the twist step's
    /// total cost from `O(n log n)` back down to the `O(n)` it should be,
    /// via one running-product pass at table-construction time.
    psi_powers: Vec<u64>,
    /// `inv_psi_powers[j] = psi^-j mod modulus`, same rationale as
    /// `psi_powers` but for the inverse transform's untwist step.
    inv_psi_powers: Vec<u64>,
    /// Precomputed [`BarrettReducer`] for `modulus`, reused for every
    /// multiplication the twist/butterfly steps perform against this table
    /// instead of re-deriving it (or falling back to division-based
    /// [`mul_mod`]) per call.
    reducer: BarrettReducer,
}

impl NttTable {
    /// Builds a table for one modulus and degree.
    ///
    /// The modulus may be prime or a product of distinct primes that each
    /// support the NTT. By the Chinese remainder theorem, the transform modulo
    /// such a product is the transforms modulo its factors, so hardware with
    /// narrow multipliers can work on the factors instead.
    pub fn new(degree: usize, modulus: Modulus) -> Result<Self> {
        if !modulus.supports_ntt(degree) {
            return Err(RingError::InvalidNttModulus {
                modulus: modulus.value(),
                two_n: 2 * degree,
            });
        }

        let q = modulus.value();
        let factors = prime_factors(2 * degree as u64, q)?;
        let psi = primitive_root(2 * degree as u64, &factors)?;
        let omega = mul_mod(psi, psi, q);
        let inv_psi = inv_mod(psi, q);
        let inv_omega = inv_mod(omega, q);
        let inv_degree = inv_mod(degree as u64, q);
        let psi_powers = power_table(psi, degree, q);
        let inv_psi_powers = power_table(inv_psi, degree, q);
        // Every valid Modulus (odd, > 1) is >= 3 >= 2, so BarrettReducer::new
        // cannot fail here - a valid Modulus can never hit its ModulusTooSmall
        // rejection.
        let reducer = BarrettReducer::new(q)?;

        Ok(Self {
            modulus,
            factors,
            degree,
            psi,
            omega,
            inv_psi,
            inv_omega,
            inv_degree,
            psi_powers,
            inv_psi_powers,
            reducer,
        })
    }

    /// Returns the degree.
    pub const fn degree(&self) -> usize {
        self.degree
    }

    /// Returns the modulus.
    pub const fn modulus(&self) -> Modulus {
        self.modulus
    }

    /// Returns the modulus's prime factors in increasing order: just itself
    /// if it is prime.
    pub fn factors(&self) -> &[u64] {
        &self.factors
    }

    /// Returns the 2N-th root.
    pub const fn psi(&self) -> u64 {
        self.psi
    }

    /// Returns the N-th root.
    pub const fn omega(&self) -> u64 {
        self.omega
    }

    /// Returns inverse psi.
    pub const fn inv_psi(&self) -> u64 {
        self.inv_psi
    }

    /// Returns inverse omega.
    pub const fn inv_omega(&self) -> u64 {
        self.inv_omega
    }

    /// Returns inverse degree.
    pub const fn inv_degree(&self) -> u64 {
        self.inv_degree
    }

    /// Returns `psi^j mod modulus` for every `j` in `0..degree`.
    pub(crate) fn psi_powers(&self) -> &[u64] {
        &self.psi_powers
    }

    /// Returns `psi^-j mod modulus` for every `j` in `0..degree`.
    pub(crate) fn inv_psi_powers(&self) -> &[u64] {
        &self.inv_psi_powers
    }

    /// Returns the precomputed [`BarrettReducer`] for this table's modulus.
    pub(crate) fn reducer(&self) -> BarrettReducer {
        self.reducer
    }
}

/// Computes `[root^0, root^1, ..., root^(count-1)] mod modulus` via one
/// running-product pass (`O(count)` multiplications) rather than `count`
/// independent `pow_mod` calls (`O(count log count)` total).
fn power_table(root: u64, count: usize, modulus: u64) -> Vec<u64> {
    let mut powers = Vec::with_capacity(count);
    let mut current = 1u64;
    for _ in 0..count {
        powers.push(current);
        current = mul_mod(current, root, modulus);
    }
    powers
}

/// Splits a product of distinct primes congruent to 1 modulo `order`. Other
/// composite moduli have no suitable root and are rejected.
fn prime_factors(order: u64, modulus: u64) -> Result<Vec<u64>> {
    /// Enough for factors up to `2^31` at the degrees used in practice.
    const MAX_TRIALS: u64 = 1 << 20;
    let mut factors = Vec::new();
    let mut rest = modulus;
    let mut candidate = 1;
    // A Fermat test keeps the common prime case fast. Finding a root below
    // confirms what it lets through.
    while pow_mod(2, rest - 1, rest) != 1 {
        candidate = (candidate + order..)
            .step_by(order as usize)
            .take(MAX_TRIALS as usize)
            .take_while(|&c| c <= rest / c)
            .find(|&c| rest % c == 0)
            .ok_or(RingError::MissingRoot(modulus))?;
        factors.push(candidate);
        rest /= candidate;
    }
    if factors.last().is_some_and(|&last| last >= rest) {
        return Err(RingError::MissingRoot(modulus));
    }
    factors.push(rest);
    Ok(factors)
}

/// Returns a `psi` with `psi^(order/2) = -1` modulo every factor, and so
/// modulo their product.
fn primitive_root(order: u64, factors: &[u64]) -> Result<u64> {
    let (mut root, mut product) = (0, 1u64);
    for &q in factors {
        let target = primitive_root_modulo_prime(order, q)?;
        // Garner's formula: keep `root` modulo `product`, reach `target` modulo q.
        let difference = sub_mod(target, root % q, q);
        root += product * mul_mod(difference, inv_mod(product, q), q);
        product *= q;
    }
    Ok(root)
}

fn primitive_root_modulo_prime(order: u64, modulus: u64) -> Result<u64> {
    const SEARCH_LIMIT: u64 = 10_000;
    let is_root = |root| pow_mod(root, order / 2, modulus) == modulus - 1;
    let candidates = || 2..modulus.min(SEARCH_LIMIT);
    let cofactor = (modulus - 1) / order;
    candidates()
        .find(|&candidate| is_root(candidate))
        .or_else(|| {
            candidates()
                .map(|candidate| pow_mod(candidate, cofactor, modulus))
                .find(|&root| is_root(root))
        })
        .ok_or(RingError::MissingRoot(modulus))
}

#[cfg(test)]
mod tests {
    use super::{power_table, NttTable};
    use crate::reduce::pow_mod;
    use crate::Modulus;

    #[test]
    fn power_table_matches_independent_pow_mod_for_every_exponent() {
        let cases: [(u64, usize, u64); 4] = [(2, 8, 17), (3, 16, 97), (5, 32, 193), (7, 64, 769)];
        for (root, count, modulus) in cases {
            let table = power_table(root, count, modulus);
            assert_eq!(table.len(), count);
            for (j, &value) in table.iter().enumerate() {
                assert_eq!(
                    value,
                    pow_mod(root, j as u64, modulus),
                    "mismatch at j={j} for root={root}, modulus={modulus}"
                );
            }
        }
    }

    #[test]
    fn ntt_table_psi_powers_match_independent_pow_mod() {
        let cases: [(usize, u64); 3] = [(4, 17), (8, 97), (16, 193)];
        for (degree, modulus) in cases {
            let table = NttTable::new(degree, Modulus::new(modulus).unwrap()).unwrap();
            for j in 0..degree {
                assert_eq!(
                    table.psi_powers()[j],
                    pow_mod(table.psi(), j as u64, modulus),
                    "psi_powers mismatch at j={j}, degree={degree}, modulus={modulus}"
                );
                assert_eq!(
                    table.inv_psi_powers()[j],
                    pow_mod(table.inv_psi(), j as u64, modulus),
                    "inv_psi_powers mismatch at j={j}, degree={degree}, modulus={modulus}"
                );
            }
        }
    }

    #[test]
    fn products_of_ntt_primes_are_split_and_transform_like_their_factors() {
        let n = 16;
        let (p, q, r) = (97u64, 193, 257);
        for factors in [vec![p], vec![p, r], vec![p, q, r]] {
            let modulus = Modulus::new(factors.iter().product()).unwrap();
            let table = NttTable::new(n, modulus).unwrap();
            assert_eq!(table.factors(), factors);
            for &factor in &factors {
                assert_eq!(pow_mod(table.psi(), n as u64, factor), factor - 1);
            }
            let ring = crate::Ring::new_ntt(crate::Degree::new(n).unwrap(), vec![modulus]).unwrap();
            let poly = |seed: u64| {
                let coeffs = (1..=n as u64).map(|i| i * i * seed % modulus.value());
                crate::Poly::from_coeffs(vec![coeffs.collect()]).unwrap()
            };
            let (a, b) = (poly(12_345), poly(6_789));
            assert_eq!(
                ring.mul(&a, &b).unwrap(),
                ring.schoolbook_mul(&a, &b).unwrap()
            );
        }
    }

    #[test]
    fn composite_moduli_without_a_root_are_rejected() {
        // 33 = 3 * 11, 97^2, and 65 * 33 are 1 modulo 32 but have no 32nd root.
        for modulus in [33, 97 * 97, 65 * 33] {
            assert!(NttTable::new(16, Modulus::new(modulus).unwrap()).is_err());
        }
    }
}
