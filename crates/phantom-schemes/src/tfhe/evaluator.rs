//! TFHE evaluation with public keys only.

use std::sync::Arc;

use phantom_lattice::lwe::LweCiphertext;
use phantom_ring::reduce::neg_mod;

use super::{BitCiphertext, Ciphertext, EvaluationKeys, TfheParams};
use crate::{Result, SchemesError};

/// TFHE evaluator.
///
/// Linear operations track a public bound on each result and return
/// [`SchemesError::CarryOverflow`] rather than let a value leave the
/// plaintext space. Bootstrapping an operand with [`Self::reduce`] makes
/// room again. The evaluator is cheap to clone and can be shared by threads.
#[derive(Clone, Debug)]
pub struct Evaluator {
    params: TfheParams,
    keys: Arc<EvaluationKeys>,
}

impl Evaluator {
    /// Creates an evaluator.
    pub const fn new(params: TfheParams, keys: Arc<EvaluationKeys>) -> Self {
        Self { params, keys }
    }

    /// Returns a noiseless, *unencrypted* ciphertext holding a public constant.
    pub fn trivial(&self, value: u64) -> Result<Ciphertext> {
        self.check(value, 0)?;
        Ok(Ciphertext {
            inner: LweCiphertext::trivial(self.params.ring().degree(), self.params.scale(value)),
            max_value: value,
            noise_weight: 0,
        })
    }

    /// Adds two ciphertexts.
    pub fn add(&self, lhs: &Ciphertext, rhs: &Ciphertext) -> Result<Ciphertext> {
        self.add_scaled(lhs, rhs, 1)
    }

    /// Subtracts modulo the message modulus. The result carries a public
    /// multiple of the message modulus that keeps it non-negative.
    pub fn sub(&self, lhs: &Ciphertext, rhs: &Ciphertext) -> Result<Ciphertext> {
        self.add(lhs, &self.neg(rhs)?)
    }

    /// Negates modulo the message modulus, as for [`Self::sub`].
    pub fn neg(&self, ciphertext: &Ciphertext) -> Result<Ciphertext> {
        let q = self.params.ciphertext_modulus();
        let offset = ciphertext
            .max_value
            .next_multiple_of(self.params.message_modulus());
        self.check(offset, ciphertext.noise_weight)?;
        let mut inner =
            LweCiphertext::trivial(self.params.ring().degree(), self.params.scale(offset));
        inner.add_scaled_assign(&ciphertext.inner, q - 1, q)?;
        Ok(Ciphertext {
            inner,
            max_value: offset,
            noise_weight: ciphertext.noise_weight,
        })
    }

    /// Adds a public constant.
    pub fn add_plain(&self, lhs: &Ciphertext, rhs: u64) -> Result<Ciphertext> {
        self.add(lhs, &self.trivial(rhs)?)
    }

    /// Multiplies by a small public constant.
    pub fn mul_plain(&self, lhs: &Ciphertext, rhs: u64) -> Result<Ciphertext> {
        self.add_scaled(&self.trivial(0)?, lhs, rhs)
    }

    /// Multiplies modulo the message modulus. Costs one bootstrap.
    pub fn mul(&self, lhs: &Ciphertext, rhs: &Ciphertext) -> Result<Ciphertext> {
        let modulus = self.params.message_modulus();
        self.apply_bivariate_lut(lhs, rhs, |x, y| x * y % modulus)
    }

    /// Returns the value modulo the message modulus with fresh noise and an
    /// empty carry. Costs one bootstrap.
    pub fn reduce(&self, ciphertext: &Ciphertext) -> Result<Ciphertext> {
        let modulus = self.params.message_modulus();
        self.apply_lut(ciphertext, |value| value % modulus)
    }

    /// Returns the value divided by the message modulus. Costs one bootstrap.
    pub fn carry(&self, ciphertext: &Ciphertext) -> Result<Ciphertext> {
        let modulus = self.params.message_modulus();
        self.apply_lut(ciphertext, |value| value / modulus)
    }

    /// Returns `if_true` where `condition` is one and `if_false` where it is
    /// zero, without revealing which. Costs two bootstraps.
    pub fn select(
        &self,
        condition: &Ciphertext,
        if_true: &Ciphertext,
        if_false: &Ciphertext,
    ) -> Result<Ciphertext> {
        let kept = self.apply_bivariate_lut(condition, if_true, |c, x| c.min(1) * x)?;
        let other = self.apply_bivariate_lut(condition, if_false, |c, x| (1 - c.min(1)) * x)?;
        let mut selected = self.add(&kept, &other)?;
        // One of the two terms is always zero.
        selected.max_value = kept.max_value.max(other.max_value);
        Ok(selected)
    }

    /// Evaluates `f` on the encrypted value by programmable bootstrapping.
    /// `f` must return values inside the plaintext space.
    pub fn apply_lut(&self, ciphertext: &Ciphertext, f: impl Fn(u64) -> u64) -> Result<Ciphertext> {
        // Values above the tracked bound cannot occur and are not queried.
        let outputs: Vec<u64> = (0..=ciphertext.max_value).map(f).collect();
        let max_value = outputs.iter().copied().max().unwrap_or(0);
        self.check(max_value, 1)?;
        let table: Vec<u64> = outputs.iter().map(|&y| self.params.scale(y)).collect();
        Ok(Ciphertext {
            inner: self.bootstrap(ciphertext, &table)?,
            max_value,
            noise_weight: 1,
        })
    }

    /// Evaluates `f(lhs, rhs)` with one bootstrap by packing both operands
    /// into one ciphertext. `rhs` must have an empty carry.
    pub fn apply_bivariate_lut(
        &self,
        lhs: &Ciphertext,
        rhs: &Ciphertext,
        f: impl Fn(u64, u64) -> u64,
    ) -> Result<Ciphertext> {
        let modulus = self.params.message_modulus();
        if rhs.max_value >= modulus {
            return Err(SchemesError::CarryOverflow);
        }
        let packed = self.add_scaled(rhs, lhs, modulus)?;
        self.apply_lut(&packed, |value| f(value / modulus, value % modulus))
    }

    /// Converts the message to one [`BitCiphertext`] per bit, least
    /// significant first, ready for collective decryption.
    pub fn to_bits(&self, ciphertext: &Ciphertext) -> Result<Vec<BitCiphertext>> {
        let q = self.params.ciphertext_modulus();
        let quarter = q / 4;
        (0..self.params.message_modulus().trailing_zeros())
            .map(|bit| {
                let table: Vec<u64> = (0..=ciphertext.max_value)
                    .map(|value| match (value >> bit) & 1 {
                        0 => neg_mod(quarter, q),
                        _ => quarter,
                    })
                    .collect();
                let mut inner = self.bootstrap(ciphertext, &table)?;
                inner.add_plain_assign(quarter, q);
                Ok(BitCiphertext::new(inner))
            })
            .collect()
    }

    fn add_scaled(&self, lhs: &Ciphertext, rhs: &Ciphertext, scalar: u64) -> Result<Ciphertext> {
        let combine = |x: u64, y: u64| {
            y.checked_mul(scalar)
                .and_then(|y| y.checked_add(x))
                .ok_or(SchemesError::CarryOverflow)
        };
        let max_value = combine(lhs.max_value, rhs.max_value)?;
        let noise_weight = combine(lhs.noise_weight, rhs.noise_weight)?;
        self.check(max_value, noise_weight)?;
        let mut inner = lhs.inner.clone();
        inner.add_scaled_assign(&rhs.inner, scalar, self.params.ciphertext_modulus())?;
        Ok(Ciphertext {
            inner,
            max_value,
            noise_weight,
        })
    }

    fn check(&self, max_value: u64, noise_weight: u64) -> Result<()> {
        let modulus = self.params.plaintext_modulus();
        if max_value >= modulus || noise_weight > modulus {
            return Err(SchemesError::CarryOverflow);
        }
        Ok(())
    }

    /// Looks up the encrypted value in `table`, whose entries are already
    /// scaled to the ciphertext modulus.
    fn bootstrap(&self, ciphertext: &Ciphertext, table: &[u64]) -> Result<LweCiphertext> {
        let q = self.params.ciphertext_modulus();
        let degree = self.params.ring().degree();
        let window = degree / self.params.plaintext_modulus() as usize;
        // Each entry fills one window centred on its value's exact phase. The
        // half window below zero wraps negacyclically to the top, negated.
        let test_polynomial: Vec<u64> = (0..degree)
            .map(|i| {
                let value = (i + window / 2) / window;
                if value == self.params.plaintext_modulus() as usize {
                    neg_mod(table[0], q)
                } else {
                    table.get(value).copied().unwrap_or(0)
                }
            })
            .collect();
        let switched = self.keys.key_switch.switch(&ciphertext.inner)?;
        Ok(self
            .keys
            .blind_rotation
            .rotate_and_extract(&test_polynomial, &switched)?)
    }
}
