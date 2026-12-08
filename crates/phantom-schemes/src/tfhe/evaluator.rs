//! TFHE evaluation with public keys only.

use std::sync::Arc;

use phantom_lattice::lwe::LweCiphertext;
use phantom_lattice::rgsw::RotationDirection;
use phantom_lattice::rlwe;
use phantom_ring::reduce::{add_mod, neg_mod, sub_mod};
use phantom_ring::Poly;

use super::{BitCiphertext, Ciphertext, EncryptedTable, EvaluationKeys, OneHot, TfheParams};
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
        self.check(value, 0.0)?;
        Ok(Ciphertext {
            inner: LweCiphertext::trivial(self.params.ring().degree(), self.params.scale(value)),
            max_value: value,
            noise_weight: 0.0,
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
        self.check(max_value, 1.0)?;
        let table: Vec<u64> = outputs.iter().map(|&y| self.params.scale(y)).collect();
        Ok(Ciphertext {
            inner: self.bootstrap(ciphertext, &table)?,
            max_value,
            noise_weight: 1.0,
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

    /// Packs up to `plaintext_modulus` ciphertexts into a table. Indices past
    /// the last entry read as zero. Costs no bootstrap.
    pub fn build_table(&self, entries: &[&Ciphertext]) -> Result<EncryptedTable> {
        let inputs: Vec<_> = entries.iter().map(|entry| &entry.inner).collect();
        Ok(EncryptedTable {
            polynomial: self.pack_windows(&inputs)?,
            max_value: entries.iter().map(|e| e.max_value).max().unwrap_or(0),
            noise_weight: entries.iter().fold(0.0, |max, e| e.noise_weight.max(max)),
        })
    }

    /// Returns `table[index]` without revealing the index or the entry. Costs
    /// one bootstrap.
    pub fn lookup(&self, index: &Ciphertext, table: &EncryptedTable) -> Result<Ciphertext> {
        let noise_weight = table.noise_weight.hypot(1.0);
        self.check(table.max_value, noise_weight)?;
        let switched = self.keys.key_switch.switch(&index.inner)?;
        let rotated = self.keys.blind_rotation.rotate(
            &table.polynomial,
            &switched,
            RotationDirection::Lookup,
        )?;
        Ok(Ciphertext {
            inner: LweCiphertext::extract_constant(self.params.ring(), &rotated)?,
            max_value: table.max_value,
            noise_weight,
        })
    }

    /// Returns an encryption of one at position `index` and of zero at every
    /// other. Costs one bootstrap.
    pub fn one_hot(&self, index: &Ciphertext) -> Result<OneHot> {
        let one = self.trivial(1)?;
        let switched = self.keys.key_switch.switch(&index.inner)?;
        let scattered = self.keys.blind_rotation.rotate(
            &self.pack_windows(&[&one.inner])?,
            &switched,
            RotationDirection::Scatter,
        )?;
        let bits = (0..self.params.plaintext_modulus() as usize)
            .map(|i| {
                let position = i * self.window();
                Ok(Ciphertext {
                    inner: LweCiphertext::extract(self.params.ring(), &scattered, position)?,
                    max_value: 1,
                    noise_weight: 1.0,
                })
            })
            .collect::<Result<_>>()?;
        Ok(OneHot { bits })
    }

    /// Returns `tables[index]` for the index behind `one_hot`, so that the
    /// function applied by [`Self::lookup`] is itself secret. Indices past the
    /// last table select the all-zero table. Costs no bootstrap.
    pub fn choose_table(&self, one_hot: &OneHot, tables: &[Vec<u64>]) -> Result<EncryptedTable> {
        let len = tables.iter().map(Vec::len).max().unwrap_or(0);
        if tables.len() > one_hot.bits.len() || len > one_hot.bits.len() {
            return Err(SchemesError::DimensionMismatch);
        }
        let q = self.params.ciphertext_modulus();
        let mut entries = vec![self.trivial(0)?; len];
        for (bit, table) in one_hot.bits.iter().zip(tables) {
            for (entry, &value) in entries.iter_mut().zip(table) {
                entry.inner.add_scaled_assign(&bit.inner, value, q)?;
                entry.noise_weight += bit.noise_weight * value as f64;
                // Only one bit is set, so the values do not add up.
                entry.max_value = entry.max_value.max(value);
                self.check(entry.max_value, entry.noise_weight)?;
            }
        }
        self.build_table(&entries.iter().collect::<Vec<_>>())
    }

    /// Replaces `cells[index]` by `new` without revealing which cell changed.
    /// An index past the last cell changes nothing. Costs one bootstrap.
    ///
    /// `old` must be the current value of the selected cell, read from these
    /// cells with [`Self::lookup`]. For memories larger than one table it may
    /// have passed through further lookups. If `new` equals `old`, nothing
    /// changes whatever the index. The difference `new - old` is added to
    /// the selected cell and an encryption of zero to every other, so a wrong
    /// `old` silently corrupts the selected cell. Every cell's noise grows
    /// slightly; bootstrap cells with [`Self::refresh`] before
    /// [`Ciphertext::noise_weight`] reaches the limit.
    pub fn write(
        &self,
        index: &Ciphertext,
        cells: &mut [&mut Ciphertext],
        old: &Ciphertext,
        new: &Ciphertext,
    ) -> Result<()> {
        // The selected cell's own noise cancels against `old`, which leaves
        // the noise `old` gained since, that of `new` and this rotation's.
        let cell_noise = cells.iter().fold(0.0, |max, c| c.noise_weight.max(max));
        let gained = old.noise_weight.powi(2) - f64::powi(cell_noise, 2);
        let selected = new.noise_weight.hypot(gained.max(1.0).sqrt());
        let noise_after = |cell: &Ciphertext| cell.noise_weight.max(selected).hypot(1.0);
        let window = self.window();
        if cells.len() * window > self.params.ring().degree() {
            return Err(SchemesError::DimensionMismatch);
        }
        for cell in cells.iter() {
            self.check(cell.max_value.max(new.max_value), noise_after(cell))?;
        }

        let q = self.params.ciphertext_modulus();
        let mut difference = new.inner.clone();
        difference.add_scaled_assign(&old.inner, q - 1, q)?;
        let switched = self.keys.key_switch.switch(&index.inner)?;
        let scattered = self.keys.blind_rotation.rotate(
            &self.pack_windows(&[&difference])?,
            &switched,
            RotationDirection::Scatter,
        )?;
        for (i, cell) in cells.iter_mut().enumerate() {
            let change = LweCiphertext::extract(self.params.ring(), &scattered, i * window)?;
            cell.inner.add_scaled_assign(&change, 1, q)?;
            cell.noise_weight = noise_after(cell);
            cell.max_value = cell.max_value.max(new.max_value);
        }
        Ok(())
    }

    /// Returns the same value with fresh noise. Costs one bootstrap.
    pub fn refresh(&self, ciphertext: &Ciphertext) -> Result<Ciphertext> {
        self.apply_lut(ciphertext, |value| value)
    }

    /// Packs entry `i` into all coefficients of the window centred on
    /// `i * window`, which is where a rotation by index `i` can land.
    fn pack_windows(&self, entries: &[&LweCiphertext]) -> Result<rlwe::Ciphertext> {
        let (q, window) = (self.params.ciphertext_modulus(), self.window());
        let count = self.params.plaintext_modulus() as usize;
        let packed = self.keys.packing.pack(entries, count)?;
        let spread = packed.value().iter().map(|component| {
            // Multiply by X^(-w/2) + ... + X^(w/2-1) with a sliding sum.
            let coeffs = &component.coeffs()[0];
            let n = coeffs.len();
            let at = |i: usize| match i {
                i if i < n => coeffs[i],
                i if i < 2 * n => neg_mod(coeffs[i - n], q),
                i => coeffs[i - 2 * n],
            };
            // Output i sums inputs i-w/2+1 ..= i+w/2, offset by 2N.
            let first = 2 * n + 1 - window / 2;
            let mut sum = (first..first + window).fold(0, |sum, i| add_mod(sum, at(i), q));
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                out.push(sum);
                let leaving = (first + i) % (2 * n);
                let entering = (first + i + window) % (2 * n);
                sum = sub_mod(add_mod(sum, at(entering), q), at(leaving), q);
            }
            Poly::from_coeffs(vec![out])
        });
        Ok(rlwe::Ciphertext::new(
            spread.collect::<phantom_ring::Result<_>>()?,
        ))
    }

    /// Number of coefficients, and so rotation amounts, per plaintext value.
    fn window(&self) -> usize {
        self.params.ring().degree() / self.params.plaintext_modulus() as usize
    }

    fn add_scaled(&self, lhs: &Ciphertext, rhs: &Ciphertext, scalar: u64) -> Result<Ciphertext> {
        let max_value = rhs
            .max_value
            .checked_mul(scalar)
            .and_then(|y| y.checked_add(lhs.max_value))
            .ok_or(SchemesError::CarryOverflow)?;
        // Operands may share noise, so add deviations rather than variances.
        let noise_weight = lhs.noise_weight + rhs.noise_weight * scalar as f64;
        self.check(max_value, noise_weight)?;
        let mut inner = lhs.inner.clone();
        inner.add_scaled_assign(&rhs.inner, scalar, self.params.ciphertext_modulus())?;
        Ok(Ciphertext {
            inner,
            max_value,
            noise_weight,
        })
    }

    fn check(&self, max_value: u64, noise_weight: f64) -> Result<()> {
        let modulus = self.params.plaintext_modulus();
        if max_value >= modulus || noise_weight > self.params.max_noise_weight() {
            return Err(SchemesError::CarryOverflow);
        }
        Ok(())
    }

    /// Looks up the encrypted value in `table`, whose entries are already
    /// scaled to the ciphertext modulus.
    fn bootstrap(&self, ciphertext: &Ciphertext, table: &[u64]) -> Result<LweCiphertext> {
        let q = self.params.ciphertext_modulus();
        let degree = self.params.ring().degree();
        let window = self.window();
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
        let ring = self.params.ring();
        let public =
            rlwe::Ciphertext::new(vec![Poly::from_coeffs(vec![test_polynomial])?, ring.zero()]);
        let rotated =
            self.keys
                .blind_rotation
                .rotate(&public, &switched, RotationDirection::Lookup)?;
        Ok(LweCiphertext::extract_constant(ring, &rotated)?)
    }
}
