//! Arithmetic, comparisons and selection on encrypted integers.
//!
//! Additions and subtractions first add digits without bootstrapping. The
//! sums then say what each digit does with a carry from below, and a parallel
//! prefix circuit turns that into the carries in logarithmically many rounds.

use phantom_schemes::tfhe::{Ciphertext, Evaluator, TfheParams};

use super::uint::MAX_NOISE_WEIGHT;
use super::{FheBool, FheUint};
use crate::{CircuitsError, Result};

/// What a digit does with the carry from below.
const KILL: u64 = 0;
const PROPAGATE: u64 = 1;
const GENERATE: u64 = 2;

/// Evaluator for [`FheUint`] and [`FheBool`].
///
/// Methods state their number of bootstraps for `d` digits, `d` being half
/// the number of bits. With the `parallel` feature, bootstraps that do not
/// depend on each other run on rayon's current thread pool.
#[derive(Clone, Debug)]
pub struct UintEvaluator {
    inner: Evaluator,
}

impl UintEvaluator {
    /// Creates an evaluator. Needs 2 message bits and 2 carry bits.
    pub fn new(params: &TfheParams, evaluator: Evaluator) -> Result<Self> {
        if (params.message_modulus(), params.carry_modulus()) != (4, 4) {
            return Err(CircuitsError::InvalidParameters(
                "encrypted integers need 2 message bits and 2 carry bits",
            ));
        }
        Ok(Self { inner: evaluator })
    }

    /// Returns a public constant as an *unencrypted* operand for the other
    /// methods.
    pub fn constant<const BITS: u32>(&self, value: u64) -> Result<FheUint<BITS>> {
        let digits = FheUint::<BITS>::split(value)?
            .map(|digit| Ok(self.inner.trivial(digit)?))
            .collect::<Result<_>>()?;
        FheUint::from_digits(digits)
    }

    /// Returns `lhs + rhs` modulo `2^BITS`. Costs 59 bootstraps for 32 bits.
    pub fn add<const BITS: u32>(
        &self,
        lhs: &FheUint<BITS>,
        rhs: &FheUint<BITS>,
    ) -> Result<FheUint<BITS>> {
        self.sum(&[lhs, rhs])
    }

    /// Returns `lhs - rhs` modulo `2^BITS`. Costs 59 bootstraps for 32 bits.
    pub fn sub<const BITS: u32>(
        &self,
        lhs: &FheUint<BITS>,
        rhs: &FheUint<BITS>,
    ) -> Result<FheUint<BITS>> {
        // Adds the complement 3 - b of each digit, and one.
        let sums = digit_pairs(lhs, rhs)
            .map(|(a, b)| {
                let (sum, offset) = self.difference(a, b)?;
                Ok((sum, 3 - offset))
            })
            .collect::<Result<Vec<_>>>()?;
        FheUint::from_digits(self.propagate_carries(&sums, 1)?)
    }

    /// Returns the sum of all terms modulo `2^BITS`. Much cheaper than adding
    /// them one by one, because carries are propagated only once.
    pub fn sum<const BITS: u32>(&self, terms: &[&FheUint<BITS>]) -> Result<FheUint<BITS>> {
        let columns = (0..FheUint::<BITS>::DIGITS)
            .map(|i| terms.iter().map(|term| term.digits()[i].clone()).collect())
            .collect();
        self.add_columns(columns)
    }

    /// Returns `lhs * rhs` modulo `2^BITS`. Costs 464 bootstraps for 32 bits.
    pub fn mul<const BITS: u32>(
        &self,
        lhs: &FheUint<BITS>,
        rhs: &FheUint<BITS>,
    ) -> Result<FheUint<BITS>> {
        let count = FheUint::<BITS>::DIGITS;
        let mut products = Vec::new();
        for (i, a) in lhs.digits().iter().enumerate() {
            for (j, b) in rhs.digits()[..count - i].iter().enumerate() {
                // Digits known to be zero are common in constants.
                if a.max_value() > 0 && b.max_value() > 0 {
                    products.push((i + j, self.pair(a, b)?));
                }
            }
        }
        let mut columns = vec![Vec::new(); count];
        self.split_into(&mut columns, &products, |x| (x / 4) * (x % 4))?;
        self.add_columns(columns)
    }

    /// Returns whether `lhs < rhs`. Costs `2d - 1` bootstraps, or 2 for one
    /// digit.
    pub fn lt<const BITS: u32>(&self, lhs: &FheUint<BITS>, rhs: &FheUint<BITS>) -> Result<FheBool> {
        self.compare(lhs, rhs, KILL)
    }

    /// Returns whether `lhs <= rhs`. Costs as much as [`Self::lt`].
    pub fn le<const BITS: u32>(&self, lhs: &FheUint<BITS>, rhs: &FheUint<BITS>) -> Result<FheBool> {
        self.compare(lhs, rhs, GENERATE)
    }

    /// Returns whether `lhs == rhs`. Costs 19 bootstraps for 32 bits.
    pub fn eq<const BITS: u32>(&self, lhs: &FheUint<BITS>, rhs: &FheUint<BITS>) -> Result<FheBool> {
        let pairs: Vec<_> = digit_pairs(lhs, rhs).collect();
        let mut flags = map(&pairs, |&(a, b)| {
            let (difference, offset) = self.difference(a, b)?;
            self.lut(&difference, |x| u64::from(x as i64 != offset))
        })?;
        // Count differing digits, up to 15 at a time.
        while flags.len() > 15 {
            let groups: Vec<_> = flags.chunks(15).collect();
            flags = map(&groups, |group| {
                self.lut(&self.add_all(group)?, |count| count.min(1))
            })?;
        }
        let equal = self.lut(&self.add_all(&flags)?, |count| u64::from(count == 0))?;
        FheBool::from_ciphertext(equal)
    }

    /// Returns `if_true` where `condition` holds and `if_false` elsewhere,
    /// without revealing which. Costs `d` bootstraps, or `2d` about every
    /// 16th time if results of one selection enter the next.
    pub fn select<const BITS: u32>(
        &self,
        condition: &FheBool,
        if_true: &FheUint<BITS>,
        if_false: &FheUint<BITS>,
    ) -> Result<FheUint<BITS>> {
        let condition = condition.ciphertext();
        let pairs: Vec<_> = digit_pairs(if_true, if_false).collect();
        let digits = map(&pairs, |&(yes, no)| {
            // A lookup adds to the entries' noise. Selecting with two
            // bootstraps resets it.
            let noise = yes.noise_weight().max(no.noise_weight());
            if noise.hypot(1.0) > MAX_NOISE_WEIGHT {
                return Ok(self.inner.select(condition, yes, no)?);
            }
            let table = self.inner.build_table(&[no, yes])?;
            Ok(self.inner.lookup(condition, &table)?)
        })?;
        FheUint::from_digits(digits)
    }

    /// Returns whether both hold. Costs one bootstrap.
    pub fn and(&self, lhs: &FheBool, rhs: &FheBool) -> Result<FheBool> {
        self.count(lhs, rhs, |count| u64::from(count == 2))
    }

    /// Returns whether at least one holds. Costs one bootstrap.
    pub fn or(&self, lhs: &FheBool, rhs: &FheBool) -> Result<FheBool> {
        self.count(lhs, rhs, |count| count.min(1))
    }

    /// Returns the opposite. Costs one bootstrap.
    pub fn not(&self, value: &FheBool) -> Result<FheBool> {
        FheBool::from_ciphertext(self.lut(value.ciphertext(), |x| 1 - x.min(1))?)
    }

    fn count(&self, lhs: &FheBool, rhs: &FheBool, f: fn(u64) -> u64) -> Result<FheBool> {
        let count = self.inner.add(lhs.ciphertext(), rhs.ciphertext())?;
        FheBool::from_ciphertext(self.lut(&count, f)?)
    }

    /// Finds the highest digit that differs. `if_equal` is the answer if none
    /// does.
    fn compare<const BITS: u32>(
        &self,
        lhs: &FheUint<BITS>,
        rhs: &FheUint<BITS>,
        if_equal: u64,
    ) -> Result<FheBool> {
        let pairs: Vec<_> = digit_pairs(lhs, rhs).enumerate().collect();
        // GENERATE stands for "less", KILL for "greater".
        let mut states = map(&pairs, |&(i, (a, b))| {
            let (difference, offset) = self.difference(a, b)?;
            self.lut(&difference, |x| match (x as i64).cmp(&offset) {
                std::cmp::Ordering::Less => GENERATE,
                std::cmp::Ordering::Greater => KILL,
                std::cmp::Ordering::Equal if i == 0 => if_equal,
                std::cmp::Ordering::Equal => PROPAGATE,
            })
        })?;
        while states.len() > 2 {
            let groups: Vec<_> = states.chunks(2).collect();
            states = map(&groups, |group| match group {
                [low, high] => self.lut(&self.pair(high, low)?, absorb),
                _ => Ok(group[0].clone()),
            })?;
        }
        let last = match &states[..] {
            [low, high] => self.lut(&self.pair(high, low)?, |x| absorb(x) / GENERATE)?,
            _ => self.lut(&states[0], |x| x / GENERATE)?,
        };
        FheBool::from_ciphertext(last)
    }

    /// Adds up digits, where `columns[i]` holds those of weight `4^i`.
    fn add_columns<const BITS: u32>(
        &self,
        mut columns: Vec<Vec<Ciphertext>>,
    ) -> Result<FheUint<BITS>> {
        // Two digits of 3 are what the carry chain can handle.
        let is_full = |column: &[Ciphertext]| max_sum(column) > 6;
        for column in &mut columns {
            column.retain(|digit| digit.max_value() > 0);
        }
        while columns.iter().any(|column| is_full(column)) {
            let mut kept = vec![Vec::new(); columns.len()];
            let mut sums = Vec::new();
            for (i, column) in columns.into_iter().enumerate() {
                if !is_full(&column) {
                    kept[i] = column;
                    continue;
                }
                for group in group_digits(column) {
                    match &group[..] {
                        [digit] => kept[i].push(digit.clone()),
                        group => sums.push((i, self.add_all(group)?)),
                    }
                }
            }
            self.split_into(&mut kept, &sums, |x| x)?;
            columns = kept;
        }
        let sums = columns
            .iter()
            .map(|column| Ok((self.add_all(column)?, 0)))
            .collect::<Result<Vec<_>>>()?;
        FheUint::from_digits(self.propagate_carries(&sums, 0)?)
    }

    /// For every input at position `i`, adds the two base-4 digits of
    /// `f(input) < 16` to columns `i` and `i + 1`.
    fn split_into(
        &self,
        columns: &mut [Vec<Ciphertext>],
        inputs: &[(usize, Ciphertext)],
        f: fn(u64) -> u64,
    ) -> Result<()> {
        let mut jobs = Vec::new();
        for (i, input) in inputs {
            jobs.push((*i, input, 1));
            let has_carry = (0..=input.max_value()).any(|x| f(x) >= 4);
            if has_carry && i + 1 < columns.len() {
                jobs.push((i + 1, input, 4));
            }
        }
        let digits = map(&jobs, |&(_, input, weight)| {
            self.lut(input, |x| f(x) / weight % 4)
        })?;
        for ((i, ..), digit) in jobs.into_iter().zip(digits) {
            columns[i].push(digit);
        }
        Ok(())
    }

    /// Reduces sums of two digits to digits. Each sum comes with a public
    /// correction to add, after which it must be between 0 and 6.
    fn propagate_carries(
        &self,
        sums: &[(Ciphertext, i64)],
        carry_in: u64,
    ) -> Result<Vec<Ciphertext>> {
        // Tables also cover encrypted values that cannot occur.
        let corrected = |x: u64, correction: i64| x.saturating_add_signed(correction);
        let inputs: Vec<_> = sums.iter().enumerate().collect();
        let mut states = map(&inputs[..sums.len() - 1], |&(i, (sum, correction))| {
            self.lut(sum, |x| match corrected(x, *correction) {
                3 if i == 0 => carry_in * GENERATE,
                3 => PROPAGATE,
                x if x < 3 => KILL,
                _ => GENERATE,
            })
        })?;
        let mut span = 1;
        while span < states.len() {
            // Digits in the upper half of each block of 2*span absorb the
            // result for the whole lower half.
            let upper: Vec<_> = (0..states.len()).filter(|i| i & span != 0).collect();
            let updated = map(&upper, |&i| {
                let below = (i | (span - 1)) - span;
                self.lut(&self.pair(&states[i], &states[below])?, absorb)
            })?;
            for (i, state) in upper.into_iter().zip(updated) {
                states[i] = state;
            }
            span *= 2;
        }
        map(&inputs, |&(i, (sum, correction))| {
            if i == 0 {
                return self.lut(sum, |x| (corrected(x, *correction) + carry_in) % 4);
            }
            // The state is KILL or GENERATE and the sum at most 7, so the
            // carry ends up in bit 3.
            let index = self.pair(&states[i - 1], sum)?;
            self.lut(&index, |x| (corrected(x % 8, *correction) + x / 8) % 4)
        })
    }

    /// Returns `a - b + offset` and the public offset, which keeps the result
    /// from becoming negative.
    fn difference(&self, a: &Ciphertext, b: &Ciphertext) -> Result<(Ciphertext, i64)> {
        let negated = self.inner.neg(b)?;
        let offset = negated.max_value() as i64;
        Ok((self.inner.add(a, &negated)?, offset))
    }

    /// Returns `4 * high + low`.
    fn pair(&self, high: &Ciphertext, low: &Ciphertext) -> Result<Ciphertext> {
        Ok(self.inner.add(&self.inner.mul_plain(high, 4)?, low)?)
    }

    fn add_all(&self, terms: &[Ciphertext]) -> Result<Ciphertext> {
        terms.iter().try_fold(self.inner.trivial(0)?, |sum, term| {
            Ok(self.inner.add(&sum, term)?)
        })
    }

    fn lut(&self, input: &Ciphertext, f: impl Fn(u64) -> u64) -> Result<Ciphertext> {
        Ok(self.inner.apply_lut(input, f)?)
    }
}

/// Combines the carry states `4 * high + low` of neighbouring digits.
fn absorb(x: u64) -> u64 {
    match x / 4 {
        PROPAGATE => (x % 4).min(GENERATE),
        state => state.min(GENERATE),
    }
}

fn digit_pairs<'a, const BITS: u32>(
    lhs: &'a FheUint<BITS>,
    rhs: &'a FheUint<BITS>,
) -> impl Iterator<Item = (&'a Ciphertext, &'a Ciphertext)> {
    lhs.digits().iter().zip(rhs.digits())
}

fn max_sum(digits: &[Ciphertext]) -> u64 {
    digits.iter().map(Ciphertext::max_value).sum()
}

/// Splits a column into groups whose sums fit into the plaintext space.
fn group_digits(mut column: Vec<Ciphertext>) -> Vec<Vec<Ciphertext>> {
    column.sort_by_key(|digit| std::cmp::Reverse(digit.max_value()));
    let mut groups: Vec<Vec<Ciphertext>> = Vec::new();
    for digit in column {
        match groups.last_mut() {
            Some(group) if max_sum(group) + digit.max_value() <= 15 => {
                group.push(digit);
            }
            _ => groups.push(vec![digit]),
        }
    }
    groups
}

/// Applies `f` to every item, in parallel if the feature is on.
#[cfg(feature = "parallel")]
fn map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> Result<U> + Send + Sync) -> Result<Vec<U>> {
    use rayon::prelude::*;
    items.par_iter().map(f).collect()
}

/// Applies `f` to every item, in parallel if the feature is on.
#[cfg(not(feature = "parallel"))]
fn map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> Result<U> + Send + Sync) -> Result<Vec<U>> {
    items.iter().map(f).collect()
}
