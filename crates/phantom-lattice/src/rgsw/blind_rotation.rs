//! Blind rotation: multiplying a public or encrypted polynomial by
//! `X^(+-phase)` of an encrypted LWE sample, the core of FHEW/TFHE programmable bootstrapping
//! (Chillotti-Gama-Georgieva-Izabachene, eprint 2018/421).
//!
//! # Collective keys
//!
//! The rotation key holds one or more *contributions*, each encrypting the
//! bits of its own binary LWE key `s_p` under a common RLWE secret `z`.
//! Rotating by every contribution in turn multiplies the accumulator by
//! `X^(-a*s_1) * X^(-a*s_2) * ... = X^(-a*(s_1 + s_2 + ...))`, so the
//! evaluator works with the *sum* of the keys although that sum is not
//! binary and nobody has computed it.
//!
//! A contribution can be produced from a public key alone. An RGSW row for
//! `m*z` is an encryption of zero with the gadget term added to `c1`, because
//! `c0 + (c1 + g*m)*z = (c0 + c1*z) + g*m*z`. No party therefore needs `z`.
//! The price is one external product per LWE coefficient *per contribution*.

use std::sync::Arc;

use phantom_ring::ntt::HarveyNtt;
use phantom_ring::reduce::{add_mod, neg_mod};
use phantom_ring::sampling::{sample_discrete_gaussian, sample_ternary, sample_uniform};
use phantom_ring::{Degree, Poly, Ring};
use rand_core::{CryptoRng, RngCore};

use crate::lwe::{LweParams, LweSecretKey, SwitchedLweCiphertext};
use crate::rgsw::{GadgetDecompositionParams, SignedGadget};
use crate::rlwe::{Ciphertext, PublicKey, RlweParams, SecretKey};
use crate::security::STANDARD_ERROR_STD_DEV;
use crate::{LatticeError, Result};

/// Largest supported number of gadget levels: `2 * levels` products are
/// accumulated before one Montgomery reduction, which allows 16.
const MAX_LEVELS: usize = 8;

/// Validated blind-rotation parameters with their precomputed NTT.
#[derive(Clone, Debug)]
pub struct BlindRotationParams {
    ring: Ring,
    lwe: LweParams,
    gadget: SignedGadget,
    ntt: Arc<HarveyNtt>,
}

impl BlindRotationParams {
    /// Creates parameters. The ring must have exactly one modulus.
    pub fn new(
        rlwe: &RlweParams,
        lwe: LweParams,
        decomposition: GadgetDecompositionParams,
    ) -> Result<Self> {
        let ring = rlwe.ring().clone();
        let [modulus] = *ring.moduli() else {
            return Err(LatticeError::InvalidParameters(
                "blind rotation needs a single-modulus ring",
            ));
        };
        if decomposition.levels() > MAX_LEVELS {
            return Err(LatticeError::InvalidParameters(
                "blind rotation supports at most 8 gadget levels",
            ));
        }
        if lwe.log_modulus() <= ring.degree().trailing_zeros() {
            return Err(LatticeError::InvalidParameters(
                "LWE modulus must be at least twice the ring degree",
            ));
        }
        let ntt = HarveyNtt::new(Degree::new(ring.degree())?, modulus)?;
        Ok(Self {
            gadget: SignedGadget::new(decomposition, modulus.value())?,
            ring,
            lwe,
            ntt: Arc::new(ntt),
        })
    }

    /// Returns the number of `u64` values in one contribution.
    pub fn contribution_len(&self) -> usize {
        self.lwe.dimension() * self.rgsw_len()
    }

    /// Returns the ring, which has exactly one modulus.
    pub const fn ring(&self) -> &Ring {
        &self.ring
    }

    /// Returns the parameters of the rotation's input.
    pub const fn lwe(&self) -> LweParams {
        self.lwe
    }

    /// Returns the gadget that decomposes the accumulator.
    pub const fn gadget(&self) -> &SignedGadget {
        &self.gadget
    }

    fn rgsw_len(&self) -> usize {
        4 * self.gadget.levels() * self.ring.degree()
    }

    fn transform(&self, poly: &Poly) -> Vec<u64> {
        let mut values = poly.coeffs()[0].clone();
        self.ntt.forward(&mut values);
        values
    }

    fn transform_montgomery(&self, poly: &Poly) -> Vec<u64> {
        let mut values = self.transform(poly);
        for value in &mut values {
            *value = self.ntt.to_montgomery(*value);
        }
        values
    }

    /// Returns the reduced product of a plain and a Montgomery-form value.
    fn mul(&self, plain: u64, montgomery: u64) -> u64 {
        let q = self.ntt.modulus();
        let product = self
            .ntt
            .montgomery_reduce(u128::from(plain) * u128::from(montgomery));
        product.min(product.wrapping_sub(q))
    }
}

/// Public RGSW encryptions of one binary LWE key's bits, in transformed
/// Montgomery form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindRotationContribution {
    rows: Vec<u64>,
}

impl BlindRotationContribution {
    /// Encrypts `bits` with the RLWE secret key.
    pub fn with_secret_key<R: RngCore + CryptoRng>(
        params: &BlindRotationParams,
        bits: &LweSecretKey,
        secret: &SecretKey,
        rng: &mut R,
    ) -> Result<Self> {
        params.ring.check_poly(secret.value())?;
        let q = params.ntt.modulus();
        let z = params.transform_montgomery(secret.value());
        Self::encrypt(params, bits, || {
            // Uniform in the transformed domain is uniform in the ring.
            let c1 = sample_uniform(&params.ring, rng).coeffs()[0].clone();
            let error = sample_discrete_gaussian(&params.ring, rng, STANDARD_ERROR_STD_DEV);
            let mut c0 = params.transform(&error);
            for ((c0, &c1), &z) in c0.iter_mut().zip(&c1).zip(&z) {
                *c0 = add_mod(*c0, neg_mod(params.mul(c1, z), q), q);
            }
            (c0, c1)
        })
    }

    /// Encrypts `bits` with only an RLWE public key - in a collective setup,
    /// the joint key whose secret no single party knows.
    pub fn with_public_key<R: RngCore + CryptoRng>(
        params: &BlindRotationParams,
        bits: &LweSecretKey,
        public: &PublicKey,
        rng: &mut R,
    ) -> Result<Self> {
        let q = params.ntt.modulus();
        for component in public.value() {
            params.ring.check_poly(component)?;
        }
        let public = public
            .value()
            .each_ref()
            .map(|component| params.transform_montgomery(component));
        Self::encrypt(params, bits, || {
            let u = params.transform(&sample_ternary(&params.ring, rng));
            let mut component = |key: &[u64]| {
                let error = sample_discrete_gaussian(&params.ring, rng, STANDARD_ERROR_STD_DEV);
                let mut out = params.transform(&error);
                for ((out, &u), &key) in out.iter_mut().zip(&u).zip(key) {
                    *out = add_mod(*out, params.mul(u, key), q);
                }
                out
            };
            (component(&public[0]), component(&public[1]))
        })
    }

    /// Builds every row as a transformed encryption of zero plus the bit's
    /// gadget term, on `c0` for the first block and `c1` for the second.
    fn encrypt(
        params: &BlindRotationParams,
        bits: &LweSecretKey,
        mut encrypt_zero: impl FnMut() -> (Vec<u64>, Vec<u64>),
    ) -> Result<Self> {
        if bits.dimension() != params.lwe.dimension() {
            return Err(LatticeError::DimensionMismatch);
        }
        let q = params.ntt.modulus();
        let mut rows = Vec::with_capacity(params.contribution_len());
        for &bit in bits.bits() {
            for block in 0..2 {
                for level in 0..params.gadget.levels() {
                    // A constant polynomial transforms to itself everywhere.
                    let message = params.gadget.factor(level) * u64::from(bit);
                    let (mut c0, mut c1) = encrypt_zero();
                    let target = if block == 0 { &mut c0 } else { &mut c1 };
                    for value in target {
                        *value = add_mod(*value, message, q);
                    }
                    rows.extend(c0.iter().chain(&c1).map(|&v| params.ntt.to_montgomery(v)));
                }
            }
        }
        Ok(Self { rows })
    }

    /// Validates rows received from another party.
    pub fn from_rows(params: &BlindRotationParams, rows: Vec<u64>) -> Result<Self> {
        if rows.len() != params.contribution_len()
            || rows.iter().any(|&value| value >= params.ntt.modulus())
        {
            return Err(LatticeError::DimensionMismatch);
        }
        Ok(Self { rows })
    }

    /// Returns the rows for transport.
    pub fn rows(&self) -> &[u64] {
        &self.rows
    }
}

/// Direction of a blind rotation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationDirection {
    /// Multiply by `X^(-phase)`, moving coefficient `phase` to position zero.
    Lookup,
    /// Multiply by `X^phase`, moving coefficient zero to position `phase`.
    Scatter,
}

/// The part of a blind rotation that depends on the key: multiplying an
/// encrypted accumulator by `X^(exponents[i] * s_i)` for every LWE key digit
/// `s_i`. Contains only public values and ciphertexts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RotationJob {
    /// The two components of the accumulator, reduced.
    pub accumulator: [Vec<u64>; 2],
    /// One exponent in `0..2N` per LWE coefficient.
    pub exponents: Vec<u32>,
}

/// Runs [`RotationJob`]s for one key on other hardware.
///
/// Many threads may call [`Self::run`] at once, so an implementation can
/// collect their jobs into batches.
pub trait RotationAccelerator: std::fmt::Debug + Send + Sync {
    /// Returns the final accumulator, exactly as the CPU would compute it, or
    /// `None` if the hardware failed and the CPU should do the work.
    fn run(&self, job: &RotationJob) -> Option<[Vec<u64>; 2]>;
}

/// Public blind-rotation key for the sum of its contributions' LWE keys.
#[derive(Clone, Debug)]
pub struct BlindRotationKey {
    params: BlindRotationParams,
    contributions: Vec<BlindRotationContribution>,
    accelerator: Option<Arc<dyn RotationAccelerator>>,
}

impl BlindRotationKey {
    /// Combines contributions. A single-party key has exactly one.
    pub fn new(
        params: BlindRotationParams,
        contributions: Vec<BlindRotationContribution>,
    ) -> Result<Self> {
        if contributions.is_empty() {
            return Err(LatticeError::MissingKey("blind-rotation contribution"));
        }
        if contributions
            .iter()
            .any(|c| c.rows.len() != params.contribution_len())
        {
            return Err(LatticeError::DimensionMismatch);
        }
        Ok(Self {
            params,
            contributions,
            accelerator: None,
        })
    }

    /// Returns the parameters.
    pub const fn params(&self) -> &BlindRotationParams {
        &self.params
    }

    /// Makes [`Self::rotate`] use `accelerator`, which must have been built
    /// for this key, or the CPU if `None`.
    pub fn set_accelerator(&mut self, accelerator: Option<Arc<dyn RotationAccelerator>>) {
        self.accelerator = accelerator;
    }

    /// Returns the contributions for transport.
    pub fn contribution_rows(&self) -> &[BlindRotationContribution] {
        &self.contributions
    }

    /// Returns the number of contributions.
    pub fn contributions(&self) -> usize {
        self.contributions.len()
    }

    /// Multiplies `polynomial` by `X^(-phase)` or `X^phase`, where `phase` is
    /// the input's phase rescaled from the LWE modulus to `2N`.
    ///
    /// `polynomial` may be encrypted. Its noise carries over and the rotation
    /// adds its own.
    pub fn rotate(
        &self,
        polynomial: &Ciphertext,
        input: &SwitchedLweCiphertext,
        direction: RotationDirection,
    ) -> Result<Ciphertext> {
        let params = &self.params;
        let (n, q) = (params.ring.degree(), params.ntt.modulus());
        let [c0, c1] = polynomial.value() else {
            return Err(LatticeError::DimensionMismatch);
        };
        params.ring.check_poly(c0)?;
        params.ring.check_poly(c1)?;
        if input.mask.len() != params.lwe.dimension() {
            return Err(LatticeError::DimensionMismatch);
        }
        let (mask, body) = self.switch_to_rotation_modulus(input);
        // Both exponents are in terms of multiplication by X^exponent.
        let exponent = |phase: usize| match direction {
            RotationDirection::Lookup => (2 * n - phase) % (2 * n),
            RotationDirection::Scatter => phase,
        };

        let job = RotationJob {
            accumulator: [c0, c1]
                .map(|poly| multiply_by_monomial(&poly.coeffs()[0], exponent(body), q)),
            exponents: mask.iter().map(|&phase| exponent(phase) as u32).collect(),
        };
        let accelerated = self.accelerator.as_ref().and_then(|a| a.run(&job));
        let [c0, c1] = match accelerated {
            Some(accumulator) => accumulator,
            None => self.run_on_cpu(job)?,
        };
        Ok(Ciphertext::new(vec![
            Poly::from_coeffs(vec![c0])?,
            Poly::from_coeffs(vec![c1])?,
        ]))
    }

    /// Runs a job on the calling thread, whether or not there is an
    /// accelerator.
    pub fn run_on_cpu(&self, job: RotationJob) -> Result<[Vec<u64>; 2]> {
        let params = &self.params;
        let n = params.ring.degree();
        let RotationJob {
            mut accumulator,
            exponents,
        } = job;
        if exponents.len() != params.lwe.dimension() || accumulator.iter().any(|c| c.len() != n) {
            return Err(LatticeError::DimensionMismatch);
        }
        let mut scratch = Scratch::new(n, params.gadget.levels());
        for (i, &exponent) in exponents.iter().enumerate() {
            if exponent == 0 {
                continue;
            }
            for contribution in &self.contributions {
                let rgsw = &contribution.rows[i * params.rgsw_len()..][..params.rgsw_len()];
                params.rotate_if_set(rgsw, exponent as usize, &mut accumulator, &mut scratch);
            }
        }
        Ok(accumulator)
    }

    /// Rounds a ciphertext to modulus `2N`.
    ///
    /// Rounding the mask shifts the phase by `sum_i err_i * s_i`. The errors
    /// are public and each `s_i` averages `contributions / 2`, so the expected
    /// shift is known and removed here. What remains depends only on the
    /// key's variance, which matters most for collective keys.
    fn switch_to_rotation_modulus(&self, input: &SwitchedLweCiphertext) -> (Vec<usize>, usize) {
        let log_two_n = self.params.ring.degree().trailing_zeros() + 1;
        let shift = self.params.lwe.log_modulus() - log_two_n;
        let round = |value: i64| {
            let rounded = (value + ((1i64 << shift) >> 1)) >> shift;
            (rounded, (rounded << shift) - value)
        };
        let wrap = |value: i64| value.rem_euclid(1 << log_two_n) as usize;

        let mut total_error = 0;
        let mask = input
            .mask
            .iter()
            .map(|&value| {
                let (rounded, error) = round(i64::from(value));
                total_error += error;
                wrap(rounded)
            })
            .collect();
        let expected_shift = total_error * self.contributions.len() as i64 / 2;
        (mask, wrap(round(i64::from(input.body) - expected_shift).0))
    }
}

/// Buffers reused across the external products of one blind rotation.
struct Scratch {
    state: Vec<u64>,
    digits: Vec<u64>,
    sums: [Vec<u128>; 2],
    product: Vec<u64>,
}

impl Scratch {
    fn new(n: usize, levels: usize) -> Self {
        Self {
            state: vec![0; n],
            digits: vec![0; 2 * levels * n],
            sums: [vec![0; n], vec![0; n]],
            product: vec![0; n],
        }
    }
}

impl BlindRotationParams {
    /// Adds `(X^exponent - 1) * (rgsw x accumulator)` to the accumulator,
    /// multiplying it by `X^exponent` exactly when `rgsw` encrypts one.
    fn rotate_if_set(
        &self,
        rgsw: &[u64],
        exponent: usize,
        accumulator: &mut [Vec<u64>; 2],
        scratch: &mut Scratch,
    ) {
        let (n, q) = (self.ring.degree(), self.ntt.modulus());
        let blocks = scratch.digits.chunks_exact_mut(self.gadget.levels() * n);
        for (component, digits) in accumulator.iter().zip(blocks) {
            self.gadget
                .decompose_poly(component, &mut scratch.state, digits);
        }
        for sum in &mut scratch.sums {
            sum.fill(0);
        }
        for (digit, row) in scratch
            .digits
            .chunks_exact_mut(n)
            .zip(rgsw.chunks_exact(2 * n))
        {
            self.ntt.forward(digit);
            for (sum, key) in scratch.sums.iter_mut().zip(row.chunks_exact(n)) {
                for ((sum, &d), &k) in sum.iter_mut().zip(digit.iter()).zip(key) {
                    *sum += u128::from(d) * u128::from(k);
                }
            }
        }
        for (component, sum) in accumulator.iter_mut().zip(&scratch.sums) {
            for (out, &sum) in scratch.product.iter_mut().zip(sum) {
                *out = self.ntt.montgomery_reduce(sum);
            }
            self.ntt
                .mul_monomial_minus_one(&mut scratch.product, exponent);
            self.ntt.inverse(&mut scratch.product);
            for (value, &delta) in component.iter_mut().zip(&scratch.product) {
                let sum = *value + delta;
                *value = sum.min(sum.wrapping_sub(q));
            }
        }
    }
}

/// Returns `poly * X^exponent` for `exponent` in `0..2N`.
fn multiply_by_monomial(poly: &[u64], exponent: usize, q: u64) -> Vec<u64> {
    let n = poly.len();
    (0..n)
        .map(|i| {
            let source = (i + 2 * n - exponent) % (2 * n);
            if source < n {
                poly[source]
            } else {
                neg_mod(poly[source - n], q)
            }
        })
        .collect()
}
