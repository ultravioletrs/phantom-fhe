//! Key switching from an RLWE secret's coefficients to a small LWE secret.
//!
//! Row `(i, j)` encrypts `z_i * 2^(log_modulus - base_log*(j+1))` under the
//! small key `s`, where `z` is the RLWE secret. Every row is linear in both
//! secrets once its mask is fixed. That is what lets parties who agree on a
//! public mask each produce a body for their own `(s_p, z_p)` and simply add
//! the bodies to get a key for `(sum s_p, sum z_p)`.

use phantom_ring::sampling::sample_discrete_gaussian;
use phantom_ring::Ring;
use rand_core::{CryptoRng, RngCore};

use crate::lwe::{LweCiphertext, LweParams, LweSecretKey, SwitchedLweCiphertext};
use crate::rgsw::{GadgetDecompositionParams, SignedGadget};
use crate::rlwe::SecretKey;
use crate::security::STANDARD_ERROR_STD_DEV;
use crate::{LatticeError, Result};

/// Public key-switching key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LweKeySwitchKey {
    params: LweParams,
    gadget: SignedGadget,
    degree: usize,
    /// `degree * levels` rows of `dimension` entries.
    masks: Vec<u32>,
    /// One body per row.
    bodies: Vec<u32>,
}

impl LweKeySwitchKey {
    /// Generates a key switching from `source` to `target`.
    pub fn generate<R: RngCore + CryptoRng>(
        ring: &Ring,
        params: LweParams,
        decomposition: GadgetDecompositionParams,
        source: &SecretKey,
        target: &LweSecretKey,
        rng: &mut R,
    ) -> Result<Self> {
        let masks = Self::sample_masks(ring.degree(), params, decomposition, rng);
        let bodies =
            Self::generate_bodies(ring, params, decomposition, &masks, source, target, rng)?;
        Self::from_parts(ring, params, decomposition, masks, bodies)
    }

    /// Samples the uniform masks of every row. In a collective setup `rng`
    /// must be seeded from public randomness all parties share.
    pub fn sample_masks<R: RngCore + CryptoRng>(
        degree: usize,
        params: LweParams,
        decomposition: GadgetDecompositionParams,
        rng: &mut R,
    ) -> Vec<u32> {
        (0..degree * decomposition.levels() * params.dimension())
            .map(|_| rng.next_u32() & params.mask())
            .collect()
    }

    /// Computes `g_j*z_i + e - <a, s>` for every row of `masks`.
    pub fn generate_bodies<R: RngCore + CryptoRng>(
        ring: &Ring,
        params: LweParams,
        decomposition: GadgetDecompositionParams,
        masks: &[u32],
        source: &SecretKey,
        target: &LweSecretKey,
        rng: &mut R,
    ) -> Result<Vec<u32>> {
        check_decomposition(params, decomposition)?;
        ring.check_poly(source.value())?;
        let [modulus] = ring.moduli() else {
            return Err(LatticeError::DimensionMismatch);
        };
        let (degree, levels) = (ring.degree(), decomposition.levels());
        if target.dimension() != params.dimension()
            || masks.len() != degree * levels * params.dimension()
        {
            return Err(LatticeError::DimensionMismatch);
        }
        let q = modulus.value();
        let errors: Vec<_> = (0..levels)
            .map(|_| sample_discrete_gaussian(ring, rng, STANDARD_ERROR_STD_DEV))
            .collect();

        let mut bodies = Vec::with_capacity(degree * levels);
        let mut rows = masks.chunks_exact(params.dimension());
        for (i, &coefficient) in source.value().coeffs()[0].iter().enumerate() {
            let secret = centered_u32(coefficient, q);
            for (level, error) in errors.iter().enumerate() {
                let shift = params.log_modulus() - decomposition.base_log() * (level as u32 + 1);
                let product = rows
                    .next()
                    .ok_or(LatticeError::DimensionMismatch)?
                    .iter()
                    .zip(target.bits())
                    .fold(0u32, |sum, (&a, &s)| sum.wrapping_add(a.wrapping_mul(s)));
                let body = secret
                    .wrapping_mul(1 << shift)
                    .wrapping_add(centered_u32(error.coeffs()[0][i], q))
                    .wrapping_sub(product);
                bodies.push(body & params.mask());
            }
        }
        Ok(bodies)
    }

    /// Assembles a key from its masks and bodies.
    pub fn from_parts(
        ring: &Ring,
        params: LweParams,
        decomposition: GadgetDecompositionParams,
        masks: Vec<u32>,
        bodies: Vec<u32>,
    ) -> Result<Self> {
        check_decomposition(params, decomposition)?;
        let [modulus] = ring.moduli() else {
            return Err(LatticeError::DimensionMismatch);
        };
        let rows = ring.degree() * decomposition.levels();
        if bodies.len() != rows
            || masks.len() != rows * params.dimension()
            || masks.iter().chain(&bodies).any(|&v| v > params.mask())
        {
            return Err(LatticeError::DimensionMismatch);
        }
        Ok(Self {
            params,
            gadget: SignedGadget::new(decomposition, modulus.value())?,
            degree: ring.degree(),
            masks,
            bodies,
        })
    }

    /// Returns the target LWE parameters.
    pub const fn params(&self) -> LweParams {
        self.params
    }

    /// Returns the row masks for transport.
    pub fn masks(&self) -> &[u32] {
        &self.masks
    }

    /// Returns the row bodies for transport.
    pub fn bodies(&self) -> &[u32] {
        &self.bodies
    }

    /// Switches `input` to the small key and modulus.
    pub fn switch(&self, input: &LweCiphertext) -> Result<SwitchedLweCiphertext> {
        if input.mask().len() != self.degree {
            return Err(LatticeError::DimensionMismatch);
        }
        let dimension = self.params.dimension();
        let levels = self.gadget.levels();
        let mut mask = vec![0u32; dimension];
        let mut body = self.gadget.rescale(input.body(), self.params.log_modulus()) as u32;
        let mut digits = vec![0i64; levels];
        let mut rows = self.masks.chunks_exact(dimension).zip(&self.bodies);
        for &coefficient in input.mask() {
            self.gadget.decompose(coefficient, &mut digits);
            for (&digit, (row, &row_body)) in digits.iter().zip(rows.by_ref()) {
                let digit = digit as u32;
                for (out, &a) in mask.iter_mut().zip(row) {
                    *out = out.wrapping_add(a.wrapping_mul(digit));
                }
                body = body.wrapping_add(row_body.wrapping_mul(digit));
            }
        }
        for value in &mut mask {
            *value &= self.params.mask();
        }
        Ok(SwitchedLweCiphertext {
            mask,
            body: body & self.params.mask(),
        })
    }
}

fn check_decomposition(params: LweParams, decomposition: GadgetDecompositionParams) -> Result<()> {
    if decomposition.base_log() as usize * decomposition.levels() > params.log_modulus() as usize {
        return Err(LatticeError::InvalidParameters(
            "key-switching decomposition is finer than the LWE modulus",
        ));
    }
    Ok(())
}

/// Maps a small signed residue modulo `q` to its two's-complement value.
fn centered_u32(value: u64, q: u64) -> u32 {
    let negative = u64::from(value > q / 2);
    value.wrapping_sub(q * negative) as u32
}
