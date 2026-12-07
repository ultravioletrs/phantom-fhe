//! Packing LWE ciphertexts into the coefficients of one RLWE ciphertext.
//!
//! This is the tree of Chen-Dai-Kim-Song (eprint 2020/015). An LWE sample is
//! first embedded as an RLWE ciphertext whose constant coefficient is right
//! and whose other coefficients are garbage. Adding the images under
//! `X -> X^(2^j+1)` cancels the garbage while merging pairs of ciphertexts.
//! Each step doubles the wanted coefficients; since the modulus is odd, the
//! total factor `N` is divided out beforehand.
//!
//! Every key row `(e - a*z + g*sigma(z), a)` is linear in `z` for a fixed `a`,
//! so collective keys are sums of per-party bodies, as for
//! [`super::LweKeySwitchKey`].

use std::sync::Arc;

use phantom_ring::ntt::HarveyNtt;
use phantom_ring::reduce::{add_mod, inv_mod, mul_mod, neg_mod, sub_mod};
use phantom_ring::sampling::{sample_discrete_gaussian, sample_uniform};
use phantom_ring::{Degree, Poly, Ring};
use rand_core::{CryptoRng, RngCore};

use crate::lwe::LweCiphertext;
use crate::rgsw::{GadgetDecompositionParams, SignedGadget};
use crate::rlwe::{Ciphertext, RlweParams, SecretKey};
use crate::security::STANDARD_ERROR_STD_DEV;
use crate::{LatticeError, Result};

/// The gadget is fixed: 6 digits of 8 bits keep packing noise far below a
/// bootstrap's for every supported modulus, and packing is cheap beside one.
const BASE_LOG: u32 = 8;
const LEVELS: usize = 6;

/// Public key for packing LWE ciphertexts under one RLWE secret.
#[derive(Clone, Debug)]
pub struct LwePackingKey {
    ntt: Arc<HarveyNtt>,
    gadget: SignedGadget,
    /// Per automorphism `2^j+1` (`j = 1..=log N`) and gadget level, the
    /// transformed Montgomery-form body and mask.
    rows: Vec<u64>,
}

impl LwePackingKey {
    /// Generates a packing key.
    pub fn generate<R: RngCore + CryptoRng>(
        params: &RlweParams,
        secret: &SecretKey,
        rng: &mut R,
    ) -> Result<Self> {
        let masks = Self::sample_masks(params, rng);
        let bodies = Self::generate_bodies(params, &masks, secret, rng)?;
        Self::from_parts(params, &masks, &bodies)
    }

    /// Samples every row's mask. In a collective setup `rng` must be seeded
    /// from public randomness all parties share.
    pub fn sample_masks<R: RngCore + CryptoRng>(params: &RlweParams, rng: &mut R) -> Vec<Poly> {
        (0..row_count(params.ring()))
            .map(|_| sample_uniform(params.ring(), rng))
            .collect()
    }

    /// Computes `e - a*z + g*sigma(z)` for every mask `a`.
    pub fn generate_bodies<R: RngCore + CryptoRng>(
        params: &RlweParams,
        masks: &[Poly],
        secret: &SecretKey,
        rng: &mut R,
    ) -> Result<Vec<Poly>> {
        let ring = params.ring();
        ring.check_poly(secret.value())?;
        let gadget = signed_gadget(ring)?;
        if masks.len() != row_count(ring) {
            return Err(LatticeError::DimensionMismatch);
        }
        masks
            .chunks_exact(LEVELS)
            .enumerate()
            .flat_map(|(j, masks)| masks.iter().enumerate().map(move |row| (j, row)))
            .map(|(j, (level, mask))| {
                let image = ring.apply_automorphism(secret.value(), (1 << (j + 1)) + 1)?;
                let message = ring.scalar_mul(&image, gadget.factor(level))?;
                let error = sample_discrete_gaussian(ring, rng, STANDARD_ERROR_STD_DEV);
                let masked = ring.sub(&error, &ring.mul(mask, secret.value())?)?;
                Ok(ring.add(&masked, &message)?)
            })
            .collect()
    }

    /// Assembles a key from its masks and bodies.
    pub fn from_parts(params: &RlweParams, masks: &[Poly], bodies: &[Poly]) -> Result<Self> {
        let ring = params.ring();
        let count = row_count(ring);
        if masks.len() != count || bodies.len() != count {
            return Err(LatticeError::DimensionMismatch);
        }
        let ntt = engine(ring)?;
        let mut rows = Vec::with_capacity(2 * count * ring.degree());
        for poly in bodies.iter().zip(masks).flat_map(|(b, a)| [b, a]) {
            ring.check_poly(poly)?;
            let mut values = poly.coeffs()[0].clone();
            ntt.forward(&mut values);
            rows.extend(values.into_iter().map(|value| ntt.to_montgomery(value)));
        }
        Self::from_rows(params, rows)
    }

    /// Validates rows obtained from [`Self::rows`].
    pub fn from_rows(params: &RlweParams, rows: Vec<u64>) -> Result<Self> {
        let ring = params.ring();
        let ntt = engine(ring)?;
        if rows.len() != Self::rows_len(ring) || rows.iter().any(|&v| v >= ntt.modulus()) {
            return Err(LatticeError::DimensionMismatch);
        }
        Ok(Self {
            gadget: signed_gadget(ring)?,
            ntt,
            rows,
        })
    }

    /// Returns the rows for transport.
    pub fn rows(&self) -> &[u64] {
        &self.rows
    }

    /// Returns the number of `u64` values in a key for `ring`.
    pub fn rows_len(ring: &Ring) -> usize {
        2 * row_count(ring) * ring.degree()
    }

    /// Packs `inputs[i]` into the coefficient of `X^(i*N/count)`, where
    /// `count` is the smallest power of two that fits. All other coefficients
    /// encrypt zero.
    pub fn pack(&self, inputs: &[&LweCiphertext], count: usize) -> Result<Ciphertext> {
        let n = self.ntt.degree();
        let valid = count.is_power_of_two() && count <= n && inputs.len() <= count;
        if !valid || inputs.iter().any(|input| input.mask().len() != n) {
            return Err(LatticeError::DimensionMismatch);
        }
        let q = self.ntt.modulus();
        let scale = inv_mod(n as u64, q);
        let mut packed = self
            .merge(inputs, 0, 1, count, scale)
            .unwrap_or_else(|| [vec![0; n], vec![0; n]]);
        let merged = count.trailing_zeros() as usize;
        for j in merged..n.trailing_zeros() as usize {
            let image = self.automorphism(&packed, j);
            for (value, image) in packed.iter_mut().flatten().zip(image.iter().flatten()) {
                *value = add_mod(*value, *image, q);
            }
        }
        let [c0, c1] = packed;
        Ok(Ciphertext::new(vec![
            Poly::from_coeffs(vec![c0])?,
            Poly::from_coeffs(vec![c1])?,
        ]))
    }

    /// Merges `inputs[offset], inputs[offset+stride], ...` (`count` of them).
    /// Returns `None` when all are absent.
    fn merge(
        &self,
        inputs: &[&LweCiphertext],
        offset: usize,
        stride: usize,
        count: usize,
        scale: u64,
    ) -> Option<[Vec<u64>; 2]> {
        let q = self.ntt.modulus();
        let n = self.ntt.degree();
        if count == 1 {
            return inputs.get(offset).map(|input| embed(input, scale, q));
        }
        let even = self.merge(inputs, offset, 2 * stride, count / 2, scale);
        let odd = self.merge(inputs, offset + stride, 2 * stride, count / 2, scale);
        if even.is_none() && odd.is_none() {
            return None;
        }
        let zero = || [vec![0; n], vec![0; n]];
        let mut sum = even.unwrap_or_else(zero);
        let mut difference = sum.clone();
        if let Some(odd) = odd {
            let shift = n / count;
            for (component, odd) in odd.iter().enumerate() {
                for (i, &value) in odd.iter().enumerate() {
                    let (target, value) = if i + shift < n {
                        (i + shift, value)
                    } else {
                        (i + shift - n, neg_mod(value, q))
                    };
                    let (s, d) = (&mut sum[component], &mut difference[component]);
                    s[target] = add_mod(s[target], value, q);
                    d[target] = sub_mod(d[target], value, q);
                }
            }
        }
        let image = self.automorphism(&difference, count.trailing_zeros() as usize - 1);
        for (value, image) in sum.iter_mut().flatten().zip(image.iter().flatten()) {
            *value = add_mod(*value, *image, q);
        }
        Some(sum)
    }

    /// Applies `X -> X^(2^(j+1)+1)` and switches back to the original key.
    fn automorphism(&self, input: &[Vec<u64>; 2], j: usize) -> [Vec<u64>; 2] {
        let (n, q) = (self.ntt.degree(), self.ntt.modulus());
        let element = (1usize << (j + 1)) + 1;
        let mut images = [vec![0; n], vec![0; n]];
        for (image, component) in images.iter_mut().zip(input) {
            for (i, &value) in component.iter().enumerate() {
                let target = (i * element) % (2 * n);
                if target < n {
                    image[target] = value;
                } else {
                    image[target - n] = neg_mod(value, q);
                }
            }
        }
        let [mut body, mask] = images;
        let mut digits = vec![0; LEVELS * n];
        self.gadget
            .decompose_poly(&mask, &mut vec![0; n], &mut digits);
        let mut sums = [vec![0u128; n], vec![0u128; n]];
        let key = &self.rows[2 * LEVELS * n * j..][..2 * LEVELS * n];
        for (digit, row) in digits.chunks_exact_mut(n).zip(key.chunks_exact(2 * n)) {
            self.ntt.forward(digit);
            for (sum, key) in sums.iter_mut().zip(row.chunks_exact(n)) {
                for ((sum, &d), &k) in sum.iter_mut().zip(digit.iter()).zip(key) {
                    *sum += u128::from(d) * u128::from(k);
                }
            }
        }
        let [switched_body, switched_mask] = sums.map(|sum| {
            let mut values: Vec<u64> = sum
                .into_iter()
                .map(|value| self.ntt.montgomery_reduce(value))
                .collect();
            self.ntt.inverse(&mut values);
            values
        });
        for (value, switched) in body.iter_mut().zip(switched_body) {
            *value = add_mod(*value, switched, q);
        }
        [body, switched_mask]
    }
}

fn row_count(ring: &Ring) -> usize {
    ring.degree().trailing_zeros() as usize * LEVELS
}

fn engine(ring: &Ring) -> Result<Arc<HarveyNtt>> {
    let [modulus] = *ring.moduli() else {
        return Err(LatticeError::InvalidParameters(
            "LWE packing needs a single-modulus ring",
        ));
    };
    Ok(Arc::new(HarveyNtt::new(
        Degree::new(ring.degree())?,
        modulus,
    )?))
}

fn signed_gadget(ring: &Ring) -> Result<SignedGadget> {
    let modulus = ring
        .moduli()
        .first()
        .ok_or(LatticeError::DimensionMismatch)?;
    SignedGadget::new(
        GadgetDecompositionParams::new(BASE_LOG, LEVELS)?,
        modulus.value(),
    )
}

/// Inverts [`LweCiphertext::extract_constant`], scaling by `scale`.
fn embed(input: &LweCiphertext, scale: u64, q: u64) -> [Vec<u64>; 2] {
    let n = input.mask().len();
    let mut body = vec![0; n];
    body[0] = mul_mod(input.body(), scale, q);
    let mask = (0..n)
        .map(|i| match i {
            0 => mul_mod(input.mask()[0], scale, q),
            _ => neg_mod(mul_mod(input.mask()[n - i], scale, q), q),
        })
        .collect();
    [body, mask]
}
