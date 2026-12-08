//! TFHE parameters.

use phantom_lattice::lwe::LweParams;
use phantom_lattice::rgsw::{BlindRotationParams, GadgetDecompositionParams};
use phantom_lattice::rlwe::RlweParams;
use phantom_ring::{Degree, Modulus, Ring};

use crate::security::check_128_bit_security;
use crate::{Result, SchemesError};

// Products of the two largest primes of their size congruent to 1 modulo 8192.
// The CPU treats each as one modulus, while a GPU can compute modulo the
// factors with its 32-bit multipliers.
const MODULUS_54: u64 = 134_111_233 * 134_176_769;
const MODULUS_60: u64 = 1_073_668_097 * 1_073_692_673;

/// Parameters for the TFHE scheme.
#[derive(Clone, Debug)]
pub struct TfheParams {
    rlwe: RlweParams,
    lwe: LweParams,
    key_switch: GadgetDecompositionParams,
    blind_rotation: GadgetDecompositionParams,
    message_modulus: u64,
    carry_modulus: u64,
}

impl TfheParams {
    /// Creates validated parameters. `ring` must have one NTT-friendly
    /// modulus; message and carry moduli must be powers of two.
    pub fn new(
        ring: Ring,
        lwe: LweParams,
        key_switch: GadgetDecompositionParams,
        blind_rotation: GadgetDecompositionParams,
        message_modulus: u64,
        carry_modulus: u64,
    ) -> Result<Self> {
        if message_modulus < 2
            || !message_modulus.is_power_of_two()
            || !carry_modulus.is_power_of_two()
        {
            return Err(SchemesError::InvalidParameters(
                "TFHE message and carry moduli must be powers of two, with message_modulus >= 2",
            ));
        }
        let fits = message_modulus
            .checked_mul(carry_modulus)
            .is_some_and(|p| p <= ring.degree() as u64 / 2);
        if !fits {
            return Err(SchemesError::InvalidParameters(
                "TFHE plaintext space must be at most half the ring degree",
            ));
        }
        if key_switch.base_log() as usize * key_switch.levels() > lwe.log_modulus() as usize {
            return Err(SchemesError::InvalidParameters(
                "TFHE key-switching decomposition is finer than the LWE modulus",
            ));
        }
        let params = Self {
            rlwe: RlweParams::new(ring)?,
            lwe,
            key_switch,
            blind_rotation,
            message_modulus,
            carry_modulus,
        };
        params.blind_rotation_params()?;
        Ok(params)
    }

    /// Single-key preset: 2 message bits and 2 carry bits.
    ///
    /// The ring meets the homomorphicencryption.org 128-bit table. See
    /// [`phantom_lattice::security::MIN_BINARY_LWE_DIMENSION_128`] for the
    /// basis of the LWE dimension. Neither has been independently reviewed.
    pub fn message_2_carry_2() -> Result<Self> {
        Self::builder()
            .degree(2048)
            .modulus(MODULUS_54)
            .lwe(864, 20)
            .key_switch_decomposition(2, 8)
            .blind_rotation_decomposition(25, 1)
            .message_modulus(4)
            .carry_modulus(4)
            .require_128_bit_security()
            .build()
    }

    /// Collective-key preset for up to 4 parties: 2 message bits and 2 carry
    /// bits.
    ///
    /// Larger than [`Self::message_2_carry_2`] for two reasons: collective
    /// key material is noisier, and collective decryption needs room for
    /// 40-bit statistical smudging. [`super::noise`] quantifies both.
    pub fn message_2_carry_2_multiparty() -> Result<Self> {
        Self::builder()
            .degree(4096)
            .modulus(MODULUS_60)
            .lwe(864, 20)
            .key_switch_decomposition(2, 8)
            .blind_rotation_decomposition(10, 4)
            .message_modulus(4)
            .carry_modulus(4)
            .require_128_bit_security()
            .build()
    }

    /// Returns a builder.
    pub fn builder() -> TfheParamsBuilder {
        TfheParamsBuilder::default()
    }

    /// Returns the largest [`super::Ciphertext::noise_weight`] the evaluator
    /// accepts. [`super::noise::bootstrap_margin_std_devs`] assumes inputs
    /// this noisy.
    pub fn max_noise_weight(&self) -> f64 {
        4.0 * self.plaintext_modulus() as f64
    }

    /// Returns the polynomial ring.
    pub const fn ring(&self) -> &Ring {
        self.rlwe.ring()
    }

    /// Returns the RLWE parameters.
    pub const fn rlwe_params(&self) -> &RlweParams {
        &self.rlwe
    }

    /// Returns the small LWE parameters.
    pub const fn lwe_params(&self) -> LweParams {
        self.lwe
    }

    /// Returns the key-switching decomposition.
    pub const fn key_switch_decomposition(&self) -> GadgetDecompositionParams {
        self.key_switch
    }

    /// Returns the blind-rotation decomposition.
    pub const fn blind_rotation_decomposition(&self) -> GadgetDecompositionParams {
        self.blind_rotation
    }

    /// Builds the blind-rotation parameters, including their NTT tables.
    pub fn blind_rotation_params(&self) -> Result<BlindRotationParams> {
        Ok(BlindRotationParams::new(
            &self.rlwe,
            self.lwe,
            self.blind_rotation,
        )?)
    }

    /// Returns the ciphertext modulus.
    pub fn ciphertext_modulus(&self) -> u64 {
        self.ring().moduli()[0].value()
    }

    /// Returns the message modulus.
    pub const fn message_modulus(&self) -> u64 {
        self.message_modulus
    }

    /// Returns the carry modulus.
    pub const fn carry_modulus(&self) -> u64 {
        self.carry_modulus
    }

    /// Returns `message_modulus * carry_modulus`, the number of values a
    /// ciphertext can hold.
    pub const fn plaintext_modulus(&self) -> u64 {
        self.message_modulus * self.carry_modulus
    }

    /// Returns `round(value * Q / (2 * plaintext_modulus))`. The factor two is
    /// the padding bit that keeps blind rotation off its negacyclic half.
    pub(crate) fn scale(&self, value: u64) -> u64 {
        let denominator = 2 * u128::from(self.plaintext_modulus());
        let numerator = u128::from(value) * u128::from(self.ciphertext_modulus());
        ((numerator + denominator / 2) / denominator) as u64
    }
}

/// Builder for [`TfheParams`].
#[derive(Clone, Debug, Default)]
pub struct TfheParamsBuilder {
    degree: usize,
    modulus: u64,
    lwe: (usize, u32),
    key_switch: (u32, usize),
    blind_rotation: (u32, usize),
    message_modulus: u64,
    carry_modulus: u64,
    require_128_bit_security: bool,
}

impl TfheParamsBuilder {
    /// Sets the ring degree.
    pub const fn degree(mut self, degree: usize) -> Self {
        self.degree = degree;
        self
    }

    /// Sets the ciphertext modulus.
    pub const fn modulus(mut self, modulus: u64) -> Self {
        self.modulus = modulus;
        self
    }

    /// Sets the small LWE dimension and its modulus `2^log_modulus`.
    pub const fn lwe(mut self, dimension: usize, log_modulus: u32) -> Self {
        self.lwe = (dimension, log_modulus);
        self
    }

    /// Sets the key-switching decomposition.
    pub const fn key_switch_decomposition(mut self, base_log: u32, levels: usize) -> Self {
        self.key_switch = (base_log, levels);
        self
    }

    /// Sets the blind-rotation decomposition.
    pub const fn blind_rotation_decomposition(mut self, base_log: u32, levels: usize) -> Self {
        self.blind_rotation = (base_log, levels);
        self
    }

    /// Sets the message modulus.
    pub const fn message_modulus(mut self, message_modulus: u64) -> Self {
        self.message_modulus = message_modulus;
        self
    }

    /// Sets the carry modulus.
    pub const fn carry_modulus(mut self, carry_modulus: u64) -> Self {
        self.carry_modulus = carry_modulus;
        self
    }

    /// Makes [`Self::build`] reject parameters below the 128-bit level.
    pub const fn require_128_bit_security(mut self) -> Self {
        self.require_128_bit_security = true;
        self
    }

    /// Builds validated parameters.
    pub fn build(self) -> Result<TfheParams> {
        let moduli = vec![Modulus::new(self.modulus)?];
        if self.require_128_bit_security {
            check_128_bit_security(self.degree, &moduli)?;
            if !phantom_lattice::security::binary_lwe_is_128_bit_secure(self.lwe.0, self.lwe.1) {
                return Err(SchemesError::InvalidParameters(
                    "LWE parameters do not meet the requested 128-bit security level",
                ));
            }
        }
        TfheParams::new(
            Ring::new_ntt(Degree::new(self.degree)?, moduli)?,
            LweParams::new(self.lwe.0, self.lwe.1)?,
            GadgetDecompositionParams::new(self.key_switch.0, self.key_switch.1)?,
            GadgetDecompositionParams::new(self.blind_rotation.0, self.blind_rotation.1)?,
            self.message_modulus,
            self.carry_modulus,
        )
    }
}
