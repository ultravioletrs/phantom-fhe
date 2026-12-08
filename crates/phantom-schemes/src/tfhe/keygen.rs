//! TFHE key generation.

use phantom_lattice::lwe::{LweKeySwitchKey, LwePackingKey, LweSecretKey};
use phantom_lattice::rgsw::{BlindRotationContribution, BlindRotationKey};
use phantom_lattice::rlwe::{KeyGenerator, PublicKey, SecretDistribution, SecretKey};
use rand_core::{CryptoRng, RngCore};

use super::TfheParams;
use crate::{Result, SchemesError};

/// TFHE secret key, or one party's share of a collective one.
#[derive(Clone, Debug)]
pub struct TfheSecretKey {
    /// Key that encrypts data. Decryption needs only this part.
    pub rlwe: SecretKey,
    /// Key used inside bootstrapping.
    pub lwe: LweSecretKey,
}

/// Generated TFHE key pair.
#[derive(Clone, Debug)]
pub struct TfheKeyPair {
    /// Secret key.
    pub secret: TfheSecretKey,
    /// Public encryption key.
    pub public: PublicKey,
}

/// Public keys an untrusted evaluator needs for bootstrapping.
#[derive(Clone, Debug)]
pub struct EvaluationKeys {
    pub(crate) key_switch: LweKeySwitchKey,
    pub(crate) blind_rotation: BlindRotationKey,
    pub(crate) packing: LwePackingKey,
}

impl EvaluationKeys {
    /// Combines the three public keys.
    pub const fn new(
        key_switch: LweKeySwitchKey,
        blind_rotation: BlindRotationKey,
        packing: LwePackingKey,
    ) -> Self {
        Self {
            key_switch,
            blind_rotation,
            packing,
        }
    }

    /// Returns the blind-rotation key, for attaching an accelerator.
    pub fn blind_rotation_mut(&mut self) -> &mut BlindRotationKey {
        &mut self.blind_rotation
    }

    /// Returns the number of parties whose secrets these keys combine.
    pub fn parties(&self) -> usize {
        self.blind_rotation.contributions()
    }
}

/// TFHE key generator.
#[derive(Clone, Debug)]
pub struct TfheKeyGenerator {
    params: TfheParams,
}

impl TfheKeyGenerator {
    /// Creates a key generator.
    pub const fn new(params: TfheParams) -> Self {
        Self { params }
    }

    /// Generates a secret key.
    pub fn generate_secret_key<R: RngCore + CryptoRng>(&self, rng: &mut R) -> TfheSecretKey {
        TfheSecretKey {
            rlwe: KeyGenerator::new(self.params.rlwe_params().clone())
                .generate_secret_key(rng, SecretDistribution::Ternary),
            lwe: LweSecretKey::generate(self.params.lwe_params(), rng),
        }
    }

    /// Generates a key pair.
    pub fn generate_keypair<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Result<TfheKeyPair> {
        let secret = self.generate_secret_key(rng);
        let public = KeyGenerator::new(self.params.rlwe_params().clone())
            .generate_public_key(&secret.rlwe, rng)?;
        Ok(TfheKeyPair { secret, public })
    }

    /// Generates the public evaluation keys for `secret`.
    pub fn generate_evaluation_keys<R: RngCore + CryptoRng>(
        &self,
        secret: &TfheSecretKey,
        rng: &mut R,
    ) -> Result<EvaluationKeys> {
        let key_switch = LweKeySwitchKey::generate(
            self.params.ring(),
            self.params.lwe_params(),
            self.params.key_switch_decomposition(),
            &secret.rlwe,
            &secret.lwe,
            rng,
        )?;
        let params = self.params.blind_rotation_params()?;
        let contribution =
            BlindRotationContribution::with_secret_key(&params, &secret.lwe, &secret.rlwe, rng)?;
        let blind_rotation =
            BlindRotationKey::new(params, vec![contribution]).map_err(SchemesError::from)?;
        let packing = LwePackingKey::generate(self.params.rlwe_params(), &secret.rlwe, rng)?;
        Ok(EvaluationKeys::new(key_switch, blind_rotation, packing))
    }
}
