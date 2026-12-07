//! Collective TFHE decryption.
//!
//! Each party publishes `<a, z_p> + e_p` for a ciphertext `(a, b)`. The sum
//! plus `b` is the phase. `e_p` is smudging noise that hides the ciphertext's
//! own noise, which depends on every party's secret.
//!
//! Ordinary TFHE ciphertexts have no room for it, since their carry and
//! padding space leave a margin of only `Q/64`. The evaluator therefore first
//! bootstraps each message bit to a
//! [`BitCiphertext`], whose margin is `Q/4`.

use phantom_lattice::security::{smudging_std_dev, ERROR_TAIL_CUT_STD_DEVS};
use phantom_ring::reduce::add_mod;
use phantom_ring::sampling::sample_smudging_gaussian;
use phantom_schemes::tfhe::{noise, BitCiphertext, TfheParams, TfheSecretKey};
use rand_core::{CryptoRng, RngCore};

use super::wire::{decode_u64s, encode_u64s};
use crate::common::{ParticipantId, ReplayGuard, SessionState, Share, ShareAggregator, ShareKind};
use crate::{MultipartyError, Result};

/// Smallest accepted decryption margin, in standard deviations of the total
/// smudging noise.
const MIN_MARGIN_STD_DEVS: f64 = 8.0;

/// Collective decryption helper. Use a new session for every decryption.
#[derive(Clone, Debug)]
pub struct PartialDecryptor {
    params: TfheParams,
    session: SessionState,
    smudging_std_dev: f64,
}

impl PartialDecryptor {
    /// Creates a helper targeting `statistical_security_bits` of smudging,
    /// normally
    /// [`phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS`].
    /// Rejects parameters that cannot decrypt reliably at that level.
    pub fn new(
        params: TfheParams,
        session: SessionState,
        statistical_security_bits: u32,
    ) -> Result<Self> {
        let parties = session.participants().len();
        let noise_bound =
            noise::bootstrap_output_std_dev(&params, parties) * ERROR_TAIL_CUT_STD_DEVS;
        let smudging_std_dev =
            smudging_std_dev(noise_bound.ceil() as u64, statistical_security_bits);
        let margin = params.ciphertext_modulus() as f64 / 4.0;
        if margin < MIN_MARGIN_STD_DEVS * smudging_std_dev * (parties as f64).sqrt() {
            return Err(MultipartyError::InvalidParameters(
                "TFHE parameters leave no room for this much smudging",
            ));
        }
        Ok(Self {
            params,
            session,
            smudging_std_dev,
        })
    }

    /// Creates this participant's share for all of `ciphertexts`.
    pub fn create_share<R: RngCore + CryptoRng>(
        &self,
        participant: ParticipantId,
        secret: &TfheSecretKey,
        ciphertexts: &[BitCiphertext],
        replay_guard: &mut ReplayGuard,
        rng: &mut R,
    ) -> Result<Share> {
        replay_guard.record_use(&self.session, participant)?;
        let ring = self.params.ring();
        let q = self.params.ciphertext_modulus();
        let mut shares = Vec::with_capacity(ciphertexts.len());
        for chunk in ciphertexts.chunks(ring.degree()) {
            let smudging = sample_smudging_gaussian(ring, rng, self.smudging_std_dev);
            for (ciphertext, &error) in chunk.iter().zip(&smudging.coeffs()[0]) {
                let product = ciphertext
                    .inner()
                    .mask_product(ring, &secret.rlwe)
                    .map_err(|_| MultipartyError::MalformedMessage)?;
                shares.push(add_mod(product, error % q, q));
            }
        }
        Share::new(
            &self.session,
            participant,
            ShareKind::PartialDecryption,
            encode_u64s(&shares),
        )
    }

    /// Combines one share from every participant into the decrypted bits.
    pub fn aggregate_bits(
        &self,
        aggregator: ShareAggregator,
        ciphertexts: &[BitCiphertext],
    ) -> Result<Vec<bool>> {
        let q = self.params.ciphertext_modulus();
        let mut phases: Vec<u64> = ciphertexts.iter().map(|c| c.inner().body()).collect();
        for share in aggregator.into_complete_shares()? {
            let values = decode_u64s(share.payload(), phases.len(), q)?;
            for (phase, value) in phases.iter_mut().zip(values) {
                *phase = add_mod(*phase, value, q);
            }
        }
        Ok(phases
            .into_iter()
            .map(|phase| BitCiphertext::decode_phase(phase, q))
            .collect())
    }
}
