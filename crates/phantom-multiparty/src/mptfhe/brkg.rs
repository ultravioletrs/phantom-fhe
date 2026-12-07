//! Collective TFHE blind-rotation key generation.

use phantom_lattice::rgsw::{BlindRotationContribution, BlindRotationKey};
use phantom_lattice::rlwe::PublicKey;
use phantom_schemes::tfhe::{noise, TfheParams, TfheSecretKey};
use rand_core::{CryptoRng, RngCore};

use super::wire::{decode_u64s, encode_u64s};
use crate::common::{ParticipantId, ReplayGuard, SessionState, Share, ShareAggregator, ShareKind};
use crate::{MultipartyError, Result};

/// Smallest accepted [`noise::bootstrap_margin_std_devs`]: an estimated
/// failure probability near `2^-50` per bootstrap.
const MIN_MARGIN_STD_DEVS: f64 = 8.0;

/// Generates the blind-rotation key for `sum_p s_p` under `sum_p z_p`.
///
/// Each party encrypts its own bits under the joint public key from
/// [`super::CollectiveKeyGen`]. The shares are ordinary public-key
/// ciphertexts, so they reveal nothing to the evaluator or to other parties
/// short of all of them colluding.
#[derive(Clone, Debug)]
pub struct BlindRotationKeyGen {
    params: TfheParams,
    session: SessionState,
}

impl BlindRotationKeyGen {
    /// Creates a helper, rejecting sessions with too many parties for
    /// `params` to bootstrap reliably.
    pub fn new(params: TfheParams, session: SessionState) -> Result<Self> {
        let parties = session.participants().len();
        if noise::bootstrap_margin_std_devs(&params, parties) < MIN_MARGIN_STD_DEVS {
            return Err(MultipartyError::InvalidParameters(
                "TFHE parameters are too noisy for this many parties",
            ));
        }
        Ok(Self { params, session })
    }

    /// Creates this participant's share.
    pub fn create_share<R: RngCore + CryptoRng>(
        &self,
        participant: ParticipantId,
        secret: &TfheSecretKey,
        joint_public_key: &PublicKey,
        replay_guard: &mut ReplayGuard,
        rng: &mut R,
    ) -> Result<Share> {
        replay_guard.record_use(&self.session, participant)?;
        let contribution = self
            .params
            .blind_rotation_params()
            .and_then(|params| {
                Ok(BlindRotationContribution::with_public_key(
                    &params,
                    &secret.lwe,
                    joint_public_key,
                    rng,
                )?)
            })
            .map_err(|_| MultipartyError::InvalidParameters("TFHE blind-rotation share failed"))?;
        Share::new(
            &self.session,
            participant,
            ShareKind::BlindRotationKeyGen,
            encode_u64s(contribution.rows()),
        )
    }

    /// Combines one share from every participant into the joint key.
    pub fn aggregate_key(&self, aggregator: ShareAggregator) -> Result<BlindRotationKey> {
        let params = self
            .params
            .blind_rotation_params()
            .map_err(|_| MultipartyError::InvalidParameters("TFHE blind-rotation parameters"))?;
        let contributions = aggregator
            .into_complete_shares()?
            .into_iter()
            .map(|share| {
                let rows = decode_u64s(
                    share.payload(),
                    params.contribution_len(),
                    self.params.ciphertext_modulus(),
                )?;
                BlindRotationContribution::from_rows(&params, rows)
                    .map_err(|_| MultipartyError::MalformedMessage)
            })
            .collect::<Result<Vec<_>>>()?;
        BlindRotationKey::new(params, contributions).map_err(|_| MultipartyError::MalformedMessage)
    }
}
