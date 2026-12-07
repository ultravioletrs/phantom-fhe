//! Collective TFHE key-switching key generation.

use phantom_lattice::lwe::LweKeySwitchKey;
use phantom_schemes::tfhe::{TfheParams, TfheSecretKey};
use rand_core::{CryptoRng, RngCore};

use super::wire::{decode_u64s, encode_u64s};
use crate::common::{
    derive_common_rng, ParticipantId, ReplayGuard, SessionState, Share, ShareAggregator, ShareKind,
};
use crate::{MultipartyError, Result};

const COMMON_MASKS_PURPOSE: &[u8] = b"phantom-fhe/mptfhe/kskg/masks/v1";

/// Generates the key that switches from `sum_p z_p` to `sum_p s_p`.
///
/// With public masks common to all parties, each row's body
/// `g*z_p + e_p - <a, s_p>` is linear in the party's secrets, so adding the
/// bodies gives the joint key in a single round.
#[derive(Clone, Debug)]
pub struct KeySwitchKeyGen {
    params: TfheParams,
    session: SessionState,
}

impl KeySwitchKeyGen {
    /// Creates a key-switching key generation helper.
    pub const fn new(params: TfheParams, session: SessionState) -> Self {
        Self { params, session }
    }

    /// Creates this participant's share.
    pub fn create_share<R: RngCore + CryptoRng>(
        &self,
        participant: ParticipantId,
        secret: &TfheSecretKey,
        replay_guard: &mut ReplayGuard,
        rng: &mut R,
    ) -> Result<Share> {
        replay_guard.record_use(&self.session, participant)?;
        let bodies = LweKeySwitchKey::generate_bodies(
            self.params.ring(),
            self.params.lwe_params(),
            self.params.key_switch_decomposition(),
            &self.common_masks(),
            &secret.rlwe,
            &secret.lwe,
            rng,
        )
        .map_err(|_| MultipartyError::InvalidParameters("TFHE key-switching share failed"))?;
        let bodies: Vec<u64> = bodies.into_iter().map(u64::from).collect();
        Share::new(
            &self.session,
            participant,
            ShareKind::KeySwitchKeyGen,
            encode_u64s(&bodies),
        )
    }

    /// Combines one share from every participant into the joint key.
    pub fn aggregate_key(&self, aggregator: ShareAggregator) -> Result<LweKeySwitchKey> {
        let rows = self.params.ring().degree() * self.params.key_switch_decomposition().levels();
        let modulus = 1u64 << self.params.lwe_params().log_modulus();
        let mut sums = vec![0u64; rows];
        for share in aggregator.into_complete_shares()? {
            let bodies = decode_u64s(share.payload(), rows, modulus)?;
            for (sum, body) in sums.iter_mut().zip(bodies) {
                *sum = (*sum + body) % modulus;
            }
        }
        LweKeySwitchKey::from_parts(
            self.params.ring(),
            self.params.lwe_params(),
            self.params.key_switch_decomposition(),
            self.common_masks(),
            sums.into_iter().map(|sum| sum as u32).collect(),
        )
        .map_err(|_| MultipartyError::MalformedMessage)
    }

    fn common_masks(&self) -> Vec<u32> {
        LweKeySwitchKey::sample_masks(
            self.params.ring().degree(),
            self.params.lwe_params(),
            self.params.key_switch_decomposition(),
            &mut derive_common_rng(&self.session, COMMON_MASKS_PURPOSE),
        )
    }
}
