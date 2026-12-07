//! Collective TFHE packing-key generation.

use phantom_lattice::lwe::LwePackingKey;
use phantom_ring::Poly;
use phantom_schemes::tfhe::{TfheParams, TfheSecretKey};
use rand_core::{CryptoRng, RngCore};

use super::wire::{decode_u64s, encode_u64s};
use crate::common::{
    derive_common_rng, ParticipantId, ReplayGuard, SessionState, Share, ShareAggregator, ShareKind,
};
use crate::{MultipartyError, Result};

const COMMON_MASKS_PURPOSE: &[u8] = b"phantom-fhe/mptfhe/pkg/masks/v1";

/// Generates the packing key for `sum_p z_p`, in one additive round over
/// common masks as for [`super::KeySwitchKeyGen`].
#[derive(Clone, Debug)]
pub struct PackingKeyGen {
    params: TfheParams,
    session: SessionState,
}

impl PackingKeyGen {
    /// Creates a packing-key generation helper.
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
        let bodies = LwePackingKey::generate_bodies(
            self.params.rlwe_params(),
            &self.common_masks(),
            &secret.rlwe,
            rng,
        )
        .map_err(|_| MultipartyError::InvalidParameters("TFHE packing share failed"))?;
        let values: Vec<u64> = bodies
            .iter()
            .flat_map(|body| body.coeffs()[0].iter().copied())
            .collect();
        Share::new(
            &self.session,
            participant,
            ShareKind::PackingKeyGen,
            encode_u64s(&values),
        )
    }

    /// Combines one share from every participant into the joint key.
    pub fn aggregate_key(&self, aggregator: ShareAggregator) -> Result<LwePackingKey> {
        let ring = self.params.ring();
        let masks = self.common_masks();
        let mut sums = vec![ring.zero(); masks.len()];
        for share in aggregator.into_complete_shares()? {
            let values = decode_u64s(
                share.payload(),
                masks.len() * ring.degree(),
                self.params.ciphertext_modulus(),
            )?;
            for (sum, body) in sums.iter_mut().zip(values.chunks_exact(ring.degree())) {
                Poly::from_coeffs(vec![body.to_vec()])
                    .and_then(|body| ring.add_assign(sum, &body))
                    .map_err(|_| MultipartyError::MalformedMessage)?;
            }
        }
        LwePackingKey::from_parts(self.params.rlwe_params(), &masks, &sums)
            .map_err(|_| MultipartyError::MalformedMessage)
    }

    fn common_masks(&self) -> Vec<Poly> {
        LwePackingKey::sample_masks(
            self.params.rlwe_params(),
            &mut derive_common_rng(&self.session, COMMON_MASKS_PURPOSE),
        )
    }
}
