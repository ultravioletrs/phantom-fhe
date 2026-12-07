//! Collective TFHE public-key generation.

use phantom_lattice::rlwe::PublicKey;
use phantom_lattice::security::STANDARD_ERROR_STD_DEV;
use phantom_ring::sampling::sample_discrete_gaussian;
use phantom_ring::Poly;
use phantom_schemes::tfhe::{TfheParams, TfheSecretKey};
use rand_core::{CryptoRng, RngCore};

use super::wire::{decode_u64s, encode_u64s};
use crate::common::{
    derive_common_ring_element, ParticipantId, ReplayGuard, SessionState, Share, ShareAggregator,
    ShareKind,
};
use crate::{MultipartyError, Result};

const COMMON_A_PURPOSE: &[u8] = b"phantom-fhe/mptfhe/ckg/a/v1";

/// Generates the RLWE public key `(sum_p b_p, a)` with `b_p = e_p - a*z_p`,
/// the same construction as [`crate::mpbfv::CollectiveKeyGen`].
#[derive(Clone, Debug)]
pub struct CollectiveKeyGen {
    params: TfheParams,
    session: SessionState,
}

impl CollectiveKeyGen {
    /// Creates a collective key-generation helper.
    pub const fn new(params: TfheParams, session: SessionState) -> Self {
        Self { params, session }
    }

    /// Creates this participant's share. See [`ReplayGuard`] for why one
    /// guard must be reused across all of a participant's protocol calls.
    pub fn create_share<R: RngCore + CryptoRng>(
        &self,
        participant: ParticipantId,
        secret: &TfheSecretKey,
        replay_guard: &mut ReplayGuard,
        rng: &mut R,
    ) -> Result<Share> {
        replay_guard.record_use(&self.session, participant)?;
        let ring = self.params.ring();
        let a = derive_common_ring_element(ring, &self.session, COMMON_A_PURPOSE);
        let error = sample_discrete_gaussian(ring, rng, STANDARD_ERROR_STD_DEV);
        let share = ring
            .mul(&a, secret.rlwe.value())
            .and_then(|product| ring.sub(&error, &product))
            .map_err(|_| MultipartyError::InvalidParameters("TFHE CKG share failed"))?;
        Share::new(
            &self.session,
            participant,
            ShareKind::CollectiveKeyGen,
            encode_u64s(&share.coeffs()[0]),
        )
    }

    /// Combines one share from every participant into the joint public key.
    pub fn aggregate_public_key(&self, aggregator: ShareAggregator) -> Result<PublicKey> {
        let ring = self.params.ring();
        let mut sum = ring.zero();
        for share in aggregator.into_complete_shares()? {
            let coeffs = decode_u64s(
                share.payload(),
                ring.degree(),
                self.params.ciphertext_modulus(),
            )?;
            Poly::from_coeffs(vec![coeffs])
                .and_then(|poly| ring.add_assign(&mut sum, &poly))
                .map_err(|_| MultipartyError::MalformedMessage)?;
        }
        let a = derive_common_ring_element(ring, &self.session, COMMON_A_PURPOSE);
        Ok(PublicKey::new(sum, a))
    }
}
