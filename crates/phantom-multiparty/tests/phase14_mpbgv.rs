use curve25519_dalek::scalar::Scalar;
use phantom_lattice::rgsw::GadgetDecompositionParams;
use phantom_lattice::rlwe::SecretKey;
use phantom_multiparty::common::{
    ParticipantId, ParticipantSet, ProtocolKind, ReplayGuard, SessionId, SessionState, Share,
    ShareAggregator, ShareKind,
};
use phantom_multiparty::mpbgv::{
    CollectiveKeyGen, GaloisKeyGen, InteractiveBootstrap, PartialDecryptor, ReEncryptor,
    RelinearizationKeyGen,
};
use phantom_multiparty::vss::{
    reconstruct_secret, PedersenGenerators, ShareAccumulator, VectorPolynomial, VssCommitmentSet,
};
use phantom_multiparty::MultipartyError;
use phantom_ring::rns::extension::embed_centered_coeffs;
use phantom_ring::{Degree, Modulus, Ring};
use phantom_schemes::bgv::{BgvContext, BgvParams};
use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

fn id(value: u64) -> ParticipantId {
    ParticipantId::new(value).unwrap()
}

fn params() -> BgvParams {
    let ring = Ring::new(
        Degree::new(8).unwrap(),
        vec![Modulus::new(257).unwrap(), Modulus::new(769).unwrap()],
    )
    .unwrap();
    BgvParams::new(ring, 17).unwrap()
}

// Real BGV encryption injects noise scaled by the plaintext modulus (see
// `bgv::Encryptor`'s own module doc comment) - `params()`'s own toy [257,
// 769] moduli have no room for that at all, confirmed directly: even a
// single-party `generate_keypair_real` round trip against `params()` fails
// the majority of the time across randomized seeds (43/50 in one run),
// since it was never exercised against BGV's real path before this file's
// own DKG-backed CKG test - every other `mpbgv` test uses the transparent
// scaffold, which ignores noise budgets entirely. Reusing
// `phantom-schemes/tests/phase5_bgv.rs`'s own `real_params()` fixture
// (same modulus, same rationale) rather than re-deriving a new one.
fn real_ckg_params() -> BgvParams {
    let ring = Ring::new(
        Degree::new(8).unwrap(),
        vec![Modulus::new(1_000_000_000_000_037).unwrap()],
    )
    .unwrap();
    BgvParams::new(ring, 17).unwrap()
}

fn session(protocol: ProtocolKind) -> SessionState {
    SessionState::new(
        SessionId::new(protocol_tag(protocol) as u64 + 100).unwrap(),
        protocol,
        ParticipantSet::new(vec![id(1), id(2), id(3)]).unwrap(),
        2,
    )
    .unwrap()
}

fn protocol_tag(protocol: ProtocolKind) -> u32 {
    match protocol {
        ProtocolKind::CollectiveKeyGen => 1,
        ProtocolKind::RelinearizationKeyGen => 2,
        ProtocolKind::GaloisKeyGen => 3,
        ProtocolKind::PartialDecryption => 4,
        ProtocolKind::ReEncryption => 5,
        ProtocolKind::InteractiveBootstrap => 6,
        ProtocolKind::KeySwitchKeyGen => 7,
        ProtocolKind::BlindRotationKeyGen => 8,
        ProtocolKind::PackingKeyGen => 9,
        ProtocolKind::Custom(tag) => tag,
    }
}

fn rng() -> ChaCha20Rng {
    ChaCha20Rng::from_seed([23; 32])
}

#[test]
fn collective_public_key_encrypts_decryptable_ciphertexts() {
    let params = params();
    let ctx = BgvContext::new(params.clone());
    let mut rng = rng();
    let keys = ctx.keygen().unwrap().generate_keypair(&mut rng).unwrap();
    let ckg = CollectiveKeyGen::new(params.clone(), session(ProtocolKind::CollectiveKeyGen));
    let mut aggregator = ShareAggregator::new(
        session(ProtocolKind::CollectiveKeyGen),
        ShareKind::CollectiveKeyGen,
    );
    let ring = params.ring();
    let placeholder_secret = |seed: i128| -> SecretKey {
        let coeffs: Vec<i128> = (0..ring.degree() as i128)
            .map(|i| (i + seed) % 3 - 1)
            .collect();
        SecretKey::new(embed_centered_coeffs(&coeffs, ring.moduli()).unwrap())
    };
    let mut replay_guard_1 = ReplayGuard::new();
    let mut replay_guard_2 = ReplayGuard::new();
    aggregator
        .add_share(
            ckg.create_share(id(1), &placeholder_secret(0), &mut replay_guard_1, &mut rng)
                .unwrap(),
        )
        .unwrap();
    aggregator
        .add_share(
            ckg.create_share(id(2), &placeholder_secret(1), &mut replay_guard_2, &mut rng)
                .unwrap(),
        )
        .unwrap();

    // This test exercises only the *transparent* path (`ctx.encryptor`,
    // which ignores the public key entirely - "no real cryptographic
    // content", per `Encryptor`'s own doc comment) against an unrelated
    // single-party keypair, so it stays valid unchanged after
    // `CollectiveKeyGen` became real: it was never a correctness proof of
    // collective key generation itself, only of the arithmetic not
    // crashing. See
    // `collective_public_key_generation_via_dkg_produces_a_genuinely_decryptable_key`
    // below for the real, meaningful correctness proof.
    let public_key = ckg.aggregate_public_key(&aggregator).unwrap();
    let encoder = ctx.encoder();
    let encryptor = ctx.encryptor(public_key).unwrap();
    let decryptor = ctx.decryptor(keys.secret).unwrap();
    let plaintext = encoder.encode_u64(&[3, 4, 5, 6]).unwrap();
    let ciphertext = encryptor.encrypt(&plaintext, &mut rng).unwrap();
    let decrypted = decryptor.decrypt(&ciphertext).unwrap();

    assert_eq!(&encoder.decode_u64(&decrypted).unwrap()[..4], &[3, 4, 5, 6]);
}

#[test]
fn replay_guard_rejects_a_second_share_for_the_same_session_round_and_participant() {
    // The actual new behavior Workstream 7 item 8 adds: a participant's own
    // `ReplayGuard` must refuse a second `create_share` for the identical
    // (session id, round, protocol, participant) - reusing the same
    // deterministic public randomness twice would leak `local_secret_share`
    // via accumulated linear algebra, independent of smudging noise (see
    // `ReplayGuard`'s own doc comment). Uses `CollectiveKeyGen` as the
    // simplest of the four real protocols this guards - the mechanism
    // (`ReplayGuard::record_use`) is identical across all of them.
    let degree = real_ckg_params().ring().degree();
    let secret = SecretKey::new(
        embed_centered_coeffs(&vec![0i128; degree], real_ckg_params().ring().moduli()).unwrap(),
    );
    let mut rng = rng();
    let mut replay_guard = ReplayGuard::new();

    let ckg = CollectiveKeyGen::new(real_ckg_params(), session(ProtocolKind::CollectiveKeyGen));

    // First share for this session/round/participant succeeds.
    ckg.create_share(id(1), &secret, &mut replay_guard, &mut rng)
        .unwrap();

    // A second share for the identical session/round/participant, on the
    // same guard, is rejected before any crypto work happens.
    assert_eq!(
        ckg.create_share(id(1), &secret, &mut replay_guard, &mut rng),
        Err(MultipartyError::ReplayedShare)
    );

    // A different participant, same session/round, is unaffected.
    ckg.create_share(id(2), &secret, &mut replay_guard, &mut rng)
        .unwrap();

    // A different session (a different protocol kind, hence a different
    // guard key), same participant, is also unaffected - `ReplayGuard`
    // tracks the whole tuple, not just the participant.
    let other_ckg = CollectiveKeyGen::new(real_ckg_params(), session(ProtocolKind::GaloisKeyGen));
    other_ckg
        .create_share(id(1), &secret, &mut replay_guard, &mut rng)
        .unwrap();
}

#[test]
fn collective_public_key_generation_via_dkg_produces_a_genuinely_decryptable_key() {
    // Real, end-to-end proof that `CollectiveKeyGen` is genuine BGV key
    // generation for a collective secret `s = sum_d s_d`, not just
    // arithmetic that happens not to crash: `n` participants each generate
    // their own small local secret independently (kept entirely to
    // themselves - only their own public CKG share `b_d` is ever
    // transmitted), wire real collective public-key generation, then -
    // test-only, and explicitly NOT a production pattern, since it
    // reconstructs the full collective secret and thereby defeats the
    // entire point of never assembling it - verify correctness by also
    // running a `phantom_multiparty::vss` distributed-key-generation round
    // over the *same* per-dealer secrets (demonstrating the two compose:
    // a real deployment would run VSS to give participants a verifiable,
    // recoverable backup of each other's own secret shares, entirely
    // independent of what CKG itself needs to work - see
    // `CollectiveKeyGen`'s own doc comment) and reconstructing the sum via
    // Lagrange interpolation, an independent path to the same value CKG's
    // own polynomial-sum math should have produced.
    let params = real_ckg_params();
    let ring = params.ring();
    let n = 3;
    let threshold = 2;
    let vector_len = ring.degree();
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let participants: Vec<ParticipantId> = (1..=n as u64).map(id).collect();
    let mut rng = rng();

    // Each dealer's own small (ternary-shaped) secret contribution - known
    // only to that dealer, never transmitted. Genuinely random (not a
    // deterministic pattern): a cyclic-shift pattern tried first summed to
    // the all-zero collective secret across exactly 3 dealers, an
    // insecure-but-not-obviously-wrong degenerate case that masked a
    // separate bug below rather than exercising real key material.
    let secrets: Vec<Vec<i128>> = (0..n)
        .map(|_| {
            (0..vector_len)
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect()
        })
        .collect();

    // A verifiable-secret-sharing round over those same per-dealer secrets
    // - composable with, but not required by, CKG's own correctness (see
    // this test's own doc comment above).
    let generators = PedersenGenerators::derive(vector_len);
    let polynomials: Vec<VectorPolynomial> = participants
        .iter()
        .zip(&secrets)
        .map(|(&dealer, secret)| {
            VectorPolynomial::sample(&mut rng, dealer, secret, threshold).unwrap()
        })
        .collect();
    let commitment_sets: Vec<VssCommitmentSet> = polynomials
        .iter()
        .map(|poly| poly.commit(&generators).unwrap())
        .collect();
    let mut final_shares: Vec<(ParticipantId, Vec<Scalar>)> = Vec::new();
    for &recipient in &participants {
        let mut accumulator = ShareAccumulator::new(recipient, vector_len);
        for (poly, commitments) in polynomials.iter().zip(&commitment_sets) {
            let share = poly.create_share(recipient);
            accumulator
                .add_verified_share(&share, commitments, &generators)
                .unwrap();
        }
        final_shares.push((recipient, accumulator.finalize().0));
    }

    // Real collective public-key generation: each participant's own
    // `create_share` uses their own already-known small secret directly
    // (never a Shamir share of it - see `CollectiveKeyGen`'s own doc
    // comment for why that distinction matters).
    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();
    for ((&participant, secret), replay_guard) in
        participants.iter().zip(&secrets).zip(&mut replay_guards)
    {
        let local_secret_share =
            SecretKey::new(embed_centered_coeffs(secret, ring.moduli()).unwrap());
        aggregator
            .add_share(
                ckg.create_share(participant, &local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&aggregator).unwrap();

    // Test-only: reconstruct the full collective secret to verify
    // correctness, via an independent path (Lagrange interpolation over
    // the VSS round's own final shares) rather than trusting the same
    // polynomial-sum arithmetic CKG itself uses.
    let magnitude_bound = n as i128; // sum of n ternary-shaped values
    let reconstructed_coeffs =
        reconstruct_secret(&final_shares[..threshold], threshold, magnitude_bound).unwrap();
    let expected_sum: Vec<i128> = (0..vector_len)
        .map(|slot| secrets.iter().map(|s| s[slot]).sum())
        .collect();
    assert_eq!(reconstructed_coeffs, expected_sum);
    let reconstructed_secret =
        SecretKey::new(embed_centered_coeffs(&reconstructed_coeffs, ring.moduli()).unwrap());

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(collective_public_key);
    let decryptor = ctx.decryptor(reconstructed_secret).unwrap();
    let plaintext = encoder.encode_u64(&[3, 4, 5, 6]).unwrap();
    let ciphertext = encryptor.encrypt(&plaintext, &mut rng).unwrap();
    let decrypted = decryptor.decrypt(&ciphertext).unwrap();

    assert_eq!(&encoder.decode_u64(&decrypted).unwrap()[..4], &[3, 4, 5, 6]);
}

#[test]
fn collective_relinearization_key_generation_via_real_dkg_relinearizes_a_genuine_product() {
    // Real, end-to-end proof that `RelinearizationKeyGen` produces genuine
    // BGV relinearization key material via its own two-round protocol (see
    // that module's own doc comment for why relinearization needs two
    // rounds where CKG/GKG/PCKS each need only one): the same `n`
    // participants who generate a real collective public key
    // (`CollectiveKeyGen`) also collectively generate a real
    // relinearization key, then relinearize a genuine degree-2 product
    // ciphertext with it. Correctness is checked against the *raw*,
    // not-yet-relinearized product ciphertext (BGV decryption already
    // generalizes to any ciphertext degree) - so relinearization is proven
    // to preserve the exact same decrypted value while reducing degree,
    // without re-deriving the encoder's own convolution math here.
    let params = real_ckg_params();
    let ring = params.ring();
    let t = params.plaintext_modulus();
    let n = 3;
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let rkg_session = session(ProtocolKind::RelinearizationKeyGen);
    let participants: Vec<ParticipantId> = (1..=n as u64).map(id).collect();
    let mut rng = rng();

    let secrets: Vec<Vec<i128>> = (0..n)
        .map(|_| {
            (0..ring.degree())
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect()
        })
        .collect();
    let local_secret_shares: Vec<SecretKey> = secrets
        .iter()
        .map(|secret| SecretKey::new(embed_centered_coeffs(secret, ring.moduli()).unwrap()))
        .collect();

    // One `ReplayGuard` per participant, reused across every real `mpbgv`
    // protocol call that participant makes below (CKG, then both RKG
    // rounds) - matching how a real deployment's own per-participant
    // process would hold a single guard across its whole protocol
    // lifetime, not a fresh one per call.
    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        ckg_aggregator
            .add_share(
                ckg.create_share(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator).unwrap();

    let decomposition_params = GadgetDecompositionParams::new(8, 7).unwrap();
    let rkg = RelinearizationKeyGen::new(
        params.clone(),
        rkg_session.clone(),
        collective_public_key.clone(),
        decomposition_params,
    );

    let mut round1_aggregator = ShareAggregator::new(rkg_session, ShareKind::RelinearizationKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        round1_aggregator
            .add_share(
                rkg.create_share_round1(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let round1_aggregate = rkg.aggregate_round1(&round1_aggregator).unwrap();

    let mut round2_aggregator =
        ShareAggregator::new(rkg.round2_session(), ShareKind::RelinearizationKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        round2_aggregator
            .add_share(
                rkg.create_share_round2(
                    participant,
                    local_secret_share,
                    &round1_aggregate,
                    replay_guard,
                    &mut rng,
                )
                .unwrap(),
            )
            .unwrap();
    }
    let collective_relin_key = rkg.aggregate_key(&round2_aggregator).unwrap();

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(collective_public_key);
    let evaluator = ctx.evaluator().unwrap();

    let a_values: Vec<u64> = (0..ring.degree() as u64).map(|i| i % t).collect();
    let b_values: Vec<u64> = (0..ring.degree() as u64).map(|i| (2 * i + 1) % t).collect();
    let a_ct = encryptor
        .encrypt(&encoder.encode_u64(&a_values).unwrap(), &mut rng)
        .unwrap();
    let b_ct = encryptor
        .encrypt(&encoder.encode_u64(&b_values).unwrap(), &mut rng)
        .unwrap();

    let product = evaluator.mul(&a_ct, &b_ct, None).unwrap();
    assert_eq!(product.degree(), 2);
    let relinearized = evaluator
        .relinearize_real(&product, &collective_relin_key)
        .unwrap();
    assert_eq!(relinearized.degree(), 1);

    // Test-only: sum the already-locally-known secrets to verify
    // correctness against an independently-derived collective secret - not
    // a production pattern, since a real deployment never assembles this.
    let collective_secret_coeffs: Vec<i128> = (0..ring.degree())
        .map(|coeff| secrets.iter().map(|s| s[coeff]).sum())
        .collect();
    let collective_secret =
        SecretKey::new(embed_centered_coeffs(&collective_secret_coeffs, ring.moduli()).unwrap());
    let decryptor = ctx.decryptor(collective_secret).unwrap();

    let raw_decoded = encoder
        .decode_u64(&decryptor.decrypt(&product).unwrap())
        .unwrap();
    let relinearized_decoded = encoder
        .decode_u64(&decryptor.decrypt(&relinearized).unwrap())
        .unwrap();
    assert_eq!(relinearized_decoded, raw_decoded);
}

#[test]
fn collective_galois_key_generation_via_real_dkg_rotates_a_genuine_ciphertext() {
    // Real, end-to-end proof that `GaloisKeyGen` produces genuine BGV
    // rotation key material, not a marker: the same `n` participants who
    // generate a real collective public key (`CollectiveKeyGen`) also
    // collectively generate a real rotation key for one shift amount
    // (`GaloisKeyGen`, additive n-of-n, matching `CollectiveKeyGen`'s own
    // shape - see that type's own doc comment for why this isn't
    // Lagrange/Shamir reconstruction), then rotate a real batched
    // ciphertext with it and confirm both encoded rows genuinely shifted.
    let params = real_ckg_params();
    let ring = params.ring();
    let n = 3;
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let gkg_session = session(ProtocolKind::GaloisKeyGen);
    let participants: Vec<ParticipantId> = (1..=n as u64).map(id).collect();
    let mut rng = rng();

    let secrets: Vec<Vec<i128>> = (0..n)
        .map(|_| {
            (0..ring.degree())
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect()
        })
        .collect();
    let local_secret_shares: Vec<SecretKey> = secrets
        .iter()
        .map(|secret| SecretKey::new(embed_centered_coeffs(secret, ring.moduli()).unwrap()))
        .collect();

    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        ckg_aggregator
            .add_share(
                ckg.create_share(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator).unwrap();

    let shift = 1;
    let element = params.rotation_element(shift);
    let decomposition_params = GadgetDecompositionParams::new(8, 7).unwrap();
    let gkg = GaloisKeyGen::new(
        params.clone(),
        gkg_session.clone(),
        element,
        decomposition_params,
    );
    let mut gkg_aggregator = ShareAggregator::new(gkg_session, ShareKind::GaloisKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        gkg_aggregator
            .add_share(
                gkg.create_share(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_rotation_key = gkg.aggregate_keys(&gkg_aggregator).unwrap();

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(collective_public_key);
    let half = ring.degree() / 2;
    let values: Vec<u64> = (0..ring.degree() as u64).map(|i| i + 1).collect();
    let ciphertext = encryptor
        .encrypt(&encoder.encode_batched(&values).unwrap(), &mut rng)
        .unwrap();

    let evaluator = ctx.evaluator().unwrap();
    let rotated = evaluator
        .rotate_real(&ciphertext, element, &collective_rotation_key)
        .unwrap();

    // Test-only: sum the already-locally-known secrets to verify
    // correctness against an independently-derived collective secret - not
    // a production pattern, since a real deployment never assembles this.
    let collective_secret_coeffs: Vec<i128> = (0..ring.degree())
        .map(|coeff| secrets.iter().map(|s| s[coeff]).sum())
        .collect();
    let collective_secret =
        SecretKey::new(embed_centered_coeffs(&collective_secret_coeffs, ring.moduli()).unwrap());
    let decryptor = ctx.decryptor(collective_secret).unwrap();
    let decoded = encoder
        .decode_batched(&decryptor.decrypt(&rotated).unwrap())
        .unwrap();

    let mut expected_row0 = values[..half].to_vec();
    expected_row0.rotate_left(shift);
    let mut expected_row1 = values[half..].to_vec();
    expected_row1.rotate_left(shift);
    let expected: Vec<u64> = expected_row0.into_iter().chain(expected_row1).collect();
    assert_eq!(decoded, expected);
}

#[test]
fn partial_decryption_reconstructs_plaintext() {
    // Real, end-to-end proof that `PartialDecryptor` is genuine collective
    // decryption, not just checked-identical byte copying: the same `n`
    // participants who generate a real collective public key
    // (`CollectiveKeyGen`) also collectively decrypt a real ciphertext
    // under it, and `aggregate_plaintext`'s own output already *is* the
    // decrypted plaintext - no test-only secret reconstruction needed at
    // all this time, unlike CKG/GKG/RKG/PCKS's own tests, since that's the
    // actual point of partial decryption.
    let params = real_ckg_params();
    let ring = params.ring();
    let n = 3;
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let partial_session = session(ProtocolKind::PartialDecryption);
    let participants: Vec<ParticipantId> = (1..=n as u64).map(id).collect();
    let mut rng = rng();

    let secrets: Vec<Vec<i128>> = (0..n)
        .map(|_| {
            (0..ring.degree())
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect()
        })
        .collect();
    let local_secret_shares: Vec<SecretKey> = secrets
        .iter()
        .map(|secret| SecretKey::new(embed_centered_coeffs(secret, ring.moduli()).unwrap()))
        .collect();

    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        ckg_aggregator
            .add_share(
                ckg.create_share(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator).unwrap();

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(collective_public_key);
    let plaintext = encoder.encode_u64(&[7, 8, 9, 10]).unwrap();
    let ciphertext = encryptor.encrypt(&plaintext, &mut rng).unwrap();

    let ciphertext_noise_bound =
        phantom_schemes::bgv::noise::fresh_public_key_noise_bound(ring.degree());
    let partial = PartialDecryptor::new(
        params,
        partial_session.clone(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let mut partial_aggregator =
        ShareAggregator::new(partial_session, ShareKind::PartialDecryption);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        partial_aggregator
            .add_share(
                partial
                    .create_share(
                        participant,
                        local_secret_share,
                        &ciphertext,
                        ciphertext_noise_bound,
                        replay_guard,
                        &mut rng,
                    )
                    .unwrap(),
            )
            .unwrap();
    }
    let reconstructed = partial
        .aggregate_plaintext(&partial_aggregator, &ciphertext)
        .unwrap();

    assert_eq!(
        &encoder.decode_u64(&reconstructed).unwrap()[..4],
        &[7, 8, 9, 10]
    );
}

#[test]
fn invalid_shares_are_detected() {
    // This test's own point is `ShareAggregator`-level validation
    // (duplicate participants, stale sessions), orthogonal to whether
    // `PartialDecryptor`'s own cryptography is real - real params/secret/
    // ciphertext are used only because `create_share` now does genuine
    // ring arithmetic requiring valid inputs, not to prove decryption
    // correctness itself (see `partial_decryption_reconstructs_plaintext`
    // for that).
    let params = real_ckg_params();
    let ring = params.ring();
    let ctx = BgvContext::new(params.clone());
    let mut rng = rng();
    let keys = ctx
        .keygen()
        .unwrap()
        .generate_keypair_real(&mut rng)
        .unwrap();
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(keys.public);
    let ciphertext = encryptor
        .encrypt(&encoder.encode_u64(&[1, 2]).unwrap(), &mut rng)
        .unwrap();
    let secret =
        SecretKey::new(embed_centered_coeffs(&vec![0i128; ring.degree()], ring.moduli()).unwrap());
    let ciphertext_noise_bound =
        phantom_schemes::bgv::noise::fresh_public_key_noise_bound(ring.degree());
    let mut replay_guard = ReplayGuard::new();

    let partial = PartialDecryptor::new(
        params.clone(),
        session(ProtocolKind::PartialDecryption),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let share = partial
        .create_share(
            id(1),
            &secret,
            &ciphertext,
            ciphertext_noise_bound,
            &mut replay_guard,
            &mut rng,
        )
        .unwrap();
    let mut aggregator = ShareAggregator::new(
        session(ProtocolKind::PartialDecryption),
        ShareKind::PartialDecryption,
    );
    aggregator.add_share(share.clone()).unwrap();
    assert_eq!(
        aggregator.add_share(share).unwrap_err(),
        MultipartyError::DuplicateParticipant
    );

    let stale_partial = PartialDecryptor::new(
        params,
        SessionState::new(
            SessionId::new(999).unwrap(),
            ProtocolKind::PartialDecryption,
            ParticipantSet::new(vec![id(1), id(2), id(3)]).unwrap(),
            2,
        )
        .unwrap(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let stale = stale_partial
        .create_share(
            id(2),
            &secret,
            &ciphertext,
            ciphertext_noise_bound,
            &mut replay_guard,
            &mut rng,
        )
        .unwrap();
    assert_eq!(
        aggregator.add_share(stale).unwrap_err(),
        MultipartyError::StaleShare
    );
}

#[test]
fn relinearization_key_generation_round1_share_is_rejected_by_the_round2_aggregator() {
    // RKG's round 1 and round 2 both use the identical
    // `ShareKind::RelinearizationKeyGen` tag - only the session's own
    // `round` number tells them apart. This confirms a share genuinely
    // produced for round 1 cannot be smuggled into round 2's aggregator -
    // protocol confusion the shared `ShareKind` tag alone wouldn't catch.
    let params = params();
    let ring = params.ring();
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let rkg_session = session(ProtocolKind::RelinearizationKeyGen);
    let participants = [id(1), id(2)];
    let mut rng = rng();

    let secrets: Vec<SecretKey> = participants
        .iter()
        .map(|_| {
            let coeffs: Vec<i128> = (0..ring.degree())
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect();
            SecretKey::new(embed_centered_coeffs(&coeffs, ring.moduli()).unwrap())
        })
        .collect();
    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for ((&participant, secret), guard) in participants.iter().zip(&secrets).zip(&mut replay_guards)
    {
        ckg_aggregator
            .add_share(
                ckg.create_share(participant, secret, guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator).unwrap();

    let decomposition_params = GadgetDecompositionParams::new(8, 7).unwrap();
    let rkg = RelinearizationKeyGen::new(
        params,
        rkg_session,
        collective_public_key,
        decomposition_params,
    );

    let round1_share = rkg
        .create_share_round1(
            participants[0],
            &secrets[0],
            &mut replay_guards[0],
            &mut rng,
        )
        .unwrap();

    let mut round2_aggregator =
        ShareAggregator::new(rkg.round2_session(), ShareKind::RelinearizationKeyGen);
    assert_eq!(
        round2_aggregator.add_share(round1_share).unwrap_err(),
        MultipartyError::StaleShare
    );
}

#[test]
fn a_collective_key_gen_share_cannot_be_smuggled_into_galois_key_generation() {
    // A malicious or buggy participant can call the public `Share::new`
    // directly, mislabeling arbitrary bytes under any `ShareKind` they
    // like - the generic `ShareAggregator` only checks that the label
    // matches, not that the payload's own shape does. This confirms
    // `GaloisKeyGen::aggregate_keys`'s own wire-decode is a second,
    // independent line of defense: a real CKG share's payload (a single
    // polynomial), relabeled as a GKG share for the same session, still
    // gets rejected once decoding tries to interpret it as GKG's own
    // row-pair sequence.
    let params = params();
    let ring = params.ring();
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let gkg_session = session(ProtocolKind::GaloisKeyGen);
    let mut rng = rng();
    let secret =
        SecretKey::new(embed_centered_coeffs(&vec![0i128; ring.degree()], ring.moduli()).unwrap());
    let mut replay_guard = ReplayGuard::new();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let ckg_share = ckg
        .create_share(id(1), &secret, &mut replay_guard, &mut rng)
        .unwrap();

    let smuggled = Share::new(
        &gkg_session,
        id(1),
        ShareKind::GaloisKeyGen,
        ckg_share.payload().to_vec(),
    )
    .unwrap();

    let decomposition_params = GadgetDecompositionParams::new(8, 7).unwrap();
    let element = params.rotation_element(1);
    let gkg = GaloisKeyGen::new(params, gkg_session.clone(), element, decomposition_params);
    // A second, genuinely well-formed GKG share, purely to satisfy the
    // session's own threshold - the point of this test is the *first*
    // share's own shape, not whether enough shares arrived.
    let honest_share = gkg
        .create_share(id(2), &secret, &mut replay_guard, &mut rng)
        .unwrap();

    let mut gkg_aggregator = ShareAggregator::new(gkg_session, ShareKind::GaloisKeyGen);
    gkg_aggregator.add_share(smuggled).unwrap();
    gkg_aggregator.add_share(honest_share).unwrap();

    assert_eq!(
        gkg.aggregate_keys(&gkg_aggregator).unwrap_err(),
        MultipartyError::MalformedMessage
    );
}

#[test]
fn galois_key_generation_rejects_a_mismatched_shared_constant() {
    // Simulates a malicious or buggy participant computing their own row
    // against the wrong rotation `element` - `a_{j,i}`'s own purpose label
    // is derived from `element` (see `GaloisKeyGen`'s own doc comment), so
    // this produces genuine, well-formed rows whose shared constant
    // doesn't match the other participant's. `aggregate_keys` must detect
    // this: it checks, but never sums, `a_{j,i}` - this is exactly the
    // "shared constant vs per-participant contribution" bug class this
    // construction already found and fixed once for real; this test's own
    // point is to guard against it silently reappearing.
    let params = params();
    let ring = params.ring();
    let session = session(ProtocolKind::GaloisKeyGen);
    let mut rng = rng();
    let secret1 =
        SecretKey::new(embed_centered_coeffs(&vec![0i128; ring.degree()], ring.moduli()).unwrap());
    let secret2 =
        SecretKey::new(embed_centered_coeffs(&vec![1i128; ring.degree()], ring.moduli()).unwrap());
    let mut guard1 = ReplayGuard::new();
    let mut guard2 = ReplayGuard::new();

    let element1 = params.rotation_element(1);
    let element2 = params.rotation_element(2);
    let gkg_honest = GaloisKeyGen::new(
        params.clone(),
        session.clone(),
        element1,
        GadgetDecompositionParams::new(8, 7).unwrap(),
    );
    let gkg_wrong_element = GaloisKeyGen::new(
        params,
        session.clone(),
        element2,
        GadgetDecompositionParams::new(8, 7).unwrap(),
    );

    let share1 = gkg_honest
        .create_share(id(1), &secret1, &mut guard1, &mut rng)
        .unwrap();
    let share2 = gkg_wrong_element
        .create_share(id(2), &secret2, &mut guard2, &mut rng)
        .unwrap();

    let mut aggregator = ShareAggregator::new(session, ShareKind::GaloisKeyGen);
    aggregator.add_share(share1).unwrap();
    aggregator.add_share(share2).unwrap();

    assert_eq!(
        gkg_honest.aggregate_keys(&aggregator).unwrap_err(),
        MultipartyError::MalformedMessage
    );
}

#[test]
fn reencryption_via_pcks_delivers_the_result_to_a_genuinely_separate_recipient() {
    // Real, end-to-end proof that `ReEncryptor` is genuine collaborative
    // key-switching (PCKS), matching this crate's own actual target
    // deployment (a confidential-analytics cleanroom: providers jointly
    // generate a collective key via DKG, encrypt under it, and later
    // collectively re-encrypt a result toward a *recipient* who never
    // participated in key generation at all - see `ReEncryptor`'s own doc
    // comment). `n` participants each contribute their own already-known
    // small secret (same shape `CollectiveKeyGen` already uses) to both
    // generate the collective key and later re-encrypt a ciphertext under
    // it toward a wholly separate recipient keypair - the platform
    // combining shares never sees the plaintext, the collective secret, or
    // the recipient's own secret.
    let params = real_ckg_params();
    let ring = params.ring();
    let n = 3;
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let reenc_session = session(ProtocolKind::ReEncryption);
    let participants: Vec<ParticipantId> = (1..=n as u64).map(id).collect();
    let mut rng = rng();

    let secrets: Vec<Vec<i128>> = (0..n)
        .map(|_| {
            (0..ring.degree())
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect()
        })
        .collect();
    let local_secret_shares: Vec<SecretKey> = secrets
        .iter()
        .map(|secret| SecretKey::new(embed_centered_coeffs(secret, ring.moduli()).unwrap()))
        .collect();

    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        ckg_aggregator
            .add_share(
                ckg.create_share(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator).unwrap();

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(collective_public_key);
    let plaintext = encoder.encode_u64(&[2, 4, 6, 8]).unwrap();
    let ciphertext = encryptor.encrypt(&plaintext, &mut rng).unwrap();

    // A wholly separate recipient keypair - never part of DKG.
    let recipient_keys = ctx
        .keygen()
        .unwrap()
        .generate_keypair_real(&mut rng)
        .unwrap();

    // The ciphertext being switched was just encrypted above (no prior
    // homomorphic operations), so its own fresh public-key noise bound is
    // the correct worst-case bound to pass - see `ReEncryptor::create_share`'s
    // own doc comment for why the caller, not `ReEncryptor` itself, supplies
    // this.
    let ciphertext_noise_bound =
        phantom_schemes::bgv::noise::fresh_public_key_noise_bound(ring.degree());
    let reencryption = ReEncryptor::new(
        params,
        reenc_session.clone(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let mut reenc_aggregator = ShareAggregator::new(reenc_session, ShareKind::ReEncryption);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        reenc_aggregator
            .add_share(
                reencryption
                    .create_share(
                        participant,
                        local_secret_share,
                        &ciphertext,
                        ciphertext_noise_bound,
                        &recipient_keys.public,
                        replay_guard,
                        &mut rng,
                    )
                    .unwrap(),
            )
            .unwrap();
    }
    let ct_recipient = reencryption
        .aggregate_ciphertext(&reenc_aggregator, &ciphertext)
        .unwrap();

    let decryptor = ctx.decryptor(recipient_keys.secret).unwrap();
    let decrypted = decryptor.decrypt(&ct_recipient).unwrap();
    assert_eq!(&encoder.decode_u64(&decrypted).unwrap()[..4], &[2, 4, 6, 8]);
}

#[test]
fn collective_interactive_bootstrap_via_real_dkg_refreshes_a_genuinely_noisy_ciphertext() {
    // Real, end-to-end proof that `InteractiveBootstrap` is the genuine
    // single-round collective-bootstrap construction (see that module's own
    // doc comment), not a marker: real DKG'd collective key, real
    // encryption, then artificially elevate the ciphertext's own noise (as
    // if it had already been through several operations) before running
    // the real bootstrap - proving the reset doesn't merely happen to work
    // on an already-fresh ciphertext.
    let params = real_ckg_params();
    let ring = params.ring();
    let n = 3;
    let ckg_session = session(ProtocolKind::CollectiveKeyGen);
    let ib_session = session(ProtocolKind::InteractiveBootstrap);
    let participants: Vec<ParticipantId> = (1..=n as u64).map(id).collect();
    let mut rng = rng();

    let secrets: Vec<Vec<i128>> = (0..n)
        .map(|_| {
            (0..ring.degree())
                .map(|_| (rng.next_u32() % 3) as i128 - 1)
                .collect()
        })
        .collect();
    let local_secret_shares: Vec<SecretKey> = secrets
        .iter()
        .map(|secret| SecretKey::new(embed_centered_coeffs(secret, ring.moduli()).unwrap()))
        .collect();
    let mut replay_guards: Vec<ReplayGuard> =
        participants.iter().map(|_| ReplayGuard::new()).collect();

    let ckg = CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        ckg_aggregator
            .add_share(
                ckg.create_share(participant, local_secret_share, replay_guard, &mut rng)
                    .unwrap(),
            )
            .unwrap();
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator).unwrap();

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let encryptor = ctx.real_encryptor(collective_public_key);
    let ciphertext = encryptor
        .encrypt(&encoder.encode_u64(&[5, 6, 7, 8]).unwrap(), &mut rng)
        .unwrap();

    // Artificially elevate the noise well beyond a fresh ciphertext's own
    // (`fresh_public_key_noise_bound(8) = 340`) - still tiny relative to
    // `q`, but ~15x bigger than fresh, large enough that this is genuinely
    // testing noise *reset*, not a no-op on an already-fresh ciphertext.
    let elevated_noise = phantom_ring::sampling::sample_discrete_gaussian(ring, &mut rng, 2000.0);
    let scaled_noise = ring
        .scalar_mul(&elevated_noise, params.plaintext_modulus())
        .unwrap();
    let noisy_rows = ciphertext.inner().value().to_vec();
    let noisy_c0 = ring.add(&noisy_rows[0], &scaled_noise).unwrap();
    let noisy_ciphertext =
        phantom_schemes::bgv::Ciphertext::new(phantom_lattice::rlwe::Ciphertext::new(vec![
            noisy_c0,
            noisy_rows[1].clone(),
        ]));

    // A safe worst-case bound on the *unscaled* noise above (elevated noise
    // plus the original fresh noise, both well within a 6-sigma tail).
    let ciphertext_noise_bound = 50_000u64;
    let bootstrap = InteractiveBootstrap::new(
        params.clone(),
        ib_session.clone(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let mut ib_aggregator = ShareAggregator::new(ib_session, ShareKind::InteractiveBootstrap);
    for ((&participant, local_secret_share), replay_guard) in participants
        .iter()
        .zip(&local_secret_shares)
        .zip(&mut replay_guards)
    {
        ib_aggregator
            .add_share(
                bootstrap
                    .create_share(
                        participant,
                        local_secret_share,
                        &noisy_ciphertext,
                        ciphertext_noise_bound,
                        replay_guard,
                        &mut rng,
                    )
                    .unwrap(),
            )
            .unwrap();
    }
    let refreshed = bootstrap
        .aggregate_refreshed(&ib_aggregator, &noisy_ciphertext)
        .unwrap();

    // Test-only: sum the already-locally-known secrets to verify
    // correctness against an independently-derived collective secret - not
    // a production pattern, since a real deployment never assembles this.
    let collective_secret_coeffs: Vec<i128> = (0..ring.degree())
        .map(|coeff| secrets.iter().map(|s| s[coeff]).sum())
        .collect();
    let collective_secret =
        SecretKey::new(embed_centered_coeffs(&collective_secret_coeffs, ring.moduli()).unwrap());
    let decryptor = ctx.decryptor(collective_secret).unwrap();
    let decrypted = decryptor.decrypt(&refreshed).unwrap();
    assert_eq!(&encoder.decode_u64(&decrypted).unwrap()[..4], &[5, 6, 7, 8]);
}
