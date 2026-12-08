//! Collective TFHE tests.
//!
//! Functional tests use a small *insecure* parameter set. The 128-bit preset
//! is exercised by the ignored tests, which need about 2 GiB of memory each:
//! `cargo test --release -p phantom-multiparty --test phase20_mptfhe -- --ignored --test-threads 1`.

use phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS;
use phantom_multiparty::common::{
    ParticipantId, ParticipantSet, ProtocolKind, ReplayGuard, SessionId, SessionState, Share,
    ShareAggregator, ShareKind,
};
use phantom_multiparty::mptfhe::{
    BlindRotationKeyGen, CollectiveKeyGen, KeySwitchKeyGen, PackingKeyGen, PartialDecryptor,
};
use phantom_multiparty::MultipartyError;
use phantom_schemes::tfhe::{
    BitCiphertext, Ciphertext, Encryptor, EvaluationKeys, Evaluator, TfheContext, TfheParams,
    TfheSecretKey,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

struct Party {
    id: ParticipantId,
    secret: TfheSecretKey,
    guard: ReplayGuard,
    rng: ChaCha20Rng,
}

struct Setup {
    context: TfheContext,
    parties: Vec<Party>,
    encryptor: Encryptor,
    evaluator: Evaluator,
    rng: ChaCha20Rng,
    next_session: u64,
}

fn toy_params() -> TfheParams {
    TfheParams::builder()
        .degree(512)
        .modulus(1_073_668_097 * 1_073_692_673)
        .lwe(16, 20)
        .key_switch_decomposition(2, 8)
        .blind_rotation_decomposition(10, 4)
        .message_modulus(4)
        .carry_modulus(4)
        .build()
        .unwrap()
}

fn session(id: u64, protocol: ProtocolKind, parties: usize) -> SessionState {
    let ids = (1..=parties as u64)
        .map(|id| ParticipantId::new(id).unwrap())
        .collect();
    SessionState::new(
        SessionId::new(id).unwrap(),
        protocol,
        ParticipantSet::new(ids).unwrap(),
        parties,
    )
    .unwrap()
}

/// Sends every share through its wire encoding, as separate machines would.
fn collect(
    session: &SessionState,
    kind: ShareKind,
    parties: &mut [Party],
    mut create: impl FnMut(&mut Party) -> Share,
) -> ShareAggregator {
    let mut aggregator = ShareAggregator::new(session.clone(), kind);
    for party in parties {
        let bytes = create(party).encode();
        aggregator
            .add_share(Share::decode(&bytes).unwrap())
            .unwrap();
    }
    aggregator
}

impl Setup {
    fn new(params: TfheParams, count: usize) -> Self {
        Self::with_keys(params, count, |_| ())
    }

    /// Lets `prepare` change the evaluation keys before they are used.
    fn with_keys(
        params: TfheParams,
        count: usize,
        prepare: impl FnOnce(&mut EvaluationKeys),
    ) -> Self {
        let context = TfheContext::new(params.clone());
        let mut parties: Vec<Party> = (1..=count as u64)
            .map(|id| {
                let mut rng = ChaCha20Rng::from_seed([100 + id as u8; 32]);
                Party {
                    id: ParticipantId::new(id).unwrap(),
                    secret: context.keygen().generate_secret_key(&mut rng),
                    guard: ReplayGuard::new(),
                    rng,
                }
            })
            .collect();

        let s = session(1, ProtocolKind::CollectiveKeyGen, count);
        let ckg = CollectiveKeyGen::new(params.clone(), s.clone());
        let shares = collect(&s, ShareKind::CollectiveKeyGen, &mut parties, |p| {
            ckg.create_share(p.id, &p.secret, &mut p.guard, &mut p.rng)
                .unwrap()
        });
        let public = ckg.aggregate_public_key(shares).unwrap();

        let s = session(2, ProtocolKind::KeySwitchKeyGen, count);
        let kskg = KeySwitchKeyGen::new(params.clone(), s.clone());
        let shares = collect(&s, ShareKind::KeySwitchKeyGen, &mut parties, |p| {
            kskg.create_share(p.id, &p.secret, &mut p.guard, &mut p.rng)
                .unwrap()
        });
        let key_switch = kskg.aggregate_key(shares).unwrap();

        let s = session(4, ProtocolKind::PackingKeyGen, count);
        let pkg = PackingKeyGen::new(params.clone(), s.clone());
        let shares = collect(&s, ShareKind::PackingKeyGen, &mut parties, |p| {
            pkg.create_share(p.id, &p.secret, &mut p.guard, &mut p.rng)
                .unwrap()
        });
        let packing = pkg.aggregate_key(shares).unwrap();

        let s = session(3, ProtocolKind::BlindRotationKeyGen, count);
        let brkg = BlindRotationKeyGen::new(params, s.clone()).unwrap();
        let shares = collect(&s, ShareKind::BlindRotationKeyGen, &mut parties, |p| {
            brkg.create_share(p.id, &p.secret, &public, &mut p.guard, &mut p.rng)
                .unwrap()
        });
        let mut keys =
            EvaluationKeys::new(key_switch, brkg.aggregate_key(shares).unwrap(), packing);
        assert_eq!(keys.parties(), count);
        prepare(&mut keys);

        Self {
            encryptor: context.encryptor(public),
            evaluator: context.evaluator(keys),
            context,
            parties,
            rng: ChaCha20Rng::from_seed([99; 32]),
            next_session: 10,
        }
    }

    fn encrypt(&mut self, message: u64) -> Ciphertext {
        let plaintext = self.context.encoder().encode_u64(message).unwrap();
        self.encryptor.encrypt(&plaintext, &mut self.rng).unwrap()
    }

    fn decryption(&mut self) -> (SessionState, PartialDecryptor) {
        self.next_session += 1;
        let s = session(
            self.next_session,
            ProtocolKind::PartialDecryption,
            self.parties.len(),
        );
        let decryptor = PartialDecryptor::new(
            self.context.params().clone(),
            s.clone(),
            RECOMMENDED_STATISTICAL_SECURITY_BITS,
        )
        .unwrap();
        (s, decryptor)
    }

    fn decrypt(&mut self, ciphertext: &Ciphertext) -> u64 {
        let bits = self.evaluator.to_bits(ciphertext).unwrap();
        let (s, decryptor) = self.decryption();
        let shares = collect(&s, ShareKind::PartialDecryption, &mut self.parties, |p| {
            decryptor
                .create_share(p.id, &p.secret, &bits, &mut p.guard, &mut p.rng)
                .unwrap()
        });
        to_u64(&decryptor.aggregate_bits(shares, &bits).unwrap())
    }
}

fn to_u64(bits: &[bool]) -> u64 {
    bits.iter()
        .rev()
        .fold(0, |value, &bit| 2 * value + u64::from(bit))
}

#[test]
fn two_to_four_parties_compute_and_decrypt_together() {
    for count in 2..=4 {
        let mut setup = Setup::new(toy_params(), count);
        for (x, y) in [(0, 0), (1, 3), (2, 3), (3, 3), (3, 0)] {
            let (cx, cy) = (setup.encrypt(x), setup.encrypt(y));
            let product = setup.evaluator.mul(&cx, &cy).unwrap();
            assert_eq!(setup.decrypt(&product), x * y % 4, "{count} parties");
            let less = setup
                .evaluator
                .apply_bivariate_lut(&cx, &cy, |x, y| u64::from(x < y))
                .unwrap();
            let smaller = setup.evaluator.select(&less, &cx, &cy).unwrap();
            assert_eq!(setup.decrypt(&smaller), x.min(y), "{count} parties");

            let table = setup.evaluator.build_table(&[&cy, &cx, &cy, &cy]).unwrap();
            let entry = setup.evaluator.lookup(&cx, &table).unwrap();
            let expected = if x == 1 { x } else { y };
            assert_eq!(setup.decrypt(&entry), expected, "{count} parties");
        }
    }
}

#[test]
fn collective_evaluation_has_unbounded_depth() {
    let mut setup = Setup::new(toy_params(), 3);
    let mut state = setup.encrypt(1);
    let mut expected = 1;
    for _ in 0..50 {
        let stepped = setup.evaluator.mul_plain(&state, 3).unwrap();
        state = setup
            .evaluator
            .apply_lut(&stepped, |x| (x + 1) % 4)
            .unwrap();
        expected = (3 * expected + 1) % 4;
    }
    assert_eq!(setup.decrypt(&state), expected);
}

/// All but one party pooling their keys must learn nothing: the phase they
/// can compute is still masked by the absent party's key.
#[test]
fn all_but_one_party_cannot_decrypt() {
    let mut setup = Setup::new(toy_params(), 3);
    let q = setup.context.params().ciphertext_modulus();
    let trials = 200;
    let mut correct = 0;
    for i in 0..trials {
        let message = i % 2;
        let ciphertext = setup.encrypt(message);
        let bit: BitCiphertext = setup.evaluator.to_bits(&ciphertext).unwrap().remove(0);
        let phase = setup.parties[..2]
            .iter()
            .fold(bit.inner().body(), |phase, party| {
                let ring = setup.context.params().ring();
                let product = bit.inner().mask_product(ring, &party.secret.rlwe).unwrap();
                (phase + product) % q
            });
        correct += u64::from(BitCiphertext::decode_phase(phase, q) == (message == 1));
    }
    // Guessing gives 100 with standard deviation 7.
    assert!((65..=135).contains(&correct), "{correct} of {trials}");
}

#[test]
fn missing_replayed_and_malformed_shares_are_rejected() {
    let mut setup = Setup::new(toy_params(), 3);
    let ciphertext = setup.encrypt(2);
    let bits = setup.evaluator.to_bits(&ciphertext).unwrap();

    let (s, decryptor) = setup.decryption();
    let shares = collect(
        &s,
        ShareKind::PartialDecryption,
        &mut setup.parties[..2],
        |p| {
            decryptor
                .create_share(p.id, &p.secret, &bits, &mut p.guard, &mut p.rng)
                .unwrap()
        },
    );
    assert_eq!(
        decryptor.aggregate_bits(shares, &bits),
        Err(MultipartyError::MissingShare)
    );

    let party = &mut setup.parties[0];
    assert_eq!(
        decryptor.create_share(
            party.id,
            &party.secret,
            &bits,
            &mut party.guard,
            &mut party.rng
        ),
        Err(MultipartyError::ReplayedShare)
    );

    for payload in [vec![0; 7], vec![0; 8], vec![0xff; 16]] {
        let mut aggregator = ShareAggregator::new(s.clone(), ShareKind::PartialDecryption);
        for party in &setup.parties {
            let kind = ShareKind::PartialDecryption;
            aggregator
                .add_share(Share::new(&s, party.id, kind, payload.clone()).unwrap())
                .unwrap();
        }
        assert_eq!(
            decryptor.aggregate_bits(aggregator, &bits),
            Err(MultipartyError::MalformedMessage)
        );
    }
}

#[test]
fn presets_enforce_their_party_limits() {
    let params = TfheParams::message_2_carry_2_multiparty().unwrap();
    for parties in 2..=5 {
        let supported = parties <= 4;
        let s = session(1, ProtocolKind::BlindRotationKeyGen, parties);
        assert_eq!(
            BlindRotationKeyGen::new(params.clone(), s.clone()).is_ok(),
            supported
        );
        let bits = RECOMMENDED_STATISTICAL_SECURITY_BITS;
        assert_eq!(
            PartialDecryptor::new(params.clone(), s, bits).is_ok(),
            supported
        );
    }
    let single = TfheParams::message_2_carry_2().unwrap();
    let s = session(1, ProtocolKind::PartialDecryption, 2);
    assert!(PartialDecryptor::new(single, s, RECOMMENDED_STATISTICAL_SECURITY_BITS).is_err());
}

#[test]
#[ignore = "128-bit parameters: run in release mode with about 2 GiB free"]
fn secure_preset_works_for_two_parties() {
    let start = std::time::Instant::now();
    let mut setup = Setup::new(TfheParams::message_2_carry_2_multiparty().unwrap(), 2);
    println!("collective key generation {:.1?}", start.elapsed());
    for (x, y) in [(0, 2), (1, 1), (2, 3), (3, 3)] {
        let (cx, cy) = (setup.encrypt(x), setup.encrypt(y));
        let start = std::time::Instant::now();
        let product = setup.evaluator.mul(&cx, &cy).unwrap();
        println!("bootstrap {:.1?}", start.elapsed());
        assert_eq!(setup.decrypt(&product), x * y % 4);
    }
}

/// Runs all products at once, since a GPU computes rotations in batches.
#[test]
#[ignore = "128-bit parameters: run in release mode with a GPU and about 2 GiB free"]
fn secure_preset_works_for_two_parties_on_a_gpu() {
    let params = TfheParams::message_2_carry_2_multiparty().unwrap();
    let mut setup = Setup::with_keys(params, 2, |keys| {
        // Fails unless the GPU reproduces a rotation done by the CPU.
        let device = phantom_gpu::accelerate(keys.blind_rotation_mut()).unwrap();
        println!("testing on {device}");
    });
    let inputs: Vec<_> = (0..16)
        .map(|i| (i / 4, i % 4, setup.encrypt(i / 4), setup.encrypt(i % 4)))
        .collect();
    let start = std::time::Instant::now();
    let products: Vec<_> = std::thread::scope(|scope| {
        let evaluator = &setup.evaluator;
        let threads: Vec<_> = inputs
            .iter()
            .map(|(_, _, cx, cy)| scope.spawn(move || evaluator.mul(cx, cy).unwrap()))
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    println!("16 bootstraps {:.1?}", start.elapsed());
    for ((x, y, _, _), product) in inputs.iter().zip(&products) {
        assert_eq!(setup.decrypt(product), x * y % 4);
    }
}
