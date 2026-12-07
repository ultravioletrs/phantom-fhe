//! TFHE scheme tests.
//!
//! Functional tests use a small *insecure* parameter set so they stay fast in
//! debug builds. The 128-bit preset is exercised by the ignored test at the
//! end: `cargo test --release -p phantom-schemes --test phase19_tfhe -- --ignored`.

use phantom_schemes::tfhe::{
    noise, Ciphertext, Decryptor, Encryptor, Evaluator, TfheContext, TfheParams,
};
use phantom_schemes::SchemesError;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

struct Setup {
    context: TfheContext,
    encryptor: Encryptor,
    decryptor: Decryptor,
    evaluator: Evaluator,
    rng: ChaCha20Rng,
}

impl Setup {
    fn new(params: TfheParams, seed: u8) -> Self {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let context = TfheContext::new(params);
        let keygen = context.keygen();
        let pair = keygen.generate_keypair(&mut rng).unwrap();
        let keys = keygen
            .generate_evaluation_keys(&pair.secret, &mut rng)
            .unwrap();
        Self {
            encryptor: context.encryptor(pair.public),
            decryptor: context.decryptor(pair.secret),
            evaluator: context.evaluator(keys),
            context,
            rng,
        }
    }

    fn encrypt(&mut self, message: u64) -> Ciphertext {
        let plaintext = self.context.encoder().encode_u64(message).unwrap();
        self.encryptor.encrypt(&plaintext, &mut self.rng).unwrap()
    }

    fn decrypt(&self, ciphertext: &Ciphertext) -> u64 {
        let plaintext = self.decryptor.decrypt(ciphertext).unwrap();
        self.context.encoder().decode_u64(&plaintext)
    }
}

fn toy_params() -> TfheParams {
    TfheParams::builder()
        .degree(512)
        .modulus(18_014_398_509_309_953)
        .lwe(24, 20)
        .key_switch_decomposition(2, 8)
        .blind_rotation_decomposition(15, 2)
        .message_modulus(4)
        .carry_modulus(4)
        .build()
        .unwrap()
}

#[test]
fn public_and_secret_key_encryption_round_trip() {
    let mut setup = Setup::new(toy_params(), 1);
    for message in 0..4 {
        let ciphertext = setup.encrypt(message);
        assert_eq!(setup.decrypt(&ciphertext), message);
    }
    let pair = setup
        .context
        .keygen()
        .generate_keypair(&mut setup.rng)
        .unwrap();
    let plaintext = setup.context.encoder().encode_u64(3).unwrap();
    let ciphertext = setup
        .context
        .secret_key_encryptor(&pair.secret)
        .encrypt(&plaintext, &mut setup.rng)
        .unwrap();
    let decrypted = setup
        .context
        .decryptor(pair.secret)
        .decrypt(&ciphertext)
        .unwrap();
    assert_eq!(setup.context.encoder().decode_u64(&decrypted), 3);
}

#[test]
fn lut_is_exact_on_every_value_of_the_plaintext_space() {
    let mut setup = Setup::new(toy_params(), 2);
    let three = setup.encrypt(3);
    let wide = setup.evaluator.mul_plain(&three, 5).unwrap();
    assert_eq!(wide.max_value(), 15);
    for offset in 0..4 {
        for scale in 0..=4 {
            let message = setup.encrypt(offset);
            let value = setup
                .evaluator
                .add_plain(&setup.evaluator.mul_plain(&message, scale).unwrap(), 3)
                .unwrap();
            let expected = offset * scale + 3;
            assert_eq!(setup.decrypt(&value), expected);
            let output = setup
                .evaluator
                .apply_lut(&value, |x| (7 * x + 5) % 16)
                .unwrap();
            assert_eq!(setup.decrypt(&output), (7 * expected + 5) % 16);
        }
    }
}

#[test]
fn arithmetic_comparison_and_selection_match_plaintext() {
    let mut setup = Setup::new(toy_params(), 3);
    for x in 0..4 {
        for y in 0..4 {
            let (cx, cy) = (setup.encrypt(x), setup.encrypt(y));
            let eval = &setup.evaluator;
            let sum = eval.add(&cx, &cy).unwrap();
            assert_eq!(setup.decrypt(&sum), x + y);
            assert_eq!(setup.decrypt(&eval.reduce(&sum).unwrap()), (x + y) % 4);
            assert_eq!(setup.decrypt(&eval.carry(&sum).unwrap()), (x + y) / 4);
            let difference = eval.reduce(&eval.sub(&cx, &cy).unwrap()).unwrap();
            assert_eq!(setup.decrypt(&difference), (4 + x - y) % 4);
            assert_eq!(setup.decrypt(&eval.mul(&cx, &cy).unwrap()), x * y % 4);
            let less = eval
                .apply_bivariate_lut(&cx, &cy, |x, y| u64::from(x < y))
                .unwrap();
            assert_eq!(setup.decrypt(&less), u64::from(x < y));
            let smaller = eval.select(&less, &cx, &cy).unwrap();
            assert_eq!(setup.decrypt(&smaller), x.min(y));
        }
    }
}

#[test]
fn bit_ciphertexts_hold_the_message_bits() {
    let mut setup = Setup::new(toy_params(), 4);
    for message in 0..4 {
        let ciphertext = setup.encrypt(message);
        let bits: Vec<bool> = setup
            .evaluator
            .to_bits(&ciphertext)
            .unwrap()
            .iter()
            .map(|bit| setup.decryptor.decrypt_bit(bit).unwrap())
            .collect();
        assert_eq!(bits, [message & 1 == 1, message & 2 == 2]);
    }
}

/// BFV's failure mode: noise grows with depth until decryption breaks. Here
/// the noise after 300 dependent bootstraps must be what it is after one.
#[test]
fn depth_is_unbounded() {
    let mut setup = Setup::new(toy_params(), 5);
    let mut state = setup.encrypt(1);
    let mut expected = 1;
    for _ in 0..300 {
        let stepped = setup.evaluator.mul_plain(&state, 3).unwrap();
        state = setup
            .evaluator
            .apply_lut(&stepped, |x| (x + 1) % 4)
            .unwrap();
        expected = (3 * expected + 1) % 4;
        assert_eq!(setup.decrypt(&state), expected);
    }
}

#[test]
fn overflowing_the_carry_space_is_an_error() {
    let mut setup = Setup::new(toy_params(), 6);
    let x = setup.encrypt(3);
    let full = setup.evaluator.mul_plain(&x, 5).unwrap();
    for result in [
        setup.evaluator.add(&full, &x),
        setup.evaluator.mul_plain(&x, 6),
        setup.evaluator.mul_plain(&x, u64::MAX),
        setup.evaluator.apply_lut(&x, |_| 16),
        setup.evaluator.apply_bivariate_lut(&x, &full, |x, _| x),
    ] {
        assert!(matches!(result, Err(SchemesError::CarryOverflow)));
    }
}

#[test]
fn another_key_does_not_decrypt() {
    let mut setup = Setup::new(toy_params(), 7);
    let other = Setup::new(toy_params(), 8);
    let correct = (0..64)
        .filter(|i| {
            let ciphertext = setup.encrypt(i % 4);
            other.decrypt(&ciphertext) == i % 4
        })
        .count();
    // A random phase decodes to a given value with probability 1/32.
    assert!(correct < 16, "{correct} of 64 decrypted under a wrong key");
}

#[test]
fn builder_rejects_insecure_and_malformed_parameters() {
    let valid = TfheParams::builder()
        .degree(2048)
        .modulus(18_014_398_509_309_953)
        .lwe(864, 20)
        .key_switch_decomposition(2, 8)
        .blind_rotation_decomposition(25, 1)
        .message_modulus(4)
        .carry_modulus(4)
        .require_128_bit_security();
    assert!(valid.clone().build().is_ok());
    assert!(valid.clone().degree(1024).build().is_err());
    assert!(valid.clone().lwe(863, 20).build().is_err());
    assert!(valid.clone().lwe(864, 21).build().is_err());
    assert!(valid.clone().message_modulus(3).build().is_err());
    assert!(valid.clone().carry_modulus(0).build().is_err());
    assert!(valid.clone().carry_modulus(1 << 60).build().is_err());
    assert!(valid
        .clone()
        .key_switch_decomposition(3, 8)
        .build()
        .is_err());
    assert!(valid.blind_rotation_decomposition(30, 2).build().is_err());
}

/// Eight standard deviations is a failure probability near `2^-50`.
#[test]
fn presets_leave_a_safe_estimated_margin() {
    let single = TfheParams::message_2_carry_2().unwrap();
    assert!(noise::bootstrap_margin_std_devs(&single, 1) > 8.0);
    let collective = TfheParams::message_2_carry_2_multiparty().unwrap();
    for parties in 2..=4 {
        assert!(noise::bootstrap_margin_std_devs(&collective, parties) > 8.0);
    }
    // The documented limit is real, not a round number.
    assert!(noise::bootstrap_margin_std_devs(&collective, 5) < 8.0);
}

#[test]
#[ignore = "128-bit parameters: run in release mode"]
fn secure_preset_is_correct_and_matches_the_noise_estimate() {
    let params = TfheParams::message_2_carry_2().unwrap();
    let mut setup = Setup::new(params.clone(), 9);
    let q = params.ciphertext_modulus();
    let mut squares = 0.0;
    let mut elapsed = std::time::Duration::ZERO;
    let count = 400;
    for i in 0..count {
        let (x, y) = (i % 4, (i / 4) % 4);
        let (cx, cy) = (setup.encrypt(x), setup.encrypt(y));
        let start = std::time::Instant::now();
        let product = setup.evaluator.mul(&cx, &cy).unwrap();
        elapsed += start.elapsed();
        assert_eq!(setup.decrypt(&product), x * y % 4);
        let error = setup.decryptor.decrypt_phase_error(&product).unwrap();
        squares += error * error;
    }
    let elapsed = elapsed.as_secs_f64() * 1e3 / count as f64;
    let measured = (squares / count as f64).sqrt();
    let estimated = noise::bootstrap_output_std_dev(&params, 1);
    println!(
        "bootstrap {elapsed:.1} ms, noise 2^{:.1} (estimate 2^{:.1}) of 2^{:.1}",
        measured.log2(),
        estimated.log2(),
        (q as f64).log2()
    );
    assert!((0.5..1.5).contains(&(measured / estimated)));
}
