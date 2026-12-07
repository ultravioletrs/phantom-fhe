//! TFHE scheme tests.
//!
//! Functional tests use a small *insecure* parameter set so they stay fast in
//! debug builds. The 128-bit preset is exercised by the ignored test at the
//! end: `cargo test --release -p phantom-schemes --test phase19_tfhe -- --ignored`.

use phantom_schemes::serialization::{
    decode_tfhe_ciphertext, decode_tfhe_evaluation_keys, decode_tfhe_params,
    encode_tfhe_ciphertext, encode_tfhe_evaluation_keys, encode_tfhe_params,
};
use phantom_schemes::tfhe::{
    noise, Ciphertext, Decryptor, Encryptor, Evaluator, TfheContext, TfheParams, TfheSecretKey,
};
use phantom_schemes::SchemesError;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

struct Setup {
    context: TfheContext,
    secret: TfheSecretKey,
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
            decryptor: context.decryptor(pair.secret.clone()),
            secret: pair.secret,
            evaluator: context.evaluator(keys),
            context,
            rng,
        }
    }

    fn encrypt(&mut self, message: u64) -> Ciphertext {
        let plaintext = self.context.encoder().encode_u64(message).unwrap();
        self.encryptor.encrypt(&plaintext, &mut self.rng).unwrap()
    }

    fn encrypt_full(&mut self, value: u64) -> Ciphertext {
        let plaintext = self.context.encoder().encode_full(value).unwrap();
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
fn encrypted_tables_are_read_at_encrypted_indices() {
    let mut setup = Setup::new(toy_params(), 10);
    let values: Vec<u64> = (0..16).map(|i| (5 * i + 2) % 16).collect();
    let entries: Vec<_> = values.iter().map(|&v| setup.encrypt_full(v)).collect();
    for len in [1, 2, 5, 16] {
        let table = setup
            .evaluator
            .build_table(&entries[..len].iter().collect::<Vec<_>>())
            .unwrap();
        for index in 0..16 {
            let encrypted_index = setup.encrypt_full(index as u64);
            let entry = setup.evaluator.lookup(&encrypted_index, &table).unwrap();
            let expected = values[..len].get(index).copied().unwrap_or(0);
            assert_eq!(setup.decrypt(&entry), expected, "len={len} index={index}");
        }
    }
    let too_many = vec![&entries[0]; 17];
    assert!(setup.evaluator.build_table(&too_many).is_err());
}

#[test]
fn the_function_applied_can_be_secret() {
    let mut setup = Setup::new(toy_params(), 14);
    let functions: [fn(u64, u64) -> u64; 4] = [
        |x, y| (x + y) % 4,
        |x, y| x & y,
        |x, y| x ^ y,
        |x, y| u64::from(x < y),
    ];
    let tables = functions.map(|f| (0..16).map(|i| f(i / 4, i % 4)).collect::<Vec<_>>());
    for selector in 0..16 {
        let index = setup.encrypt_full(selector);
        let one_hot = setup.evaluator.one_hot(&index).unwrap();
        for (i, bit) in one_hot.bits().iter().enumerate() {
            assert_eq!(setup.decrypt(bit), u64::from(i as u64 == selector));
        }
        let table = setup.evaluator.choose_table(&one_hot, &tables).unwrap();
        for input in 0..16 {
            let input_ct = setup.encrypt_full(input);
            let output = setup.evaluator.lookup(&input_ct, &table).unwrap();
            let expected = tables
                .get(selector as usize)
                .map_or(0, |t| t[input as usize]);
            assert_eq!(setup.decrypt(&output), expected);
        }
    }
}

#[test]
fn encrypted_writes_change_only_the_selected_cell() {
    let mut setup = Setup::new(toy_params(), 11);
    let mut values: Vec<u64> = (0..12).map(|i| i % 4).collect();
    let mut cells: Vec<_> = values.iter().map(|&v| setup.encrypt(v)).collect();
    for step in 0..60u64 {
        // Indices 12..16 are past the end and must leave every cell alone.
        let (index, value) = (step * 7 % 16, step * 3 % 4);
        let (encrypted_index, new) = (setup.encrypt_full(index), setup.encrypt(value));
        let eval = &setup.evaluator;
        let table = eval.build_table(&cells.iter().collect::<Vec<_>>()).unwrap();
        let old = eval.lookup(&encrypted_index, &table).unwrap();
        let mut slots: Vec<_> = cells.iter_mut().collect();
        eval.write(&encrypted_index, &mut slots, &old, &new)
            .unwrap();
        if let Some(slot) = values.get_mut(index as usize) {
            *slot = value;
        }
        let decrypted: Vec<u64> = cells.iter().map(|cell| setup.decrypt(cell)).collect();
        assert_eq!(decrypted, values, "step={step}");
    }
    // Independent noise adds in variance: about sqrt(60), far below 60.
    let weight = cells[0].noise_weight();
    assert!((7.0..9.0).contains(&weight), "{weight}");
    let fresh = setup.evaluator.refresh(&cells[0]).unwrap();
    assert_eq!(fresh.noise_weight(), 1.0);
    assert_eq!(setup.decrypt(&fresh), values[0]);
}

#[test]
fn evaluator_rebuilt_from_bytes_gives_the_same_results() {
    let mut setup = Setup::new(toy_params(), 12);
    let params_bytes = encode_tfhe_params(setup.context.params()).unwrap();
    let params = decode_tfhe_params(&params_bytes).unwrap();
    assert_eq!(encode_tfhe_params(&params).unwrap(), params_bytes);

    let pair = setup
        .context
        .keygen()
        .generate_evaluation_keys(&setup.secret, &mut setup.rng)
        .unwrap();
    let key_bytes = encode_tfhe_evaluation_keys(&pair).unwrap();
    let keys = decode_tfhe_evaluation_keys(&params, &key_bytes).unwrap();
    assert_eq!(encode_tfhe_evaluation_keys(&keys).unwrap(), key_bytes);

    let (x, y) = (setup.encrypt(2), setup.encrypt(3));
    let host = TfheContext::new(params.clone()).evaluator(keys);
    let [x, y] = [x, y].map(|c| {
        let bytes = encode_tfhe_ciphertext(&c).unwrap();
        let decoded = decode_tfhe_ciphertext(&params, &bytes).unwrap();
        assert_eq!(decoded, c);
        decoded
    });
    assert_eq!(setup.decrypt(&host.mul(&x, &y).unwrap()), 2);
}

#[test]
fn golden_encodings_are_stable() {
    let params = toy_params();
    let mut expected = b"TFHEPR01\x01\0".to_vec();
    expected.extend(512u64.to_le_bytes());
    expected.extend(18014398509309953u64.to_le_bytes());
    expected.extend(24u64.to_le_bytes());
    expected.extend(20u32.to_le_bytes());
    for (base_log, levels) in [(2u32, 8u64), (15, 2)] {
        expected.extend(base_log.to_le_bytes());
        expected.extend(levels.to_le_bytes());
    }
    expected.extend([4u64, 4].map(u64::to_le_bytes).concat());
    assert_eq!(encode_tfhe_params(&params).unwrap(), expected);

    let setup = Setup::new(params.clone(), 15);
    let one = setup.evaluator.trivial(1).unwrap();
    let mut expected = b"TFHECT01\x01\0".to_vec();
    expected.extend(1u64.to_le_bytes());
    expected.extend(0f64.to_bits().to_le_bytes());
    let scale = (params.ciphertext_modulus() + 16) / 32;
    expected.extend(scale.to_le_bytes());
    expected.extend([0; 8 * 512]);
    assert_eq!(encode_tfhe_ciphertext(&one).unwrap(), expected);
}

#[test]
fn malformed_encodings_are_rejected() {
    let mut setup = Setup::new(toy_params(), 13);
    let params = setup.context.params().clone();
    let params_bytes = encode_tfhe_params(&params).unwrap();
    let ciphertext = encode_tfhe_ciphertext(&setup.encrypt(1)).unwrap();
    let decode = |bytes: &[u8]| decode_tfhe_ciphertext(&params, bytes);

    assert!(decode(&ciphertext).is_ok());
    assert!(decode(&params_bytes).is_err(), "wrong domain");
    assert!(decode(&ciphertext[..ciphertext.len() - 1]).is_err());
    assert!(decode(&[&ciphertext[..], &[0]].concat()).is_err());
    assert!(decode_tfhe_params(&params_bytes[..20]).is_err());
    assert!(decode_tfhe_evaluation_keys(&params, &ciphertext).is_err());
    let header = ciphertext.len() - 8 * (3 + params.ring().degree());
    let patched = |offset: usize, value: u64| {
        let mut bytes = ciphertext.clone();
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        bytes
    };
    assert!(decode(&patched(header, 16)).is_err(), "bound too large");
    let nan = f64::NAN.to_bits();
    assert!(decode(&patched(header + 8, nan)).is_err(), "noise NaN");
    assert!(
        decode(&patched(header + 16, u64::MAX)).is_err(),
        "unreduced"
    );
    let mut version = ciphertext.clone();
    version[8] ^= 0xff;
    assert!(decode(&version).is_err(), "wrong version");
}

proptest::proptest! {
    #[test]
    fn decoding_arbitrary_bytes_never_panics(
        bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..256)
    ) {
        let params = toy_params();
        for tag in [&b""[..], b"TFHEPR01\x01\0", b"TFHECT01\x01\0", b"TFHEEK01\x01\0"] {
            let input = [tag, &bytes].concat();
            let _ = decode_tfhe_params(&input);
            let _ = decode_tfhe_ciphertext(&params, &input);
            let _ = decode_tfhe_evaluation_keys(&params, &input);
        }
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

    // The weights claimed for encrypted-table operations must hold as well.
    let mut ratios = [0.0; 4];
    let rounds = 24;
    for round in 0..rounds {
        let index = setup.encrypt_full(round % 16);
        let inputs: Vec<_> = (0..16).map(|i| setup.encrypt(i % 4)).collect();
        let eval = &setup.evaluator;
        let mut cells: Vec<_> = inputs.iter().map(|c| eval.refresh(c).unwrap()).collect();
        let new = cells[(round as usize + 5) % 16].clone();
        let table = eval.build_table(&cells.iter().collect::<Vec<_>>()).unwrap();
        let old = eval.lookup(&index, &table).unwrap();
        assert_eq!(setup.decrypt(&old), round % 4);
        let mut slots: Vec<_> = cells.iter_mut().collect();
        eval.write(&index, &mut slots, &old, &new).unwrap();
        let one_hot = eval.one_hot(&index).unwrap();
        let written = cells[round as usize % 16].clone();
        assert_eq!(setup.decrypt(&written), setup.decrypt(&new));
        let groups = [&[old][..], &[written], &cells[..], one_hot.bits()];
        for (ratio, group) in ratios.iter_mut().zip(groups) {
            for c in group {
                let error = setup.decryptor.decrypt_phase_error(c).unwrap();
                let claimed = c.noise_weight() * estimated;
                *ratio += (error / claimed).powi(2) / (group.len() * rounds as usize) as f64;
            }
        }
    }
    let [lookup, written, cells, one_hot] = ratios.map(f64::sqrt);
    println!("noise over claim: lookup {lookup:.2}, written {written:.2}, cells {cells:.2}, one-hot {one_hot:.2}");
    assert!(ratios.iter().all(|ratio| ratio.sqrt() < 1.5), "{ratios:?}");
}
