//! Encrypted integers against native arithmetic.
//!
//! Uses a small *insecure* parameter set. The 128-bit preset is exercised by
//! `cargo run --release -p phantom-gpu --example integers`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use phantom_circuits::tfhe::{FheBool, FheUint, FheUint32, FheUint64, FheUint8, UintEvaluator};
use phantom_circuits::CircuitsError;
use phantom_lattice::rgsw::{RotationAccelerator, RotationJob};
use phantom_schemes::tfhe::{
    Decryptor, Encryptor, IntegerEncoder, TfheContext, TfheParams, TfheParamsBuilder,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

/// Counts bootstraps and leaves them to the CPU.
#[derive(Debug, Default)]
struct Counter(AtomicUsize);

impl RotationAccelerator for Counter {
    fn run(&self, _: &RotationJob) -> Option<[Vec<u64>; 2]> {
        self.0.fetch_add(1, Ordering::Relaxed);
        None
    }
}

struct Setup {
    bootstraps: Arc<Counter>,
    encoder: IntegerEncoder,
    encryptor: Encryptor,
    decryptor: Decryptor,
    evaluator: UintEvaluator,
    rng: ChaCha20Rng,
    turn: usize,
}

fn toy_params() -> TfheParamsBuilder {
    TfheParams::builder()
        .degree(256)
        .modulus(134_111_233 * 134_176_769)
        .lwe(16, 20)
        .key_switch_decomposition(2, 8)
        .blind_rotation_decomposition(15, 2)
        .message_modulus(4)
        .carry_modulus(4)
}

impl Setup {
    fn new(seed: u8) -> Self {
        let params = toy_params().build().unwrap();
        let context = TfheContext::new(params.clone());
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let pair = context.keygen().generate_keypair(&mut rng).unwrap();
        let mut keys = context
            .keygen()
            .generate_evaluation_keys(&pair.secret, &mut rng)
            .unwrap();
        let bootstraps = Arc::new(Counter::default());
        keys.blind_rotation_mut()
            .set_accelerator(Some(bootstraps.clone()));
        Self {
            bootstraps,
            encoder: context.encoder(),
            encryptor: context.encryptor(pair.public),
            decryptor: context.decryptor(pair.secret),
            evaluator: UintEvaluator::new(&params, context.evaluator(keys)).unwrap(),
            rng,
            turn: 0,
        }
    }

    fn encrypt<const BITS: u32>(&mut self, value: u64) -> FheUint<BITS> {
        FheUint::encrypt(value, &self.encoder, &self.encryptor, &mut self.rng).unwrap()
    }

    fn decrypt<const BITS: u32>(&self, value: &FheUint<BITS>) -> u64 {
        value.decrypt(&self.encoder, &self.decryptor).unwrap()
    }

    fn decrypt_bool(&self, value: &FheBool) -> bool {
        value.decrypt(&self.encoder, &self.decryptor).unwrap()
    }

    /// Checks every operation on two operands. Calls take turns between
    /// encrypting both, only the first, and only the second.
    fn check<const BITS: u32>(&mut self, x: u64, y: u64) {
        let mask = u64::MAX >> (64 - BITS);
        self.turn += 1;
        let [a, b] = [(x, 2), (y, 1)].map(|(value, constant_turn)| {
            if self.turn % 3 == constant_turn {
                self.evaluator.constant::<BITS>(value).unwrap()
            } else {
                self.encrypt(value)
            }
        });
        let (a, b) = (&a, &b);
        let eval = &self.evaluator;
        let number =
            |result: phantom_circuits::Result<FheUint<BITS>>| self.decrypt(&result.unwrap());
        let case = format!("{x} and {y} with {BITS} bits");
        assert_eq!(number(eval.add(a, b)), x.wrapping_add(y) & mask, "{case}");
        assert_eq!(number(eval.sub(a, b)), x.wrapping_sub(y) & mask, "{case}");
        assert_eq!(number(eval.mul(a, b)), x.wrapping_mul(y) & mask, "{case}");
        let less = eval.lt(a, b).unwrap();
        assert_eq!(self.decrypt_bool(&less), x < y, "{case}");
        assert_eq!(self.decrypt_bool(&eval.le(a, b).unwrap()), x <= y, "{case}");
        assert_eq!(self.decrypt_bool(&eval.eq(a, b).unwrap()), x == y, "{case}");
        assert_eq!(number(eval.select(&less, a, b)), x.min(y), "{case}");
    }
}

#[test]
fn small_integers_match_exhaustively() {
    let mut setup = Setup::new(1);
    for x in 0..16 {
        for y in 0..16 {
            setup.check::<4>(x, y);
        }
    }
    for (x, y) in [(0, 0), (1, 3), (3, 1), (2, 2)] {
        setup.check::<2>(x, y);
    }
}

#[test]
fn wide_integers_match_on_edge_cases_and_random_values() {
    let mut setup = Setup::new(2);
    let max = u64::from(u32::MAX);
    for (x, y) in [
        (0, 0),
        (max, 1),
        (1, max),
        (max, max),
        (0x5555_5555, 0xaaaa_aaab),
        (1 << 31, (1 << 31) - 1),
    ] {
        setup.check::<32>(x, y);
    }
    for _ in 0..3 {
        let (x, y) = (setup.rng.next_u64(), setup.rng.next_u64());
        setup.check::<8>(x & 0xff, y & 0xff);
        setup.check::<32>(x & max, y & max);
    }
    let x = setup.rng.next_u64();
    setup.check::<64>(x, u64::MAX);
}

#[test]
fn a_filtered_sum_matches() {
    let mut setup = Setup::new(3);
    // SELECT SUM(amount) WHERE amount >= 1000 AND region = 7
    let rows: Vec<(u64, u64)> = (0..20)
        .map(|_| {
            let amount = u64::from(setup.rng.next_u32());
            (amount >> (amount % 32), setup.rng.next_u64() % 2 + 7)
        })
        .collect();
    let encrypted: Vec<(FheUint32, FheUint8)> = rows
        .iter()
        .map(|&(amount, region)| (setup.encrypt(amount), setup.encrypt(region)))
        .collect();
    let eval = &setup.evaluator;
    let (limit, region) = (eval.constant(1000).unwrap(), eval.constant(7).unwrap());
    let zero = eval.constant(0).unwrap();
    let kept: Vec<_> = encrypted
        .iter()
        .map(|(amount, r)| {
            let large = eval.not(&eval.lt(amount, &limit).unwrap()).unwrap();
            let here = eval.eq(r, &region).unwrap();
            let matches = eval.and(&large, &here).unwrap();
            eval.select(&matches, amount, &zero).unwrap()
        })
        .collect();
    let sum = eval.sum(&kept.iter().collect::<Vec<_>>()).unwrap();
    let expected = rows.iter().filter(|row| row.0 >= 1000 && row.1 == 7);
    let expected = expected.fold(0u32, |sum, row| sum.wrapping_add(row.0 as u32));
    assert_eq!(setup.decrypt(&sum), u64::from(expected));
}

#[test]
fn long_chains_of_selections_keep_noise_bounded() {
    let mut setup = Setup::new(4);
    let mut largest = setup.encrypt::<8>(0);
    let mut expected = 0;
    for _ in 0..40 {
        let value = setup.rng.next_u64() & 0xff;
        let next = setup.encrypt(value);
        let eval = &setup.evaluator;
        let larger = eval.lt(&largest, &next).unwrap();
        largest = eval.select(&larger, &next, &largest).unwrap();
        // Uses the result at its noisiest, too.
        let square = eval.mul(&largest, &largest).unwrap();
        expected = expected.max(value);
        assert_eq!(setup.decrypt(&largest), expected);
        assert_eq!(setup.decrypt(&square), (expected * expected) & 0xff);
    }
}

#[test]
fn operations_cost_what_their_documentation_says() {
    let mut setup = Setup::new(7);
    let (a, b) = (setup.encrypt::<32>(123_456), setup.encrypt::<32>(654_321));
    let (eval, counter) = (&setup.evaluator, &setup.bootstraps.0);
    let condition = eval.lt(&a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 31);
    eval.le(&a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 31);
    eval.eq(&a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 19);
    eval.add(&a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 59);
    eval.sub(&a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 59);
    eval.mul(&a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 464);
    eval.select(&condition, &a, &b).unwrap();
    assert_eq!(counter.swap(0, Ordering::Relaxed), 16);
}

#[test]
fn booleans_follow_their_truth_tables() {
    let mut setup = Setup::new(5);
    for (x, y) in [(false, false), (false, true), (true, false), (true, true)] {
        let [a, b] = [x, y].map(|value| {
            FheBool::encrypt(value, &setup.encoder, &setup.encryptor, &mut setup.rng).unwrap()
        });
        let eval = &setup.evaluator;
        assert_eq!(setup.decrypt_bool(&eval.and(&a, &b).unwrap()), x && y);
        assert_eq!(setup.decrypt_bool(&eval.or(&a, &b).unwrap()), x || y);
        assert_eq!(setup.decrypt_bool(&eval.not(&a).unwrap()), !x);
    }
}

#[test]
fn invalid_inputs_are_rejected() {
    let mut setup = Setup::new(6);
    let eval = &setup.evaluator;
    assert!(eval.constant::<8>(256).is_err());
    assert!(eval.constant::<64>(u64::MAX).is_ok());
    let digits = setup.encrypt::<32>(5).digits().to_vec();
    assert!(FheUint32::from_digits(digits.clone()).is_ok());
    assert!(matches!(
        FheUint64::from_digits(digits),
        Err(CircuitsError::DimensionMismatch)
    ));
    let plaintext = setup.encoder.encode_full(9).unwrap();
    let wide = setup.encryptor.encrypt(&plaintext, &mut setup.rng).unwrap();
    assert!(FheBool::from_ciphertext(wide.clone()).is_err());
    assert!(FheUint::<2>::from_digits(vec![wide]).is_err());

    let params = toy_params().carry_modulus(2).build().unwrap();
    let context = TfheContext::new(params.clone());
    let pair = context.keygen().generate_keypair(&mut setup.rng).unwrap();
    let keys = context
        .keygen()
        .generate_evaluation_keys(&pair.secret, &mut setup.rng)
        .unwrap();
    assert!(UintEvaluator::new(&params, context.evaluator(keys)).is_err());
}
