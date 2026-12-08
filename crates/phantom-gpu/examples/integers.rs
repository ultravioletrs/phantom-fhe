//! Time per operation on encrypted 32-bit integers, on one thread, all cores
//! and the GPU, at the 128-bit single-key preset:
//! `cargo run --release -p phantom-gpu --example integers`

use std::time::Instant;

use phantom_circuits::tfhe::{FheUint32, UintEvaluator};
use phantom_gpu::{accelerate, MAX_BATCH};
use phantom_schemes::tfhe::{TfheContext, TfheParams};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn main() -> Result<(), Error> {
    let params = TfheParams::message_2_carry_2()?;
    let context = TfheContext::new(params.clone());
    // A fixed seed is fine for a benchmark, and only there.
    let mut rng = ChaCha20Rng::from_seed([0; 32]);
    let pair = context.keygen().generate_keypair(&mut rng)?;
    let mut keys = context
        .keygen()
        .generate_evaluation_keys(&pair.secret, &mut rng)?;
    let (encoder, encryptor) = (context.encoder(), context.encryptor(pair.public));
    let decryptor = context.decryptor(pair.secret);
    let (x, y) = (3_000_000_019u64, 2_500_000_001u64);
    let a = FheUint32::encrypt(x, &encoder, &encryptor, &mut rng)?;
    let b = FheUint32::encrypt(y, &encoder, &encryptor, &mut rng)?;

    let measure = |name: &str, threads: usize, eval: &UintEvaluator| -> Result<(), Error> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()?;
        pool.install(|| {
            let check = |result: &FheUint32, expected: u64| -> Result<(), Error> {
                let actual = result.decrypt(&encoder, &decryptor)?;
                assert_eq!(actual, expected & u64::from(u32::MAX));
                Ok(())
            };
            let start = Instant::now();
            let sum = eval.add(&a, &b)?;
            let add = start.elapsed();
            let less = eval.lt(&a, &b)?;
            let lt = start.elapsed() - add;
            let smaller = eval.select(&less, &a, &b)?;
            let select = start.elapsed() - add - lt;
            let product = eval.mul(&a, &b)?;
            let mul = start.elapsed() - add - lt - select;
            check(&sum, x + y)?;
            check(&smaller, x.min(y))?;
            check(&product, x.wrapping_mul(y))?;
            println!("{name}: + {add:.2?}, < {lt:.2?}, select {select:.2?}, * {mul:.2?}");
            Ok(())
        })
    };
    let cores = std::thread::available_parallelism()?.get();
    let cpu = UintEvaluator::new(&params, context.evaluator(keys.clone()))?;
    measure("CPU, 1 thread", 1, &cpu)?;
    measure(&format!("CPU, {cores} threads"), cores, &cpu)?;
    drop(cpu);
    let device = accelerate(keys.blind_rotation_mut())?;
    let gpu = UintEvaluator::new(&params, context.evaluator(keys))?;
    measure(&device, 2 * MAX_BATCH, &gpu)
}
