//! Bootstraps per second on the CPU and the GPU, at the 128-bit single-key
//! preset: `cargo run --release -p phantom-gpu --example throughput [threads]`

use std::sync::Arc;
use std::time::Instant;

use phantom_gpu::{accelerate, MAX_BATCH};
use phantom_schemes::tfhe::{Ciphertext, Evaluator, TfheContext, TfheParams};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cores = std::thread::available_parallelism()?.get();
    let cpu_threads = match std::env::args().nth(1) {
        Some(threads) => threads.parse()?,
        None => cores,
    };
    let params = TfheParams::message_2_carry_2()?;
    let context = TfheContext::new(params.clone());
    // A fixed seed is fine for a benchmark, and only there.
    let mut rng = ChaCha20Rng::from_seed([0; 32]);
    let pair = context.keygen().generate_keypair(&mut rng)?;
    let mut keys = context
        .keygen()
        .generate_evaluation_keys(&pair.secret, &mut rng)?;
    let input = context
        .secret_key_encryptor(&pair.secret)
        .encrypt(&context.encoder().encode_u64(1)?, &mut rng)?;

    let cpu = Evaluator::new(params.clone(), Arc::new(keys.clone()));
    measure("CPU", &cpu, &input, cpu_threads);
    drop(cpu);
    println!("GPU: {}", accelerate(keys.blind_rotation_mut())?);
    let gpu = Evaluator::new(params, Arc::new(keys));
    for threads in [1, 16, 32, MAX_BATCH, 2 * MAX_BATCH] {
        measure("GPU", &gpu, &input, threads);
    }
    Ok(())
}

fn measure(name: &str, evaluator: &Evaluator, input: &Ciphertext, threads: usize) {
    const ROUNDS: usize = 6;
    let start = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                for _ in 0..ROUNDS {
                    evaluator.refresh(input).expect("valid input");
                }
            });
        }
    });
    let rate = (threads * ROUNDS) as f64 / start.elapsed().as_secs_f64();
    println!("{name}, {threads:3} threads: {rate:6.1} bootstraps/s");
}
