//! GPU results against the CPU. Skipped on machines without a suitable GPU.

use std::sync::Arc;

use phantom_gpu::{accelerate, GpuError};
use phantom_lattice::lwe::{LweParams, LweSecretKey};
use phantom_lattice::rgsw::{
    BlindRotationContribution, BlindRotationKey, BlindRotationParams, GadgetDecompositionParams,
};
use phantom_lattice::rlwe::{KeyGenerator, RlweParams, SecretDistribution};
use phantom_ring::{Degree, Modulus, Ring};
use phantom_schemes::tfhe::{Evaluator, TfheContext, TfheParams};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// Returns whether there is a GPU. Any other failure is a bug.
fn available(result: phantom_gpu::Result<String>) -> bool {
    match result {
        Ok(device) => {
            println!("testing on {device}");
            true
        }
        Err(error @ (GpuError::NoVulkan(_) | GpuError::NoDevice(_))) => {
            println!("skipped: {error}");
            false
        }
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn concurrent_bootstraps_match_the_cpu() {
    let params = TfheParams::message_2_carry_2().unwrap();
    let context = TfheContext::new(params.clone());
    let mut rng = ChaCha20Rng::from_seed([81; 32]);
    let pair = context.keygen().generate_keypair(&mut rng).unwrap();
    let keys = context
        .keygen()
        .generate_evaluation_keys(&pair.secret, &mut rng)
        .unwrap();
    let mut gpu_keys = keys.clone();
    if !available(accelerate(gpu_keys.blind_rotation_mut())) {
        return;
    }
    let cpu = Evaluator::new(params.clone(), Arc::new(keys));
    let gpu = Evaluator::new(params, Arc::new(gpu_keys));
    let encryptor = context.secret_key_encryptor(&pair.secret);
    let inputs: Vec<_> = (0..16)
        .map(|value| {
            let plaintext = context.encoder().encode_full(value).unwrap();
            encryptor.encrypt(&plaintext, &mut rng).unwrap()
        })
        .collect();

    // Lookups in public and encrypted tables, and a scatter.
    let entries: Vec<_> = inputs.iter().rev().collect();
    let table = cpu.build_table(&entries).unwrap();
    std::thread::scope(|scope| {
        for input in &inputs {
            let (cpu, gpu, table) = (&cpu, &gpu, &table);
            scope.spawn(move || {
                let square = |x| x * x % 16;
                let run = |evaluator: &Evaluator| evaluator.apply_lut(input, square).unwrap();
                assert_eq!(run(gpu), run(cpu));
            });
            scope.spawn(move || {
                let run = |evaluator: &Evaluator| evaluator.lookup(input, table).unwrap();
                assert_eq!(run(gpu), run(cpu));
            });
        }
    });
    let one_hot = |evaluator: &Evaluator| evaluator.one_hot(&inputs[5]).unwrap().bits().to_vec();
    assert_eq!(one_hot(&gpu), one_hot(&cpu));
}

/// Covers the collective preset's ring and gadget. The LWE dimension is tiny
/// because a full collective key takes about a gigabyte.
#[test]
fn every_supported_shape_passes_the_self_test() {
    let mut rng = ChaCha20Rng::from_seed([82; 32]);
    // Primes, and the presets' products of two primes.
    let (q54, q60) = (18_014_398_509_309_953, 1_152_921_504_606_830_593);
    let (pq54, pq60) = (134_111_233 * 134_176_769, 1_073_668_097 * 1_073_692_673);
    for (degree, modulus, base_log, levels, parties) in [
        (2048, q54, 25, 1, 2),
        (2048, q54, 15, 2, 1),
        (4096, q60, 25, 1, 1),
        (4096, q60, 10, 4, 1),
        (4096, q60, 10, 4, 3),
        (2048, pq54, 25, 1, 2),
        (2048, pq54, 15, 2, 1),
        (4096, pq54, 25, 1, 1),
        (2048, pq60, 25, 1, 1),
        (4096, pq60, 10, 4, 1),
        (4096, pq60, 10, 4, 3),
    ] {
        let modulus = Modulus::new(modulus).unwrap();
        let ring = Ring::new_ntt(Degree::new(degree).unwrap(), vec![modulus]).unwrap();
        let rlwe = RlweParams::new(ring).unwrap();
        let lwe = LweParams::new(24, 20).unwrap();
        let gadget = GadgetDecompositionParams::new(base_log, levels).unwrap();
        let params = BlindRotationParams::new(&rlwe, lwe, gadget).unwrap();
        let secret =
            KeyGenerator::new(rlwe).generate_secret_key(&mut rng, SecretDistribution::Ternary);
        let contributions = (0..parties)
            .map(|_| {
                let bits = LweSecretKey::generate(lwe, &mut rng);
                BlindRotationContribution::with_secret_key(&params, &bits, &secret, &mut rng)
                    .unwrap()
            })
            .collect();
        let mut key = BlindRotationKey::new(params, contributions).unwrap();
        println!("degree {degree}, {levels} levels of {base_log} bits, {parties} parties");
        if !available(accelerate(&mut key)) {
            return;
        }
    }
}
