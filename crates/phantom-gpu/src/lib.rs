//! Optional Vulkan acceleration for `phantom-fhe`.
//!
//! Runs the blind rotations that dominate TFHE bootstrapping on a GPU:
//!
//! ```no_run
//! # fn example(mut keys: phantom_schemes::tfhe::EvaluationKeys) {
//! match phantom_gpu::accelerate(keys.blind_rotation_mut()) {
//!     Ok(device) => println!("using {device}"),
//!     Err(error) => println!("using the CPU: {error}"),
//! }
//! # }
//! ```
//!
//! Nothing else changes. Results are bit for bit those of the CPU, which also
//! takes over if the GPU fails later on.
//!
//! # Batching
//!
//! A GPU takes nearly as long for one rotation as for 16, so it only pays off
//! when many threads bootstrap at once. Their rotations are collected into
//! batches of up to [`MAX_BATCH`]. Waiting threads are idle, so use more of
//! them than there are cores.
//!
//! # Trust
//!
//! The GPU sees only evaluation keys and ciphertexts, all of them public.
//! The crate is separate because it needs `unsafe` code and a Vulkan driver,
//! which the other crates do without.

mod tables;
mod vulkan;
mod worker;

use std::sync::Arc;

use phantom_lattice::rgsw::{BlindRotationKey, RotationAccelerator, RotationJob};

use worker::Worker;
pub use worker::MAX_BATCH;

/// Result alias for GPU operations.
pub type Result<T> = std::result::Result<T, GpuError>;

/// Errors from setting up or using a GPU.
#[derive(Debug, thiserror::Error)]
pub enum GpuError {
    /// The system has no Vulkan loader or no driver.
    #[error("Vulkan is not available: {0}")]
    NoVulkan(String),
    /// No device has the features and limits this key needs.
    #[error("no suitable GPU: {0}")]
    NoDevice(&'static str),
    /// There is no shader for these parameters.
    #[error("parameters not supported on the GPU: {0}")]
    Unsupported(&'static str),
    /// A Vulkan call failed.
    #[error("Vulkan error: {0}")]
    Vulkan(#[from] ash::vk::Result),
    /// The GPU computed something else than the CPU.
    #[error("the GPU failed its self-test")]
    SelfTest,
}

/// Uploads `key` to a GPU and makes its rotations run there. Returns the
/// device's name. On an error, `key` keeps using the CPU.
///
/// The device must first reproduce a rotation done by the CPU.
pub fn accelerate(key: &mut BlindRotationKey) -> Result<String> {
    let worker = Worker::start(key)?;
    let job = self_test_job(key);
    let actual = worker.run(&job);
    let expected = key.run_on_cpu(job).map_err(|_| GpuError::SelfTest)?;
    if actual != Some(expected) {
        return Err(GpuError::SelfTest);
    }
    let device = worker.device().to_owned();
    key.set_accelerator(Some(Arc::new(worker)));
    Ok(device)
}

/// Returns a job with varied inputs, including the extreme ones.
fn self_test_job(key: &BlindRotationKey) -> RotationJob {
    let params = key.params();
    let (n, q) = (params.ring().degree(), params.ring().moduli()[0].value());
    let spread = |i: usize| (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    RotationJob {
        accumulator: [
            (0..n).map(|i| spread(i + 1) % q).collect(),
            (0..n).map(|i| [0, 1, q / 2, q - 1][i % 4]).collect(),
        ],
        exponents: (0..params.lwe().dimension())
            .map(|i| match i {
                0 => 0,
                1 => 2 * n as u32 - 1,
                i => (spread(i) >> 32) as u32 % (2 * n as u32),
            })
            .collect(),
    }
}
