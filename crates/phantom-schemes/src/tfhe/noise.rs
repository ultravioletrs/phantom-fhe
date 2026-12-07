//! Heuristic average-case noise estimates for TFHE bootstrapping.
//!
//! These use the usual independence heuristic, treating every error term as
//! an independent centred variable and adding variances. They are estimates
//! for choosing parameters, not worst-case bounds. `parties` is one for keys
//! from [`super::TfheKeyGenerator`] and the number of contributors for
//! collective keys, whose rows are public-key encryptions and so noisier.

use phantom_lattice::security::STANDARD_ERROR_STD_DEV;

use super::TfheParams;

const ERROR_VARIANCE: f64 = STANDARD_ERROR_STD_DEV * STANDARD_ERROR_STD_DEV;
const TERNARY_VARIANCE: f64 = 2.0 / 3.0;

/// Standard deviation of a bootstrap output's noise, modulo `Q`.
pub fn bootstrap_output_std_dev(params: &TfheParams, parties: usize) -> f64 {
    let (n, q) = (
        params.ring().degree() as f64,
        params.ciphertext_modulus() as f64,
    );
    let parties_f = parties as f64;
    let gadget = params.blind_rotation_decomposition();
    let (base, levels) = (gadget.base() as f64, gadget.levels() as f64);
    let secret_variance = TERNARY_VARIANCE * parties_f;

    let row = if parties == 1 {
        ERROR_VARIANCE
    } else {
        // u*e_pk + e_0 + e_1*z
        ERROR_VARIANCE * (1.0 + n * TERNARY_VARIANCE * parties_f + n * secret_variance)
    };
    // The factor two is the norm of X^a - 1.
    let digits = 2.0 * (2.0 * levels * n * base * base / 12.0) * row;
    // Rounding only contributes where the key bit is one: 2 * 1/2.
    let step = q / base.powf(levels);
    let rounding = step * step / 12.0 * (1.0 + n * secret_variance);

    (params.lwe_params().dimension() as f64 * parties_f * (digits + rounding)).sqrt()
}

/// Distance from a value's exact phase to a wrong table entry, in standard
/// deviations of the noise blind rotation sees, for the noisiest input the
/// evaluator accepts.
pub fn bootstrap_margin_std_devs(params: &TfheParams, parties: usize) -> f64 {
    let n = params.ring().degree() as f64;
    let p = params.plaintext_modulus() as f64;
    let parties_f = parties as f64;
    let lwe = params.lwe_params();
    let gadget = params.key_switch_decomposition();
    let (base, levels) = (gadget.base() as f64, gadget.levels() as f64);
    let secret_variance = TERNARY_VARIANCE * parties_f;

    // Everything below is relative to its own modulus.
    let input = params.max_noise_weight() * bootstrap_output_std_dev(params, parties)
        / params.ciphertext_modulus() as f64;
    let key_rows = n * levels * (base * base + 2.0) / 12.0 * ERROR_VARIANCE * parties_f
        / 4f64.powi(lwe.log_modulus() as i32);
    let key_rounding = base.powf(-2.0 * levels) / 12.0 * n * secret_variance;
    // A binary coefficient has variance 1/4 once its mean is removed.
    let rotation_rounding = (1.0 + lwe.dimension() as f64 * parties_f / 4.0) / 12.0 / (4.0 * n * n);

    let variance = input * input + key_rows + key_rounding + rotation_rounding;
    1.0 / (4.0 * p) / variance.sqrt()
}
