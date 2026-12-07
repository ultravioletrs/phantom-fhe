//! Small, deterministic examples that run on development parameters.

use std::error::Error;
use std::fmt;

use phantom_bootstrapping::ckks::{default_bootstrap_params, BootstrapKeyGenerator, Bootstrapper};
use phantom_circuits::bgv::PolynomialEvaluator as BgvPolynomialEvaluator;
use phantom_circuits::ckks::{DftDirection, DftEvaluator, InverseEvaluator};
use phantom_lattice::rgsw::GadgetDecompositionParams;
use phantom_lattice::rlwe::SecretKey;
use phantom_multiparty::common::{
    ParticipantId, ParticipantSet, ProtocolKind, ReplayGuard, SessionId, SessionState,
    ShareAggregator, ShareKind,
};
use phantom_multiparty::mpbgv;
use phantom_multiparty::mpckks;
use phantom_ring::rns::extension::embed_centered_coeffs;
use phantom_ring::{Degree, Modulus, Ring};
use phantom_schemes::bfv::{BfvContext, BfvParams};
use phantom_schemes::bgv::{BgvContext, BgvParams};
use phantom_schemes::ckks::{CkksContext, CkksParams, Complex64};
use phantom_schemes::tfhe::{TfheContext, TfheParams};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

/// Error type used by the runnable examples.
#[derive(Debug)]
pub struct ExampleError(String);

impl ExampleError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ExampleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for ExampleError {}

/// Compact output displayed by each example binary.
#[derive(Clone, Debug, PartialEq)]
pub struct ExampleOutput {
    /// Human-readable workflow name.
    pub name: &'static str,
    /// Values produced by the workflow.
    pub values: Vec<String>,
}

impl ExampleOutput {
    fn new(name: &'static str, values: impl IntoIterator<Item = impl ToString>) -> Self {
        Self {
            name,
            values: values.into_iter().map(|value| value.to_string()).collect(),
        }
    }
}

impl fmt::Display for ExampleOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.values.join(", "))
    }
}

/// Computes `max(x, y)` on encrypted values with TFHE programmable
/// bootstrapping, using public keys only. The parameters are far too small to
/// be secure; see [`TfheParams::message_2_carry_2`] for a 128-bit preset.
pub fn tfhe_basic() -> Result<ExampleOutput, ExampleError> {
    let params = TfheParams::builder()
        .degree(512)
        .modulus(18_014_398_509_309_953)
        .lwe(24, 20)
        .key_switch_decomposition(2, 8)
        .blind_rotation_decomposition(15, 2)
        .message_modulus(4)
        .carry_modulus(4)
        .build()?;
    let ctx = TfheContext::new(params);
    let mut rng = rng(19);
    let keygen = ctx.keygen();
    let keys = keygen.generate_keypair(&mut rng)?;
    let evaluator = ctx.evaluator(keygen.generate_evaluation_keys(&keys.secret, &mut rng)?);
    let encoder = ctx.encoder();
    let encryptor = ctx.encryptor(keys.public);
    let x = encryptor.encrypt(&encoder.encode_u64(1)?, &mut rng)?;
    let y = encryptor.encrypt(&encoder.encode_u64(3)?, &mut rng)?;

    let greater = evaluator.apply_bivariate_lut(&x, &y, |x, y| u64::from(x > y))?;
    let max = evaluator.select(&greater, &x, &y)?;

    let decrypted = ctx.decryptor(keys.secret).decrypt(&max)?;
    Ok(ExampleOutput::new(
        "tfhe_basic",
        [encoder.decode_u64(&decrypted)],
    ))
}

/// Runs a BFV encrypt/decrypt round trip.
pub fn bfv_basic() -> Result<ExampleOutput, ExampleError> {
    let ctx = BfvContext::new(bfv_params()?);
    let mut rng = rng(1);
    let keys = ctx.keygen()?.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let plaintext = encoder.encode_i64(&[-2, 3, 5, -6])?;
    let ciphertext = ctx.encryptor(keys.public)?.encrypt(&plaintext, &mut rng)?;
    let decrypted = ctx.decryptor(keys.secret)?.decrypt(&ciphertext)?;
    Ok(ExampleOutput::new(
        "bfv_basic",
        encoder.decode_i64(&decrypted)?[..4].iter(),
    ))
}

/// Demonstrates BFV batched unsigned slots.
pub fn bfv_batching() -> Result<ExampleOutput, ExampleError> {
    let ctx = BfvContext::new(bfv_params()?);
    let encoder = ctx.encoder();
    let decoded = encoder.decode_u64(&encoder.encode_u64(&[1, 18, 34, 8])?)?;
    Ok(ExampleOutput::new("bfv_batching", decoded[..4].iter()))
}

/// Demonstrates BFV rotation.
pub fn bfv_rotation() -> Result<ExampleOutput, ExampleError> {
    let ctx = BfvContext::new(bfv_params()?);
    let mut rng = rng(2);
    let keys = ctx.keygen()?.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let plaintext = encoder.encode_u64(&[1, 2, 3, 4])?;
    let ciphertext = ctx.encryptor(keys.public)?.encrypt(&plaintext, &mut rng)?;
    let rotated = ctx.evaluator()?.rotate_slots(&ciphertext, 1)?;
    let decrypted = ctx.decryptor(keys.secret)?.decrypt(&rotated)?;
    Ok(ExampleOutput::new(
        "bfv_rotation",
        encoder.decode_u64(&decrypted)?[..4].iter(),
    ))
}

/// Runs a BGV encrypt/decrypt round trip.
pub fn bgv_basic() -> Result<ExampleOutput, ExampleError> {
    let ctx = BgvContext::new(bgv_params()?);
    let mut rng = rng(3);
    let keys = ctx.keygen()?.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let plaintext = encoder.encode_u64(&[3, 4, 5, 6])?;
    let ciphertext = ctx.encryptor(keys.public)?.encrypt(&plaintext, &mut rng)?;
    let decrypted = ctx.decryptor(keys.secret)?.decrypt(&ciphertext)?;
    Ok(ExampleOutput::new(
        "bgv_basic",
        encoder.decode_u64(&decrypted)?[..4].iter(),
    ))
}

/// Evaluates a small BGV polynomial over slots.
pub fn bgv_polynomial() -> Result<ExampleOutput, ExampleError> {
    let params = bgv_params()?;
    let ctx = BgvContext::new(params.clone());
    let mut rng = rng(4);
    let keys = ctx.keygen()?.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let ciphertext = ctx
        .encryptor(keys.public)?
        .encrypt(&encoder.encode_u64(&[0, 1, 2, 3, 4])?, &mut rng)?;
    let output = BgvPolynomialEvaluator::new(params)?.evaluate(&ciphertext, &[5, 3, 2], None)?;
    let decrypted = ctx.decryptor(keys.secret)?.decrypt(&output)?;
    Ok(ExampleOutput::new(
        "bgv_polynomial",
        encoder.decode_u64(&decrypted)?[..5].iter(),
    ))
}

/// Runs a **real** BGV pipeline: encrypt, homomorphic add, homomorphic
/// multiply, real relinearization (classical gadget decomposition - see
/// `phantom_schemes::bgv::relinearization`'s own module doc comment for why
/// BGV needs a different construction from BFV's), then decrypt - unlike
/// [`bgv_basic`]/[`bgv_polynomial`] above, which still use the transparent
/// (no real cryptographic content) path every other example and the
/// multiparty/circuits consumers still rely on.
pub fn bgv_real_basic() -> Result<ExampleOutput, ExampleError> {
    let ctx = BgvContext::new(bgv_real_params()?);
    let mut rng = rng(10);
    let keygen = ctx.keygen()?;
    let keys = keygen.generate_keypair_real(&mut rng)?;
    let encoder = ctx.encoder();
    let encryptor = ctx.real_secret_key_encryptor(keys.secret.clone());
    let decryptor = ctx.decryptor(keys.secret.clone())?;
    let evaluator = ctx.evaluator()?;

    let a_pt = encoder.encode_u64(&[2, 4, 6, 8])?;
    let b_pt = encoder.encode_u64(&[1, 3, 5, 7])?;
    let a_ct = encryptor.encrypt(&a_pt, &mut rng)?;
    let b_ct = encryptor.encrypt(&b_pt, &mut rng)?;

    let sum = evaluator.add(&a_ct, &b_ct)?;
    let decrypted_sum = decryptor.decrypt(&sum)?;

    let product = evaluator.mul(&a_ct, &b_ct, None)?;
    let decomposition_params = GadgetDecompositionParams::new(8, 7)?;
    let relin_key =
        keygen.generate_relinearization_key_real(&keys.secret, decomposition_params, &mut rng)?;
    let relinearized = evaluator.relinearize_real(&product, &relin_key)?;
    let decrypted_product = decryptor.decrypt(&relinearized)?;

    Ok(ExampleOutput::new(
        "bgv_real_basic",
        [
            format!("sum={:?}", &encoder.decode_u64(&decrypted_sum)?[..4]),
            format!(
                "product={:?}",
                &encoder.decode_u64(&decrypted_product)?[..4]
            ),
        ],
    ))
}

/// Runs a **real** BFV pipeline: encrypt, homomorphic add, homomorphic
/// multiply (tensor-and-rescale - see `phantom_schemes::bfv::Evaluator::mul_real`'s
/// own doc comment), real relinearization, then decrypt - unlike
/// [`bfv_basic`]/[`bfv_batching`]/[`bfv_rotation`] above, which still use
/// the transparent path.
pub fn bfv_real_basic() -> Result<ExampleOutput, ExampleError> {
    let ctx = BfvContext::new(bfv_real_params()?);
    let mut rng = rng(11);
    let keygen = ctx.keygen()?;
    let keys = keygen.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let encryptor = ctx.real_secret_key_encryptor(keys.secret.clone());
    let decryptor = ctx.decryptor(keys.secret.clone())?;
    let evaluator = ctx.evaluator()?;

    let a_pt = encoder.encode_u64(&[2, 4, 6, 8])?;
    let b_pt = encoder.encode_u64(&[1, 3, 5, 7])?;
    let a_ct = encryptor.encrypt(&a_pt, &mut rng)?;
    let b_ct = encryptor.encrypt(&b_pt, &mut rng)?;

    let sum = evaluator.add(&a_ct, &b_ct)?;
    let decrypted_sum = decryptor.decrypt(&sum)?;

    let p_moduli = bfv_real_p_moduli()?;
    let product = evaluator.mul_real(&a_ct, &b_ct, &p_moduli)?;
    let relin_key =
        keygen.generate_hybrid_relinearization_key(&keys.secret, &p_moduli, &mut rng)?;
    let relinearized = evaluator.relinearize_real(&product, &relin_key)?;
    let decrypted_product = decryptor.decrypt(&relinearized)?;

    Ok(ExampleOutput::new(
        "bfv_real_basic",
        [
            format!("sum={:?}", &encoder.decode_u64_real(&decrypted_sum)?[..4]),
            format!(
                "product={:?}",
                &encoder.decode_u64_real(&decrypted_product)?[..4]
            ),
        ],
    ))
}

/// Runs a **real** CKKS pipeline: encrypt, homomorphic multiply, real
/// relinearization, real rescale, then decrypt/decode - unlike
/// [`ckks_basic`]/[`ckks_rescale`]/[`ckks_dft`]/[`ckks_inverse`]/[`ckks_bootstrapping`]
/// below, which still use the transparent (no real cryptographic content)
/// path every other CKKS example and the multiparty/circuits/bootstrapping
/// consumers still rely on. See `phantom_schemes::ckks::evaluator`'s own
/// module doc comment for why CKKS needs no BFV-style extended-basis
/// tensor-and-rescale procedure at multiplication time, and why its rescale
/// (unlike BGV's) needs no congruence-preserving correction term.
pub fn ckks_real_basic() -> Result<ExampleOutput, ExampleError> {
    let ctx = CkksContext::new(ckks_real_params()?);
    let mut rng = rng(12);
    let keygen = ctx.keygen()?;
    let keys = keygen.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let encryptor = ctx.real_secret_key_encryptor(keys.secret.clone());
    let decryptor = ctx.real_decryptor(keys.secret.clone())?;
    let evaluator = ctx.evaluator();

    let a_values = [Complex64::new(1.5, -0.5), Complex64::new(2.0, 1.0)];
    let b_values = [Complex64::new(0.5, 0.5), Complex64::new(-1.0, 2.0)];
    let a_ct = encryptor.encrypt_real(&encoder.encode_complex_real(&a_values)?, &mut rng)?;
    let b_ct = encryptor.encrypt_real(&encoder.encode_complex_real(&b_values)?, &mut rng)?;

    let sum = evaluator.add_real(&a_ct, &b_ct)?;
    let decoded_sum = encoder.decode_complex_real(&decryptor.decrypt_real(&sum)?)?;

    let p_moduli = ckks_real_p_moduli()?;
    let relin_key =
        keygen.generate_hybrid_relinearization_key(&keys.secret, &p_moduli, &mut rng)?;
    let product = evaluator.mul_real(&a_ct, &b_ct)?;
    let relinearized = evaluator.relinearize_real(&product, &relin_key)?;
    let rescaled = evaluator.rescale_next_real(&relinearized)?;
    let decoded_product = encoder.decode_complex_real(&decryptor.decrypt_real(&rescaled)?)?;

    Ok(ExampleOutput::new(
        "ckks_real_basic",
        [
            format!("sum={:?}", &decoded_sum[..2]),
            format!("product={:?}", &decoded_product[..2]),
        ],
    ))
}

/// Runs a CKKS encrypt/decrypt round trip.
pub fn ckks_basic() -> Result<ExampleOutput, ExampleError> {
    let ctx = CkksContext::new(ckks_params()?);
    let mut rng = rng(5);
    let keys = ctx.keygen()?.generate_keypair(&mut rng)?;
    let encoder = ctx.encoder();
    let plaintext = encoder.encode_real(&[0.5, -1.25, 4.0])?;
    let ciphertext = ctx.encryptor(keys.public)?.encrypt(&plaintext, &mut rng)?;
    let decrypted = ctx.decryptor(keys.secret)?.decrypt(&ciphertext)?;
    Ok(ExampleOutput::new(
        "ckks_basic",
        encoder.decode_real(&decrypted)?[..3]
            .iter()
            .map(|value| format!("{value:.2}")),
    ))
}

/// Demonstrates CKKS multiplication and rescaling metadata.
pub fn ckks_rescale() -> Result<ExampleOutput, ExampleError> {
    let params = ckks_params()?;
    let ctx = CkksContext::new(params.clone());
    let mut rng = rng(6);
    let keygen = ctx.keygen()?;
    let keys = keygen.generate_keypair(&mut rng)?;
    let eval_keys = keygen.generate_evaluation_keys(&keys.secret, &[1]);
    let encoder = ctx.encoder();
    let encryptor = ctx.encryptor(keys.public)?;
    let lhs = encryptor.encrypt(&encoder.encode_real(&[1.5, 2.0])?, &mut rng)?;
    let rhs = encryptor.encrypt(&encoder.encode_real(&[3.0, -4.0])?, &mut rng)?;
    let product = ctx.evaluator().mul(&lhs, &rhs, Some(&eval_keys))?;
    let rescaled = ctx.evaluator().rescale_next(&product)?;
    Ok(ExampleOutput::new(
        "ckks_rescale",
        [
            format!("level={}", rescaled.level()),
            format!("scale={}", rescaled.scale().value()),
        ],
    ))
}

/// Runs the CKKS DFT scaffold and inverse transform.
pub fn ckks_dft() -> Result<ExampleOutput, ExampleError> {
    let input = phantom_schemes::ckks::Ciphertext::new(
        vec![
            Complex64::real(1.0),
            Complex64::new(0.0, 1.0),
            Complex64::real(-1.0),
            Complex64::new(0.0, -1.0),
        ],
        phantom_schemes::ckks::Scale::from_bits(10)?,
        2,
        phantom_schemes::ckks::Precision::new(10.0),
        1,
    );
    let dft = DftEvaluator::new(ckks_params()?);
    let transformed = dft.transform(&input, DftDirection::Forward)?;
    let roundtrip = dft.transform(&transformed, DftDirection::Inverse)?;
    Ok(ExampleOutput::new(
        "ckks_dft",
        roundtrip
            .slots()
            .iter()
            .map(|slot| format!("{:.1}+{:.1}i", slot.re, slot.im)),
    ))
}

/// Runs the CKKS reciprocal scaffold.
pub fn ckks_inverse() -> Result<ExampleOutput, ExampleError> {
    let input = ckks_ciphertext(&[Complex64::real(2.0), Complex64::real(-4.0)])?;
    let inverse = InverseEvaluator::new(ckks_params()?).reciprocal(&input, 0.1)?;
    Ok(ExampleOutput::new(
        "ckks_inverse",
        inverse.slots().iter().map(|slot| format!("{:.2}", slot.re)),
    ))
}

/// Runs the CKKS bootstrapping scaffold.
pub fn ckks_bootstrapping() -> Result<ExampleOutput, ExampleError> {
    let params = ckks_params()?;
    let boot_params = default_bootstrap_params(params.clone())?;
    let key = BootstrapKeyGenerator::new(boot_params.clone()).generate(&[1, 2]);
    let bootstrapper = Bootstrapper::new(boot_params.clone(), key);
    let input = ckks_ciphertext(&[Complex64::real(1.25), Complex64::real(-2.0)])?;
    let output = bootstrapper.bootstrap(&input)?;
    Ok(ExampleOutput::new(
        "ckks_bootstrapping",
        [
            format!("level={}", output.level()),
            format!("precision={}", output.precision().bits()),
        ],
    ))
}

/// Runs a **real** multiparty BGV collective (partial) decryption workflow:
/// two participants generate a real collective public key via
/// `mpbgv::CollectiveKeyGen`, encrypt under it, then collectively decrypt
/// via `mpbgv::PartialDecryptor` (see that module's own doc comment - it's
/// PCKS's own "key-switch to the null key" special case). Unlike
/// `bgv_basic`/`bgv_polynomial` above, this needs realistically-sized
/// parameters (`bgv_real_params()`), the same requirement every other real
/// BGV path in this crate has (see `bgv_real_basic`'s own doc comment) -
/// `mpbgv`'s real protocols were transparent placeholders when this example
/// (and the toy preset it used) was first written.
pub fn mpbgv_basic() -> Result<ExampleOutput, ExampleError> {
    let params = bgv_real_params()?;
    let ring = params.ring();
    let mut rng = rng(7);

    // Two participants' own small (ternary-shaped) secrets - never
    // transmitted, only their own protocol shares are.
    let secrets = [
        SecretKey::new(embed_centered_coeffs(
            &[1i128, -1, 0, 1, -1, 0, 1, -1],
            ring.moduli(),
        )?),
        SecretKey::new(embed_centered_coeffs(
            &[-1i128, 1, 0, -1, 1, 0, -1, 1],
            ring.moduli(),
        )?),
    ];
    // One `ReplayGuard` per participant, reused across every real `mpbgv`
    // protocol call that participant makes below (CKG, then partial
    // decryption).
    let mut replay_guards = [ReplayGuard::new(), ReplayGuard::new()];

    let ckg_session = session(ProtocolKind::CollectiveKeyGen, 100)?;
    let ckg = mpbgv::CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for (index, secret) in secrets.iter().enumerate() {
        ckg_aggregator.add_share(ckg.create_share(
            id(index as u64 + 1)?,
            secret,
            &mut replay_guards[index],
            &mut rng,
        )?)?;
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator)?;

    let ctx = BgvContext::new(params.clone());
    let encoder = ctx.encoder();
    let ciphertext = ctx
        .real_encryptor(collective_public_key)
        .encrypt(&encoder.encode_u64(&[7, 8, 9, 10])?, &mut rng)?;

    let ciphertext_noise_bound =
        phantom_schemes::bgv::noise::fresh_public_key_noise_bound(ring.degree());
    let partial_session = session(ProtocolKind::PartialDecryption, 100)?;
    let partial = mpbgv::PartialDecryptor::new(
        params,
        partial_session.clone(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let mut aggregator = ShareAggregator::new(partial_session, ShareKind::PartialDecryption);
    for (index, secret) in secrets.iter().enumerate() {
        aggregator.add_share(partial.create_share(
            id(index as u64 + 1)?,
            secret,
            &ciphertext,
            ciphertext_noise_bound,
            &mut replay_guards[index],
            &mut rng,
        )?)?;
    }
    let reconstructed = partial.aggregate_plaintext(&aggregator, &ciphertext)?;
    Ok(ExampleOutput::new(
        "mpbgv_basic",
        encoder.decode_u64(&reconstructed)?[..4].iter(),
    ))
}

// CKKS's own smudging noise costs decode precision directly rather than
// being stripped by an exact modular reduction (see `mpckks::reencryption`'s
// own doc comment) - a fixed magnitude independent of scale, so the scale
// needs to be comfortably larger than that floor for a useful result.
// `ckks_real_params()`'s own 30-bit scale (fine for its own, non-smudging
// consumer, `ckks_real_basic`) isn't enough here - reusing `REAL_MODULUS`/
// `REAL_P1` (both already Miller-Rabin-verified primes this file already
// defines) with a larger, dedicated scale instead, matching
// `phantom-multiparty`'s own `phase16_mpckks.rs` test fixture.
const MPCKKS_SCALE_BITS: u32 = 45;

fn mpckks_real_params() -> Result<CkksParams, ExampleError> {
    Ok(CkksParams::builder()
        .degree(REAL_DEGREE)
        .moduli(vec![REAL_MODULUS, REAL_P1])
        .default_scale_bits(MPCKKS_SCALE_BITS)
        .build()?)
}

/// Runs a **real** multiparty CKKS collective (partial) decryption
/// workflow: two participants generate a real collective public key via
/// `mpckks::CollectiveKeyGen`, encrypt under it, then collectively decrypt
/// via `mpckks::PartialDecryptor` (see that module's own doc comment - it's
/// PCKS's own "key-switch to the null key" special case, the same
/// construction `mpbgv`/`mpbfv`'s own equivalents use).
pub fn mpckks_basic() -> Result<ExampleOutput, ExampleError> {
    let params = mpckks_real_params()?;
    let ring = params.ring();
    let mut rng = rng(8);

    let secrets = [
        SecretKey::new(embed_centered_coeffs(
            &[1i128, -1, 0, 1, -1, 0, 1, -1],
            ring.moduli(),
        )?),
        SecretKey::new(embed_centered_coeffs(
            &[-1i128, 1, 0, -1, 1, 0, -1, 1],
            ring.moduli(),
        )?),
    ];
    let mut replay_guards = [ReplayGuard::new(), ReplayGuard::new()];

    let ckg_session = session(ProtocolKind::CollectiveKeyGen, 200)?;
    let ckg = mpckks::CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for (index, secret) in secrets.iter().enumerate() {
        ckg_aggregator.add_share(ckg.create_share(
            id(index as u64 + 1)?,
            secret,
            &mut replay_guards[index],
            &mut rng,
        )?)?;
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator)?;

    let ctx = CkksContext::new(params.clone());
    let encoder = ctx.encoder();
    let values = [
        Complex64::real(0.5),
        Complex64::real(-1.25),
        Complex64::real(4.0),
    ];
    let ciphertext = ctx
        .real_encryptor(collective_public_key)
        .encrypt_real(&encoder.encode_complex_real(&values)?, &mut rng)?;

    let partial_session = session(ProtocolKind::PartialDecryption, 200)?;
    let partial = mpckks::PartialDecryptor::new(
        params,
        partial_session.clone(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let mut aggregator = ShareAggregator::new(partial_session, ShareKind::PartialDecryption);
    for (index, secret) in secrets.iter().enumerate() {
        aggregator.add_share(partial.create_share(
            id(index as u64 + 1)?,
            secret,
            &ciphertext,
            &mut replay_guards[index],
            &mut rng,
        )?)?;
    }
    let reconstructed = partial.aggregate_plaintext(&aggregator, &ciphertext)?;
    Ok(ExampleOutput::new(
        "mpckks_basic",
        encoder.decode_complex_real(&reconstructed)?[..3]
            .iter()
            .map(|value| format!("{:.2}", value.re)),
    ))
}

/// Runs a **real** multiparty CKKS interactive (collective) bootstrap
/// workflow: two participants generate a real collective public key via
/// `mpckks::CollectiveKeyGen`, encrypt under it, then collectively refresh
/// the ciphertext's own noise via `mpckks::InteractiveBootstrap` (see that
/// module's own doc comment for the single-round construction) - mirroring
/// `mpckks_basic`'s own real DKG setup.
pub fn mpckks_interactive_bootstrap() -> Result<ExampleOutput, ExampleError> {
    let params = mpckks_real_params()?;
    let ring = params.ring();
    let mut rng = rng(9);

    let secrets = [
        SecretKey::new(embed_centered_coeffs(
            &[1i128, -1, 0, 1, -1, 0, 1, -1],
            ring.moduli(),
        )?),
        SecretKey::new(embed_centered_coeffs(
            &[-1i128, 1, 0, -1, 1, 0, -1, 1],
            ring.moduli(),
        )?),
    ];
    let mut replay_guards = [ReplayGuard::new(), ReplayGuard::new()];

    let ckg_session = session(ProtocolKind::CollectiveKeyGen, 300)?;
    let ckg = mpckks::CollectiveKeyGen::new(params.clone(), ckg_session.clone());
    let mut ckg_aggregator = ShareAggregator::new(ckg_session, ShareKind::CollectiveKeyGen);
    for (index, secret) in secrets.iter().enumerate() {
        ckg_aggregator.add_share(ckg.create_share(
            id(index as u64 + 1)?,
            secret,
            &mut replay_guards[index],
            &mut rng,
        )?)?;
    }
    let collective_public_key = ckg.aggregate_public_key(&ckg_aggregator)?;

    let ctx = CkksContext::new(params.clone());
    let encoder = ctx.encoder();
    let values = [Complex64::real(1.0), Complex64::real(-2.0)];
    let ciphertext = ctx
        .real_encryptor(collective_public_key)
        .encrypt_real(&encoder.encode_complex_real(&values)?, &mut rng)?;

    let ib_session = session(ProtocolKind::InteractiveBootstrap, 300)?;
    let bootstrap = mpckks::InteractiveBootstrap::new(
        params,
        ib_session.clone(),
        phantom_lattice::security::RECOMMENDED_STATISTICAL_SECURITY_BITS,
    );
    let mut aggregator = ShareAggregator::new(ib_session, ShareKind::InteractiveBootstrap);
    for (index, secret) in secrets.iter().enumerate() {
        aggregator.add_share(bootstrap.create_share(
            id(index as u64 + 1)?,
            secret,
            &ciphertext,
            &mut replay_guards[index],
            &mut rng,
        )?)?;
    }
    let refreshed = bootstrap.aggregate_refreshed(&aggregator, &ciphertext)?;

    Ok(ExampleOutput::new(
        "mpckks_interactive_bootstrap",
        [
            format!("level={}", refreshed.level()),
            format!("precision={:.1}", refreshed.precision().bits()),
        ],
    ))
}

fn bfv_params() -> Result<BfvParams, ExampleError> {
    Ok(BfvParams::new(toy_ring()?, 17)?)
}

fn bgv_params() -> Result<BgvParams, ExampleError> {
    Ok(BgvParams::new(toy_ring()?, 17)?)
}

fn ckks_params() -> Result<CkksParams, ExampleError> {
    Ok(CkksParams::builder()
        .degree(8)
        .moduli(vec![257, 769, 3329])
        .default_scale_bits(10)
        .build()?)
}

fn toy_ring() -> Result<Ring, ExampleError> {
    Ok(Ring::new(
        Degree::new(8)?,
        vec![Modulus::new(257)?, Modulus::new(769)?],
    )?)
}

// Real BGV/BFV encryption needs real noise headroom the toy ring above has
// none of (see phantom-schemes::bgv/bfv's own real-path doc comments) -
// separate, realistically-sized parameters kept just for the two "real"
// workflows above, so the toy-preset examples/tests every other workflow
// here (and phantom-circuits/phantom-multiparty) still relies on stay
// completely unaffected. Same modulus sizes `phantom-schemes`'s own
// `tests/phase5_bgv.rs`/`tests/phase6_bfv.rs` use, individually verified
// prime (Miller-Rabin, in Python) before use there.
const REAL_DEGREE: usize = 8;
const REAL_MODULUS: u64 = 1_000_000_000_000_037;
const REAL_T: u64 = 17;
const REAL_P1: u64 = 1_000_000_000_000_091;
const REAL_P2: u64 = 1_000_000_000_000_159;

fn real_ring() -> Result<Ring, ExampleError> {
    Ok(Ring::new(
        Degree::new(REAL_DEGREE)?,
        vec![Modulus::new(REAL_MODULUS)?],
    )?)
}

fn bgv_real_params() -> Result<BgvParams, ExampleError> {
    Ok(BgvParams::new(real_ring()?, REAL_T)?)
}

fn bfv_real_params() -> Result<BfvParams, ExampleError> {
    Ok(BfvParams::new(real_ring()?, REAL_T)?)
}

fn bfv_real_p_moduli() -> Result<Vec<Modulus>, ExampleError> {
    Ok(vec![Modulus::new(REAL_P1)?, Modulus::new(REAL_P2)?])
}

// CKKS's real rescale drops the ring's *last* modulus, so unlike BGV/BFV's
// single-modulus `real_ring()` above, this needs a second one - chosen
// close to `2^REAL_CKKS_SCALE_BITS`, the standard RNS-CKKS convention that
// keeps the tracked scale close to `default_scale` across a rescale (see
// `phantom_schemes::ckks::evaluator`'s own module doc comment). Both primes
// Miller-Rabin verified in Python before use, matching `REAL_MODULUS`'s own
// precedent; `REAL_P1`/`REAL_P2` above are reused for the hybrid
// relinearization key's own auxiliary moduli.
const REAL_CKKS_RESCALE_MODULUS: u64 = 1_073_741_827;
const REAL_CKKS_SCALE_BITS: u32 = 30;

fn ckks_real_params() -> Result<CkksParams, ExampleError> {
    Ok(CkksParams::builder()
        .degree(REAL_DEGREE)
        .moduli(vec![REAL_MODULUS, REAL_CKKS_RESCALE_MODULUS])
        .default_scale_bits(REAL_CKKS_SCALE_BITS)
        .build()?)
}

fn ckks_real_p_moduli() -> Result<Vec<Modulus>, ExampleError> {
    Ok(vec![Modulus::new(REAL_P1)?, Modulus::new(REAL_P2)?])
}

fn ckks_ciphertext(slots: &[Complex64]) -> Result<phantom_schemes::ckks::Ciphertext, ExampleError> {
    Ok(phantom_schemes::ckks::Ciphertext::new(
        slots.to_vec(),
        phantom_schemes::ckks::Scale::from_bits(10)?,
        2,
        phantom_schemes::ckks::Precision::new(10.0),
        1,
    ))
}

fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

fn id(value: u64) -> Result<ParticipantId, ExampleError> {
    Ok(ParticipantId::new(value)?)
}

fn session(protocol: ProtocolKind, offset: u64) -> Result<SessionState, ExampleError> {
    Ok(SessionState::new(
        SessionId::new(offset + protocol_tag(protocol) as u64)?,
        protocol,
        ParticipantSet::new(vec![id(1)?, id(2)?, id(3)?])?,
        2,
    )?)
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

impl From<phantom_bootstrapping::BootstrappingError> for ExampleError {
    fn from(error: phantom_bootstrapping::BootstrappingError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<phantom_circuits::CircuitsError> for ExampleError {
    fn from(error: phantom_circuits::CircuitsError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<phantom_multiparty::MultipartyError> for ExampleError {
    fn from(error: phantom_multiparty::MultipartyError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<phantom_ring::RingError> for ExampleError {
    fn from(error: phantom_ring::RingError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<phantom_lattice::LatticeError> for ExampleError {
    fn from(error: phantom_lattice::LatticeError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<phantom_schemes::SchemesError> for ExampleError {
    fn from(error: phantom_schemes::SchemesError) -> Self {
        Self::new(error.to_string())
    }
}
