//! TFHE context factory.

use std::sync::Arc;

use phantom_lattice::rlwe::PublicKey;

use super::{
    Decryptor, Encryptor, EvaluationKeys, Evaluator, IntegerEncoder, TfheKeyGenerator, TfheParams,
    TfheSecretKey,
};

/// Shared TFHE context.
#[derive(Clone, Debug)]
pub struct TfheContext {
    params: TfheParams,
}

impl TfheContext {
    /// Creates a context from validated parameters.
    pub const fn new(params: TfheParams) -> Self {
        Self { params }
    }

    /// Returns TFHE parameters.
    pub const fn params(&self) -> &TfheParams {
        &self.params
    }

    /// Creates an integer encoder.
    pub fn encoder(&self) -> IntegerEncoder {
        IntegerEncoder::new(self.params.clone())
    }

    /// Creates a key generator.
    pub fn keygen(&self) -> TfheKeyGenerator {
        TfheKeyGenerator::new(self.params.clone())
    }

    /// Creates a public-key encryptor.
    pub fn encryptor(&self, public_key: PublicKey) -> Encryptor {
        Encryptor::with_public_key(self.params.clone(), public_key)
    }

    /// Creates a secret-key encryptor.
    pub fn secret_key_encryptor(&self, secret_key: &TfheSecretKey) -> Encryptor {
        Encryptor::with_secret_key(self.params.clone(), secret_key)
    }

    /// Creates a decryptor.
    pub fn decryptor(&self, secret_key: TfheSecretKey) -> Decryptor {
        Decryptor::new(self.params.clone(), secret_key)
    }

    /// Creates an evaluator from public keys.
    pub fn evaluator(&self, keys: impl Into<Arc<EvaluationKeys>>) -> Evaluator {
        Evaluator::new(self.params.clone(), keys.into())
    }
}
