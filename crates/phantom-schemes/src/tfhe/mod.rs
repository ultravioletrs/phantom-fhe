//! TFHE: exact small integers with programmable bootstrapping.
//!
//! A ciphertext holds one integer below `message_modulus * carry_modulus`.
//! Additions are cheap and accumulate into the carry space. Any function of
//! the value is evaluated by a *programmable bootstrap*, a homomorphic table
//! lookup that also resets the noise, so circuits can be arbitrarily deep.
//! Evaluation needs only public [`EvaluationKeys`].
//!
//! The table can be encrypted too: [`Evaluator::lookup`] reads one of several
//! encrypted cells at an encrypted index, and [`Evaluator::write`] replaces
//! one, each with a single bootstrap. These are the primitives of an oblivious
//! memory.
//!
//! Ciphertexts live under the RLWE key. Each bootstrap key-switches to a
//! small LWE key, blind-rotates a lookup table and extracts the result back
//! under the RLWE key. Encryption is therefore ordinary RLWE public-key
//! encryption, which collective keys (`phantom-multiparty::mptfhe`) reuse
//! unchanged.

mod ciphertext;
mod context;
mod decryptor;
mod encoder;
mod encryptor;
mod evaluator;
mod keygen;
pub mod noise;
mod params;
mod plaintext;

pub use ciphertext::{BitCiphertext, Ciphertext, EncryptedTable, OneHot};
pub use context::TfheContext;
pub use decryptor::Decryptor;
pub use encoder::IntegerEncoder;
pub use encryptor::Encryptor;
pub use evaluator::Evaluator;
pub use keygen::{EvaluationKeys, TfheKeyGenerator, TfheKeyPair, TfheSecretKey};
pub use params::{TfheParams, TfheParamsBuilder};
pub use plaintext::Plaintext;
