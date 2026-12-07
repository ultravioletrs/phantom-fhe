//! Collective (n-of-n) TFHE.
//!
//! Each party holds its own [`phantom_schemes::tfhe::TfheSecretKey`]. The
//! scheme runs under the *sum* of those keys, which nobody ever computes.
//! Setup takes two rounds:
//!
//! 1. [`CollectiveKeyGen`] yields the joint public encryption key,
//!    [`KeySwitchKeyGen`] the joint key-switching key and [`PackingKeyGen`]
//!    the joint packing key.
//! 2. [`BlindRotationKeyGen`]: every party encrypts its own LWE key bits under
//!    the joint public key.
//!
//! The evaluator then bootstraps with no interaction. Encryption uses the
//! ordinary [`phantom_schemes::tfhe::Encryptor`] with the joint key, and only
//! decryption needs all parties again ([`PartialDecryptor`]).
//!
//! See [`phantom_lattice::rgsw::blind_rotation`] for why the sum of binary
//! keys can be used directly. Supporting non-binary joint secrets is the
//! threshold-FHEW problem treated in eprint 2022/198; the construction here
//! instead applies each party's contribution in turn, so bootstrapping time
//! and key size grow linearly with the number of parties.
//!
//! # Security model
//!
//! Parties are assumed honest-but-curious. There are no proofs of correct
//! behaviour: an active party can bias the joint public key by choosing its
//! share last, or submit malformed shares. Decryption shares must only be
//! given for ciphertexts an honest evaluator produced.

pub mod brkg;
pub mod ckg;
pub mod kskg;
pub mod partial_decrypt;
pub mod pkg;

mod wire;

pub use brkg::BlindRotationKeyGen;
pub use ckg::CollectiveKeyGen;
pub use kskg::KeySwitchKeyGen;
pub use partial_decrypt::PartialDecryptor;
pub use pkg::PackingKeyGen;
