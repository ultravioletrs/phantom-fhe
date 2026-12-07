//! LWE primitives used by TFHE-style programmable bootstrapping.
//!
//! The sign convention matches [`crate::rlwe`]: a ciphertext `(a, b)` has
//! phase `b + <a, s>`.

pub mod ciphertext;
pub mod key_switch;
pub mod packing;
pub mod params;
pub mod secret_key;

pub use ciphertext::{LweCiphertext, SwitchedLweCiphertext};
pub use key_switch::LweKeySwitchKey;
pub use packing::LwePackingKey;
pub use params::LweParams;
pub use secret_key::LweSecretKey;
