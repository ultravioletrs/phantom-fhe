//! Parameters of the small LWE instance bootstrapping switches down to.

use crate::{LatticeError, Result};

/// LWE dimension and power-of-two modulus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LweParams {
    dimension: usize,
    log_modulus: u32,
}

impl LweParams {
    /// Creates parameters for dimension `dimension` and modulus `2^log_modulus`.
    pub fn new(dimension: usize, log_modulus: u32) -> Result<Self> {
        if dimension == 0 {
            return Err(LatticeError::InvalidParameters(
                "LWE dimension must be non-zero",
            ));
        }
        if !(2..=32).contains(&log_modulus) {
            return Err(LatticeError::InvalidParameters(
                "LWE log_modulus must be in 2..=32",
            ));
        }
        Ok(Self {
            dimension,
            log_modulus,
        })
    }

    /// Returns the LWE dimension.
    pub const fn dimension(self) -> usize {
        self.dimension
    }

    /// Returns the base-two logarithm of the modulus.
    pub const fn log_modulus(self) -> u32 {
        self.log_modulus
    }

    pub(crate) const fn mask(self) -> u32 {
        u32::MAX >> (32 - self.log_modulus)
    }
}
