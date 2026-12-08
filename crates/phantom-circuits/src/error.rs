//! Error types for circuit planning and evaluation layers.

use thiserror::Error;

/// Result alias used by `phantom-circuits`.
pub type Result<T> = core::result::Result<T, CircuitsError>;

/// Errors emitted by circuit planners.
#[derive(Debug, Error)]
pub enum CircuitsError {
    /// Parameters or descriptor contents are invalid.
    #[error("invalid parameters: {0}")]
    InvalidParameters(&'static str),

    /// Matrix rows or vectors have inconsistent dimensions.
    #[error("dimension mismatch")]
    DimensionMismatch,

    /// A polynomial has no coefficients.
    #[error("empty polynomial")]
    EmptyPolynomial,

    /// A scheme-level circuit operation failed.
    #[error("scheme operation failed: {0}")]
    SchemeOperation(&'static str),

    /// A scheme operation failed, with its original error.
    #[error(transparent)]
    Schemes(#[from] phantom_schemes::SchemesError),

    /// Utility serialization or buffer failure.
    #[error(transparent)]
    Utils(#[from] phantom_utils::UtilsError),
}
