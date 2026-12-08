//! TFHE circuits for integers wider than one ciphertext.
//!
//! [`FheUint`] is an unsigned integer of up to 64 bits as a list of encrypted
//! base-4 digits, and [`FheBool`] the result of a comparison.
//! [`UintEvaluator`] computes on them with public keys only, and results are
//! exact. There is no limit on the number of operations.
//!
//! ```
//! # use phantom_circuits::tfhe::{FheUint32, UintEvaluator};
//! # fn example(eval: &UintEvaluator, price: &FheUint32, count: &FheUint32)
//! # -> phantom_circuits::Result<FheUint32> {
//! // if price * count < 1000 { price * count } else { 1000 }
//! let total = eval.mul(price, count)?;
//! let limit = eval.constant(1000)?;
//! eval.select(&eval.lt(&total, &limit)?, &total, &limit)
//! # }
//! ```

mod evaluator;
mod uint;

pub use evaluator::UintEvaluator;
pub use uint::{FheBool, FheUint, FheUint16, FheUint32, FheUint64, FheUint8};
