//! Internal TFHE multiparty wire helpers.

use crate::{MultipartyError, Result};

pub(crate) fn encode_u64s(values: &[u64]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// Decodes exactly `count` values below `modulus`.
pub(crate) fn decode_u64s(payload: &[u8], count: usize, modulus: u64) -> Result<Vec<u64>> {
    if count.checked_mul(8) != Some(payload.len()) {
        return Err(MultipartyError::MalformedMessage);
    }
    payload
        .chunks_exact(8)
        .map(|bytes| {
            let mut value = [0; 8];
            value.copy_from_slice(bytes);
            let value = u64::from_le_bytes(value);
            if value < modulus {
                Ok(value)
            } else {
                Err(MultipartyError::MalformedMessage)
            }
        })
        .collect()
}
