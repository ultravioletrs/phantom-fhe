//! Constants and tables for the blind rotation shaders.

use phantom_lattice::rgsw::{BlindRotationKey, BlindRotationParams};
use phantom_ring::ntt::NttTable;
use phantom_ring::reduce::{inv_mod, mul_mod, pow_mod};

use crate::{GpuError, Result};

const WIDE_SHADER: &[u8] = include_bytes!("../shaders/blind_rotation_64.spv");
const NARROW_SHADER: &[u8] = include_bytes!("../shaders/blind_rotation_32.spv");

/// What a shader needs to know about a key, besides the key itself.
/// 64-bit values are split into two words, the lower one first.
pub struct Tables {
    pub degree: usize,
    pub dimension: usize,
    pub levels: usize,
    pub base_log: u32,
    pub contributions: usize,
    /// SPIR-V code.
    pub shader: &'static [u8],
    /// Specialization constants from number 6 on.
    pub constants: Vec<u32>,
    /// Pairs of root and Shoup quotient, in bit-reversed order.
    pub roots: Vec<u32>,
    pub inverse_roots: Vec<u32>,
    /// Powers of the 2N-th root of unity in Montgomery form.
    pub powers: Vec<u32>,
    /// The modulus's factors, if the shader computes modulo each of them.
    primes: Option<[u64; 2]>,
}

impl Tables {
    pub fn new(key: &BlindRotationKey) -> Result<Self> {
        let params = key.params();
        let modulus = params.ring().moduli()[0];
        let n = params.ring().degree();
        if n != 2048 && n != 4096 {
            return Err(GpuError::Unsupported("the degree must be 2048 or 4096"));
        }
        let ntt = NttTable::new(n, modulus)
            .map_err(|_| GpuError::Unsupported("the modulus has no NTT"))?;
        let mut tables = Self {
            degree: n,
            dimension: params.lwe().dimension(),
            levels: params.gadget().levels(),
            base_log: params.gadget().params().base_log(),
            contributions: key.contributions(),
            shader: WIDE_SHADER,
            constants: Vec::new(),
            roots: Vec::new(),
            inverse_roots: Vec::new(),
            powers: Vec::new(),
            primes: None,
        };
        match *ntt.factors() {
            [p0, p1] if p1 < 1 << 30 && 1 << tables.base_log <= p0 => {
                tables.fill_narrow(params, ntt.psi(), [p0, p1]);
            }
            _ => tables.fill_wide(params, ntt.psi())?,
        }
        Ok(tables)
    }

    /// For the shader that computes modulo `q` in 64-bit arithmetic.
    fn fill_wide(&mut self, params: &BlindRotationParams, psi: u64) -> Result<()> {
        let (n, q) = (self.degree, params.ring().moduli()[0].value());
        // The shader adds two products of values below 4q and q.
        if q >= 1 << 61 {
            return Err(GpuError::Unsupported("the modulus must be below 2^61"));
        }
        let n_inverse = inv_mod(n as u64, q);
        self.constants = split([
            q,
            inverse_modulo_word(q).wrapping_neg(),
            params.gadget().scale(),
            n_inverse,
            shoup_quotient(n_inverse, q, 64),
        ]);
        self.roots = split(root_pairs(psi, n, q, 64));
        self.inverse_roots = split(root_pairs(inv_mod(psi, q), n, q, 64));
        self.powers = split(montgomery_powers(psi, n, q, 64));
        Ok(())
    }

    /// For the shader that computes modulo two primes in 32-bit arithmetic.
    fn fill_narrow(&mut self, params: &BlindRotationParams, psi: u64, primes: [u64; 2]) {
        let n = self.degree;
        let [p0, p1] = primes;
        self.shader = NARROW_SHADER;
        self.primes = Some(primes);
        self.constants = split([p0 * p1, params.gadget().scale()]);
        let mut constants = vec![p0, p1];
        constants.extend(primes.map(|p| {
            // Only the lower word matters.
            inverse_modulo_word(p).wrapping_neg() & u64::from(u32::MAX)
        }));
        for (factor, p) in [
            (inv_mod(n as u64, p0), p0),
            (inv_mod(n as u64, p1), p1),
            (inv_mod(p0, p1), p1),
        ] {
            constants.extend([factor, shoup_quotient(factor, p, 32)]);
        }
        self.constants.extend(constants.iter().map(|&c| c as u32));
        for p in primes {
            let psi = psi % p;
            let words = |values: Vec<u64>| values.into_iter().map(|value| value as u32);
            self.roots.extend(words(root_pairs(psi, n, p, 32)));
            self.inverse_roots
                .extend(words(root_pairs(inv_mod(psi, p), n, p, 32)));
            self.powers.extend(words(montgomery_powers(psi, n, p, 32)));
        }
    }

    /// Converts whole polynomials of the key to what the shader expects, in
    /// the same amount of memory.
    pub fn convert_key(&self, rows: &[u64]) -> Vec<u32> {
        let Some(primes) = self.primes else {
            return split(rows.iter().copied());
        };
        // Reducing modulo a factor of q commutes with the transform. Montgomery
        // form changes from a factor of 2^64 to 2^32.
        let factors = primes.map(|p| (p, inv_mod(pow_mod(2, 32, p), p)));
        rows.chunks_exact(self.degree)
            .flat_map(|poly| {
                factors.into_iter().flat_map(move |(p, factor)| {
                    poly.iter()
                        .map(move |&value| (value % p * factor % p) as u32)
                })
            })
            .collect()
    }
}

fn split(values: impl IntoIterator<Item = u64>) -> Vec<u32> {
    values
        .into_iter()
        .flat_map(|value| [value as u32, (value >> 32) as u32])
        .collect()
}

/// Returns `floor(value * 2^bits / q)`.
fn shoup_quotient(value: u64, q: u64, bits: u32) -> u64 {
    ((u128::from(value) << bits) / u128::from(q)) as u64
}

fn powers(root: u64, q: u64) -> impl Iterator<Item = u64> {
    std::iter::successors(Some(1), move |&power| Some(mul_mod(power, root, q)))
}

/// Returns the first `n` powers with their quotients, in bit-reversed order.
fn root_pairs(root: u64, n: usize, q: u64, bits: u32) -> Vec<u64> {
    let powers: Vec<u64> = powers(root, q).take(n).collect();
    let shift = usize::BITS - n.trailing_zeros();
    (0..n)
        .map(|k| powers[k.reverse_bits() >> shift])
        .flat_map(|root| [root, shoup_quotient(root, q, bits)])
        .collect()
}

/// Returns the first `2n` powers times `2^bits`.
fn montgomery_powers(root: u64, n: usize, q: u64, bits: u32) -> Vec<u64> {
    powers(root, q)
        .take(2 * n)
        .map(|power| ((u128::from(power) << bits) % u128::from(q)) as u64)
        .collect()
}

/// Returns `odd^-1 mod 2^64` by Newton's iteration.
fn inverse_modulo_word(odd: u64) -> u64 {
    // An odd number is its own inverse modulo 8, and each step doubles the bits.
    (0..5).fold(odd, |inverse, _| {
        inverse.wrapping_mul(2u64.wrapping_sub(odd.wrapping_mul(inverse)))
    })
}
