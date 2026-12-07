//! Canonical binary encodings for public scheme objects.

use std::io::Cursor;

use phantom_lattice::lwe::{LweCiphertext, LweKeySwitchKey, LwePackingKey, LweParams};
use phantom_lattice::rgsw::{
    BlindRotationContribution, BlindRotationKey, GadgetDecompositionParams,
};
use phantom_lattice::rlwe;
use phantom_ring::{Degree, Modulus, Poly, Ring};
use phantom_utils::buffer::{BufferReader, BufferWriter};
use phantom_utils::serialization::{DomainTag, SerializationHeader, Version};

use crate::{bfv, bgv, ckks, tfhe, Result, SchemesError};

const VERSION: Version = Version::new(1);
const BGV_PARAMS: DomainTag = DomainTag::from_array(*b"BGVPRM01");
const BFV_PARAMS: DomainTag = DomainTag::from_array(*b"BFVPRM01");
const CKKS_PARAMS: DomainTag = DomainTag::from_array(*b"CKKSPR01");
const BGV_PT: DomainTag = DomainTag::from_array(*b"BGVPLT01");
const BFV_PT: DomainTag = DomainTag::from_array(*b"BFVPLT01");
const CKKS_PT: DomainTag = DomainTag::from_array(*b"CKKSPL01");
const BGV_CT: DomainTag = DomainTag::from_array(*b"BGVCTXT1");
const BFV_CT: DomainTag = DomainTag::from_array(*b"BFVCTXT1");
const CKKS_CT: DomainTag = DomainTag::from_array(*b"CKKSCT01");
const CKKS_PT_REAL: DomainTag = DomainTag::from_array(*b"CKKPLR01");
const CKKS_CT_REAL: DomainTag = DomainTag::from_array(*b"CKKCTR01");
const TFHE_PARAMS: DomainTag = DomainTag::from_array(*b"TFHEPR01");
const TFHE_CT: DomainTag = DomainTag::from_array(*b"TFHECT01");
const TFHE_EVK: DomainTag = DomainTag::from_array(*b"TFHEEK01");

/// Largest TFHE ring degree and LWE dimension accepted from untrusted bytes,
/// so that decoding cannot be made to allocate without limit.
const MAX_TFHE_DIMENSION: usize = 1 << 14;
/// Largest number of collective-key contributions accepted.
const MAX_TFHE_PARTIES: usize = 64;

/// Encodes BGV parameters.
pub fn encode_bgv_params(params: &bgv::BgvParams) -> Result<Vec<u8>> {
    let mut writer = writer(BGV_PARAMS)?;
    write_ring(&mut writer, params.ring())?;
    writer.write_u64_le(params.plaintext_modulus())?;
    Ok(writer.into_inner())
}

/// Decodes BGV parameters.
pub fn decode_bgv_params(bytes: &[u8]) -> Result<bgv::BgvParams> {
    let mut reader = reader(bytes, BGV_PARAMS)?;
    let ring = read_ring(&mut reader)?;
    let plaintext_modulus = reader.read_u64_le()?;
    bgv::BgvParams::new(ring, plaintext_modulus)
}

/// Encodes BFV parameters.
pub fn encode_bfv_params(params: &bfv::BfvParams) -> Result<Vec<u8>> {
    let mut writer = writer(BFV_PARAMS)?;
    write_ring(&mut writer, params.ring())?;
    writer.write_u64_le(params.plaintext_modulus())?;
    Ok(writer.into_inner())
}

/// Decodes BFV parameters.
pub fn decode_bfv_params(bytes: &[u8]) -> Result<bfv::BfvParams> {
    let mut reader = reader(bytes, BFV_PARAMS)?;
    let ring = read_ring(&mut reader)?;
    let plaintext_modulus = reader.read_u64_le()?;
    bfv::BfvParams::new(ring, plaintext_modulus)
}

/// Encodes CKKS parameters.
pub fn encode_ckks_params(params: &ckks::CkksParams) -> Result<Vec<u8>> {
    let mut writer = writer(CKKS_PARAMS)?;
    write_ring(&mut writer, params.ring())?;
    write_f64(&mut writer, params.default_scale().value())?;
    writer.write_u8(u8::from(params.conjugate_invariant()))?;
    Ok(writer.into_inner())
}

/// Decodes CKKS parameters.
pub fn decode_ckks_params(bytes: &[u8]) -> Result<ckks::CkksParams> {
    let mut reader = reader(bytes, CKKS_PARAMS)?;
    let ring = read_ring(&mut reader)?;
    let scale = ckks::Scale::new(read_f64(&mut reader)?)?;
    let conjugate_invariant = match reader.read_u8()? {
        0 => false,
        1 => true,
        _ => return Err(SchemesError::InvalidParameters("invalid CKKS boolean")),
    };
    ckks::CkksParams::new(ring, scale, conjugate_invariant)
}

/// Encodes TFHE parameters.
pub fn encode_tfhe_params(params: &tfhe::TfheParams) -> Result<Vec<u8>> {
    let mut writer = writer(TFHE_PARAMS)?;
    writer.write_u64_le(params.ring().degree() as u64)?;
    writer.write_u64_le(params.ciphertext_modulus())?;
    writer.write_u64_le(params.lwe_params().dimension() as u64)?;
    writer.write_u32_le(params.lwe_params().log_modulus())?;
    for gadget in [
        params.key_switch_decomposition(),
        params.blind_rotation_decomposition(),
    ] {
        writer.write_u32_le(gadget.base_log())?;
        writer.write_u64_le(gadget.levels() as u64)?;
    }
    writer.write_u64_le(params.message_modulus())?;
    writer.write_u64_le(params.carry_modulus())?;
    Ok(writer.into_inner())
}

/// Decodes TFHE parameters.
pub fn decode_tfhe_params(bytes: &[u8]) -> Result<tfhe::TfheParams> {
    let mut reader = reader(bytes, TFHE_PARAMS)?;
    let degree = read_tfhe_dimension(&mut reader)?;
    let modulus = Modulus::new(reader.read_u64_le()?)?;
    let dimension = read_tfhe_dimension(&mut reader)?;
    let lwe = LweParams::new(dimension, reader.read_u32_le()?)?;
    let mut gadget = || -> Result<GadgetDecompositionParams> {
        let base_log = reader.read_u32_le()?;
        let levels = read_tfhe_dimension(&mut reader)?;
        Ok(GadgetDecompositionParams::new(base_log, levels)?)
    };
    let (key_switch, blind_rotation) = (gadget()?, gadget()?);
    let (message_modulus, carry_modulus) = (reader.read_u64_le()?, reader.read_u64_le()?);
    tfhe::TfheParams::new(
        Ring::new_ntt(Degree::new(degree)?, vec![modulus])?,
        lwe,
        key_switch,
        blind_rotation,
        message_modulus,
        carry_modulus,
    )
}

/// Encodes a TFHE ciphertext.
pub fn encode_tfhe_ciphertext(ciphertext: &tfhe::Ciphertext) -> Result<Vec<u8>> {
    let mut writer = writer(TFHE_CT)?;
    writer.write_u64_le(ciphertext.max_value)?;
    write_f64(&mut writer, ciphertext.noise_weight)?;
    writer.write_u64_le(ciphertext.inner.body())?;
    for &value in ciphertext.inner.mask() {
        writer.write_u64_le(value)?;
    }
    Ok(writer.into_inner())
}

/// Decodes a TFHE ciphertext for `params`.
///
/// The value bound and noise estimate are the sender's claims. A false claim
/// can make results wrong, not reveal anything.
pub fn decode_tfhe_ciphertext(params: &tfhe::TfheParams, bytes: &[u8]) -> Result<tfhe::Ciphertext> {
    let mut reader = reader(bytes, TFHE_CT)?;
    let max_value = reader.read_u64_le()?;
    let noise_weight = read_f64(&mut reader)?;
    let limit = params.plaintext_modulus();
    if max_value >= limit || !(0.0..=limit as f64).contains(&noise_weight) {
        return Err(SchemesError::CarryOverflow);
    }
    let q = params.ciphertext_modulus();
    let body = read_reduced(&mut reader, 1, q)?[0];
    let mask = read_reduced(&mut reader, params.ring().degree(), q)?;
    finish(reader)?;
    Ok(tfhe::Ciphertext {
        inner: LweCiphertext::new(mask, body),
        max_value,
        noise_weight,
    })
}

/// Encodes TFHE evaluation keys, which are public.
pub fn encode_tfhe_evaluation_keys(keys: &tfhe::EvaluationKeys) -> Result<Vec<u8>> {
    let mut writer = writer(TFHE_EVK)?;
    writer.write_u64_le(keys.parties() as u64)?;
    let key_switch = &keys.key_switch;
    for &value in key_switch.masks().iter().chain(key_switch.bodies()) {
        writer.write_u32_le(value)?;
    }
    let contributions = keys.blind_rotation.contribution_rows();
    let rows = contributions.iter().flat_map(|c| c.rows());
    for &value in rows.chain(keys.packing.rows()) {
        writer.write_u64_le(value)?;
    }
    Ok(writer.into_inner())
}

/// Decodes TFHE evaluation keys for `params`.
pub fn decode_tfhe_evaluation_keys(
    params: &tfhe::TfheParams,
    bytes: &[u8],
) -> Result<tfhe::EvaluationKeys> {
    let mut reader = reader(bytes, TFHE_EVK)?;
    let parties = reader.read_u64_le()?;
    if parties == 0 || parties > MAX_TFHE_PARTIES as u64 {
        return Err(SchemesError::InvalidParameters("invalid TFHE party count"));
    }
    let (ring, q) = (params.ring(), params.ciphertext_modulus());
    let rows = ring.degree() * params.key_switch_decomposition().levels();
    let mut words = |count: usize| -> Result<Vec<u32>> {
        (0..count).map(|_| Ok(reader.read_u32_le()?)).collect()
    };
    let masks = words(rows * params.lwe_params().dimension())?;
    let bodies = words(rows)?;
    let key_switch = LweKeySwitchKey::from_parts(
        ring,
        params.lwe_params(),
        params.key_switch_decomposition(),
        masks,
        bodies,
    )?;
    let blind_rotation_params = params.blind_rotation_params()?;
    let contributions = (0..parties)
        .map(|_| {
            let rows = read_reduced(&mut reader, blind_rotation_params.contribution_len(), q)?;
            Ok(BlindRotationContribution::from_rows(
                &blind_rotation_params,
                rows,
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    let blind_rotation = BlindRotationKey::new(blind_rotation_params, contributions)?;
    let packing_rows = read_reduced(&mut reader, LwePackingKey::rows_len(ring), q)?;
    let packing = LwePackingKey::from_rows(params.rlwe_params(), packing_rows)?;
    finish(reader)?;
    Ok(tfhe::EvaluationKeys::new(
        key_switch,
        blind_rotation,
        packing,
    ))
}

fn read_tfhe_dimension(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<usize> {
    match reader.read_u64_le()? {
        value if value <= MAX_TFHE_DIMENSION as u64 => Ok(value as usize),
        _ => Err(SchemesError::InvalidParameters("TFHE dimension too large")),
    }
}

/// Reads `count` residues, growing the buffer only as bytes actually arrive.
fn read_reduced(
    reader: &mut BufferReader<Cursor<&[u8]>>,
    count: usize,
    modulus: u64,
) -> Result<Vec<u64>> {
    (0..count)
        .map(|_| match reader.read_u64_le()? {
            value if value < modulus => Ok(value),
            _ => Err(SchemesError::InvalidParameters("residue out of range")),
        })
        .collect()
}

fn finish(reader: BufferReader<Cursor<&[u8]>>) -> Result<()> {
    let cursor = reader.into_inner();
    if cursor.position() != cursor.get_ref().len() as u64 {
        return Err(SchemesError::InvalidParameters("trailing bytes"));
    }
    Ok(())
}

/// Encodes a BGV plaintext.
pub fn encode_bgv_plaintext(plaintext: &bgv::Plaintext) -> Result<Vec<u8>> {
    let mut writer = writer(BGV_PT)?;
    write_poly(&mut writer, plaintext.inner().value())?;
    Ok(writer.into_inner())
}

/// Decodes a BGV plaintext.
pub fn decode_bgv_plaintext(bytes: &[u8]) -> Result<bgv::Plaintext> {
    let mut reader = reader(bytes, BGV_PT)?;
    Ok(bgv::Plaintext::new(rlwe::Plaintext::new(read_poly(
        &mut reader,
    )?)))
}

/// Encodes a BFV plaintext.
pub fn encode_bfv_plaintext(plaintext: &bfv::Plaintext) -> Result<Vec<u8>> {
    let mut writer = writer(BFV_PT)?;
    write_poly(&mut writer, plaintext.inner().inner().value())?;
    Ok(writer.into_inner())
}

/// Decodes a BFV plaintext.
pub fn decode_bfv_plaintext(bytes: &[u8]) -> Result<bfv::Plaintext> {
    let mut reader = reader(bytes, BFV_PT)?;
    Ok(bfv::Plaintext::new(bgv::Plaintext::new(
        rlwe::Plaintext::new(read_poly(&mut reader)?),
    )))
}

/// Encodes a BGV ciphertext.
pub fn encode_bgv_ciphertext(ciphertext: &bgv::Ciphertext) -> Result<Vec<u8>> {
    let mut writer = writer(BGV_CT)?;
    write_ciphertext(&mut writer, ciphertext.inner())?;
    Ok(writer.into_inner())
}

/// Decodes a BGV ciphertext.
pub fn decode_bgv_ciphertext(bytes: &[u8]) -> Result<bgv::Ciphertext> {
    let mut reader = reader(bytes, BGV_CT)?;
    Ok(bgv::Ciphertext::new(read_ciphertext(&mut reader)?))
}

/// Encodes a BFV ciphertext.
pub fn encode_bfv_ciphertext(ciphertext: &bfv::Ciphertext) -> Result<Vec<u8>> {
    let mut writer = writer(BFV_CT)?;
    write_ciphertext(&mut writer, ciphertext.inner().inner())?;
    Ok(writer.into_inner())
}

/// Decodes a BFV ciphertext.
pub fn decode_bfv_ciphertext(bytes: &[u8]) -> Result<bfv::Ciphertext> {
    let mut reader = reader(bytes, BFV_CT)?;
    Ok(bfv::Ciphertext::new(bgv::Ciphertext::new(read_ciphertext(
        &mut reader,
    )?)))
}

/// Encodes a CKKS plaintext.
pub fn encode_ckks_plaintext(plaintext: &ckks::Plaintext) -> Result<Vec<u8>> {
    let mut writer = writer(CKKS_PT)?;
    write_ckks_slots(&mut writer, plaintext.slots())?;
    write_f64(&mut writer, plaintext.scale().value())?;
    writer.write_u64_le(plaintext.level() as u64)?;
    write_f64(&mut writer, plaintext.precision().bits())?;
    Ok(writer.into_inner())
}

/// Decodes a CKKS plaintext.
pub fn decode_ckks_plaintext(bytes: &[u8]) -> Result<ckks::Plaintext> {
    let mut reader = reader(bytes, CKKS_PT)?;
    let slots = read_ckks_slots(&mut reader)?;
    let scale = ckks::Scale::new(read_f64(&mut reader)?)?;
    let level = read_usize(&mut reader)?;
    let precision = ckks::Precision::new(read_f64(&mut reader)?);
    Ok(ckks::Plaintext::new(slots, scale, level, precision))
}

/// Encodes a **real** CKKS plaintext ([`ckks::Plaintext::poly`] from
/// [`ckks::Encoder::encode_complex_real`] or [`ckks::Decryptor::decrypt_real`]) -
/// unlike [`encode_ckks_plaintext`] (the transparent path, which only ever
/// carries `slots`), a real `ckks::Plaintext`'s actual content lives in its
/// `poly`, not `slots()` (empty for one produced by `decrypt_real` - see
/// that type's own doc comment), so it needs its own wire format rather
/// than silently losing the `poly` the way reusing `encode_ckks_plaintext`
/// on a real plaintext would.
pub fn encode_ckks_plaintext_real(plaintext: &ckks::Plaintext) -> Result<Vec<u8>> {
    let poly = plaintext.poly().ok_or(SchemesError::InvalidParameters(
        "plaintext has no real ring representation - encode with encode_complex_real",
    ))?;
    let mut writer = writer(CKKS_PT_REAL)?;
    write_poly(&mut writer, poly)?;
    write_f64(&mut writer, plaintext.scale().value())?;
    writer.write_u64_le(plaintext.level() as u64)?;
    write_f64(&mut writer, plaintext.precision().bits())?;
    Ok(writer.into_inner())
}

/// Decodes a **real** CKKS plaintext - see [`encode_ckks_plaintext_real`].
/// The result's `slots()` is empty, matching `ckks::Plaintext::new_real`'s
/// own convention for a plaintext not produced by encoding; decode it with
/// [`ckks::Encoder::decode_complex_real`].
pub fn decode_ckks_plaintext_real(bytes: &[u8]) -> Result<ckks::Plaintext> {
    let mut reader = reader(bytes, CKKS_PT_REAL)?;
    let poly = read_poly(&mut reader)?;
    let scale = ckks::Scale::new(read_f64(&mut reader)?)?;
    let level = read_usize(&mut reader)?;
    let precision = ckks::Precision::new(read_f64(&mut reader)?);
    Ok(ckks::Plaintext::new_real(
        Vec::new(),
        scale,
        level,
        precision,
        poly,
    ))
}

/// Encodes a CKKS ciphertext.
pub fn encode_ckks_ciphertext(ciphertext: &ckks::Ciphertext) -> Result<Vec<u8>> {
    let mut writer = writer(CKKS_CT)?;
    write_ckks_slots(&mut writer, ciphertext.slots())?;
    write_f64(&mut writer, ciphertext.scale().value())?;
    writer.write_u64_le(ciphertext.level() as u64)?;
    write_f64(&mut writer, ciphertext.precision().bits())?;
    writer.write_u64_le(ciphertext.degree() as u64)?;
    Ok(writer.into_inner())
}

/// Decodes a CKKS ciphertext.
pub fn decode_ckks_ciphertext(bytes: &[u8]) -> Result<ckks::Ciphertext> {
    let mut reader = reader(bytes, CKKS_CT)?;
    let slots = read_ckks_slots(&mut reader)?;
    let scale = ckks::Scale::new(read_f64(&mut reader)?)?;
    let level = read_usize(&mut reader)?;
    let precision = ckks::Precision::new(read_f64(&mut reader)?);
    let degree = read_usize(&mut reader)?;
    Ok(ckks::Ciphertext::new(
        slots, scale, level, precision, degree,
    ))
}

/// Encodes a **real** CKKS ciphertext ([`ckks::Ciphertext::poly`] from
/// [`ckks::Encryptor::encrypt_real`] or [`ckks::Evaluator`]'s own
/// real-path operations) - see [`encode_ckks_plaintext_real`]'s own doc
/// comment for why this needs a separate wire format from
/// [`encode_ckks_ciphertext`] rather than reusing it (a real
/// `ckks::Ciphertext::slots()` is deliberately empty, so reusing the
/// transparent encoding would silently discard the actual encrypted
/// content).
pub fn encode_ckks_ciphertext_real(ciphertext: &ckks::Ciphertext) -> Result<Vec<u8>> {
    let poly = ciphertext.poly().ok_or(SchemesError::InvalidParameters(
        "ciphertext has no real ring representation - encrypt with Encryptor::encrypt_real",
    ))?;
    let mut writer = writer(CKKS_CT_REAL)?;
    write_ciphertext(&mut writer, poly)?;
    write_f64(&mut writer, ciphertext.scale().value())?;
    writer.write_u64_le(ciphertext.level() as u64)?;
    write_f64(&mut writer, ciphertext.precision().bits())?;
    writer.write_u64_le(ciphertext.degree() as u64)?;
    Ok(writer.into_inner())
}

/// Decodes a **real** CKKS ciphertext - see [`encode_ckks_ciphertext_real`].
pub fn decode_ckks_ciphertext_real(bytes: &[u8]) -> Result<ckks::Ciphertext> {
    let mut reader = reader(bytes, CKKS_CT_REAL)?;
    let poly = read_ciphertext(&mut reader)?;
    let scale = ckks::Scale::new(read_f64(&mut reader)?)?;
    let level = read_usize(&mut reader)?;
    let precision = ckks::Precision::new(read_f64(&mut reader)?);
    let degree = read_usize(&mut reader)?;
    Ok(ckks::Ciphertext::new_real(
        poly, scale, level, precision, degree,
    ))
}

fn writer(domain: DomainTag) -> Result<BufferWriter<Vec<u8>>> {
    let mut writer = BufferWriter::new(Vec::new());
    SerializationHeader::new(domain, VERSION).write_to(&mut writer)?;
    Ok(writer)
}

fn reader(bytes: &[u8], domain: DomainTag) -> Result<BufferReader<Cursor<&[u8]>>> {
    let mut reader = BufferReader::new(Cursor::new(bytes));
    SerializationHeader::read_expected(&mut reader, domain, VERSION)?;
    Ok(reader)
}

fn write_ring(writer: &mut BufferWriter<Vec<u8>>, ring: &Ring) -> Result<()> {
    writer.write_u64_le(ring.degree() as u64)?;
    writer.write_u64_le(ring.moduli().len() as u64)?;
    for modulus in ring.moduli() {
        writer.write_u64_le(modulus.value())?;
    }
    Ok(())
}

fn read_ring(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<Ring> {
    let degree = Degree::new(read_usize(reader)?)?;
    let moduli_count = read_usize(reader)?;
    let mut moduli = Vec::with_capacity(moduli_count);
    for _ in 0..moduli_count {
        moduli.push(Modulus::new(reader.read_u64_le()?)?);
    }
    Ok(Ring::new(degree, moduli)?)
}

fn write_ciphertext(
    writer: &mut BufferWriter<Vec<u8>>,
    ciphertext: &rlwe::Ciphertext,
) -> Result<()> {
    writer.write_u64_le(ciphertext.value().len() as u64)?;
    for poly in ciphertext.value() {
        write_poly(writer, poly)?;
    }
    Ok(())
}

fn read_ciphertext(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<rlwe::Ciphertext> {
    let count = read_usize(reader)?;
    let mut value = Vec::with_capacity(count);
    for _ in 0..count {
        value.push(read_poly(reader)?);
    }
    Ok(rlwe::Ciphertext::new(value))
}

fn write_poly(writer: &mut BufferWriter<Vec<u8>>, poly: &Poly) -> Result<()> {
    writer.write_u64_le(poly.moduli_count() as u64)?;
    writer.write_u64_le(poly.degree() as u64)?;
    for component in poly.coeffs() {
        for coeff in component {
            writer.write_u64_le(*coeff)?;
        }
    }
    Ok(())
}

fn read_poly(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<Poly> {
    let moduli_count = read_usize(reader)?;
    let degree = read_usize(reader)?;
    if moduli_count == 0 || degree == 0 {
        return Err(SchemesError::InvalidParameters("invalid polynomial shape"));
    }
    let mut coeffs = vec![vec![0u64; degree]; moduli_count];
    for component in &mut coeffs {
        for coeff in component {
            *coeff = reader.read_u64_le()?;
        }
    }
    Ok(Poly::from_coeffs(coeffs)?)
}

fn write_ckks_slots(writer: &mut BufferWriter<Vec<u8>>, slots: &[ckks::Complex64]) -> Result<()> {
    writer.write_u64_le(slots.len() as u64)?;
    for slot in slots {
        write_f64(writer, slot.re)?;
        write_f64(writer, slot.im)?;
    }
    Ok(())
}

fn read_ckks_slots(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<Vec<ckks::Complex64>> {
    let count = read_usize(reader)?;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let re = read_f64(reader)?;
        let im = read_f64(reader)?;
        if !re.is_finite() || !im.is_finite() {
            return Err(SchemesError::InvalidParameters("non-finite CKKS slot"));
        }
        slots.push(ckks::Complex64::new(re, im));
    }
    Ok(slots)
}

fn write_f64(writer: &mut BufferWriter<Vec<u8>>, value: f64) -> Result<()> {
    if !value.is_finite() {
        return Err(SchemesError::InvalidParameters("non-finite float"));
    }
    writer.write_u64_le(value.to_bits())?;
    Ok(())
}

fn read_f64(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<f64> {
    let value = f64::from_bits(reader.read_u64_le()?);
    if value.is_finite() {
        Ok(value)
    } else {
        Err(SchemesError::InvalidParameters("non-finite float"))
    }
}

fn read_usize(reader: &mut BufferReader<Cursor<&[u8]>>) -> Result<usize> {
    let value = reader.read_u64_le()?;
    usize::try_from(value).map_err(|_| SchemesError::InvalidParameters("length overflow"))
}
