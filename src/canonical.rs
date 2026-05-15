// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Canonical preimage encoding — Rust port of the Java/Python references.
//!
//! Spec: `carvetrace/docs/carvetrace_technical_spec_v3.1.md` §3.3 (normative).
//!
//! Two callable surfaces:
//!
//! - [`preimage`] / [`event_hash`] — single-party preimage (D43.5,
//!   pre-D49). Mirrors `io.carvetrace.protocol.chain.HashComputer.preimage`
//!   on the Java side and `carvetrace_verify.canonical.preimage.preimage`
//!   on the Python side.
//! - [`preimage_multi_party`] / [`event_hash_multi_party`] — D49.3
//!   multi-party extension (mode 0x00 returns byte-identical bytes
//!   to the single-party path; modes 0x01 / 0x02 insert the
//!   multi-party block immediately after `producer_key_fingerprint`).
//!
//! Conformance vectors at
//! `carvetrace-verify-python/tests/fixtures/multi-party-vectors.json`
//! exercise both surfaces. The Rust port MUST produce byte-identical
//! `preimage_hex` and `expected_hash` for every listed vector — the
//! cross-impl agreement contract per D-WASM-1.

use sha2::{Digest, Sha256};

/// Length in bytes of every fixed-length hash field used in the canonical
/// preimage (parent_hash, schema_hash, fingerprint, intended_after entry).
pub const HASH_LEN: usize = 32;

/// `multi_party_indicator` value 0x00 — single-party event. Returns
/// byte-identical preimage to the legacy single-party path (D43.5).
pub const MULTI_PARTY_NONE: u8 = 0x00;

/// `multi_party_indicator` value 0x01 — REQUIRED_ALL: every signer in
/// `[primary] ∪ additional_signers` MUST produce a valid signature.
pub const MULTI_PARTY_REQUIRED_ALL: u8 = 0x01;

/// `multi_party_indicator` value 0x02 — THRESHOLD: at least
/// `threshold_required` signatures from the listed signer set MUST validate.
pub const MULTI_PARTY_THRESHOLD: u8 = 0x02;

/// Errors returned by the preimage builders. All correspond to one of the
/// validity rules enforced by the Java + Python references; the variants
/// are named after the field they reject so the cross-impl harness can
/// surface the same attribution string under either implementation.
#[derive(Debug, PartialEq, Eq)]
pub enum PreimageError {
    /// `parent_hash` is not exactly 32 bytes.
    ParentHashLength(usize),
    /// `schema_hash` is not exactly 32 bytes.
    SchemaHashLength(usize),
    /// `producer_key_fingerprint` is not exactly 32 bytes.
    FingerprintLength(usize),
    /// An entry in `intended_after` is not exactly 32 bytes; tuple
    /// carries `(index, observed_length)`.
    IntendedAfterEntryLength(usize, usize),
    /// `intended_after` total byte length would overflow a Java
    /// signed `int32` (mirrors the Java reference's bounds check).
    IntendedAfterOverflow,
    /// An entry in `additional_signers` is not exactly 32 bytes.
    AdditionalSignerLength(usize, usize),
    /// `multi_party_indicator` is not one of `0x00 | 0x01 | 0x02`.
    UnknownIndicator(u8),
    /// `multi_party_indicator == 0x00` requires empty
    /// `additional_signers` and `threshold_required == 0`.
    NonePathHasMultiPartyFields,
    /// Multi-party event without any additional signer (would degenerate
    /// to single-party — D49.3 requires N ≥ 1).
    MultiPartyEmptyAdditionalSigners,
    /// REQUIRED_ALL requires `threshold_required == 0`.
    RequiredAllNonZeroThreshold(u32),
    /// THRESHOLD `threshold_required` is not in `[1, 1 + len(additional_signers)]`.
    ThresholdOutOfRange { required: u32, total: usize },
}

impl core::fmt::Display for PreimageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PreimageError::ParentHashLength(n) => {
                write!(f, "parent_hash must be {HASH_LEN} bytes, got {n}")
            }
            PreimageError::SchemaHashLength(n) => {
                write!(f, "schema_hash must be {HASH_LEN} bytes, got {n}")
            }
            PreimageError::FingerprintLength(n) => write!(
                f,
                "producer_key_fingerprint must be {HASH_LEN} bytes, got {n}"
            ),
            PreimageError::IntendedAfterEntryLength(i, n) => {
                write!(f, "intended_after[{i}] must be {HASH_LEN} bytes, got {n}")
            }
            PreimageError::IntendedAfterOverflow => {
                write!(f, "intended_after total length overflows Java int32")
            }
            PreimageError::AdditionalSignerLength(i, n) => write!(
                f,
                "additional_signers[{i}] must be {HASH_LEN} bytes, got {n}"
            ),
            PreimageError::UnknownIndicator(b) => {
                write!(f, "unknown multi_party_indicator: 0x{b:02x}")
            }
            PreimageError::NonePathHasMultiPartyFields => write!(
                f,
                "MULTI_PARTY_NONE requires empty additional_signers + threshold_required = 0"
            ),
            PreimageError::MultiPartyEmptyAdditionalSigners => write!(
                f,
                "multi-party event requires at least one additional signer; got 0"
            ),
            PreimageError::RequiredAllNonZeroThreshold(t) => {
                write!(f, "REQUIRED_ALL requires threshold_required = 0; got {t}")
            }
            PreimageError::ThresholdOutOfRange { required, total } => write!(
                f,
                "THRESHOLD threshold_required must be in [1, {total}]; got {required}"
            ),
        }
    }
}

/// Compute the canonical single-party preimage for a witness-proof event.
///
/// Wire layout (each field appended in order, no separator):
///
/// ```text
/// parent_hash                 (32 raw bytes)
/// hlc                         (8 bytes,  big-endian signed int64)
/// schema_hash                 (32 raw bytes)
/// producer_key_fingerprint    (32 raw bytes)
/// intended_after_total_bytes  (4 bytes,  big-endian signed int32, value = N × 32)
/// intended_after[0..N-1]      (N × 32 raw bytes, concatenated)
/// payload_length              (4 bytes,  big-endian signed int32)
/// payload                     (payload_length raw bytes)
/// ```
pub fn preimage(
    parent_hash: &[u8],
    hlc: i64,
    schema_hash: &[u8],
    producer_key_fingerprint: &[u8],
    payload: &[u8],
    intended_after: &[&[u8]],
) -> Result<Vec<u8>, PreimageError> {
    if parent_hash.len() != HASH_LEN {
        return Err(PreimageError::ParentHashLength(parent_hash.len()));
    }
    if schema_hash.len() != HASH_LEN {
        return Err(PreimageError::SchemaHashLength(schema_hash.len()));
    }
    if producer_key_fingerprint.len() != HASH_LEN {
        return Err(PreimageError::FingerprintLength(
            producer_key_fingerprint.len(),
        ));
    }
    for (i, h) in intended_after.iter().enumerate() {
        if h.len() != HASH_LEN {
            return Err(PreimageError::IntendedAfterEntryLength(i, h.len()));
        }
    }
    let intended_total = intended_after
        .len()
        .checked_mul(HASH_LEN)
        .ok_or(PreimageError::IntendedAfterOverflow)?;
    if intended_total > i32::MAX as usize {
        return Err(PreimageError::IntendedAfterOverflow);
    }

    let mut out = Vec::with_capacity(
        HASH_LEN + 8 + HASH_LEN + HASH_LEN + 4 + intended_total + 4 + payload.len(),
    );
    out.extend_from_slice(parent_hash);
    out.extend_from_slice(&hlc.to_be_bytes());
    out.extend_from_slice(schema_hash);
    out.extend_from_slice(producer_key_fingerprint);
    out.extend_from_slice(&(intended_total as i32).to_be_bytes());
    for h in intended_after {
        out.extend_from_slice(h);
    }
    out.extend_from_slice(&(payload.len() as i32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// SHA-256 of the canonical single-party preimage. The event's identity hash.
pub fn event_hash(
    parent_hash: &[u8],
    hlc: i64,
    schema_hash: &[u8],
    producer_key_fingerprint: &[u8],
    payload: &[u8],
    intended_after: &[&[u8]],
) -> Result<[u8; HASH_LEN], PreimageError> {
    let bytes = preimage(
        parent_hash,
        hlc,
        schema_hash,
        producer_key_fingerprint,
        payload,
        intended_after,
    )?;
    let digest = Sha256::digest(&bytes);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Compute the multi-party canonical preimage (D49.3).
///
/// For `multi_party_indicator == MULTI_PARTY_NONE` (0x00) this returns the
/// same bytes as [`preimage`] — the D43.5 byte-identity invariant is
/// preserved end-to-end. For modes 0x01 / 0x02 the multi-party block is
/// inserted immediately after `producer_key_fingerprint`:
///
/// ```text
/// || multi_party_indicator    (1 byte: 0x01 | 0x02)
/// || additional_signers_count (4 bytes, big-endian signed int32)
/// || additional_signers[i]    (N × 32 raw bytes)
/// || if THRESHOLD: threshold_required (4 bytes, big-endian signed int32)
/// ```
///
/// Mirrors Java `HashComputer.preimageMultiParty` (carvetrace-protocol) +
/// Python `preimage_multi_party`. See spec §3.3 + SPEC_DECISIONS D49.3.
#[allow(clippy::too_many_arguments)]
pub fn preimage_multi_party(
    parent_hash: &[u8],
    hlc: i64,
    schema_hash: &[u8],
    producer_key_fingerprint: &[u8],
    multi_party_indicator: u8,
    additional_signers: &[&[u8]],
    threshold_required: u32,
    payload: &[u8],
    intended_after: &[&[u8]],
) -> Result<Vec<u8>, PreimageError> {
    if multi_party_indicator == MULTI_PARTY_NONE {
        if !additional_signers.is_empty() || threshold_required != 0 {
            return Err(PreimageError::NonePathHasMultiPartyFields);
        }
        return preimage(
            parent_hash,
            hlc,
            schema_hash,
            producer_key_fingerprint,
            payload,
            intended_after,
        );
    }
    if multi_party_indicator != MULTI_PARTY_REQUIRED_ALL
        && multi_party_indicator != MULTI_PARTY_THRESHOLD
    {
        return Err(PreimageError::UnknownIndicator(multi_party_indicator));
    }
    if parent_hash.len() != HASH_LEN {
        return Err(PreimageError::ParentHashLength(parent_hash.len()));
    }
    if schema_hash.len() != HASH_LEN {
        return Err(PreimageError::SchemaHashLength(schema_hash.len()));
    }
    if producer_key_fingerprint.len() != HASH_LEN {
        return Err(PreimageError::FingerprintLength(
            producer_key_fingerprint.len(),
        ));
    }
    if additional_signers.is_empty() {
        return Err(PreimageError::MultiPartyEmptyAdditionalSigners);
    }
    for (i, fp) in additional_signers.iter().enumerate() {
        if fp.len() != HASH_LEN {
            return Err(PreimageError::AdditionalSignerLength(i, fp.len()));
        }
    }
    let total_signers = 1 + additional_signers.len();
    if multi_party_indicator == MULTI_PARTY_THRESHOLD {
        if threshold_required < 1 || (threshold_required as usize) > total_signers {
            return Err(PreimageError::ThresholdOutOfRange {
                required: threshold_required,
                total: total_signers,
            });
        }
    } else if threshold_required != 0 {
        return Err(PreimageError::RequiredAllNonZeroThreshold(threshold_required));
    }
    for (i, h) in intended_after.iter().enumerate() {
        if h.len() != HASH_LEN {
            return Err(PreimageError::IntendedAfterEntryLength(i, h.len()));
        }
    }
    let intended_total = intended_after
        .len()
        .checked_mul(HASH_LEN)
        .ok_or(PreimageError::IntendedAfterOverflow)?;
    if intended_total > i32::MAX as usize {
        return Err(PreimageError::IntendedAfterOverflow);
    }

    let mp_block =
        1 + 4 + additional_signers.len() * HASH_LEN + if multi_party_indicator == MULTI_PARTY_THRESHOLD { 4 } else { 0 };
    let mut out = Vec::with_capacity(
        HASH_LEN + 8 + HASH_LEN + HASH_LEN + mp_block + 4 + intended_total + 4 + payload.len(),
    );
    out.extend_from_slice(parent_hash);
    out.extend_from_slice(&hlc.to_be_bytes());
    out.extend_from_slice(schema_hash);
    out.extend_from_slice(producer_key_fingerprint);
    out.push(multi_party_indicator);
    out.extend_from_slice(&(additional_signers.len() as i32).to_be_bytes());
    for fp in additional_signers {
        out.extend_from_slice(fp);
    }
    if multi_party_indicator == MULTI_PARTY_THRESHOLD {
        out.extend_from_slice(&(threshold_required as i32).to_be_bytes());
    }
    out.extend_from_slice(&(intended_total as i32).to_be_bytes());
    for h in intended_after {
        out.extend_from_slice(h);
    }
    out.extend_from_slice(&(payload.len() as i32).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// SHA-256 of the multi-party canonical preimage.
#[allow(clippy::too_many_arguments)]
pub fn event_hash_multi_party(
    parent_hash: &[u8],
    hlc: i64,
    schema_hash: &[u8],
    producer_key_fingerprint: &[u8],
    multi_party_indicator: u8,
    additional_signers: &[&[u8]],
    threshold_required: u32,
    payload: &[u8],
    intended_after: &[&[u8]],
) -> Result<[u8; HASH_LEN], PreimageError> {
    let bytes = preimage_multi_party(
        parent_hash,
        hlc,
        schema_hash,
        producer_key_fingerprint,
        multi_party_indicator,
        additional_signers,
        threshold_required,
        payload,
        intended_after,
    )?;
    let digest = Sha256::digest(&bytes);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&digest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    #[test]
    fn d43_5_byte_identity_under_indicator_zero() {
        // multi_party_indicator = 0x00 MUST yield byte-identical preimage
        // to the legacy single-party path (D43.5 byte-identity invariant).
        let parent = vec![0u8; HASH_LEN];
        let schema = vec![1u8; HASH_LEN];
        let fp = vec![2u8; HASH_LEN];
        let payload = b"hello";
        let legacy = preimage(&parent, 1234567890123, &schema, &fp, payload, &[]).unwrap();
        let mp = preimage_multi_party(
            &parent,
            1234567890123,
            &schema,
            &fp,
            MULTI_PARTY_NONE,
            &[],
            0,
            payload,
            &[],
        )
        .unwrap();
        assert_eq!(legacy, mp);
    }

    /// Vector C from `tests/fixtures/multi-party-vectors.json` —
    /// REQUIRED_ALL with one additional signer.
    #[test]
    fn vector_c_required_all_2_of_2() {
        let parent = h("0000000000000000000000000000000000000000000000000000000000000000");
        let schema = h("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        let fp = h("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
        let cosigner = h("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f");
        let payload = h("6d756c74692d322d6f662d32");
        let pre = preimage_multi_party(
            &parent,
            1234567890123,
            &schema,
            &fp,
            MULTI_PARTY_REQUIRED_ALL,
            &[&cosigner],
            0,
            &payload,
            &[],
        )
        .unwrap();
        assert_eq!(
            hex::encode(&pre),
            "00000000000000000000000000000000000000000000000000000000000000000000011f71fb04cb0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f0100000001606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000000000000000c6d756c74692d322d6f662d32"
        );
        let hash = event_hash_multi_party(
            &parent,
            1234567890123,
            &schema,
            &fp,
            MULTI_PARTY_REQUIRED_ALL,
            &[&cosigner],
            0,
            &payload,
            &[],
        )
        .unwrap();
        assert_eq!(
            hex::encode(hash),
            "31dd697ce97666b626b5554fcf0e63797d25fc87ba4af70d98f4476a627a8e07"
        );
    }

    /// Vector D from the same fixture — THRESHOLD 3-of-5.
    #[test]
    fn vector_d_threshold_3_of_5() {
        let parent = h("1111111111111111111111111111111111111111111111111111111111111111");
        let schema = h("2020202020202020202020202020202020202020202020202020202020202020");
        let fp = h("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let s0 = h("b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0");
        let s1 = h("b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1");
        let s2 = h("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2");
        let s3 = h("b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3");
        let payload = h("626f6172642d6465636973696f6e2d233432");
        let signers: Vec<&[u8]> = vec![&s0, &s1, &s2, &s3];
        let pre = preimage_multi_party(
            &parent,
            99,
            &schema,
            &fp,
            MULTI_PARTY_THRESHOLD,
            &signers,
            3,
            &payload,
            &[],
        )
        .unwrap();
        assert_eq!(
            hex::encode(&pre),
            "111111111111111111111111111111111111111111111111111111111111111100000000000000632020202020202020202020202020202020202020202020202020202020202020aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0200000004b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3000000030000000000000012626f6172642d6465636973696f6e2d233432"
        );
        let hash = event_hash_multi_party(
            &parent,
            99,
            &schema,
            &fp,
            MULTI_PARTY_THRESHOLD,
            &signers,
            3,
            &payload,
            &[],
        )
        .unwrap();
        assert_eq!(
            hex::encode(hash),
            "40f510b83e3a6a3941165cbf2bb536e6341f2d7dd97be9f76a32b2399ae25d08"
        );
    }

    /// Vector E — tampered cosigner byte-flip; expected hash differs from vector C.
    #[test]
    fn vector_e_tampered_cosigner_byte_flip() {
        let parent = h("0000000000000000000000000000000000000000000000000000000000000000");
        let schema = h("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
        let fp = h("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
        let tampered = h("616162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f");
        let payload = h("6d756c74692d322d6f662d32");
        let hash = event_hash_multi_party(
            &parent,
            1234567890123,
            &schema,
            &fp,
            MULTI_PARTY_REQUIRED_ALL,
            &[&tampered],
            0,
            &payload,
            &[],
        )
        .unwrap();
        assert_eq!(
            hex::encode(hash),
            "99036807b7025d4df6919bb35de5c1049c078750eb34cc8db1176b3bd813753c"
        );
    }

    #[test]
    fn rejects_unknown_indicator() {
        let parent = vec![0u8; HASH_LEN];
        let schema = vec![1u8; HASH_LEN];
        let fp = vec![2u8; HASH_LEN];
        let cs = vec![3u8; HASH_LEN];
        let err = preimage_multi_party(
            &parent,
            0,
            &schema,
            &fp,
            0x99,
            &[&cs],
            0,
            b"",
            &[],
        )
        .unwrap_err();
        assert_eq!(err, PreimageError::UnknownIndicator(0x99));
    }

    #[test]
    fn rejects_threshold_zero() {
        let parent = vec![0u8; HASH_LEN];
        let schema = vec![1u8; HASH_LEN];
        let fp = vec![2u8; HASH_LEN];
        let cs = vec![3u8; HASH_LEN];
        let err = preimage_multi_party(
            &parent,
            0,
            &schema,
            &fp,
            MULTI_PARTY_THRESHOLD,
            &[&cs],
            0,
            b"",
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, PreimageError::ThresholdOutOfRange { .. }));
    }

    #[test]
    fn rejects_required_all_with_threshold() {
        let parent = vec![0u8; HASH_LEN];
        let schema = vec![1u8; HASH_LEN];
        let fp = vec![2u8; HASH_LEN];
        let cs = vec![3u8; HASH_LEN];
        let err = preimage_multi_party(
            &parent,
            0,
            &schema,
            &fp,
            MULTI_PARTY_REQUIRED_ALL,
            &[&cs],
            1,
            b"",
            &[],
        )
        .unwrap_err();
        assert_eq!(err, PreimageError::RequiredAllNonZeroThreshold(1));
    }

    #[test]
    fn rejects_multi_party_with_no_additional_signers() {
        let parent = vec![0u8; HASH_LEN];
        let schema = vec![1u8; HASH_LEN];
        let fp = vec![2u8; HASH_LEN];
        let err = preimage_multi_party(
            &parent,
            0,
            &schema,
            &fp,
            MULTI_PARTY_REQUIRED_ALL,
            &[],
            0,
            b"",
            &[],
        )
        .unwrap_err();
        assert_eq!(err, PreimageError::MultiPartyEmptyAdditionalSigners);
    }

    #[test]
    fn none_path_rejects_extra_fields() {
        let parent = vec![0u8; HASH_LEN];
        let schema = vec![1u8; HASH_LEN];
        let fp = vec![2u8; HASH_LEN];
        let cs = vec![3u8; HASH_LEN];
        let err = preimage_multi_party(
            &parent,
            0,
            &schema,
            &fp,
            MULTI_PARTY_NONE,
            &[&cs],
            0,
            b"",
            &[],
        )
        .unwrap_err();
        assert_eq!(err, PreimageError::NonePathHasMultiPartyFields);
    }
}
