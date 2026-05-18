// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! AI Act report verifiers (CARVETRACE.UI.PROD_GRADE_ESSENTIAL).
//!
//! Mirrors the Java verifiers in carvetrace-verify for :
//!   - AnnexIvAuditTrailSupplement   (schema "carvetrace.annex-iv-supplement.v1")
//!   - RetentionProof                (no schema_version pin ; field-shape based)
//!   - Article12CoverageReport       (schema "carvetrace.article-12-coverage.v1")
//!
//! All three use a hand-rolled proto3 wire-format scanner — no `prost`
//! dependency — keeping the WASM bundle small.

use p256::ecdsa::{Signature, VerifyingKey};
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Verified,
    SchemaVersionUnknown,
    AttestationMissing,
    SignatureAlgorithmUnknown,
    CanonicalHashMismatch,
    SignatureInvalid,
    Malformed,
}

#[derive(Debug, Clone)]
pub struct AiActVerifyResult {
    pub ok: bool,
    pub reason: Reason,
    pub detail: String,
}

impl AiActVerifyResult {
    fn ok() -> Self {
        Self { ok: true, reason: Reason::Verified, detail: String::new() }
    }
    fn err(reason: Reason, detail: impl Into<String>) -> Self {
        Self { ok: false, reason, detail: detail.into() }
    }
}

// --- proto3 wire-format scanner ----------------------------------------------

#[derive(Debug, Clone)]
enum WireValue<'a> {
    Varint(u64),
    Fixed32(u32),
    Fixed64(u64),
    Length(&'a [u8]),
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint too long");
        }
    }
    Err("truncated varint")
}

/// Scan proto3 wire bytes, return field_number → list of (tag_start, tag_end, value).
fn scan_fields<'a>(buf: &'a [u8]) -> Result<Vec<(u32, WireValue<'a>, usize, usize)>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag_start = pos;
        let tag = read_varint(buf, &mut pos)?;
        let wire_type = (tag & 0x7) as u8;
        let field_number = (tag >> 3) as u32;
        let value = match wire_type {
            0 => WireValue::Varint(read_varint(buf, &mut pos)?),
            1 => {
                if pos + 8 > buf.len() {
                    return Err("truncated i64");
                }
                let mut be = [0u8; 8];
                be.copy_from_slice(&buf[pos..pos + 8]);
                pos += 8;
                WireValue::Fixed64(u64::from_le_bytes(be))
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return Err("truncated length-delimited");
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                WireValue::Length(slice)
            }
            5 => {
                if pos + 4 > buf.len() {
                    return Err("truncated i32");
                }
                let mut be = [0u8; 4];
                be.copy_from_slice(&buf[pos..pos + 4]);
                pos += 4;
                WireValue::Fixed32(u32::from_le_bytes(be))
            }
            _ => return Err("unsupported wire type"),
        };
        out.push((field_number, value, tag_start, pos));
    }
    Ok(out)
}

/// Recompose bytes without a specific field number (mirrors Java serializer
/// clearAttestation()).
fn strip_field(buf: &[u8], drop_field: u32) -> Result<Vec<u8>, &'static str> {
    let scanned = scan_fields(buf)?;
    let mut out = Vec::with_capacity(buf.len());
    for (field_number, _value, tag_start, tag_end) in scanned {
        if field_number == drop_field {
            continue;
        }
        out.extend_from_slice(&buf[tag_start..tag_end]);
    }
    Ok(out)
}

fn pick<'a>(
    fields: &'a [(u32, WireValue<'a>, usize, usize)],
    n: u32,
) -> Option<&'a WireValue<'a>> {
    fields.iter().find(|f| f.0 == n).map(|f| &f.1)
}

fn pick_bytes<'a>(fields: &'a [(u32, WireValue<'a>, usize, usize)], n: u32) -> Option<&'a [u8]> {
    match pick(fields, n)? {
        WireValue::Length(b) => Some(*b),
        _ => None,
    }
}

fn pick_string<'a>(fields: &'a [(u32, WireValue<'a>, usize, usize)], n: u32) -> Option<&'a str> {
    let b = pick_bytes(fields, n)?;
    std::str::from_utf8(b).ok()
}

fn pick_varint<'a>(fields: &'a [(u32, WireValue<'a>, usize, usize)], n: u32) -> Option<u64> {
    match pick(fields, n)? {
        WireValue::Varint(v) => Some(*v),
        _ => None,
    }
}

// --- Attestation extraction (shared by all 3 formats) ------------------------

const ATT_FIELD_CANONICAL_HASH: u32 = 1;
const ATT_FIELD_SIGNATURE: u32 = 2;
const ATT_FIELD_PRODUCER_KEY_FINGERPRINT: u32 = 3;
const ATT_FIELD_ATTESTATION_HLC: u32 = 4;
const ATT_FIELD_SIGNATURE_ALGORITHM: u32 = 5;

struct Attestation<'a> {
    canonical_hash: &'a [u8],
    signature: &'a [u8],
    signature_algorithm: &'a str,
}

fn extract_attestation(att_bytes: &[u8]) -> Result<Attestation<'_>, AiActVerifyResult> {
    let fields = match scan_fields(att_bytes) {
        Ok(f) => f,
        Err(e) => {
            return Err(AiActVerifyResult::err(Reason::Malformed, format!("attestation wire scan: {e}")));
        }
    };
    let canonical_hash = pick_bytes(&fields, ATT_FIELD_CANONICAL_HASH)
        .ok_or_else(|| AiActVerifyResult::err(Reason::Malformed, "Attestation missing canonical_hash"))?;
    let signature = pick_bytes(&fields, ATT_FIELD_SIGNATURE)
        .ok_or_else(|| AiActVerifyResult::err(Reason::Malformed, "Attestation missing signature"))?;
    let signature_algorithm = pick_string(&fields, ATT_FIELD_SIGNATURE_ALGORITHM)
        .ok_or_else(|| {
            AiActVerifyResult::err(Reason::SignatureAlgorithmUnknown, "Attestation signature_algorithm empty")
        })?;
    let _ = (ATT_FIELD_PRODUCER_KEY_FINGERPRINT, ATT_FIELD_ATTESTATION_HLC); // referenced for parity
    Ok(Attestation { canonical_hash, signature, signature_algorithm })
}

fn ecdsa_verify(
    public_key_pem: &str,
    payload: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    let verifying_key = VerifyingKey::from_public_key_pem(public_key_pem)
        .map_err(|e| format!("failed to load PEM public key: {e}"))?;
    let signature = Signature::from_der(signature_bytes)
        .map_err(|e| format!("failed to parse DER signature: {e}"))?;
    verifying_key.verify(payload, &signature).map_err(|e| format!("ECDSA verify failed: {e}"))
}

// --- Article12CoverageReport -------------------------------------------------

pub const ARTICLE_12_COVERAGE_SCHEMA: &str = "carvetrace.article-12-coverage.v1";

const ART12_FIELD_SCHEMA_VERSION: u32 = 1;
const ART12_FIELD_GENERATED_AT_HLC: u32 = 2;
const ART12_FIELD_PERIOD_FROM_HLC: u32 = 4;
const ART12_FIELD_PERIOD_TO_HLC: u32 = 5;
const ART12_FIELD_ATTESTATION: u32 = 13;

pub fn verify_article_12_coverage(report_bytes: &[u8], public_key_pem: &str) -> AiActVerifyResult {
    let fields = match scan_fields(report_bytes) {
        Ok(f) => f,
        Err(e) => return AiActVerifyResult::err(Reason::Malformed, format!("report wire scan: {e}")),
    };
    let schema = pick_string(&fields, ART12_FIELD_SCHEMA_VERSION).unwrap_or("");
    if schema != ARTICLE_12_COVERAGE_SCHEMA {
        return AiActVerifyResult::err(
            Reason::SchemaVersionUnknown,
            format!("expected {} got {}", ARTICLE_12_COVERAGE_SCHEMA, schema),
        );
    }
    let att_bytes = match pick_bytes(&fields, ART12_FIELD_ATTESTATION) {
        Some(b) => b,
        None => return AiActVerifyResult::err(Reason::AttestationMissing, "no Attestation field"),
    };
    let att = match extract_attestation(att_bytes) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if att.signature_algorithm != "ECDSA-P256-SHA256" {
        return AiActVerifyResult::err(
            Reason::SignatureAlgorithmUnknown,
            format!("unsupported signature_algorithm: {}", att.signature_algorithm),
        );
    }
    // canonical hash recompute
    let stripped = match strip_field(report_bytes, ART12_FIELD_ATTESTATION) {
        Ok(s) => s,
        Err(e) => return AiActVerifyResult::err(Reason::Malformed, format!("strip attestation: {e}")),
    };
    let recomputed = Sha256::digest(&stripped);
    if recomputed.as_slice() != att.canonical_hash {
        return AiActVerifyResult::err(
            Reason::CanonicalHashMismatch,
            "recomputed SHA-256(report \\ attestation) != canonical_hash",
        );
    }
    // signed payload = canonical_hash || period_from || period_to || generated_at  (8-BE each)
    let period_from = pick_varint(&fields, ART12_FIELD_PERIOD_FROM_HLC).unwrap_or(0);
    let period_to = pick_varint(&fields, ART12_FIELD_PERIOD_TO_HLC).unwrap_or(0);
    let generated_at = pick_varint(&fields, ART12_FIELD_GENERATED_AT_HLC).unwrap_or(0);
    let mut signed_payload = Vec::with_capacity(32 + 24);
    signed_payload.extend_from_slice(&recomputed);
    signed_payload.extend_from_slice(&(period_from as i64).to_be_bytes());
    signed_payload.extend_from_slice(&(period_to as i64).to_be_bytes());
    signed_payload.extend_from_slice(&(generated_at as i64).to_be_bytes());
    match ecdsa_verify(public_key_pem, &signed_payload, att.signature) {
        Ok(_) => AiActVerifyResult::ok(),
        Err(e) => AiActVerifyResult::err(Reason::SignatureInvalid, e),
    }
}

// --- AnnexIvAuditTrailSupplement --------------------------------------------

pub const ANNEX_IV_SCHEMA: &str = "carvetrace.annex-iv-supplement.v1";

const ANNEX_FIELD_SCHEMA_VERSION: u32 = 1;
const ANNEX_FIELD_GENERATED_AT_HLC: u32 = 3;
const ANNEX_FIELD_ATTESTATION: u32 = 23;
const ANNEX_FIELD_PARENT_CANONICAL_HASH: u32 = 24;

pub fn verify_annex_iv(supplement_bytes: &[u8], public_key_pem: &str) -> AiActVerifyResult {
    let fields = match scan_fields(supplement_bytes) {
        Ok(f) => f,
        Err(e) => return AiActVerifyResult::err(Reason::Malformed, format!("wire scan: {e}")),
    };
    let schema = pick_string(&fields, ANNEX_FIELD_SCHEMA_VERSION).unwrap_or("");
    if schema != ANNEX_IV_SCHEMA {
        return AiActVerifyResult::err(
            Reason::SchemaVersionUnknown,
            format!("expected {} got {}", ANNEX_IV_SCHEMA, schema),
        );
    }
    let att_bytes = match pick_bytes(&fields, ANNEX_FIELD_ATTESTATION) {
        Some(b) => b,
        None => return AiActVerifyResult::err(Reason::AttestationMissing, "no Attestation field"),
    };
    let att = match extract_attestation(att_bytes) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if att.signature_algorithm != "ECDSA-P256-SHA256" {
        return AiActVerifyResult::err(
            Reason::SignatureAlgorithmUnknown,
            format!("unsupported signature_algorithm: {}", att.signature_algorithm),
        );
    }
    let stripped = match strip_field(supplement_bytes, ANNEX_FIELD_ATTESTATION) {
        Ok(s) => s,
        Err(e) => return AiActVerifyResult::err(Reason::Malformed, format!("strip attestation: {e}")),
    };
    let recomputed = Sha256::digest(&stripped);
    if recomputed.as_slice() != att.canonical_hash {
        return AiActVerifyResult::err(
            Reason::CanonicalHashMismatch,
            "recomputed SHA-256(supplement \\ attestation) != canonical_hash",
        );
    }
    let parent_hash = pick_bytes(&fields, ANNEX_FIELD_PARENT_CANONICAL_HASH).unwrap_or(&[]);
    let generated_at = pick_varint(&fields, ANNEX_FIELD_GENERATED_AT_HLC).unwrap_or(0);
    let mut signed_payload = Vec::with_capacity(32 + 32 + 8);
    signed_payload.extend_from_slice(&recomputed);
    if parent_hash.len() == 32 {
        signed_payload.extend_from_slice(parent_hash);
    } else {
        signed_payload.extend_from_slice(&[0u8; 32]);
    }
    signed_payload.extend_from_slice(&(generated_at as i64).to_be_bytes());
    match ecdsa_verify(public_key_pem, &signed_payload, att.signature) {
        Ok(_) => AiActVerifyResult::ok(),
        Err(e) => AiActVerifyResult::err(Reason::SignatureInvalid, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_constants_match_java() {
        assert_eq!(ARTICLE_12_COVERAGE_SCHEMA, "carvetrace.article-12-coverage.v1");
        assert_eq!(ANNEX_IV_SCHEMA, "carvetrace.annex-iv-supplement.v1");
    }

    #[test]
    fn unknown_schema_returns_schema_version_unknown() {
        // proto3 wire: field 1 (varint tag 0x0a), length 5, bytes "wrong"
        let bytes = [0x0a, 0x05, b'w', b'r', b'o', b'n', b'g'];
        let r = verify_article_12_coverage(&bytes, "");
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::SchemaVersionUnknown);
    }

    #[test]
    fn empty_input_is_malformed_or_missing_schema() {
        let r = verify_article_12_coverage(&[], "");
        assert!(!r.ok);
        // Empty bytes scan as empty fields → schema is empty string → SchemaVersionUnknown.
        assert_eq!(r.reason, Reason::SchemaVersionUnknown);
    }
}
