// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! AI Act + v0.3 report verifiers.
//!
//! Mirrors the Java verifiers in carvetrace-verify for :
//!   - AnnexIvAuditTrailSupplement   (schema "carvetrace.annex-iv-supplement.v1")
//!   - RetentionProof                (no schema_version pin ; field-shape based)
//!   - Article12CoverageReport       (schema "carvetrace.article-12-coverage.v1")
//!   - TamperReport                  (schema "carvetrace.tamper-report.v1")  — CARVETRACE.WASM.SCOPE_A_AND_B
//!
//! All use a hand-rolled proto3 wire-format scanner — no `prost` dependency —
//! keeping the WASM bundle small.
//!
//! ## CARVETRACE.WASM.SCOPE_A_AND_B — TsaAnchor Bitcoin display
//!
//! [`TsaAnchorDisplay`] + [`parse_tsa_anchors_from_field`] parse the v0.3
//! `TsaAnchor` proto fields 1-9 and surface them for the JSON renderer. Fields
//! 5-9 (the Bitcoin upgrade extension : `btc_block_hash`, `btc_block_height`,
//! `btc_block_time_unix`, `ots_upgraded_at_hlc`, `ots_upgrade_attempts`) are
//! DISPLAYED, NOT VERIFIED, by this WASM verifier. The cryptographic
//! guarantee that they are unchanged-since-signing comes from the enclosing
//! report's `canonical_hash` + producer ECDSA signature, which IS verified
//! here. For independent Bitcoin verification of the block height/hash/time,
//! the operator follows the explorer links surfaced in the JSON output (see
//! `wasm.rs::bitcoin_block_json`).

use p256::ecdsa::{Signature, VerifyingKey};
use p256::ecdsa::signature::Verifier;
// CARVETRACE.WASM.SCOPE_A_AND_B baseline-fix : `VerifyingKey::from_public_key_pem`
// lives on the `DecodePublicKey` trait in p256 0.13 — bringing it into scope
// makes the existing ecdsa_verify call resolve. Pre-existing bug exposed when
// running `cargo build --lib` ; the wasm-pack build was previously running on
// a stale Cargo.lock that masked it.
use p256::pkcs8::DecodePublicKey;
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

// CARVETRACE.WASM.SCOPE_A_AND_B baseline-fix : `Attestation` previously held
// `&'a [u8]` / `&'a str` slices borrowed from a local `fields` Vec inside
// `extract_attestation`. The compiler rightly rejected returning a value that
// references a function-local Vec ; switch to owned data so callers can move
// the Attestation out. The downstream verify paths compare slice contents
// against `att.canonical_hash` and `att.signature` — owned `Vec<u8>` works
// identically through `Deref<[u8]>`.
struct Attestation {
    canonical_hash: Vec<u8>,
    signature: Vec<u8>,
    signature_algorithm: String,
}

fn extract_attestation(att_bytes: &[u8]) -> Result<Attestation, AiActVerifyResult> {
    let fields = match scan_fields(att_bytes) {
        Ok(f) => f,
        Err(e) => {
            return Err(AiActVerifyResult::err(Reason::Malformed, format!("attestation wire scan: {e}")));
        }
    };
    let canonical_hash = pick_bytes(&fields, ATT_FIELD_CANONICAL_HASH)
        .ok_or_else(|| AiActVerifyResult::err(Reason::Malformed, "Attestation missing canonical_hash"))?
        .to_vec();
    let signature = pick_bytes(&fields, ATT_FIELD_SIGNATURE)
        .ok_or_else(|| AiActVerifyResult::err(Reason::Malformed, "Attestation missing signature"))?
        .to_vec();
    let signature_algorithm = pick_string(&fields, ATT_FIELD_SIGNATURE_ALGORITHM)
        .ok_or_else(|| {
            AiActVerifyResult::err(Reason::SignatureAlgorithmUnknown, "Attestation signature_algorithm empty")
        })?
        .to_string();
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

/// CARVETRACE.V04.REBRAND — v0.4 generic-naming schema for the same wire type
/// ({@code AiEvidenceCoverageReport}, formerly {@code Article12CoverageReport}).
/// Proto field numbers preserved across the rename, so verification logic is
/// byte-identical between the two schemas — only the dispatcher needs to accept
/// either string. Mirrors the Java {@code AiEvidenceCoverageReportVerifier}
/// which accepts both {@code SCHEMA_VERSION_LEGACY_V03} + {@code SCHEMA_VERSION_V04}.
pub const AI_EVIDENCE_COVERAGE_SCHEMA: &str = "carvetrace.ai-evidence-coverage.v1";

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
    // v0.4 schema acceptance : the rebrand renamed the proto type
    // Article12CoverageReport → AiEvidenceCoverageReport. Field numbers preserved,
    // so the rest of this verifier works byte-identically against either schema
    // string. Accept both so the WASM verifier matches the Java
    // AiEvidenceCoverageReportVerifier's dual-schema acceptance.
    if schema != ARTICLE_12_COVERAGE_SCHEMA && schema != AI_EVIDENCE_COVERAGE_SCHEMA {
        return AiActVerifyResult::err(
            Reason::SchemaVersionUnknown,
            format!(
                "expected {} or {} got {}",
                ARTICLE_12_COVERAGE_SCHEMA, AI_EVIDENCE_COVERAGE_SCHEMA, schema
            ),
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
    match ecdsa_verify(public_key_pem, &signed_payload, &att.signature) {
        Ok(_) => AiActVerifyResult::ok(),
        Err(e) => AiActVerifyResult::err(Reason::SignatureInvalid, e),
    }
}

// --- AnnexIvAuditTrailSupplement --------------------------------------------

pub const ANNEX_IV_SCHEMA: &str = "carvetrace.annex-iv-supplement.v1";

/// CARVETRACE.V04.REBRAND — v0.4 generic-naming schema for the same wire type
/// ({@code AiDecisionAuditReport}, formerly {@code AnnexIvAuditTrailSupplement}).
/// Same dual-schema acceptance pattern as Article 12 ↔ AI Evidence Coverage.
pub const AI_DECISION_AUDIT_SCHEMA: &str = "carvetrace.ai-decision-audit.v1";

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
    // v0.4 schema acceptance (same pattern as Article 12 ↔ AI Evidence Coverage above).
    if schema != ANNEX_IV_SCHEMA && schema != AI_DECISION_AUDIT_SCHEMA {
        return AiActVerifyResult::err(
            Reason::SchemaVersionUnknown,
            format!(
                "expected {} or {} got {}",
                ANNEX_IV_SCHEMA, AI_DECISION_AUDIT_SCHEMA, schema
            ),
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
    match ecdsa_verify(public_key_pem, &signed_payload, &att.signature) {
        Ok(_) => AiActVerifyResult::ok(),
        Err(e) => AiActVerifyResult::err(Reason::SignatureInvalid, e),
    }
}

// --- TsaAnchor display (CARVETRACE.WASM.SCOPE_A_AND_B) ----------------------
//
// v0.3 `TsaAnchor` proto (from carvetrace-protocol/src/main/proto/carve_report.proto:246-269) :
//
//   int64  anchor_time_hlc              = 1;   // varint
//   bytes  chain_head_at_anchor         = 2;   // length-delim
//   bytes  tsa_token_der                = 3;   // length-delim
//   string tsa_provider                 = 4;   // length-delim
//   bytes  btc_block_hash               = 5;   // length-delim (post-upgrade only)
//   int64  btc_block_height             = 6;   // varint        (post-upgrade only)
//   int64  btc_block_time_unix          = 7;   // varint        (post-upgrade only)
//   int64  ots_upgraded_at_hlc          = 8;   // varint        (post-upgrade only)
//   string ots_upgrade_attempts         = 9;   // length-delim  (post-upgrade only)

const TSA_FIELD_ANCHOR_TIME_HLC: u32 = 1;
const TSA_FIELD_CHAIN_HEAD_AT_ANCHOR: u32 = 2;
const TSA_FIELD_TSA_TOKEN_DER: u32 = 3;
const TSA_FIELD_TSA_PROVIDER: u32 = 4;
const TSA_FIELD_BTC_BLOCK_HASH: u32 = 5;
const TSA_FIELD_BTC_BLOCK_HEIGHT: u32 = 6;
const TSA_FIELD_BTC_BLOCK_TIME_UNIX: u32 = 7;
const TSA_FIELD_OTS_UPGRADED_AT_HLC: u32 = 8;
const TSA_FIELD_OTS_UPGRADE_ATTEMPTS: u32 = 9;

/// Parsed v0.3 `TsaAnchor` ready for JSON rendering. The WASM verifier
/// surfaces these honestly : the enclosing report's `canonical_hash` + ECDSA
/// signature guarantee that these fields were not tampered with after
/// signing, BUT this WASM verifier does NOT independently verify the RFC 3161
/// CMS signature (placeholder — deferred until wasm32-friendly CMS crate) nor
/// the OpenTimestamps Bitcoin proof tree (deferred — Scope C v0.4 candidate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsaAnchorDisplay {
    pub anchor_time_hlc: i64,
    pub chain_head_at_anchor_hex: String,
    /// Raw 32-byte chain_head_at_anchor — kept separately from the hex form so
    /// CARVETRACE.WASM.ISO_JAVA Phase 3's RFC 3161 verifier can compare it
    /// against the token's `messageImprint.hashedMessage` without re-hex-decoding.
    pub chain_head_at_anchor: Vec<u8>,
    /// Raw `tsa_token_der` bytes — kept so the RFC 3161 verifier can run
    /// against the original DER without re-parsing the enclosing proto.
    pub tsa_token_der: Vec<u8>,
    /// SHA-256 of the raw `tsa_token_der` bytes — a stable identifier for
    /// the proof artefact. NOT the Bitcoin block merkle root (which lives on
    /// the Bitcoin chain, not in our proto). For the block's actual merkle
    /// root, the operator visits the explorer URL surfaced in the JSON.
    pub proof_digest_hex: String,
    pub tsa_provider: String,
    /// True iff fields 5-9 are populated (OTS partial proof was upgraded into
    /// a Bitcoin block AND a re-sign captured the block reference inside the
    /// canonical hash). When false, all `btc_*` fields are zero / empty.
    pub bitcoin_upgraded: bool,
    pub btc_block_hash_hex: String,
    pub btc_block_height: i64,
    pub btc_block_time_unix: i64,
    pub ots_upgraded_at_hlc: i64,
    pub ots_upgrade_attempts: String,
}

fn bytes_to_hex(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len() * 2);
    for byte in b {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn parse_one_tsa_anchor(anchor_bytes: &[u8]) -> Result<TsaAnchorDisplay, &'static str> {
    let fields = scan_fields(anchor_bytes)?;
    let anchor_time_hlc = pick_varint(&fields, TSA_FIELD_ANCHOR_TIME_HLC).unwrap_or(0) as i64;
    let chain_head = pick_bytes(&fields, TSA_FIELD_CHAIN_HEAD_AT_ANCHOR).unwrap_or(&[]);
    let tsa_token_der = pick_bytes(&fields, TSA_FIELD_TSA_TOKEN_DER).unwrap_or(&[]);
    let tsa_provider = pick_string(&fields, TSA_FIELD_TSA_PROVIDER).unwrap_or("").to_string();
    let btc_block_hash = pick_bytes(&fields, TSA_FIELD_BTC_BLOCK_HASH).unwrap_or(&[]);
    let btc_block_height = pick_varint(&fields, TSA_FIELD_BTC_BLOCK_HEIGHT).unwrap_or(0) as i64;
    let btc_block_time_unix = pick_varint(&fields, TSA_FIELD_BTC_BLOCK_TIME_UNIX).unwrap_or(0) as i64;
    let ots_upgraded_at_hlc = pick_varint(&fields, TSA_FIELD_OTS_UPGRADED_AT_HLC).unwrap_or(0) as i64;
    let ots_upgrade_attempts =
        pick_string(&fields, TSA_FIELD_OTS_UPGRADE_ATTEMPTS).unwrap_or("").to_string();
    let bitcoin_upgraded = btc_block_height > 0 && !btc_block_hash.is_empty();
    let proof_digest = Sha256::digest(tsa_token_der);
    Ok(TsaAnchorDisplay {
        anchor_time_hlc,
        chain_head_at_anchor_hex: bytes_to_hex(chain_head),
        chain_head_at_anchor: chain_head.to_vec(),
        tsa_token_der: tsa_token_der.to_vec(),
        proof_digest_hex: bytes_to_hex(proof_digest.as_slice()),
        tsa_provider,
        bitcoin_upgraded,
        btc_block_hash_hex: bytes_to_hex(btc_block_hash),
        btc_block_height,
        btc_block_time_unix,
        ots_upgraded_at_hlc,
        ots_upgrade_attempts,
    })
}

/// Pull every TsaAnchor entry from `report_bytes` at the given field number
/// (e.g. `17` for `CanonicalReport.tsa_anchors`, `16` and `17` separately for
/// TamperReport's pre / post divergence anchors). Returns an empty vec when
/// no anchors are present ; per-entry parse failures are skipped silently
/// (a malformed anchor is not a verifier-level failure on its own).
pub fn parse_tsa_anchors_from_field(report_bytes: &[u8], field_id: u32) -> Vec<TsaAnchorDisplay> {
    let fields = match scan_fields(report_bytes) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for (fnum, value, _ts, _te) in &fields {
        if *fnum == field_id {
            if let WireValue::Length(b) = value {
                if let Ok(anchor) = parse_one_tsa_anchor(b) {
                    out.push(anchor);
                }
            }
        }
    }
    out
}

// --- TamperReport (CARVETRACE.WASM.SCOPE_A_AND_B Scope B) -------------------
//
// TamperReport proto (carvetrace-protocol/src/main/proto/tamper_report.proto) :
//   string  schema_version              = 1;   // = "carvetrace.tamper-report.v1"
//   int64   generated_at_hlc            = 2;
//   ...
//   bytes   actual_parent_hash          = 13;
//   TsaAnchor pre_divergence_anchor     = 16;
//   TsaAnchor post_divergence_anchor    = 17;
//   Attestation attestation             = 21;
//
// Signed payload (from TamperReportSigner.signedPayload in carvetrace-verify) :
//   canonical_hash[32] || actual_parent_hash[32, zero-padded] || generated_at_hlc[8-BE]
//
// Canonical hash = SHA-256(report bytes \ attestation field) — same strip-field
// pattern as Article12Coverage above.

pub const TAMPER_REPORT_SCHEMA: &str = "carvetrace.tamper-report.v1";

/// Cheap up-front schema-version sniffer. Every v0.3 AI Act + TamperReport
/// proto puts `schema_version` on field 1, so peeking at the first field is
/// enough to dispatch without a full wire scan. Returns None on malformed
/// input ; the empty string when field 1 is present-but-empty.
pub fn peek_schema_version(bytes: &[u8]) -> Option<String> {
    let fields = scan_fields(bytes).ok()?;
    pick_string(&fields, 1).map(|s| s.to_string())
}

const TAMPER_FIELD_SCHEMA_VERSION: u32 = 1;
const TAMPER_FIELD_GENERATED_AT_HLC: u32 = 2;
const TAMPER_FIELD_ACTUAL_PARENT_HASH: u32 = 13;
const TAMPER_FIELD_ATTESTATION: u32 = 21;

pub const TAMPER_FIELD_PRE_DIVERGENCE_ANCHOR: u32 = 16;
pub const TAMPER_FIELD_POST_DIVERGENCE_ANCHOR: u32 = 17;

pub fn verify_tamper_report(report_bytes: &[u8], public_key_pem: &str) -> AiActVerifyResult {
    let fields = match scan_fields(report_bytes) {
        Ok(f) => f,
        Err(e) => return AiActVerifyResult::err(Reason::Malformed, format!("wire scan: {e}")),
    };
    let schema = pick_string(&fields, TAMPER_FIELD_SCHEMA_VERSION).unwrap_or("");
    if schema != TAMPER_REPORT_SCHEMA {
        return AiActVerifyResult::err(
            Reason::SchemaVersionUnknown,
            format!("expected {} got {}", TAMPER_REPORT_SCHEMA, schema),
        );
    }
    let att_bytes = match pick_bytes(&fields, TAMPER_FIELD_ATTESTATION) {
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
    let stripped = match strip_field(report_bytes, TAMPER_FIELD_ATTESTATION) {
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
    // Signed payload : canonical_hash[32] || actual_parent_hash[32, pad] || generated_at_hlc[8-BE]
    let actual_parent = pick_bytes(&fields, TAMPER_FIELD_ACTUAL_PARENT_HASH).unwrap_or(&[]);
    let generated_at = pick_varint(&fields, TAMPER_FIELD_GENERATED_AT_HLC).unwrap_or(0);
    let mut signed_payload = Vec::with_capacity(32 + 32 + 8);
    signed_payload.extend_from_slice(&recomputed);
    if actual_parent.len() == 32 {
        signed_payload.extend_from_slice(actual_parent);
    } else {
        // Defensive : producer left field empty (e.g. TAMPER_TSA_ANCHOR_INVALID
        // variant where actual_parent_hash is not meaningful). Pad to 32 zeros
        // — matches TamperReportSigner.signedPayload.
        signed_payload.extend_from_slice(&[0u8; 32]);
    }
    signed_payload.extend_from_slice(&(generated_at as i64).to_be_bytes());
    match ecdsa_verify(public_key_pem, &signed_payload, &att.signature) {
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
        assert_eq!(TAMPER_REPORT_SCHEMA, "carvetrace.tamper-report.v1");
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

    // --- TamperReport ------------------------------------------------------

    #[test]
    fn tamper_report_unknown_schema_returns_schema_version_unknown() {
        // proto3 wire : field 1 (varint tag 0x0a), length 5, bytes "wrong"
        let bytes = [0x0a, 0x05, b'w', b'r', b'o', b'n', b'g'];
        let r = verify_tamper_report(&bytes, "");
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::SchemaVersionUnknown);
    }

    #[test]
    fn tamper_report_correct_schema_but_no_attestation_returns_attestation_missing() {
        // Build : field 1 = "carvetrace.tamper-report.v1" (27 bytes), no other fields.
        let schema = TAMPER_REPORT_SCHEMA.as_bytes();
        let mut bytes = vec![0x0a, schema.len() as u8];
        bytes.extend_from_slice(schema);
        let r = verify_tamper_report(&bytes, "");
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::AttestationMissing);
    }

    #[test]
    fn tamper_report_empty_input_is_schema_version_unknown() {
        let r = verify_tamper_report(&[], "");
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::SchemaVersionUnknown);
    }

    // --- TsaAnchor display -------------------------------------------------

    #[test]
    fn tsa_anchor_parse_empty_yields_empty_vec() {
        let v = parse_tsa_anchors_from_field(&[], 17);
        assert!(v.is_empty());
    }

    #[test]
    fn tsa_anchor_parse_partial_proof_marks_bitcoin_upgraded_false() {
        // Build an outer wrapper : field 17 (tag 0x8a 0x01 — length-delim,
        // field number 17 = (17 << 3) | 2 = 0x8a, varint 0x01 high bit clear),
        // length = inner_len, payload = inner TsaAnchor with only field 1
        // (anchor_time_hlc = 123, varint tag 0x08).
        let inner = [0x08, 0x7b]; // field 1 varint, value 123
        let mut outer = Vec::new();
        outer.push(0x8a); // (17 << 3) | 2 = 138 = 0x8a
        outer.push(0x01); // varint continuation : 0x8a 0x01 → 138 | (1 << 7) = ... actually
        // re-derive : (17 << 3) | 2 = 136 + 2 = 138 = 0x8a ; varint encoding of 138 is
        // 0x8a 0x01 (138 = 0b10001010 → 0x8a with continuation bit, 0x01 for the rest).
        outer.push(inner.len() as u8);
        outer.extend_from_slice(&inner);
        let anchors = parse_tsa_anchors_from_field(&outer, 17);
        assert_eq!(anchors.len(), 1);
        let a = &anchors[0];
        assert_eq!(a.anchor_time_hlc, 123);
        assert!(!a.bitcoin_upgraded, "partial proof must NOT be marked upgraded");
        assert_eq!(a.btc_block_height, 0);
        assert!(a.btc_block_hash_hex.is_empty());
    }

    #[test]
    fn tsa_anchor_parse_upgraded_marks_bitcoin_upgraded_true() {
        // Inner TsaAnchor with field 5 (btc_block_hash, length-delim 32 bytes)
        // AND field 6 (btc_block_height, varint = 949900).
        let mut inner = Vec::new();
        // field 5 tag = (5 << 3) | 2 = 42 = 0x2a
        inner.push(0x2a);
        inner.push(32u8);
        inner.extend_from_slice(&[0xab; 32]);
        // field 6 tag = (6 << 3) | 0 = 48 = 0x30 ; value 949900 (varint).
        inner.push(0x30);
        // 949900 in varint LSB-first 7-bit groups : 949900 = 0xE7E0C
        //   0x0C with continuation = 0x8c, 0xfc with continuation = 0xfc, 0x39 last.
        // Compute precisely : 949900 = 0xE7E0C ; bits = 00001110 01111110 00001100.
        // 7-bit groups LSB first : 0001100 (0x0c) | 1111100 (0x7c) | 00111001... wait let me redo:
        // 949900 in binary : 11100111111000001100 (20 bits)
        // 7-bit groups LSB first :
        //   first 7 bits : 0001100 = 0x0c, with continuation bit → 0x8c
        //   next  7 bits : 1110000 = 0x70, with continuation bit → 0xf0
        //   next  7 bits : 0111001 = 0x39, no continuation       → 0x39
        // Verify : (0x39 << 14) | (0x70 << 7) | 0x0c = 0x39 * 16384 + 0x70 * 128 + 0x0c
        //   = 933888 + 14336 + 12 = 948236. Mismatch — recompute.
        // 949900 decimal = ?
        //   949900 / 128 = 7421 r 12 → byte0 = 0x8c
        //   7421 / 128 = 57 r 125 → byte1 = 0xfd
        //   57 / 128 = 0 r 57 → byte2 = 0x39
        // verify : 57 * 128 * 128 + 125 * 128 + 12 = 933888 + 16000 + 12 = 949900 ✓
        inner.extend_from_slice(&[0x8c, 0xfd, 0x39]);
        let mut outer = Vec::new();
        outer.push(0x8a); // field 17 tag low byte
        outer.push(0x01); // field 17 tag high byte (varint continuation)
        outer.push(inner.len() as u8);
        outer.extend_from_slice(&inner);
        let anchors = parse_tsa_anchors_from_field(&outer, 17);
        assert_eq!(anchors.len(), 1);
        let a = &anchors[0];
        assert!(a.bitcoin_upgraded, "btc_block_height > 0 + non-empty hash must mark upgraded");
        assert_eq!(a.btc_block_height, 949900);
        assert_eq!(a.btc_block_hash_hex.len(), 64);
        // First byte was 0xab, repeated 32 times.
        assert!(a.btc_block_hash_hex.starts_with("abab"));
    }
}
