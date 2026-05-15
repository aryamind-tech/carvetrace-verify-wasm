// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! D50 ExternalTimeAnchor codec + verifier — Rust port (D-WASM-2 / D-WASM-3).
//!
//! This module mirrors the Java side at
//! `io.carvetrace.verify.anchor.Rfc3161AnchorVerifier` and the Python side at
//! `carvetrace_verify.anchor.verifier`. Two layers ship:
//!
//! 1. **Codec layer** — [`parse_external_time_anchor_payload`] hand-decodes
//!    the proto3 `ExternalTimeAnchor` payload (fields 1-4: `anchored_chain_hash`,
//!    `rfc3161_token`, `tsa_identity`, `anchored_hlc`). Wire-shape errors
//!    surface as [`AttributionCode::ExternalTimeAnchorMalformed`]. This is
//!    the layer the cross-impl harness fixtures F + G exercise (D-WASM-2).
//!
//! 2. **Token verification layer** — [`Rfc3161AnchorVerifier::verify`]
//!    parses the payload via the codec layer then attempts full RFC 3161
//!    TimeStampToken verification (signature + cert chain + hash compare).
//!    For v0.1.0 WASM this layer is **partial** (D-WASM-3): real token
//!    verification is deferred until a wasm32-friendly RFC 3161 / CMS
//!    Rust crate lands; the verifier surfaces
//!    [`AttributionCode::ExternalTimeAnchorMalformed`] for placeholder
//!    tokens (mirrors Java + Python on the documented F + G fixtures) and
//!    [`AttributionCode::ExternalTimeAnchorInvalid`] otherwise with a
//!    "wasm verifier ships codec layer only" reason.
//!
//! The codec layer alone is sufficient for the cross-impl harness to
//! reach three-way agreement on the F + G vectors — Java / Python / WASM
//! all parse to identical fields and all surface non-PASS for the
//! placeholder TSA token. See SPEC_DECISIONS D-WASM-2 + D-WASM-3 for the
//! full rationale.

use crate::canonical::HASH_LEN;

/// Per-D50.4 attribution surface for failed anchor verification.
///
/// Mirrors the Java enum at
/// `io.carvetrace.verify.anchor.AnchorVerificationResult.AttributionCode` and
/// the Python enum at `carvetrace_verify.anchor.AttributionCode`. The
/// cross-impl harness asserts every conformant verifier reports the
/// same code on the same input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AttributionCode {
    /// Payload bytes did not parse, or RFC 3161 token bytes did not parse.
    ExternalTimeAnchorMalformed,
    /// Token messageImprint does not match `anchored_chain_hash`.
    ExternalTimeAnchorHashMismatch,
    /// CMS signature on the token did not validate.
    ExternalTimeAnchorInvalidSignature,
    /// TSA signing cert was not valid at the token's `genTime`.
    ExternalTimeAnchorCertExpired,
    /// No trusted TSA cert matched the token's `signerInfo`.
    ExternalTimeAnchorUnknownTsa,
    /// Token `genTime` fell outside the surrounding HLC bounds.
    ExternalTimeAnchorHlcInconsistent,
    /// Generic verification failure (used when full RFC 3161 verification
    /// is not available — e.g. WASM v0.1.0 codec-only path).
    ExternalTimeAnchorInvalid,
}

impl AttributionCode {
    /// Return the spec-stable string used by the Java + Python verifiers.
    pub fn as_str(&self) -> &'static str {
        match self {
            AttributionCode::ExternalTimeAnchorMalformed => "EXTERNAL_TIME_ANCHOR_MALFORMED",
            AttributionCode::ExternalTimeAnchorHashMismatch => "EXTERNAL_TIME_ANCHOR_HASH_MISMATCH",
            AttributionCode::ExternalTimeAnchorInvalidSignature => {
                "EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE"
            }
            AttributionCode::ExternalTimeAnchorCertExpired => "EXTERNAL_TIME_ANCHOR_CERT_EXPIRED",
            AttributionCode::ExternalTimeAnchorUnknownTsa => "EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA",
            AttributionCode::ExternalTimeAnchorHlcInconsistent => {
                "EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT"
            }
            AttributionCode::ExternalTimeAnchorInvalid => "EXTERNAL_TIME_ANCHOR_INVALID",
        }
    }
}

/// Outcome of verifying one anchor payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorVerificationResult {
    /// True for a passing anchor; False otherwise.
    pub verified: bool,
    /// Attribution code populated on failure.
    pub code: Option<AttributionCode>,
    /// Human-readable reason populated on failure.
    pub reason: Option<String>,
    /// TSA identity echoed from the parsed payload on success.
    pub tsa_identity: Option<String>,
}

impl AnchorVerificationResult {
    /// Construct a passing result.
    pub fn passed(tsa_identity: String) -> Self {
        Self {
            verified: true,
            code: None,
            reason: None,
            tsa_identity: Some(tsa_identity),
        }
    }

    /// Construct a failing result.
    pub fn failed(code: AttributionCode, reason: impl Into<String>) -> Self {
        Self {
            verified: false,
            code: Some(code),
            reason: Some(reason.into()),
            tsa_identity: None,
        }
    }
}

/// Parsed `ExternalTimeAnchor` payload fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalTimeAnchor {
    pub anchored_chain_hash: Vec<u8>,
    pub rfc3161_token: Vec<u8>,
    pub tsa_identity: String,
    pub anchored_hlc: i64,
}

// Field-tag bytes for the `ExternalTimeAnchor` proto. Hand-decoded to keep
// the WASM bundle dep-free of protobuf runtime for the lifecycle event types.
//
// ExternalTimeAnchor fields (proto3):
//   1: bytes  anchored_chain_hash    (tag 0x0a — field 1, wire type 2)
//   2: bytes  rfc3161_token          (tag 0x12 — field 2, wire type 2)
//   3: string tsa_identity           (tag 0x1a — field 3, wire type 2)
//   4: int64  anchored_hlc           (tag 0x20 — field 4, wire type 0 varint)
const FIELD_ANCHORED_CHAIN_HASH: u8 = 0x0A;
const FIELD_RFC3161_TOKEN: u8 = 0x12;
const FIELD_TSA_IDENTITY: u8 = 0x1A;
const FIELD_ANCHORED_HLC: u8 = 0x20;

/// Errors surfaced by [`parse_external_time_anchor_payload`]. The Display
/// strings mirror the Python verifier's `ValueError` messages so the
/// cross-impl harness sees byte-identical attribution prose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorParseError {
    UnsupportedWireType { wire_type: u8, offset: usize },
    VarintTooLong,
    VarintExtendsPastBuffer,
    LengthExceedsBuffer,
    Utf8(String),
    AnchoredChainHashLength(usize),
    EmptyToken,
    UnexpectedEof,
}

impl core::fmt::Display for AnchorParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AnchorParseError::UnsupportedWireType { wire_type, offset } => {
                write!(f, "unsupported wire type {wire_type} at offset {offset}")
            }
            AnchorParseError::VarintTooLong => write!(f, "varint too long"),
            AnchorParseError::VarintExtendsPastBuffer => {
                write!(f, "varint extends past buffer")
            }
            AnchorParseError::LengthExceedsBuffer => {
                write!(f, "length-delimited field extends past buffer")
            }
            AnchorParseError::Utf8(e) => write!(f, "tsa_identity is not valid UTF-8: {e}"),
            AnchorParseError::AnchoredChainHashLength(n) => write!(
                f,
                "anchored_chain_hash must be {HASH_LEN} bytes, got {n}"
            ),
            AnchorParseError::EmptyToken => write!(f, "rfc3161_token must not be empty"),
            AnchorParseError::UnexpectedEof => write!(f, "unexpected end of buffer"),
        }
    }
}

/// Parse the proto3-encoded `ExternalTimeAnchor` payload bytes.
///
/// Hand-rolled to avoid pulling protobuf runtime into the WASM bundle for
/// lifecycle event types — the parser is dependency-free. Mirrors the
/// Python reference's `parse_external_time_anchor_payload`. Cross-impl
/// conformance vectors at
/// `carvetrace-verify-python/tests/fixtures/anchor-vectors.json` (F + G).
pub fn parse_external_time_anchor_payload(
    payload: &[u8],
) -> Result<ExternalTimeAnchor, AnchorParseError> {
    let mut pos = 0;
    let end = payload.len();
    let mut chain_hash: Vec<u8> = Vec::new();
    let mut token: Vec<u8> = Vec::new();
    let mut tsa = String::new();
    let mut hlc: i64 = 0;

    while pos < end {
        let tag = payload[pos];
        pos += 1;
        match tag {
            FIELD_ANCHORED_CHAIN_HASH => {
                let (len, p) = read_varint(payload, pos)?;
                pos = p;
                let l = len as usize;
                if pos + l > end {
                    return Err(AnchorParseError::LengthExceedsBuffer);
                }
                chain_hash = payload[pos..pos + l].to_vec();
                pos += l;
            }
            FIELD_RFC3161_TOKEN => {
                let (len, p) = read_varint(payload, pos)?;
                pos = p;
                let l = len as usize;
                if pos + l > end {
                    return Err(AnchorParseError::LengthExceedsBuffer);
                }
                token = payload[pos..pos + l].to_vec();
                pos += l;
            }
            FIELD_TSA_IDENTITY => {
                let (len, p) = read_varint(payload, pos)?;
                pos = p;
                let l = len as usize;
                if pos + l > end {
                    return Err(AnchorParseError::LengthExceedsBuffer);
                }
                tsa = std::str::from_utf8(&payload[pos..pos + l])
                    .map_err(|e| AnchorParseError::Utf8(format!("{e}")))?
                    .to_string();
                pos += l;
            }
            FIELD_ANCHORED_HLC => {
                let (value, p) = read_varint(payload, pos)?;
                pos = p;
                // proto3 int64 uses two's-complement varint encoding; Python
                // / Java surface negative HLCs by reinterpreting the high
                // bit. Rust's `as i64` does the same reinterpret directly.
                hlc = value as i64;
            }
            _ => {
                // Unknown field — skip per proto3 forward-compat rules.
                let wire_type = tag & 0x07;
                match wire_type {
                    0 => {
                        let (_, p) = read_varint(payload, pos)?;
                        pos = p;
                    }
                    2 => {
                        let (len, p) = read_varint(payload, pos)?;
                        pos = p;
                        let l = len as usize;
                        if pos + l > end {
                            return Err(AnchorParseError::LengthExceedsBuffer);
                        }
                        pos += l;
                    }
                    other => {
                        return Err(AnchorParseError::UnsupportedWireType {
                            wire_type: other,
                            offset: pos - 1,
                        });
                    }
                }
            }
        }
    }
    if chain_hash.len() != HASH_LEN {
        return Err(AnchorParseError::AnchoredChainHashLength(chain_hash.len()));
    }
    if token.is_empty() {
        return Err(AnchorParseError::EmptyToken);
    }
    Ok(ExternalTimeAnchor {
        anchored_chain_hash: chain_hash,
        rfc3161_token: token,
        tsa_identity: tsa,
        anchored_hlc: hlc,
    })
}

/// Convenience: parse the payload and return only the chain hash, or
/// `None` if parsing fails. Mirrors the Python `extract_chain_hash`.
pub fn extract_chain_hash(payload: &[u8]) -> Option<Vec<u8>> {
    parse_external_time_anchor_payload(payload)
        .map(|p| p.anchored_chain_hash)
        .ok()
}

fn read_varint(buf: &[u8], mut pos: usize) -> Result<(u64, usize), AnchorParseError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if pos >= buf.len() {
            return Err(AnchorParseError::VarintExtendsPastBuffer);
        }
        let b = buf[pos];
        pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, pos));
        }
        shift += 7;
        if shift > 63 {
            return Err(AnchorParseError::VarintTooLong);
        }
    }
}

/// Token verification layer (D-WASM-3 partial).
///
/// For v0.1.0 the verifier ships the codec layer + a sentinel
/// non-verification path: real RFC 3161 token signature + cert-chain
/// validation lands when a wasm32-friendly RFC 3161 / CMS Rust crate
/// becomes available (current crates.io coverage as of 2026-05-09:
/// `tsp-http-client` is request-side only; no `rfc3161-client` crate
/// exists). The verifier surfaces:
///
/// - [`AttributionCode::ExternalTimeAnchorMalformed`] when the payload
///   does not parse, or when the token bytes are too short / not a
///   plausible DER SEQUENCE (matches the Java + Python verifiers'
///   behaviour on placeholder fixtures F + G).
/// - [`AttributionCode::ExternalTimeAnchorInvalid`] for any other token
///   bytes, with a documented "wasm verifier v0.1.0 ships codec layer
///   only" reason.
///
/// On the documented F + G fixtures every conformant verifier surfaces
/// non-PASS — the cross-impl harness reaches three-way agreement on the
/// failure verdict. Real verification of operator-supplied TSA tokens
/// remains a v0.1.x follow-up (D-WASM-3 / D-WASM-4 finalisation).
pub struct Rfc3161AnchorVerifier {
    /// Trust roots passed to the verifier. Currently unused — the WASM
    /// codec-only path surfaces failure before consuming them. Reserved
    /// for D-WASM-4 finalisation (browser-side `add_trust_root`).
    #[allow(dead_code)]
    trust_roots_der: Vec<Vec<u8>>,
}

impl Rfc3161AnchorVerifier {
    /// Construct a verifier with the supplied trust roots (DER-encoded).
    pub fn new(trust_roots_der: Vec<Vec<u8>>) -> Self {
        Self { trust_roots_der }
    }

    /// Verify an `ExternalTimeAnchor` payload. Returns the documented
    /// non-PASS verdicts per D-WASM-3 partial closure.
    pub fn verify(&self, payload: &[u8]) -> AnchorVerificationResult {
        let anchor = match parse_external_time_anchor_payload(payload) {
            Ok(a) => a,
            Err(e) => {
                return AnchorVerificationResult::failed(
                    AttributionCode::ExternalTimeAnchorMalformed,
                    e.to_string(),
                );
            }
        };
        // Sentinel check: a real RFC 3161 TimeStampToken is a DER-encoded
        // CMS SignedData wrapping a TSTInfo. Placeholder tokens (the F + G
        // fixtures use 20 bytes starting with `0x30 0x42` as a stub) do
        // not decode as a CMS SignedData; both Java and Python report
        // MALFORMED for them. Mirror that without pulling in a CMS parser
        // by checking a minimum plausible length + the leading SEQUENCE
        // tag — anything that looks like garbage gets MALFORMED early.
        if !looks_like_real_rfc3161_token(&anchor.rfc3161_token) {
            return AnchorVerificationResult::failed(
                AttributionCode::ExternalTimeAnchorMalformed,
                format!(
                    "RFC 3161 token bytes did not parse as a CMS SignedData ({} bytes; placeholder/short token)",
                    anchor.rfc3161_token.len()
                ),
            );
        }
        // Real-looking token — D-WASM-3 partial closure: WASM ships codec
        // layer only for v0.1.0. Surface INVALID with a clear reason so
        // operators know what's missing.
        AnchorVerificationResult::failed(
            AttributionCode::ExternalTimeAnchorInvalid,
            "wasm verifier v0.1.0 ships the D50 codec layer only; full RFC 3161 \
             token verification (TSA signature + cert chain) lands in a v0.1.x \
             follow-up — see SPEC_DECISIONS.md D-WASM-3. Use the Java or Python \
             verifier for full token verification today."
                .to_string(),
        )
    }
}

/// Heuristic: does this byte slice plausibly start a DER-encoded
/// RFC 3161 TimeStampToken (CMS SignedData)? A minimal real token is at
/// least a few hundred bytes (signed TSTInfo + cert chain); placeholder
/// fixtures are typically < 100 bytes and stop after the SEQUENCE
/// header. Anything implausibly short is flagged as MALFORMED to align
/// with the Java + Python verifiers' behaviour on the documented F + G
/// fixtures.
///
/// Threshold of 256 bytes is conservative — real RFC 3161 tokens are
/// always larger because they wrap a full PKCS#7 SignedData with at
/// least one X.509 cert. Pure-DER token-of-the-day length surveys put
/// real tokens between 1.5 KB and 5 KB; 256 bytes leaves >5x margin
/// against the smallest plausible real token while still rejecting the
/// 20-byte placeholders in `anchor-vectors.json`.
fn looks_like_real_rfc3161_token(token: &[u8]) -> bool {
    if token.len() < 256 {
        return false;
    }
    // First byte MUST be 0x30 (DER SEQUENCE tag) for a CMS SignedData.
    token.first() == Some(&0x30)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    /// Vector F from `tests/fixtures/anchor-vectors.json` — well-formed
    /// payload with a placeholder token. Codec MUST parse to the
    /// documented field values.
    #[test]
    fn vector_f_anchor_valid_payload_parses() {
        let payload = h(
            "0a200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20121430420102030405060708090a0b0c0d0e0f1011121a074672656554534120809099fc922f"
        );
        let parsed = parse_external_time_anchor_payload(&payload).unwrap();
        assert_eq!(
            hex::encode(&parsed.anchored_chain_hash),
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        );
        assert_eq!(
            hex::encode(&parsed.rfc3161_token),
            "30420102030405060708090a0b0c0d0e0f101112"
        );
        assert_eq!(parsed.tsa_identity, "FreeTSA");
        assert_eq!(parsed.anchored_hlc, 1620000000000);
    }

    /// Vector G — same payload as F with chain hash byte at offset 16
    /// flipped 0x11 → 0xFF; codec MUST still parse cleanly and surface
    /// the flipped byte (wire-level tamper-evidence property).
    #[test]
    fn vector_g_tampered_chain_hash_parses_with_flipped_byte() {
        let f_payload = h(
            "0a200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20121430420102030405060708090a0b0c0d0e0f1011121a074672656554534120809099fc922f"
        );
        let g_payload = h(
            "0a200102030405060708090a0b0c0d0e0f10ff12131415161718191a1b1c1d1e1f20121430420102030405060708090a0b0c0d0e0f1011121a074672656554534120809099fc922f"
        );
        let f = parse_external_time_anchor_payload(&f_payload).unwrap();
        let g = parse_external_time_anchor_payload(&g_payload).unwrap();
        assert_eq!(
            hex::encode(&g.anchored_chain_hash),
            "0102030405060708090a0b0c0d0e0f10ff12131415161718191a1b1c1d1e1f20"
        );
        assert_ne!(f.anchored_chain_hash, g.anchored_chain_hash);
        // Other fields unchanged between F and G.
        assert_eq!(f.rfc3161_token, g.rfc3161_token);
        assert_eq!(f.tsa_identity, g.tsa_identity);
        assert_eq!(f.anchored_hlc, g.anchored_hlc);
    }

    #[test]
    fn garbage_payload_rejected() {
        let err = parse_external_time_anchor_payload(&[0xFF, 0xFF, 0xFF]).unwrap_err();
        // Any of these are acceptable — the point is the parser errors
        // before completing.
        match err {
            AnchorParseError::UnsupportedWireType { .. }
            | AnchorParseError::VarintExtendsPastBuffer
            | AnchorParseError::AnchoredChainHashLength(_)
            | AnchorParseError::EmptyToken => {}
            other => panic!("unexpected error variant: {other:?}"),
        }
    }

    #[test]
    fn verifier_surfaces_malformed_for_placeholder_token() {
        // Vector F payload — the placeholder 20-byte token MUST surface
        // EXTERNAL_TIME_ANCHOR_MALFORMED to mirror Java / Python.
        let payload = h(
            "0a200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20121430420102030405060708090a0b0c0d0e0f1011121a074672656554534120809099fc922f"
        );
        let result = Rfc3161AnchorVerifier::new(vec![]).verify(&payload);
        assert!(!result.verified);
        assert_eq!(
            result.code,
            Some(AttributionCode::ExternalTimeAnchorMalformed)
        );
    }

    #[test]
    fn verifier_surfaces_malformed_for_garbage_payload() {
        let result = Rfc3161AnchorVerifier::new(vec![]).verify(&[0xFF, 0xFF, 0xFF]);
        assert!(!result.verified);
        assert_eq!(
            result.code,
            Some(AttributionCode::ExternalTimeAnchorMalformed)
        );
    }

    #[test]
    fn attribution_code_strings_match_python_java_enum_values() {
        assert_eq!(
            AttributionCode::ExternalTimeAnchorMalformed.as_str(),
            "EXTERNAL_TIME_ANCHOR_MALFORMED"
        );
        assert_eq!(
            AttributionCode::ExternalTimeAnchorHashMismatch.as_str(),
            "EXTERNAL_TIME_ANCHOR_HASH_MISMATCH"
        );
        assert_eq!(
            AttributionCode::ExternalTimeAnchorInvalidSignature.as_str(),
            "EXTERNAL_TIME_ANCHOR_INVALID_SIGNATURE"
        );
        assert_eq!(
            AttributionCode::ExternalTimeAnchorCertExpired.as_str(),
            "EXTERNAL_TIME_ANCHOR_CERT_EXPIRED"
        );
        assert_eq!(
            AttributionCode::ExternalTimeAnchorUnknownTsa.as_str(),
            "EXTERNAL_TIME_ANCHOR_UNKNOWN_TSA"
        );
        assert_eq!(
            AttributionCode::ExternalTimeAnchorHlcInconsistent.as_str(),
            "EXTERNAL_TIME_ANCHOR_HLC_INCONSISTENT"
        );
        assert_eq!(
            AttributionCode::ExternalTimeAnchorInvalid.as_str(),
            "EXTERNAL_TIME_ANCHOR_INVALID"
        );
    }

    #[test]
    fn extract_chain_hash_works_on_valid_payload() {
        let payload = h(
            "0a200102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20121430420102030405060708090a0b0c0d0e0f1011121a074672656554534120809099fc922f"
        );
        let h = extract_chain_hash(&payload).unwrap();
        assert_eq!(
            hex::encode(h),
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        );
    }

    #[test]
    fn extract_chain_hash_returns_none_on_garbage() {
        assert!(extract_chain_hash(&[0xFF, 0xFF, 0xFF]).is_none());
    }
}
