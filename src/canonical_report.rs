// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! `CanonicalReport` v0.3 proto-binary verifier (CARVETRACE.WASM.ISO_JAVA Phase 2).
//!
//! Port of the Java `com.carvetrace.verify.report.AttestationVerifier`. Verifies a
//! producer-signed `CanonicalReport` + sibling `Attestation` proto-binary pair
//! per the rules :
//!
//!   1. Schema discriminator — `schema_version == "carvetrace.report.v1"`.
//!   2. Signature algorithm — empty (legacy default) OR `"ECDSA-P256-SHA256"`.
//!      Any other identifier is refused outright (VCP.ALIGNMENT Axis 7).
//!   3. Producer key fingerprint — `SHA-256(SPKI DER) == producer_key_fingerprint`.
//!   4. Canonical hash — `SHA-256(canonical_report_bytes) == canonical_hash`.
//!      The verifier hashes the bytes IT RECEIVED, not a re-serialization — the
//!      producer's deterministic proto3 encoding is the ground truth.
//!   5. ECDSA-P256 signature over `canonical_hash || chain_root || I64BE(generated_at_hlc)`.
//!
//! ## Two-blob input
//!
//! Unlike `Article12CoverageReport` / `AnnexIvAuditTrailSupplement` / `TamperReport`
//! (which embed their `Attestation` as an inner field), `CanonicalReport` carries
//! its `Attestation` as a **sibling** proto message — both are serialized side by
//! side into the rendering envelope (HTML / PDF / MD / JSON). The WASM API
//! therefore takes two byte blobs : the canonical report and its attestation.
//! Envelope extraction (HTML script-tag parsing, PDF embedded-file lookup, etc.)
//! is the caller's job — out of scope for this WASM verifier, which is the
//! signature-math core.
//!
//! ## v0.1.x / v0.3 coverage
//!
//! `schema_version` stays `"carvetrace.report.v1"` across v0.1.x and v0.3. The
//! v0.3 additions are purely additive — new fields on `TsaAnchor` (OTS Bitcoin
//! upgrade) and a few new top-level optional fields. Field number 1 stays
//! string "schema_version" ; field 15 stays `bytes chain_root` ; field 2 stays
//! `int64 generated_at_hlc`. Proto3 unknown-field tolerance means a v0.1.1
//! report verifies under this v0.3-capable verifier and vice versa, modulo the
//! canonical_hash bytes (which the producer fixed at signing time).

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Digest, Sha256};

/// The single schema_version this verifier knows about. Matches Java
/// `CanonicalReportBuilder.SCHEMA_VERSION`.
pub const CANONICAL_REPORT_SCHEMA: &str = "carvetrace.report.v1";

/// Today's only accepted signature algorithm identifier. Empty string also
/// accepted (legacy v0.1.1 pre-VCP-Axis-7 attestations defaulted to ECDSA P-256
/// SHA-256 without spelling it out).
pub const SIG_ALG_ECDSA_P256_SHA256: &str = "ECDSA-P256-SHA256";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Verified,
    SchemaVersionUnknown,
    SignatureAlgorithmUnknown,
    FingerprintMismatch,
    CanonicalHashMismatch,
    SignatureInvalid,
    SignatureFailure,
    Malformed,
}

#[derive(Debug, Clone)]
pub struct CanonicalVerifyResult {
    pub ok: bool,
    pub reason: Reason,
    pub detail: String,
}

impl CanonicalVerifyResult {
    fn ok() -> Self {
        Self { ok: true, reason: Reason::Verified, detail: String::new() }
    }
    fn err(reason: Reason, detail: impl Into<String>) -> Self {
        Self { ok: false, reason, detail: detail.into() }
    }
}

// --- proto3 wire scanner (private) -----------------------------------------

#[derive(Debug, Clone)]
enum WireValue<'a> {
    Varint(u64),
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

fn scan_fields(buf: &[u8]) -> Result<Vec<(u32, WireValue<'_>)>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let wire_type = (tag & 0x7) as u8;
        let field_number = (tag >> 3) as u32;
        let value = match wire_type {
            0 => WireValue::Varint(read_varint(buf, &mut pos)?),
            1 => {
                if pos + 8 > buf.len() {
                    return Err("truncated i64");
                }
                pos += 8;
                continue;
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
                pos += 4;
                continue;
            }
            _ => return Err("unsupported wire type"),
        };
        out.push((field_number, value));
    }
    Ok(out)
}

fn pick_varint(fields: &[(u32, WireValue<'_>)], n: u32) -> Option<u64> {
    for (f, v) in fields {
        if *f == n {
            if let WireValue::Varint(x) = v {
                return Some(*x);
            }
        }
    }
    None
}

fn pick_bytes<'a>(fields: &'a [(u32, WireValue<'a>)], n: u32) -> Option<&'a [u8]> {
    for (f, v) in fields {
        if *f == n {
            if let WireValue::Length(b) = v {
                return Some(*b);
            }
        }
    }
    None
}

fn pick_string<'a>(fields: &'a [(u32, WireValue<'a>)], n: u32) -> Option<&'a str> {
    pick_bytes(fields, n).and_then(|b| std::str::from_utf8(b).ok())
}

// --- CanonicalReport field numbers (carve_report.proto) --------------------

const CR_F_SCHEMA_VERSION: u32 = 1;
const CR_F_GENERATED_AT_HLC: u32 = 2;
const CR_F_CHAIN_ROOT: u32 = 15;

// --- Attestation field numbers ---------------------------------------------

const AT_F_CANONICAL_HASH: u32 = 1;
const AT_F_SIGNATURE: u32 = 2;
const AT_F_PRODUCER_KEY_FINGERPRINT: u32 = 3;
const AT_F_SIGNATURE_ALGORITHM: u32 = 5;

/// Build the signed payload — byte-identical to Java `AttestationSigner.signedPayload`.
///
/// `payload = canonical_hash || chain_root || I64BE(generated_at_hlc)`.
fn build_signed_payload(canonical_hash: &[u8], chain_root: &[u8], generated_at_hlc: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 32 + 8);
    out.extend_from_slice(canonical_hash);
    out.extend_from_slice(chain_root);
    out.extend_from_slice(&generated_at_hlc.to_be_bytes());
    out
}

/// Verify a CanonicalReport + Attestation proto-binary pair against a public key.
///
/// `canonical_report_bytes` MUST be the producer's deterministic proto3
/// encoding of `CanonicalReport`, byte-for-byte ; we SHA-256 these bytes and
/// compare against `Attestation.canonical_hash`.
///
/// `attestation_bytes` is the sibling `Attestation` proto-binary blob.
///
/// `public_key_pem` is the producer's EC P-256 public key in SPKI PEM.
pub fn verify_canonical_report_v03(
    canonical_report_bytes: &[u8],
    attestation_bytes: &[u8],
    public_key_pem: &str,
) -> CanonicalVerifyResult {
    // Parse the report first — we need schema_version, chain_root, generated_at_hlc.
    let report_fields = match scan_fields(canonical_report_bytes) {
        Ok(f) => f,
        Err(e) => {
            return CanonicalVerifyResult::err(
                Reason::Malformed,
                format!("CanonicalReport wire scan: {e}"),
            );
        }
    };

    let schema = pick_string(&report_fields, CR_F_SCHEMA_VERSION).unwrap_or("");
    if schema != CANONICAL_REPORT_SCHEMA {
        return CanonicalVerifyResult::err(
            Reason::SchemaVersionUnknown,
            format!(
                "report schema_version is '{}' ; this verifier knows '{}'",
                schema, CANONICAL_REPORT_SCHEMA
            ),
        );
    }

    // Parse the attestation.
    let att_fields = match scan_fields(attestation_bytes) {
        Ok(f) => f,
        Err(e) => {
            return CanonicalVerifyResult::err(
                Reason::Malformed,
                format!("Attestation wire scan: {e}"),
            );
        }
    };
    let declared_hash = match pick_bytes(&att_fields, AT_F_CANONICAL_HASH) {
        Some(b) => b,
        None => {
            return CanonicalVerifyResult::err(
                Reason::Malformed,
                "Attestation missing canonical_hash",
            );
        }
    };
    let signature_bytes = match pick_bytes(&att_fields, AT_F_SIGNATURE) {
        Some(b) => b,
        None => {
            return CanonicalVerifyResult::err(
                Reason::Malformed,
                "Attestation missing signature",
            );
        }
    };
    let declared_fp = match pick_bytes(&att_fields, AT_F_PRODUCER_KEY_FINGERPRINT) {
        Some(b) => b,
        None => {
            return CanonicalVerifyResult::err(
                Reason::Malformed,
                "Attestation missing producer_key_fingerprint",
            );
        }
    };
    // VCP.ALIGNMENT Axis 7 — empty algorithm identifier means legacy default
    // (ECDSA-P256-SHA256). Any other identifier we don't know about is refused.
    let sig_alg = pick_string(&att_fields, AT_F_SIGNATURE_ALGORITHM).unwrap_or("");
    if !sig_alg.is_empty() && sig_alg != SIG_ALG_ECDSA_P256_SHA256 {
        return CanonicalVerifyResult::err(
            Reason::SignatureAlgorithmUnknown,
            format!(
                "attestation.signature_algorithm = '{}' is not known to this verifier \
                 (knows only '' / '{}')",
                sig_alg, SIG_ALG_ECDSA_P256_SHA256
            ),
        );
    }

    // Load the public key. Fingerprint = SHA-256(SPKI DER).
    let verifying_key = match VerifyingKey::from_public_key_pem(public_key_pem) {
        Ok(k) => k,
        Err(e) => {
            return CanonicalVerifyResult::err(
                Reason::SignatureFailure,
                format!("failed to load PEM public key: {e}"),
            );
        }
    };
    let spki_der = match verifying_key.to_public_key_der() {
        Ok(d) => d,
        Err(e) => {
            return CanonicalVerifyResult::err(
                Reason::SignatureFailure,
                format!("failed to encode public key SPKI DER: {e}"),
            );
        }
    };
    let computed_fp = Sha256::digest(spki_der.as_bytes());
    if declared_fp.len() != 32 || computed_fp.as_slice() != declared_fp {
        return CanonicalVerifyResult::err(
            Reason::FingerprintMismatch,
            "supplied public key fingerprint does not match the attestation's \
             producer_key_fingerprint",
        );
    }

    // Recompute canonical_hash by SHA-256-ing the bytes we received. We do
    // NOT re-serialize the parsed report — the producer's deterministic
    // proto3 encoding is the ground truth.
    let recomputed_hash = Sha256::digest(canonical_report_bytes);
    if declared_hash.len() != 32 || recomputed_hash.as_slice() != declared_hash {
        return CanonicalVerifyResult::err(
            Reason::CanonicalHashMismatch,
            "recomputed SHA-256 of the canonical report does not match the value the \
             attestation says it signed — the report has been tampered with after signing",
        );
    }

    // Build the signed payload and ECDSA-verify.
    let chain_root = pick_bytes(&report_fields, CR_F_CHAIN_ROOT).unwrap_or(&[]);
    let generated_at_hlc = pick_varint(&report_fields, CR_F_GENERATED_AT_HLC).unwrap_or(0) as i64;
    let signed_payload = build_signed_payload(declared_hash, chain_root, generated_at_hlc);
    let signature = match Signature::from_der(signature_bytes) {
        Ok(s) => s,
        Err(e) => {
            return CanonicalVerifyResult::err(
                Reason::Malformed,
                format!("attestation.signature is not DER-encoded ECDSA: {e}"),
            );
        }
    };
    if let Err(e) = verifying_key.verify(&signed_payload, &signature) {
        return CanonicalVerifyResult::err(
            Reason::SignatureInvalid,
            format!("ECDSA P-256 signature does not verify under the supplied public key: {e}"),
        );
    }

    CanonicalVerifyResult::ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use p256::pkcs8::EncodePublicKey;

    /// Deterministic key generator for tests. Avoids pulling `rand_core` as a
    /// dev-dep ; varying the seed byte yields distinct keypairs for tests that
    /// need a wrong-key counter-fixture.
    fn det_key(seed: u8) -> SigningKey {
        let mut bytes = [seed; 32];
        // Cheap diffuser so seeds like 0x01 don't map to a key whose scalar
        // representation might be slightly degenerate. SHA-256 of the seed
        // byte array gives a uniformly-distributed scalar.
        let h = Sha256::digest(&bytes);
        bytes.copy_from_slice(&h);
        SigningKey::from_bytes(&bytes.into()).expect("p256 SigningKey::from_bytes")
    }

    // --- proto wire encoders for fixture construction ----------------------

    fn enc_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    fn enc_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
        enc_varint(out, ((field as u64) << 3) | (wire as u64));
    }
    fn enc_string(out: &mut Vec<u8>, field: u32, s: &str) {
        enc_tag(out, field, 2);
        let b = s.as_bytes();
        enc_varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
    fn enc_bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
        enc_tag(out, field, 2);
        enc_varint(out, b.len() as u64);
        out.extend_from_slice(b);
    }
    fn enc_varint_field(out: &mut Vec<u8>, field: u32, v: u64) {
        enc_tag(out, field, 0);
        enc_varint(out, v);
    }

    fn build_canonical_report_bytes(
        schema: &str,
        generated_at_hlc: i64,
        chain_root: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        enc_string(&mut out, CR_F_SCHEMA_VERSION, schema);
        enc_varint_field(&mut out, CR_F_GENERATED_AT_HLC, generated_at_hlc as u64);
        enc_bytes(&mut out, CR_F_CHAIN_ROOT, chain_root);
        out
    }

    fn build_attestation_bytes(
        canonical_hash: &[u8],
        signature: &[u8],
        fingerprint: &[u8],
        sig_alg: &str,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        enc_bytes(&mut out, AT_F_CANONICAL_HASH, canonical_hash);
        enc_bytes(&mut out, AT_F_SIGNATURE, signature);
        enc_bytes(&mut out, AT_F_PRODUCER_KEY_FINGERPRINT, fingerprint);
        enc_string(&mut out, AT_F_SIGNATURE_ALGORITHM, sig_alg);
        out
    }

    /// Build a happy-path report + matching attestation, signed by an
    /// in-process keypair. Returns (report_bytes, attestation_bytes, pem).
    fn build_signed_pair(
        schema: &str,
        generated_at_hlc: i64,
        chain_root: &[u8],
        sig_alg: &str,
    ) -> (Vec<u8>, Vec<u8>, String) {
        build_signed_pair_with_seed(schema, generated_at_hlc, chain_root, sig_alg, 0x42)
    }

    fn build_signed_pair_with_seed(
        schema: &str,
        generated_at_hlc: i64,
        chain_root: &[u8],
        sig_alg: &str,
        seed: u8,
    ) -> (Vec<u8>, Vec<u8>, String) {
        let signing_key = det_key(seed);
        let verifying_key = signing_key.verifying_key();
        let pem = verifying_key.to_public_key_pem(p256::pkcs8::LineEnding::LF).unwrap();
        let spki_der = verifying_key.to_public_key_der().unwrap();
        let fingerprint = Sha256::digest(spki_der.as_bytes()).to_vec();

        let report_bytes = build_canonical_report_bytes(schema, generated_at_hlc, chain_root);
        let canonical_hash = Sha256::digest(&report_bytes).to_vec();

        let signed_payload = build_signed_payload(&canonical_hash, chain_root, generated_at_hlc);
        let signature: Signature = signing_key.sign(&signed_payload);
        let sig_der = signature.to_der();

        let att_bytes =
            build_attestation_bytes(&canonical_hash, sig_der.as_bytes(), &fingerprint, sig_alg);
        (report_bytes, att_bytes, pem)
    }

    #[test]
    fn happy_path_explicit_algorithm_verifies() {
        let chain_root = vec![0xab; 32];
        let (report, att, pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "ECDSA-P256-SHA256");
        let r = verify_canonical_report_v03(&report, &att, &pem);
        assert!(r.ok, "verify failed: {:?} — {}", r.reason, r.detail);
        assert_eq!(r.reason, Reason::Verified);
    }

    #[test]
    fn happy_path_empty_algorithm_verifies_as_legacy_default() {
        let chain_root = vec![0xab; 32];
        let (report, att, pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "");
        let r = verify_canonical_report_v03(&report, &att, &pem);
        assert!(r.ok, "verify failed: {:?} — {}", r.reason, r.detail);
    }

    #[test]
    fn unknown_schema_rejected() {
        let chain_root = vec![0xab; 32];
        let (report, att, pem) =
            build_signed_pair("carvetrace.unknown.v9", 1_700_000_000, &chain_root, "ECDSA-P256-SHA256");
        let r = verify_canonical_report_v03(&report, &att, &pem);
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::SchemaVersionUnknown);
    }

    #[test]
    fn unknown_signature_algorithm_rejected() {
        let chain_root = vec![0xab; 32];
        let (report, att, pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "DILITHIUM3-SHAKE256");
        let r = verify_canonical_report_v03(&report, &att, &pem);
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::SignatureAlgorithmUnknown);
    }

    #[test]
    fn tampered_canonical_hash_rejected() {
        let chain_root = vec![0xab; 32];
        let (mut report, att, pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "");
        // Flip a single byte in the report bytes — SHA-256 changes, attestation
        // hash no longer matches.
        report[0] ^= 0x01;
        let r = verify_canonical_report_v03(&report, &att, &pem);
        assert!(!r.ok);
        // After the byte flip the schema_version is corrupted too, so the
        // verifier may catch it at the schema check (faster path) before the
        // hash check. Either rejection is correct ; the assertion is that
        // tampering is detected.
        assert!(
            matches!(r.reason, Reason::CanonicalHashMismatch | Reason::SchemaVersionUnknown | Reason::Malformed),
            "expected tamper-detection failure, got {:?} — {}", r.reason, r.detail
        );
    }

    #[test]
    fn tampered_signature_rejected() {
        let chain_root = vec![0xab; 32];
        let (report, mut att, pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "");
        // Flip a single byte in the signature bytes (which live near the
        // start of the attestation proto). We need to flip a SIGNATURE byte,
        // not a length tag — flip a byte at offset ~40 which is inside the
        // ~70-byte DER signature payload.
        let flip_offset = 40.min(att.len() - 1);
        att[flip_offset] ^= 0x01;
        let r = verify_canonical_report_v03(&report, &att, &pem);
        assert!(!r.ok);
        // Acceptable rejection paths : Malformed (length tag corrupted),
        // SignatureInvalid (signature math fails), CanonicalHashMismatch
        // (canonical_hash field byte was flipped).
        assert!(
            matches!(
                r.reason,
                Reason::SignatureInvalid
                    | Reason::Malformed
                    | Reason::CanonicalHashMismatch
                    | Reason::FingerprintMismatch
            ),
            "expected tamper-detection failure, got {:?} — {}", r.reason, r.detail
        );
    }

    #[test]
    fn wrong_public_key_rejected_as_fingerprint_mismatch() {
        let chain_root = vec![0xab; 32];
        let (report, att, _correct_pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "");
        // Generate a wholly different keypair and serve its PEM. Fingerprint
        // check catches this first.
        let other_signing_key = det_key(0xfe);
        let other_pem = other_signing_key
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .unwrap();
        let r = verify_canonical_report_v03(&report, &att, &other_pem);
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::FingerprintMismatch);
    }

    #[test]
    fn malformed_attestation_bytes_returns_malformed() {
        let chain_root = vec![0xab; 32];
        let (report, _att, pem) =
            build_signed_pair(CANONICAL_REPORT_SCHEMA, 1_700_000_000, &chain_root, "");
        let bad_att = vec![0xff, 0xff, 0xff, 0xff];
        let r = verify_canonical_report_v03(&report, &bad_att, &pem);
        assert!(!r.ok);
        assert!(matches!(r.reason, Reason::Malformed));
    }

    #[test]
    fn empty_inputs_return_errors() {
        let r = verify_canonical_report_v03(&[], &[], "");
        assert!(!r.ok);
    }
}
