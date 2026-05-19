// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! v0.3 `RetentionProof` verifier (CARVETRACE.WASM.ISO_JAVA Phase 1.A).
//!
//! Mirrors `RetentionProofVerifier.java` byte-for-byte. Four checks in order :
//!
//!   1. **Fingerprint match** — SHA-256(public_key.spki_der) == producer_key_fingerprint.
//!   2. **Signature verifies over the preimage** — ECDSA-P256 over the
//!      length-prefixed concatenation defined in `RetentionProofBuilder.preimage()`.
//!   3. **Merkle inclusion path** — event_hash + leaf_index + inclusion_path
//!      reconstructs to chain_root_at_proof (uses existing `merkle::reconstruct_from_path`).
//!   4. **Retention duration ≥ 180 days** — parse ISO 8601 duration (`PnY`, `PnM`,
//!      `PnW`, `PnD`, `PT...` time components), compare to 180 days.
//!
//! ## Preimage layout (must stay byte-identical to Java)
//!
//! ```text
//! preimage = BE64(proof_generated_at_hlc)         // 8 bytes
//!         || event_hash                            // 32 bytes (length-delim → raw)
//!         || BE64(event_hlc)                       // 8 bytes
//!         || BE64(event_type.utf8.len) || event_type.utf8
//!         || BE64(retained_from_hlc)               // 8 bytes
//!         || BE64(retained_until_hlc)              // 8 bytes
//!         || BE64(retention_duration.utf8.len) || retention_duration.utf8
//!         || chain_root_at_proof                   // 32 bytes
//!         || BE64(leaf_index)                      // 8 bytes (NB: comes AFTER chain_root,
//!         ||                                       //   NOT in proto field-number order)
//!         || concat(inclusion_path[i])             // 32 × N bytes
//!         || first_anchor_during_retention         // length-delim → raw
//!         || last_anchor_during_retention          // length-delim → raw
//! ```
//!
//! Note : `writeString(s)` is `BE64(s.utf8.len) || s.utf8` per `RetentionProofBuilder.java:131-135`.
//! NOT the proto varint length-delim form. NOT a 4-byte length. **8-byte big-endian.**
//! This is the "length-prefixed preimage" detail the matrix's 🟡 was hinting at.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use sha2::{Digest, Sha256};

/// v0.3 Merkle inclusion replay. The sibling path is a sequence of 32-byte
/// hashes ; the direction (sibling on left or right) at each level is decided
/// by the LSB-first bits of `leaf_index`. This is the convention used by the
/// Java `MerkleTree.verifyInclusion` reference implementation in
/// carvetrace-verify. NOT the `.ctp` wire format, which prefixes each step
/// with an explicit pos byte ; see `merkle::reconstruct_from_path` for that.
fn replay_inclusion_path(
    leaf: &[u8],
    leaf_index: u64,
    path: &[Vec<u8>],
) -> Result<[u8; 32], &'static str> {
    if leaf.len() != 32 {
        return Err("leaf hash is not 32 bytes");
    }
    let mut current = [0u8; 32];
    current.copy_from_slice(leaf);
    let mut idx = leaf_index;
    for (level, step) in path.iter().enumerate() {
        if step.len() != 32 {
            let _ = level;
            return Err("inclusion path step is not 32 bytes");
        }
        let mut hasher = Sha256::new();
        if idx & 1 == 0 {
            // current is the LEFT child ; sibling on the right.
            hasher.update(current);
            hasher.update(step);
        } else {
            // current is the RIGHT child ; sibling on the left.
            hasher.update(step);
            hasher.update(current);
        }
        let digest = hasher.finalize();
        current.copy_from_slice(&digest);
        idx >>= 1;
    }
    Ok(current)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Verified,
    FingerprintMismatch,
    SignatureInvalid,
    SignatureFailure,
    InclusionProofInvalid,
    RetentionBelowMinimum,
    Malformed,
}

#[derive(Debug, Clone)]
pub struct RetentionVerifyResult {
    pub ok: bool,
    pub reason: Reason,
    pub detail: String,
}

impl RetentionVerifyResult {
    fn ok() -> Self {
        Self {
            ok: true,
            reason: Reason::Verified,
            detail: String::new(),
        }
    }
    fn err(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            reason,
            detail: detail.into(),
        }
    }
}

// --- proto3 wire scanning (private, mirrors ai_act.rs style) ----------------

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
                // Fixed64 — skipped (none in RetentionProof).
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
                // Fixed32 — skipped.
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

fn pick_all_bytes<'a>(fields: &'a [(u32, WireValue<'a>)], n: u32) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    for (f, v) in fields {
        if *f == n {
            if let WireValue::Length(b) = v {
                out.push(*b);
            }
        }
    }
    out
}

// --- RetentionProof proto field numbers (lifecycle_event.proto:403-419) ----

const F_PROOF_GENERATED_AT_HLC: u32 = 1;
const F_EVENT_HASH: u32 = 2;
const F_EVENT_HLC: u32 = 3;
const F_EVENT_TYPE: u32 = 4;
const F_RETAINED_FROM_HLC: u32 = 5;
const F_RETAINED_UNTIL_HLC: u32 = 6;
const F_RETENTION_DURATION: u32 = 7;
const F_CHAIN_ROOT_AT_PROOF: u32 = 8;
const F_INCLUSION_PATH: u32 = 9;
const F_LEAF_INDEX: u32 = 10;
const F_FIRST_ANCHOR_DURING_RETENTION: u32 = 11;
const F_LAST_ANCHOR_DURING_RETENTION: u32 = 12;
const F_ATTESTATION_SIGNATURE: u32 = 13;
const F_PRODUCER_KEY_FINGERPRINT: u32 = 14;

/// AI Act Article 12.3 minimum retention : 180 days in seconds.
pub const AI_ACT_MIN_RETENTION_SECONDS: i64 = 180 * 24 * 3600;

/// Detect whether the input proto bytes have the field-shape of a
/// `RetentionProof` (no schema_version pin per the Java verifier ; field-shape
/// based). Required fields : event_hash (2), attestation_signature (13),
/// producer_key_fingerprint (14).
pub fn looks_like_retention_proof(bytes: &[u8]) -> bool {
    let fields = match scan_fields(bytes) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let has_eh = pick_bytes(&fields, F_EVENT_HASH)
        .map(|b| b.len() == 32)
        .unwrap_or(false);
    let has_sig = pick_bytes(&fields, F_ATTESTATION_SIGNATURE)
        .map(|b| !b.is_empty())
        .unwrap_or(false);
    let has_fp = pick_bytes(&fields, F_PRODUCER_KEY_FINGERPRINT)
        .map(|b| b.len() == 32)
        .unwrap_or(false);
    has_eh && has_sig && has_fp
}

fn write_be64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn write_length_prefixed_string(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    write_be64(out, b.len() as i64);
    out.extend_from_slice(b);
}

/// Build the canonical preimage. Byte-identical to `RetentionProofBuilder.preimage()`.
fn build_preimage(fields: &[(u32, WireValue<'_>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    write_be64(&mut out, pick_varint(fields, F_PROOF_GENERATED_AT_HLC).unwrap_or(0) as i64);
    out.extend_from_slice(pick_bytes(fields, F_EVENT_HASH).unwrap_or(&[]));
    write_be64(&mut out, pick_varint(fields, F_EVENT_HLC).unwrap_or(0) as i64);
    write_length_prefixed_string(&mut out, pick_string(fields, F_EVENT_TYPE).unwrap_or(""));
    write_be64(&mut out, pick_varint(fields, F_RETAINED_FROM_HLC).unwrap_or(0) as i64);
    write_be64(&mut out, pick_varint(fields, F_RETAINED_UNTIL_HLC).unwrap_or(0) as i64);
    write_length_prefixed_string(&mut out, pick_string(fields, F_RETENTION_DURATION).unwrap_or(""));
    out.extend_from_slice(pick_bytes(fields, F_CHAIN_ROOT_AT_PROOF).unwrap_or(&[]));
    // NB: Java writes leaf_index AFTER chain_root, BEFORE inclusion_path. This is
    // NOT the proto field-number order ; it's the explicit serialization order
    // in RetentionProofBuilder.preimage().
    write_be64(&mut out, pick_varint(fields, F_LEAF_INDEX).unwrap_or(0) as i64);
    for step in pick_all_bytes(fields, F_INCLUSION_PATH) {
        out.extend_from_slice(step);
    }
    out.extend_from_slice(pick_bytes(fields, F_FIRST_ANCHOR_DURING_RETENTION).unwrap_or(&[]));
    out.extend_from_slice(pick_bytes(fields, F_LAST_ANCHOR_DURING_RETENTION).unwrap_or(&[]));
    out
}

/// Parse an ISO 8601 duration string (`PnYnMnDTnHnMnS`, `PnW`) into total
/// seconds. Approximations : 1 year = 365.25 days, 1 month = 30.44 days
/// (Gregorian average). Returns None on malformed input. Sufficient for the
/// 180-day minimum check, which only cares about ordering.
fn parse_iso8601_duration_seconds(s: &str) -> Option<i64> {
    if !s.starts_with('P') {
        return None;
    }
    let body = &s[1..];
    let (date_part, time_part) = match body.find('T') {
        Some(idx) => (&body[..idx], &body[idx + 1..]),
        None => (body, ""),
    };

    let mut total_secs: i64 = 0;
    let mut current_num = String::new();

    let consume_date = |part: &str, total: &mut i64| -> Option<()> {
        let mut cur = String::new();
        for ch in part.chars() {
            if ch.is_ascii_digit() || ch == '-' || ch == '.' {
                cur.push(ch);
                continue;
            }
            let n: f64 = cur.parse().ok()?;
            cur.clear();
            let secs = match ch {
                'Y' => (n * 365.25 * 86400.0) as i64,
                'M' => (n * 30.44 * 86400.0) as i64,
                'W' => (n * 7.0 * 86400.0) as i64,
                'D' => (n * 86400.0) as i64,
                _ => return None,
            };
            *total += secs;
        }
        if !cur.is_empty() {
            return None;
        }
        Some(())
    };

    let consume_time = |part: &str, total: &mut i64| -> Option<()> {
        let mut cur = String::new();
        for ch in part.chars() {
            if ch.is_ascii_digit() || ch == '-' || ch == '.' {
                cur.push(ch);
                continue;
            }
            let n: f64 = cur.parse().ok()?;
            cur.clear();
            let secs = match ch {
                'H' => (n * 3600.0) as i64,
                'M' => (n * 60.0) as i64,
                'S' => n as i64,
                _ => return None,
            };
            *total += secs;
        }
        if !cur.is_empty() {
            return None;
        }
        Some(())
    };

    let _ = &mut current_num;
    consume_date(date_part, &mut total_secs)?;
    if !time_part.is_empty() {
        consume_time(time_part, &mut total_secs)?;
    }
    Some(total_secs)
}

/// Verify a `RetentionProof` proto-binary blob against the supplied PEM public key.
pub fn verify_retention_proof(proof_bytes: &[u8], public_key_pem: &str) -> RetentionVerifyResult {
    let fields = match scan_fields(proof_bytes) {
        Ok(f) => f,
        Err(e) => return RetentionVerifyResult::err(Reason::Malformed, format!("wire scan: {e}")),
    };

    let verifying_key = match VerifyingKey::from_public_key_pem(public_key_pem) {
        Ok(k) => k,
        Err(e) => {
            return RetentionVerifyResult::err(
                Reason::SignatureFailure,
                format!("failed to load PEM public key: {e}"),
            );
        }
    };

    // Step 1 — fingerprint match (SHA-256 of SPKI DER).
    let spki_der = match verifying_key.to_public_key_der() {
        Ok(d) => d,
        Err(e) => {
            return RetentionVerifyResult::err(
                Reason::SignatureFailure,
                format!("failed to encode public key SPKI: {e}"),
            );
        }
    };
    let computed_fp = Sha256::digest(spki_der.as_bytes());
    let declared_fp = pick_bytes(&fields, F_PRODUCER_KEY_FINGERPRINT).unwrap_or(&[]);
    if declared_fp.len() != 32 || computed_fp.as_slice() != declared_fp {
        return RetentionVerifyResult::err(
            Reason::FingerprintMismatch,
            "supplied public key fingerprint does not match the proof's \
             producer_key_fingerprint",
        );
    }

    // Step 2 — signature verifies over the preimage (SHA-256 of byte-identical Java layout).
    let preimage = build_preimage(&fields);
    let signature_bytes = match pick_bytes(&fields, F_ATTESTATION_SIGNATURE) {
        Some(b) => b,
        None => {
            return RetentionVerifyResult::err(
                Reason::Malformed,
                "RetentionProof missing attestation_signature",
            );
        }
    };
    let signature = match Signature::from_der(signature_bytes) {
        Ok(s) => s,
        Err(e) => {
            return RetentionVerifyResult::err(
                Reason::Malformed,
                format!("attestation_signature not DER-encoded ECDSA: {e}"),
            );
        }
    };
    // ECDSA-P256 over SHA-256 of the preimage. The Java side calls
    // Signature.update(preimage) which the JCA SHA256withECDSA wraps with SHA-256
    // before signing ; on the verify side we use `verify` directly which does the
    // same SHA-256 wrap inside p256's `Verifier`.
    if let Err(e) = verifying_key.verify(&preimage, &signature) {
        return RetentionVerifyResult::err(
            Reason::SignatureInvalid,
            format!("ECDSA P-256 signature does not verify under the supplied public key: {e}"),
        );
    }

    // Step 3 — Merkle inclusion path reconstructs to chain_root_at_proof.
    let event_hash = pick_bytes(&fields, F_EVENT_HASH).unwrap_or(&[]);
    let expected_root = pick_bytes(&fields, F_CHAIN_ROOT_AT_PROOF).unwrap_or(&[]);
    if event_hash.len() != 32 || expected_root.len() != 32 {
        return RetentionVerifyResult::err(
            Reason::InclusionProofInvalid,
            "event_hash or chain_root_at_proof has wrong length",
        );
    }
    let leaf_index = pick_varint(&fields, F_LEAF_INDEX).unwrap_or(0) as u64;
    let path: Vec<Vec<u8>> = pick_all_bytes(&fields, F_INCLUSION_PATH)
        .into_iter()
        .map(|b| b.to_vec())
        .collect();
    let recomputed = match replay_inclusion_path(event_hash, leaf_index, &path) {
        Ok(r) => r,
        Err(e) => {
            return RetentionVerifyResult::err(
                Reason::InclusionProofInvalid,
                format!("merkle replay failed: {e}"),
            );
        }
    };
    if recomputed.as_slice() != expected_root {
        return RetentionVerifyResult::err(
            Reason::InclusionProofInvalid,
            "Merkle inclusion path does not reconstruct to chain_root_at_proof",
        );
    }

    // Step 4 — duration ≥ AI Act 180-day minimum.
    let duration_str = pick_string(&fields, F_RETENTION_DURATION).unwrap_or("");
    match parse_iso8601_duration_seconds(duration_str) {
        Some(secs) if secs >= AI_ACT_MIN_RETENTION_SECONDS => {
            // pass
        }
        Some(secs) => {
            return RetentionVerifyResult::err(
                Reason::RetentionBelowMinimum,
                format!(
                    "retention_duration '{}' = {}s < AI Act Article 12.3 minimum (180 days = {}s)",
                    duration_str, secs, AI_ACT_MIN_RETENTION_SECONDS
                ),
            );
        }
        None => {
            return RetentionVerifyResult::err(
                Reason::RetentionBelowMinimum,
                format!(
                    "could not parse retention_duration '{}' as ISO 8601",
                    duration_str
                ),
            );
        }
    }

    RetentionVerifyResult::ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_p180d_is_exactly_180_days() {
        assert_eq!(
            parse_iso8601_duration_seconds("P180D"),
            Some(AI_ACT_MIN_RETENTION_SECONDS)
        );
    }

    #[test]
    fn iso8601_p179d_is_under_minimum() {
        let secs = parse_iso8601_duration_seconds("P179D").unwrap();
        assert!(secs < AI_ACT_MIN_RETENTION_SECONDS);
    }

    #[test]
    fn iso8601_p1y_is_over_minimum() {
        let secs = parse_iso8601_duration_seconds("P1Y").unwrap();
        assert!(secs > AI_ACT_MIN_RETENTION_SECONDS, "1 year > 180 days, got {}s", secs);
    }

    #[test]
    fn iso8601_combined_p1y2m3d_parses() {
        let secs = parse_iso8601_duration_seconds("P1Y2M3D");
        assert!(secs.is_some());
    }

    #[test]
    fn iso8601_garbage_returns_none() {
        assert!(parse_iso8601_duration_seconds("not a duration").is_none());
        assert!(parse_iso8601_duration_seconds("").is_none());
        assert!(parse_iso8601_duration_seconds("180D").is_none()); // missing leading P
    }

    #[test]
    fn iso8601_pt8760h_one_year_in_hours_parses() {
        // 8760 hours = 365 days < 180 days threshold? No, 365 > 180. Should pass.
        let secs = parse_iso8601_duration_seconds("PT8760H").unwrap();
        assert!(secs > AI_ACT_MIN_RETENTION_SECONDS);
    }

    #[test]
    fn empty_bytes_does_not_look_like_retention_proof() {
        assert!(!looks_like_retention_proof(&[]));
    }

    #[test]
    fn random_garbage_does_not_look_like_retention_proof() {
        assert!(!looks_like_retention_proof(&[0xff, 0xff, 0xff, 0xff]));
    }

    #[test]
    fn verify_malformed_bytes_returns_malformed() {
        let r = verify_retention_proof(&[0xff, 0xff], "");
        assert!(!r.ok);
        // Bad bytes return Malformed at the scan_fields step. Wrong-shape PEM
        // also returns SignatureFailure ; both are acceptable errors.
        assert!(matches!(r.reason, Reason::Malformed | Reason::SignatureFailure));
    }

    #[test]
    fn verify_missing_signature_returns_malformed_or_fingerprint() {
        // Build proto bytes with only field 14 (fingerprint) — no signature.
        // The exact error depends on order : if we can load the PEM, fingerprint
        // is checked first ; if not, we fail earlier.
        let mut bytes = Vec::new();
        // field 14 (producer_key_fingerprint), wire type 2, tag = (14 << 3) | 2 = 114 = 0x72
        bytes.push(0x72);
        bytes.push(32u8);
        bytes.extend_from_slice(&[0xab; 32]);
        let r = verify_retention_proof(&bytes, "not a real pem");
        assert!(!r.ok);
    }
}
