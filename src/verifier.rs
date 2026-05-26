// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Cryptographic verification — port of `io.carvetrace.verify.CtpVerifier` (Java).
//! Implements CTP §7 steps 7–17 against a parsed [`CtpFile`]. Frame-level
//! parsing happens upstream in [`crate::frame`].

use ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::frame::CtpFile;
use crate::merkle;
use crate::report::VerificationReport;
use crate::spec::CtpWitnessProof;

const ALGO: &str = "SHA256";
const SHA256_LEN: usize = 32;

/// Verify the cryptographic content of an already-parsed `.ctp` file. The
/// returned report carries per-check status, attribution for the first
/// failure, and the subject echo for transcript rendering.
///
/// The function never panics on cryptographic failure — failures populate the
/// report's `failure` field. Producer-identity-level rejections (missing /
/// malformed pubkey, fingerprint mismatch, unsupported version) are reported
/// as `VerificationResult::Failed`, matching Java + Python verifiers — so the
/// demo's byte-flip moment communicates "proof rejected", not "verifier
/// crashed" (TD-WASM-VERDICT-LABEL).
pub fn verify(file: &CtpFile) -> VerificationReport {
    let proof = &file.proof;
    let mut rb = VerificationReport::builder();
    rb.from_proof(proof);

    // §7 step 7 — version major must be 1.
    let version_major = (proof.version >> 16) & 0xFF;
    if version_major != 1 {
        rb.fail(
            "version",
            format!("unsupported major version: {version_major} (verifier supports 1)"),
            "CtpWitnessProof.version",
        );
        return rb.build();
    }

    // §7 step 8 — recompute fingerprint of the embedded key.
    let producer = match &proof.producer {
        Some(p) => p,
        None => {
            rb.fail(
                "producer_identity",
                "ProducerIdentity is empty",
                "ProducerIdentity",
            );
            return rb.build();
        }
    };
    if producer.public_key_pem.is_empty() {
        rb.fail(
            "producer_identity",
            "ProducerIdentity.public_key_pem is empty",
            "ProducerIdentity.public_key_pem",
        );
        return rb.build();
    }
    let pem_str = match std::str::from_utf8(&producer.public_key_pem) {
        Ok(s) => s,
        Err(_) => {
            rb.fail(
                "producer_identity",
                "public_key_pem is not valid UTF-8",
                "ProducerIdentity.public_key_pem",
            );
            return rb.build();
        }
    };
    let spki_der = match pem_to_der(pem_str) {
        Ok(d) => d,
        Err(reason) => {
            rb.fail(
                "producer_identity",
                format!("could not decode public_key_pem: {reason}"),
                "ProducerIdentity.public_key_pem",
            );
            return rb.build();
        }
    };
    let computed_fp_hex = hex::encode(sha256(&spki_der));
    if !ascii_eq_ignore_case(&computed_fp_hex, &producer.key_fingerprint) {
        rb.fail(
            "producer_identity",
            "key_fingerprint does not match SHA-256 of embedded SPKI DER",
            "ProducerIdentity.key_fingerprint",
        );
        return rb.build();
    }

    let verifying_key = match VerifyingKey::from_public_key_der(&spki_der) {
        Ok(k) => k,
        Err(e) => {
            rb.fail(
                "producer_identity",
                format!("public key is not a P-256 SubjectPublicKeyInfo: {e}"),
                "ProducerIdentity.public_key_pem",
            );
            return rb.build();
        }
    };

    // §7 step 10 — recompute schema hashes.
    if let Some(registry) = &proof.schemas {
        for (i, entry) in registry.schemas.iter().enumerate() {
            let recomputed = sha256(&entry.proto_bytes);
            if entry.hash[..] != recomputed[..] {
                rb.fail(
                    "schema_references",
                    format!("schema hash mismatch at index {i}"),
                    format!("SchemaEntry[{i}].hash"),
                );
                return rb.build();
            }
        }
    }
    rb.pass("schema_references");

    // §7 step 11–12, 14 — ChainProof structural checks.
    let chain = match &proof.chain_proof {
        Some(c) => c,
        None => {
            rb.fail(
                "chain_integrity",
                "ChainProof is empty",
                "ChainProof",
            );
            return rb.build();
        }
    };
    if chain.algorithm != ALGO {
        rb.fail(
            "chain_integrity",
            format!("unsupported chain algorithm: {}", chain.algorithm),
            "ChainProof.algorithm",
        );
        return rb.build();
    }
    if chain.anchors.len() < 2 {
        rb.fail(
            "chain_integrity",
            format!(
                "ChainProof must declare at least 2 anchors (got {})",
                chain.anchors.len()
            ),
            "ChainProof.anchors",
        );
        return rb.build();
    }
    if chain.merkle_paths.len() != chain.anchors.len() - 1 {
        rb.fail(
            "chain_integrity",
            format!(
                "anchor/path count mismatch: anchors={} paths={}",
                chain.anchors.len(),
                chain.merkle_paths.len()
            ),
            "ChainProof",
        );
        return rb.build();
    }
    let subject = match &proof.subject {
        Some(s) => s,
        None => {
            rb.fail("chain_integrity", "ProofSubject is empty", "ProofSubject");
            return rb.build();
        }
    };
    let first_anchor = chain.anchors.first().unwrap();
    let last_anchor = chain.anchors.last().unwrap();
    if first_anchor[..] != subject.from_hash[..] {
        rb.fail(
            "chain_integrity",
            "subject.from_hash does not match anchors[0]",
            "ProofSubject.from_hash",
        );
        return rb.build();
    }
    if last_anchor[..] != subject.to_hash[..] {
        rb.fail(
            "chain_integrity",
            "subject.to_hash does not match anchors[-1]",
            "ProofSubject.to_hash",
        );
        return rb.build();
    }
    rb.pass("chain_integrity");

    // §7 step 13 — Merkle path reconstruction.
    //
    // Two encoding shapes per CTP §5.2 + D43.8 (multi-segment leaf-prefix):
    //   - Empty path: SKIP reconstruction (single-segment full-audit base case
    //     per SPEC_DECISIONS.md D26 / D43.5; signature binding is sufficient).
    //   - Non-empty path: [32-byte leaf hash][33-byte sibling step]*. Parse the
    //     leaf prefix, walk the steps, compare the reconstructed root against
    //     anchors[i] (= segment_root for the segment whose boundary event the
    //     leaf names, per D43.2 R3).
    //
    // Mirrors `CtpVerifier.java` post-D43.8 (CTP_SPECIFICATION v1.0.2).
    let mut inclusion_ok = true;
    for i in 1..chain.anchors.len() {
        let path = &chain.merkle_paths[i - 1];
        if path.is_empty() {
            // Full-audit base case. No reconstruction; signature binding is sufficient.
            continue;
        }
        if path.len() < merkle::HASH_LENGTH {
            rb.fail(
                "merkle_inclusion",
                format!(
                    "merkle_paths[{}] length {} is shorter than the 32-byte leaf prefix required by D43.8",
                    i - 1,
                    path.len()
                ),
                format!("ChainProof.merkle_paths[{}]", i - 1),
            );
            return rb.build();
        }
        let step_bytes = path.len() - merkle::HASH_LENGTH;
        if step_bytes % merkle::WIRE_STEP_BYTES != 0 {
            rb.fail(
                "merkle_inclusion",
                format!(
                    "merkle_paths[{}] step bytes {} (after the 32-byte leaf prefix) is not a multiple of 33",
                    i - 1,
                    step_bytes
                ),
                format!("ChainProof.merkle_paths[{}]", i - 1),
            );
            return rb.build();
        }
        let leaf = &path[..merkle::HASH_LENGTH];
        let steps = &path[merkle::HASH_LENGTH..];
        let anchor = &chain.anchors[i];
        match merkle::reconstruct_from_path(leaf, steps) {
            Ok(reconstructed) => {
                if &reconstructed[..] != &anchor[..] {
                    rb.fail(
                        "merkle_inclusion",
                        format!("merkle_paths[{}] does not reconstruct anchors[{}]", i - 1, i),
                        format!("ChainProof.anchors[{i}]"),
                    );
                    inclusion_ok = false;
                    break;
                }
            }
            Err(e) => {
                rb.fail(
                    "merkle_inclusion",
                    format!("malformed sibling path step: {e}"),
                    format!("ChainProof.merkle_paths[{}]", i - 1),
                );
                inclusion_ok = false;
                break;
            }
        }
    }
    if !inclusion_ok {
        return rb.build();
    }
    rb.pass("merkle_inclusion");

    // §7 step 16 — verify the ECDSA signature over canonical fields 1–8.
    // Reconstruct the unsigned protobuf bytes by clearing field 9 and
    // re-encoding (ascending tag order is Protobuf's default).
    let unsigned = CtpWitnessProof {
        proof_signature: Vec::new(),
        ..proof.clone()
    };
    let mut to_verify = Vec::with_capacity(unsigned.encoded_len());
    if unsigned.encode(&mut to_verify).is_err() {
        rb.fail(
            "signature",
            "failed to re-serialise unsigned proof for signature check",
            "CtpWitnessProof",
        );
        return rb.build();
    }

    let signature = match Signature::from_der(&proof.proof_signature) {
        Ok(s) => s,
        Err(_) => {
            rb.fail(
                "signature",
                "proof_signature is not a valid DER ECDSA signature",
                "CtpWitnessProof.proof_signature",
            );
            return rb.build();
        }
    };

    if verifying_key.verify(&to_verify, &signature).is_err() {
        rb.fail(
            "signature",
            "ECDSA P-256 signature does not verify under the producer's public key",
            "CtpWitnessProof.proof_signature",
        );
        return rb.build();
    }
    rb.pass("signature");

    // T31 advisory: surface SUSPICIOUS / IMPOSSIBLE causal-link assessments
    // as warnings without changing the verdict.
    for link in &chain.causal_links {
        match link.assessment {
            // SUSPICIOUS = 1, IMPOSSIBLE = 2.
            1 | 2 => {
                let note = if link.note.is_empty() {
                    "(no note)".to_string()
                } else {
                    link.note.clone()
                };
                let assessment_name = match link.assessment {
                    1 => "SUSPICIOUS",
                    2 => "IMPOSSIBLE",
                    _ => "UNKNOWN",
                };
                rb.warn(format!("T31 causal-link assessment {assessment_name}: {note}"));
            }
            _ => {}
        }
    }

    rb.build()
}

fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&digest);
    out
}

/// Decode a PEM "PUBLIC KEY" block to its DER SubjectPublicKeyInfo bytes.
/// Tolerates CRLF and surrounding whitespace; rejects anything not framed by
/// the standard PEM markers.
fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let trimmed = pem.trim();
    let begin = trimmed
        .find(BEGIN)
        .ok_or_else(|| "missing BEGIN PUBLIC KEY marker".to_string())?;
    let end = trimmed
        .find(END)
        .ok_or_else(|| "missing END PUBLIC KEY marker".to_string())?;
    if end <= begin {
        return Err("END marker before BEGIN marker".to_string());
    }
    let body = &trimmed[begin + BEGIN.len()..end];
    let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(compact.as_bytes())
        .map_err(|e| format!("invalid base64 inside PEM body: {e}"))
}

/// Constant-time-irrelevant case-insensitive ASCII compare. Used only on
/// fingerprint hex strings, where timing leakage is not a concern (the
/// fingerprint is public).
fn ascii_eq_ignore_case(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}
