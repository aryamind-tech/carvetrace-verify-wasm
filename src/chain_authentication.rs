// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! CARVETRACE.FORGEABILITY Phase A — per-event producer-signature authentication.
//!
//! Closes the WASM-side half of the integrity gap : pre-A.5 the browser
//! verifier-of-record at verify.carvetrace.com reached "VERIFIED" on a bundle
//! whose `raw/events.proto` contained events with valid hashes but garbage
//! signatures. The bundle-level `bundle.sig` over `manifest.json` caught
//! POST-bundling tampering (because `manifest.json` carries
//! `SHA-256(raw/events.proto)`), but it did NOT catch PRE-bundling forged
//! signatures — a producer who minted events with garbage signatures could ship
//! a bundle whose envelope check passed.
//!
//! Mirror of `com.carvetrace.verify.chain.ChainVerifier#verifyAuthenticated`
//! (carvetrace-verify@a039489). Same shape, same canonical preimage layout,
//! same fail-loud-with-typed-reason discipline. Cross-impl byte-identity of
//! verdict shape is asserted by the existing H2 harness pattern (orchestrator
//! pipes the same envelope-stream bytes to Java + WASM).
//!
//! ## Canonical preimage layout (must be byte-identical to Java's `HashComputer.preimage`)
//!
//! Java side : `carvetrace-protocol/.../HashComputer.java:111-166` using
//! `DataOutputStream.writeLong/writeInt` (big-endian per Java spec). Layout :
//!
//! ```text
//! [32 bytes parentHash]
//! [8 bytes hlc, BE]
//! [32 bytes schemaHash]
//! [32 bytes producerKeyFingerprint]
//! [4 bytes intendedBytes = N*32, BE]
//! [N*32 bytes intendedAfter hashes]
//! [4 bytes payload.length, BE]
//! [payload.length bytes payload]
//! ```
//!
//! That byte sequence is what the producer signs (`Signature.getInstance(
//! "SHA256withECDSA")`, DER-encoded). WASM reproduces the same bytes, computes
//! SHA-256 with sha2, and verifies the DER signature against the supplied
//! producer public key (PEM-encoded SubjectPublicKeyInfo, ECDSA-P256) via
//! the `p256` crate already linked into the WASM bundle.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

/// Outcome of [`verify_chain_signatures`]. Mirrors the Java
/// `ChainVerificationResult` shape : either every event's producer_signature
/// authenticated correctly ([`Verified`] with the count) or the first failure
/// is reported ([`Failed`] with chain index + human-readable reason).
///
/// [`Verified`]: ChainSignaturesResult::Verified
/// [`Failed`]: ChainSignaturesResult::Failed
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainSignaturesResult {
    Verified { events_authenticated: u64 },
    Failed { chain_index: u64, reason: String },
}

impl ChainSignaturesResult {
    pub fn is_verified(&self) -> bool {
        matches!(self, ChainSignaturesResult::Verified { .. })
    }
}

/// Verify every event's producer_signature in a `raw/events.proto` stream
/// against the supplied producer public key (PEM-encoded ECDSA-P256
/// SubjectPublicKeyInfo).
///
/// Walks the envelope stream once. For each event :
///
/// 1. Reproduce the canonical preimage byte-for-byte (must match
///    `HashComputer.preimage` on Java).
/// 2. Confirm the event's `producer_key_fingerprint` equals
///    `SHA-256(public_key.encoded())` — refuses to authenticate an event
///    that names a different signer than the bundle's public key.
/// 3. ECDSA-P256 verify the `producer_signature` (DER) over the preimage.
///
/// Returns at first failure. On success returns the authenticated event count.
pub fn verify_chain_signatures(
    events_proto_bytes: &[u8],
    public_key_pem: &str,
) -> ChainSignaturesResult {
    // Parse the public key once.
    let verifying_key = match VerifyingKey::from_public_key_pem(public_key_pem) {
        Ok(k) => k,
        Err(e) => {
            return ChainSignaturesResult::Failed {
                chain_index: 0,
                reason: format!("producer public key PEM did not parse : {e}"),
            };
        }
    };

    // Compute expected fingerprint = SHA-256(SubjectPublicKeyInfo DER) — this is what
    // Java's KeyFingerprint produces (publicKey.getEncoded() returns X.509 SPKI for
    // PublicKey). The `p256` crate's to_public_key_der() also returns SPKI, so the
    // bytes match byte-for-byte across the two impls.
    let expected_fingerprint = {
        use p256::pkcs8::EncodePublicKey;
        match verifying_key.to_public_key_der() {
            Ok(der) => {
                let mut h = Sha256::new();
                h.update(der.as_bytes());
                let d = h.finalize();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&d);
                arr
            }
            Err(e) => {
                return ChainSignaturesResult::Failed {
                    chain_index: 0,
                    reason: format!("could not re-encode public key as SPKI DER : {e}"),
                };
            }
        }
    };

    // Walk the envelope stream.
    let envelopes = match parse_envelope_stream_full(events_proto_bytes) {
        Ok(v) => v,
        Err(e) => {
            return ChainSignaturesResult::Failed {
                chain_index: 0,
                reason: format!("raw/events.proto malformed : {e}"),
            };
        }
    };

    let mut authenticated: u64 = 0;
    for (i, env) in envelopes.iter().enumerate() {
        // Producer-key-fingerprint check : the bundle ships ONE producer public key ;
        // events claiming a different signer are out of scope of this verifier and
        // marked as authentication failures (a multi-producer bundle is a v0.5
        // concern ; today's chain has one producer).
        if env.producer_key_fingerprint != expected_fingerprint {
            return ChainSignaturesResult::Failed {
                chain_index: i as u64,
                reason: format!(
                    "event #{i} declares producer_key_fingerprint {} which does not match \
                     SHA-256(bundle public_key.pem) = {}",
                    hex_short(&env.producer_key_fingerprint),
                    hex_short(&expected_fingerprint)
                ),
            };
        }

        // Reproduce the canonical preimage and verify the DER signature.
        let preimage = build_preimage(env);
        let signature = match Signature::from_der(env.signature) {
            Ok(s) => s,
            Err(e) => {
                return ChainSignaturesResult::Failed {
                    chain_index: i as u64,
                    reason: format!(
                        "event #{i} producer_signature DER parse failed : {e}"
                    ),
                };
            }
        };
        if let Err(e) = verifying_key.verify(&preimage, &signature) {
            return ChainSignaturesResult::Failed {
                chain_index: i as u64,
                reason: format!(
                    "event #{i} producer_signature INVALID over canonical preimage : {e}"
                ),
            };
        }
        authenticated += 1;
    }

    ChainSignaturesResult::Verified {
        events_authenticated: authenticated,
    }
}

/// Build the canonical preimage byte-for-byte identical to
/// `HashComputer.preimage(parentHash, hlc, schemaHash, producerKeyFingerprint,
/// payload, intendedAfter)` on the Java side. Any drift breaks signature
/// validation cross-impl.
fn build_preimage(env: &EnvelopeFull<'_>) -> Vec<u8> {
    let intended_bytes: usize = env.intended_after.len() * 32;
    let mut out = Vec::with_capacity(32 + 8 + 32 + 32 + 4 + intended_bytes + 4 + env.payload.len());
    out.extend_from_slice(&env.parent_hash);
    out.extend_from_slice(&env.hlc.to_be_bytes());
    out.extend_from_slice(&env.schema_hash);
    out.extend_from_slice(&env.producer_key_fingerprint);
    out.extend_from_slice(&(intended_bytes as u32).to_be_bytes());
    for h in &env.intended_after {
        out.extend_from_slice(h);
    }
    out.extend_from_slice(&(env.payload.len() as u32).to_be_bytes());
    out.extend_from_slice(env.payload);
    out
}

/// Full envelope projection. Same wire layout as the partial decode used by
/// `oversight_binding.rs` but exposes every field needed to reproduce the
/// canonical preimage and check the signature.
#[derive(Debug)]
struct EnvelopeFull<'a> {
    hlc: i64,
    #[allow(dead_code)]
    hash: [u8; 32],
    parent_hash: [u8; 32],
    schema_hash: [u8; 32],
    producer_key_fingerprint: [u8; 32],
    payload: &'a [u8],
    signature: &'a [u8],
    intended_after: Vec<[u8; 32]>,
}

fn parse_envelope_stream_full(buf: &[u8]) -> Result<Vec<EnvelopeFull<'_>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + 4 > buf.len() {
            return Err(format!(
                "truncated length prefix at offset {pos} (need 4 bytes, have {})",
                buf.len() - pos
            ));
        }
        let rec_len = u32_be(&buf[pos..pos + 4]) as usize;
        pos += 4;
        if pos + rec_len > buf.len() {
            return Err(format!(
                "record at offset {} declares {} bytes but only {} remain",
                pos - 4,
                rec_len,
                buf.len() - pos
            ));
        }
        let rec = &buf[pos..pos + rec_len];
        pos += rec_len;
        let view = parse_envelope_record_full(rec)
            .map_err(|e| format!("envelope record #{} malformed : {e}", out.len()))?;
        out.push(view);
    }
    Ok(out)
}

fn parse_envelope_record_full(rec: &[u8]) -> Result<EnvelopeFull<'_>, String> {
    // Fixed prefix : 1 (version) + 8 (hlc) + 32 + 32 + 32 + 32 + 4 (payload_len) = 141.
    if rec.len() < 141 {
        return Err(format!(
            "record too short : {} bytes, need at least 141 for the fixed prefix",
            rec.len()
        ));
    }
    let version = rec[0];
    if version != 1 {
        return Err(format!(
            "envelope codec version {version} not supported (this verifier reads v1)"
        ));
    }
    let mut p = 1usize;
    let hlc = i64::from_be_bytes(rec[p..p + 8].try_into().unwrap());
    p += 8;
    let hash = read_32(rec, &mut p)?;
    let parent_hash = read_32(rec, &mut p)?;
    let schema_hash = read_32(rec, &mut p)?;
    let producer_key_fingerprint = read_32(rec, &mut p)?;
    let payload_len = u32_be(&rec[p..p + 4]) as usize;
    p += 4;
    if p + payload_len > rec.len() {
        return Err(format!(
            "payload_len={payload_len} extends past record end (record={} bytes)",
            rec.len()
        ));
    }
    let payload = &rec[p..p + payload_len];
    p += payload_len;
    if p + 4 > rec.len() {
        return Err("truncated signature length prefix".to_string());
    }
    let sig_len = u32_be(&rec[p..p + 4]) as usize;
    p += 4;
    if p + sig_len > rec.len() {
        return Err(format!(
            "signature_len={sig_len} extends past record end (record={} bytes)",
            rec.len()
        ));
    }
    let signature = &rec[p..p + sig_len];
    p += sig_len;
    if p + 4 > rec.len() {
        return Err("truncated intended_after length prefix".to_string());
    }
    let intended_count = u32_be(&rec[p..p + 4]) as usize;
    p += 4;
    if p + intended_count * 32 > rec.len() {
        return Err(format!(
            "intended_after_count={intended_count} extends past record end (record={} bytes)",
            rec.len()
        ));
    }
    let mut intended_after = Vec::with_capacity(intended_count);
    for _ in 0..intended_count {
        intended_after.push(read_32(rec, &mut p)?);
    }
    Ok(EnvelopeFull {
        hlc,
        hash,
        parent_hash,
        schema_hash,
        producer_key_fingerprint,
        payload,
        signature,
        intended_after,
    })
}

fn u32_be(b: &[u8]) -> u32 {
    ((b[0] as u32) << 24) | ((b[1] as u32) << 16) | ((b[2] as u32) << 8) | (b[3] as u32)
}

fn read_32(buf: &[u8], pos: &mut usize) -> Result<[u8; 32], String> {
    if *pos + 32 > buf.len() {
        return Err(format!("truncated 32-byte field at offset {pos}"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&buf[*pos..*pos + 32]);
    *pos += 32;
    Ok(arr)
}

fn hex_short(b: &[u8]) -> String {
    let n = b.len().min(8);
    let mut s = String::with_capacity(2 * n + 1);
    for byte in &b[..n] {
        s.push_str(&format!("{:02x}", byte));
    }
    if b.len() > n {
        s.push('…');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;

    fn synth_keypair() -> (SigningKey, VerifyingKey, [u8; 32]) {
        // Deterministic 32-byte seed → valid P-256 scalar (any non-zero, sub-order is fine
        // for a test fixture). We pick 0x01..0x20 because it's well below the group order
        // and produces a stable test keypair across runs without pulling rand_chacha.
        let seed: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];
        let sk = SigningKey::from_bytes(&seed.into()).unwrap();
        let vk = *sk.verifying_key();
        let der = vk.to_public_key_der().unwrap();
        let mut h = Sha256::new();
        h.update(der.as_bytes());
        let d = h.finalize();
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&d);
        (sk, vk, fp)
    }

    fn pem_of(vk: &VerifyingKey) -> String {
        use p256::pkcs8::LineEnding;
        vk.to_public_key_pem(LineEnding::LF).unwrap()
    }

    fn build_envelope_record(
        hlc: i64,
        parent_hash: [u8; 32],
        schema_hash: [u8; 32],
        producer_fp: [u8; 32],
        payload: &[u8],
        signature: &[u8],
    ) -> Vec<u8> {
        let mut r = Vec::new();
        r.push(1u8);
        r.extend_from_slice(&hlc.to_be_bytes());
        // hash (we don't care for sig validation but we need 32 bytes)
        r.extend_from_slice(&[0u8; 32]);
        r.extend_from_slice(&parent_hash);
        r.extend_from_slice(&schema_hash);
        r.extend_from_slice(&producer_fp);
        r.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        r.extend_from_slice(payload);
        r.extend_from_slice(&(signature.len() as u32).to_be_bytes());
        r.extend_from_slice(signature);
        r.extend_from_slice(&0u32.to_be_bytes()); // intended_after_count = 0
        r
    }

    fn frame(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for r in records {
            out.extend_from_slice(&(r.len() as u32).to_be_bytes());
            out.extend_from_slice(r);
        }
        out
    }

    fn sign_event(
        sk: &SigningKey,
        hlc: i64,
        parent_hash: [u8; 32],
        schema_hash: [u8; 32],
        producer_fp: [u8; 32],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&parent_hash);
        preimage.extend_from_slice(&hlc.to_be_bytes());
        preimage.extend_from_slice(&schema_hash);
        preimage.extend_from_slice(&producer_fp);
        preimage.extend_from_slice(&0u32.to_be_bytes()); // intended_bytes = 0
        preimage.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        preimage.extend_from_slice(payload);
        let sig: Signature = sk.sign(&preimage);
        sig.to_der().as_bytes().to_vec()
    }

    #[test]
    fn smoke_1_honest_chain_passes_authenticated_verify() {
        let (sk, vk, fp) = synth_keypair();
        let pem = pem_of(&vk);
        // Two events both signed honestly.
        let p1 = b"event-1";
        let s1 = sign_event(&sk, 1, [0u8; 32], [1u8; 32], fp, p1);
        let e1 = build_envelope_record(1, [0u8; 32], [1u8; 32], fp, p1, &s1);
        let p2 = b"event-2";
        let s2 = sign_event(&sk, 2, [0u8; 32], [1u8; 32], fp, p2);
        let e2 = build_envelope_record(2, [0u8; 32], [1u8; 32], fp, p2, &s2);
        let stream = frame(&[e1, e2]);

        let r = verify_chain_signatures(&stream, &pem);
        assert_eq!(
            r,
            ChainSignaturesResult::Verified {
                events_authenticated: 2
            },
            "expected Verified(2), got {r:?}"
        );
    }

    #[test]
    fn smoke_2_garbage_signature_chain_fails_at_offending_event() {
        // The A.5 gap-close proof : a chain whose envelope bytes are well-formed but
        // whose producer_signature on event 1 is garbage. Pre-A.5 verifier reached
        // VERIFIED via the bundle envelope check ; chain_authentication MUST fail.
        let (sk, vk, fp) = synth_keypair();
        let pem = pem_of(&vk);
        let p1 = b"event-1";
        let s1 = sign_event(&sk, 1, [0u8; 32], [1u8; 32], fp, p1);
        let e1 = build_envelope_record(1, [0u8; 32], [1u8; 32], fp, p1, &s1);
        // Event 2 : valid preimage but garbage signature.
        let p2 = b"event-2";
        let garbage = vec![0xABu8; 72]; // not a valid ECDSA-P256 DER sig
        let e2 = build_envelope_record(2, [0u8; 32], [1u8; 32], fp, p2, &garbage);
        let stream = frame(&[e1, e2]);

        let r = verify_chain_signatures(&stream, &pem);
        match r {
            ChainSignaturesResult::Failed {
                chain_index,
                reason,
            } => {
                assert_eq!(chain_index, 1, "must fail at the tampered event");
                assert!(
                    reason.contains("producer_signature")
                        && (reason.contains("INVALID") || reason.contains("DER parse failed")),
                    "must name a signature failure : {reason}"
                );
            }
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn wrong_signer_fingerprint_fails_loud() {
        // Defensive : an event whose producer_key_fingerprint != SHA-256(bundle public_key.pem)
        // can never be authenticated against that key — fail loud rather than try crypto.
        let (sk, vk, _fp) = synth_keypair();
        let pem = pem_of(&vk);
        let wrong_fp = [0xEEu8; 32];
        let p1 = b"event-1";
        // sign with the right key but stamp the wrong fingerprint in the envelope
        let s1 = sign_event(&sk, 1, [0u8; 32], [1u8; 32], wrong_fp, p1);
        let e1 = build_envelope_record(1, [0u8; 32], [1u8; 32], wrong_fp, p1, &s1);
        let stream = frame(&[e1]);

        let r = verify_chain_signatures(&stream, &pem);
        match r {
            ChainSignaturesResult::Failed { reason, .. } => {
                assert!(
                    reason.contains("producer_key_fingerprint"),
                    "must name fingerprint mismatch : {reason}"
                );
            }
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn empty_stream_verifies_with_count_zero() {
        let (_sk, vk, _fp) = synth_keypair();
        let pem = pem_of(&vk);
        let r = verify_chain_signatures(&[], &pem);
        assert_eq!(
            r,
            ChainSignaturesResult::Verified {
                events_authenticated: 0
            }
        );
    }

    #[test]
    fn malformed_pem_fails_loud() {
        let r = verify_chain_signatures(&[], "not-a-pem");
        match r {
            ChainSignaturesResult::Failed { reason, .. } => assert!(
                reason.contains("PEM"),
                "must surface PEM parse failure : {reason}"
            ),
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

}
