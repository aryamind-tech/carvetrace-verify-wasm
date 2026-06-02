// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Article 14 — first-class oversight binding verifier (WASM parity for
//! `com.carvetrace.verify.chain.OversightBindingVerifier`).
//!
//! Walks the bundle's `raw/events.proto` byte stream and asserts that every
//! `HumanOversightEvent` on the chain provably binds to an `ai.inference`
//! referent ALSO on the same chain. This is the cryptographic proof behind
//! CarveTrace's central claim — "the human oversaw THIS specific decision"
//! — re-derived prospect-side in the browser, NOT asserted by Java and
//! trusted.
//!
//! ## Why a new module instead of `ai_act.rs`
//!
//! `ai_act.rs` verifies signed REPORTS (Article12CoverageReport,
//! AnnexIvSupplement, TamperReport). Those are flat protos signed by the
//! producer ; the verifier checks a SHA-256 over canonical bytes plus an
//! ECDSA signature. Oversight binding is a different shape — it requires
//! walking RAW chain events, indexing them by hash, and re-deriving a
//! type-resolution decision per oversight. The two paths share the
//! proto3 wire-scanner primitives (re-exported below) but the inputs,
//! invariants, and verdict surface are independent.
//!
//! ## Wire format the bundle exporter produces
//!
//! The CLI's `RawEventsExporter` writes `raw/events.proto` as a
//! length-prefixed concatenation of envelope records :
//!
//! ```text
//! Outer stream (RawEventsExporter.java:130-142) :
//!   [4 bytes record_length, big-endian]
//!   [record_length bytes record]
//!   ... repeat ...
//!
//! Each record (CarveEventEnvelopeCodec.java:32-47, version=1) :
//!   [1 byte version=1]
//!   [8 bytes hlc, big-endian]
//!   [32 bytes hash]
//!   [32 bytes parent_hash]
//!   [32 bytes schema_hash]
//!   [32 bytes producer_key_fingerprint]
//!   [4 bytes payload_len, big-endian]
//!   [payload_len bytes payload]              ← when schema_hash == HUMAN_OVERSIGHT,
//!                                              this is a proto3 HumanOversightEvent
//!   [4 bytes signature_len, big-endian]
//!   [signature_len bytes signature]
//!   [4 bytes intended_after_count, big-endian]
//!   [intended_after_count * 32 bytes EventHash]
//! ```
//!
//! ## Binding-validity rules (mirror of the Java verifier)
//!
//! For each record whose `schema_hash` equals `HUMAN_OVERSIGHT_SCHEMA_HASH` :
//!
//! 1. The payload bytes MUST parse-out a 32-byte value at proto3 field 1
//!    (`HumanOversightEvent.inference_event_hash`). Empty / wrong-length is
//!    rejected — an oversight that doesn't name its inference is semantically
//!    unbound, not opt-out.
//! 2. That 32-byte hash MUST resolve to another record in the stream's
//!    pass-1 index.
//! 3. The referent record's `schema_hash` MUST equal
//!    `AI_INFERENCE_SCHEMA_HASH`. (NOT a soft-name check — same single source
//!    of truth the Java classifier uses, just expressed as a constant-byte
//!    comparison instead of going through `EventTypeClassifier`.)
//!
//! Stop at first failure ; report the offending oversight's zero-based
//! position in the stream as `chain_index`. Matches the Java verifier's
//! single-pass-and-stop semantics so cross-impl byte-identity is meaningful.

use sha2::{Digest, Sha256};

/// 32-byte SHA-256 schema_hash for `AiInferenceEvent`. Pinned to the post
/// `CARVETRACE.LLM.PARITY` (2026-06-02) descriptor — drift-protected by the
/// pin test below + by the Java + Python parity tests in their respective
/// repos (Java : `LifecycleSchemaHashes.AI_INFERENCE` ; Python :
/// `schema_hashes.py:_EXPECTED_AI_INFERENCE_HEX`).
pub const AI_INFERENCE_SCHEMA_HASH: [u8; 32] = [
    0x24, 0x42, 0xb2, 0xd8, 0x78, 0x72, 0x1e, 0x94, 0x69, 0x65, 0x7a, 0x56, 0x56, 0x6b, 0x7d, 0x82,
    0x62, 0xa5, 0xbe, 0xa9, 0x84, 0xde, 0x32, 0x2e, 0x46, 0xe1, 0x4b, 0x92, 0xbd, 0x49, 0xbf, 0x3a,
];

/// 32-byte SHA-256 schema_hash for `HumanOversightEvent`. Pinned 2026-05-21
/// against carvetrace-protocol 0.3.0-SNAPSHOT and reconfirmed 2026-06-02
/// after the LLM.PARITY enrichment did NOT touch HumanOversightEvent's
/// descriptor. If a future protocol change rotates this, the per-event
/// classifier upstream rejects the oversight as a schema orphan before this
/// verifier ever sees it — but the pin test below fails loudly first to
/// surface the rotation explicitly.
pub const HUMAN_OVERSIGHT_SCHEMA_HASH: [u8; 32] = [
    0xc1, 0xb7, 0xab, 0xe5, 0xc7, 0x9b, 0xd1, 0x69, 0xd8, 0xac, 0x74, 0x72, 0x34, 0xd0, 0xb8, 0xda,
    0xfc, 0x9b, 0xce, 0x9e, 0x26, 0x6a, 0x89, 0xfd, 0x73, 0x3b, 0x9f, 0x2d, 0x09, 0x14, 0xc5, 0x31,
];

/// Envelope codec wire version this verifier understands. The Java codec's
/// `VERSION = 1` constant ; a v2 bump WILL fail the version gate below
/// rather than silently misparse. Track upgrades alongside
/// `CarveEventEnvelopeCodec.VERSION`.
const ENVELOPE_CODEC_VERSION: u8 = 1;

/// Outcome of [`verify_oversight_binding`]. Mirrors the Java
/// `OversightBindingResult` sealed interface : either every oversight bound
/// correctly ([`Verified`] with the count) or the first bad binding is
/// reported ([`Failed`] with chain index + human-readable reason).
///
/// [`Verified`]: OversightBindingResult::Verified
/// [`Failed`]: OversightBindingResult::Failed
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OversightBindingResult {
    Verified { oversight_count: u64 },
    Failed { chain_index: u64, reason: String },
}

impl OversightBindingResult {
    pub fn is_verified(&self) -> bool {
        matches!(self, OversightBindingResult::Verified { .. })
    }
}

/// Verify oversight bindings over a `raw/events.proto` byte stream.
///
/// Pass 1 : drain the stream into a list and build a `hash -> schema_hash`
/// index (only the fields the binding check needs are kept ; payloads stay
/// borrowed until pass 2 re-walks).
///
/// Pass 2 : walk the list ; for each oversight, scan its payload for field
/// 1 (`inference_event_hash`), look up the referent, assert
/// `schema_hash == AI_INFERENCE_SCHEMA_HASH`.
///
/// Returns at first failure. On success, returns the oversight count so
/// the JS surface can render "N oversight bindings verified".
pub fn verify_oversight_binding(events_proto_bytes: &[u8]) -> OversightBindingResult {
    // Pass 1 : parse the length-prefixed envelope stream.
    let envelopes = match parse_envelope_stream(events_proto_bytes) {
        Ok(v) => v,
        Err(e) => {
            return OversightBindingResult::Failed {
                chain_index: 0,
                reason: format!("raw/events.proto malformed : {e}"),
            };
        }
    };

    // Build hash -> envelope-index map for referent lookup. We keep the
    // index (not a clone of schema_hash) so the lookup is O(log N) without
    // dragging payload bytes through another allocation. BTreeMap because
    // we have no Hash impl on [u8; 32] without pulling another dep ; the
    // stream sizes we target (audit-time, not real-time) make the
    // log-factor comfortably free.
    let mut by_hash: std::collections::BTreeMap<[u8; 32], usize> =
        std::collections::BTreeMap::new();
    for (i, env) in envelopes.iter().enumerate() {
        by_hash.insert(env.hash, i);
    }

    // Pass 2 : walk again, check bindings.
    let mut oversight_count: u64 = 0;
    for (i, env) in envelopes.iter().enumerate() {
        if env.schema_hash != HUMAN_OVERSIGHT_SCHEMA_HASH {
            continue;
        }

        let ref_hash = match extract_inference_event_hash(env.payload) {
            Ok(Some(h)) => h,
            Ok(None) => {
                return OversightBindingResult::Failed {
                    chain_index: i as u64,
                    reason: "oversight event has empty or malformed inference_event_hash \
                             (0 bytes, expected 32) — unbound oversight not allowed"
                        .to_string(),
                };
            }
            Err((found_len, msg)) => {
                return OversightBindingResult::Failed {
                    chain_index: i as u64,
                    reason: format!(
                        "oversight event has empty or malformed inference_event_hash \
                         ({found_len} bytes, expected 32) — {msg}"
                    ),
                };
            }
        };

        let Some(&ref_idx) = by_hash.get(&ref_hash) else {
            return OversightBindingResult::Failed {
                chain_index: i as u64,
                reason: format!(
                    "oversight references event {} which is not present on this chain \
                     (dangling binding)",
                    hex_short(&ref_hash)
                ),
            };
        };

        let referent = &envelopes[ref_idx];
        if referent.schema_hash != AI_INFERENCE_SCHEMA_HASH {
            return OversightBindingResult::Failed {
                chain_index: i as u64,
                reason: format!(
                    "oversight references event {} of schema_hash {} which is not \
                     ai.inference (expected schema_hash {})",
                    hex_short(&ref_hash),
                    hex_short(&referent.schema_hash),
                    hex_short(&AI_INFERENCE_SCHEMA_HASH),
                ),
            };
        }

        oversight_count += 1;
    }

    OversightBindingResult::Verified { oversight_count }
}

/// Envelope projection — only the fields the binding check reads.
/// Payloads are borrowed for the lifetime of the input bytes so a 50k-event
/// chain doesn't allocate 50k payload clones in pass 1.
#[derive(Debug)]
struct EnvelopeView<'a> {
    hash: [u8; 32],
    schema_hash: [u8; 32],
    payload: &'a [u8],
}

fn parse_envelope_stream(buf: &[u8]) -> Result<Vec<EnvelopeView<'_>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        // 4-byte BE record length.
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

        let view = parse_envelope_record(rec)
            .map_err(|e| format!("envelope record #{} malformed : {e}", out.len()))?;
        out.push(view);
    }
    Ok(out)
}

fn parse_envelope_record(rec: &[u8]) -> Result<EnvelopeView<'_>, String> {
    // Fixed-prefix length : 1 (version) + 8 (hlc) + 32 + 32 + 32 + 32 + 4 (payload_len) = 141.
    if rec.len() < 141 {
        return Err(format!(
            "record too short : {} bytes, need at least 141 for the fixed prefix",
            rec.len()
        ));
    }
    let version = rec[0];
    if version != ENVELOPE_CODEC_VERSION {
        return Err(format!(
            "envelope codec version {} not supported (this verifier reads v{})",
            version, ENVELOPE_CODEC_VERSION
        ));
    }
    let mut p = 9usize; // skip version (1) + hlc (8)
    let hash = read_32(rec, &mut p)?;
    let _parent_hash = read_32(rec, &mut p)?;
    let schema_hash = read_32(rec, &mut p)?;
    let _producer_key_fp = read_32(rec, &mut p)?;
    let payload_len = u32_be(&rec[p..p + 4]) as usize;
    p += 4;
    if p + payload_len > rec.len() {
        return Err(format!(
            "payload_len={} extends past record end (record={} bytes, payload starts at {})",
            payload_len,
            rec.len(),
            p
        ));
    }
    let payload = &rec[p..p + payload_len];
    Ok(EnvelopeView {
        hash,
        schema_hash,
        payload,
    })
}

/// Scan a HumanOversightEvent proto3 payload for field 1
/// (`inference_event_hash`, wire type LEN = 2, tag byte 0x0A).
///
/// Returns :
/// - `Ok(Some([u8; 32]))` when field 1 is exactly 32 bytes.
/// - `Ok(None)` when field 1 is absent (proto3 default — the Python SDK v0.4
///   default `b""` lands here).
/// - `Err((found_len, msg))` when field 1 is present but the wrong length.
///
/// We deliberately do NOT pull `prost` for this — the proto3 wire encoding
/// is stable and we only read ONE field. Mirrors the philosophy of
/// `ai_act.rs:66-100`.
fn extract_inference_event_hash(payload: &[u8]) -> Result<Option<[u8; 32]>, (usize, String)> {
    let mut pos = 0usize;
    let mut found: Option<&[u8]> = None;
    while pos < payload.len() {
        let tag = match read_varint(payload, &mut pos) {
            Ok(t) => t,
            Err(e) => return Err((0, format!("wire-format scan failed : {e}"))),
        };
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x7) as u8;
        match wire_type {
            0 => {
                // varint — skip
                if read_varint(payload, &mut pos).is_err() {
                    return Err((0, "truncated varint value".to_string()));
                }
            }
            1 => {
                // fixed64
                if pos + 8 > payload.len() {
                    return Err((0, "truncated fixed64".to_string()));
                }
                pos += 8;
            }
            2 => {
                // length-delimited
                let len = match read_varint(payload, &mut pos) {
                    Ok(l) => l as usize,
                    Err(e) => return Err((0, format!("length-prefix varint : {e}"))),
                };
                if pos + len > payload.len() {
                    return Err((0, "length-delimited extends past payload".to_string()));
                }
                let value = &payload[pos..pos + len];
                pos += len;
                if field_number == 1 {
                    found = Some(value);
                    // proto3 'last write wins' for singular scalar/message
                    // fields — keep walking so we observe the last value.
                }
            }
            5 => {
                // fixed32
                if pos + 4 > payload.len() {
                    return Err((0, "truncated fixed32".to_string()));
                }
                pos += 4;
            }
            other => {
                return Err((0, format!("unsupported wire type {other}")));
            }
        }
    }

    match found {
        None => Ok(None),
        Some(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            Ok(Some(arr))
        }
        Some(b) => Err((
            b.len(),
            "inference_event_hash must be exactly 32 bytes".to_string(),
        )),
    }
}

// ----- wire primitives ------------------------------------------------------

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

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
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

// ----- tests ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Schema-hash pin : if a protocol-side proto change rotates either hash,
    /// this test fails loudly with the new value to copy in. Without this,
    /// the WASM verifier would start silently rejecting valid oversights as
    /// schema orphans after a producer upgrade.
    #[test]
    fn schema_hash_pins_match_canonical_hex() {
        assert_eq!(
            hex::encode(AI_INFERENCE_SCHEMA_HASH),
            "2442b2d878721e9469657a56566b7d8262a5bea984de322e46e14b92bd49bf3a"
        );
        assert_eq!(
            hex::encode(HUMAN_OVERSIGHT_SCHEMA_HASH),
            "c1b7abe5c79bd169d8ac747234d0b8dafc9bce9e266a89fd733b9f2d0914c531"
        );
    }

    // ----- envelope-stream synthesis -----
    //
    // We build envelope records by hand to mirror the Java codec at
    // CarveEventEnvelopeCodec.java:61-89. No prost dep, no fixture file —
    // the tests own their bytes end-to-end so a refactor of either side
    // surfaces immediately instead of silently desyncing.

    fn build_record(
        hash: [u8; 32],
        parent_hash: [u8; 32],
        schema_hash: [u8; 32],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut r = Vec::new();
        r.push(1u8); // version
        r.extend_from_slice(&0u64.to_be_bytes()); // hlc
        r.extend_from_slice(&hash);
        r.extend_from_slice(&parent_hash);
        r.extend_from_slice(&schema_hash);
        r.extend_from_slice(&[0u8; 32]); // producer_key_fingerprint
        r.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        r.extend_from_slice(payload);
        r.extend_from_slice(&0u32.to_be_bytes()); // signature_len = 0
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

    /// Synthesise an event hash the same way the Java HashComputer would, so
    /// the test hashes are content-addressable & non-colliding. We don't
    /// need to MATCH Java's exact algorithm here — the binding verifier
    /// trusts the upstream chain-hash check (a separate verifier). All we
    /// need is unique 32-byte hashes per event.
    fn synth_hash(seed: &str) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(seed.as_bytes());
        let d = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&d);
        arr
    }

    /// Build a proto3 HumanOversightEvent payload with `inference_event_hash`
    /// set to the given bytes. Field 1, wire type 2 (LEN), tag byte 0x0A.
    fn oversight_payload(inference_event_hash: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(0x0A); // tag : field=1, wire=LEN
        // varint-encode the length
        let mut len = inference_event_hash.len() as u64;
        loop {
            let mut b = (len & 0x7F) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            p.push(b);
            if len == 0 {
                break;
            }
        }
        p.extend_from_slice(inference_event_hash);
        p
    }

    #[test]
    fn valid_binding_inference_then_oversight_verifies() {
        let inf_hash = synth_hash("inference");
        let over_hash = synth_hash("oversight");
        let stream = frame(&[
            build_record(inf_hash, [0u8; 32], AI_INFERENCE_SCHEMA_HASH, &[0x08, 0x01]), // dummy
            build_record(
                over_hash,
                inf_hash,
                HUMAN_OVERSIGHT_SCHEMA_HASH,
                &oversight_payload(&inf_hash),
            ),
        ]);
        let r = verify_oversight_binding(&stream);
        assert_eq!(
            r,
            OversightBindingResult::Verified { oversight_count: 1 },
            "expected verified, got {r:?}",
        );
    }

    #[test]
    fn dangling_hash_fails_with_legible_message() {
        let mut dangling = [0u8; 32];
        for (i, b) in dangling.iter_mut().enumerate() {
            *b = ((i + 0xAB) & 0xFF) as u8;
        }
        let over_hash = synth_hash("oversight");
        let stream = frame(&[build_record(
            over_hash,
            [0u8; 32],
            HUMAN_OVERSIGHT_SCHEMA_HASH,
            &oversight_payload(&dangling),
        )]);
        let r = verify_oversight_binding(&stream);
        match r {
            OversightBindingResult::Failed {
                chain_index,
                reason,
            } => {
                assert_eq!(chain_index, 0);
                assert!(
                    reason.contains("not present on this chain") && reason.contains("dangling"),
                    "expected dangling message, got : {reason}"
                );
            }
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn empty_inference_event_hash_fails() {
        // Oversight with field 1 ABSENT (proto3 default). Java verifier
        // also rejects this case (OversightBindingVerifier.java:115-121).
        let over_hash = synth_hash("oversight");
        let stream = frame(&[build_record(
            over_hash,
            [0u8; 32],
            HUMAN_OVERSIGHT_SCHEMA_HASH,
            &[],
        )]);
        let r = verify_oversight_binding(&stream);
        match r {
            OversightBindingResult::Failed { reason, .. } => assert!(
                reason.contains("empty or malformed inference_event_hash"),
                "expected empty-hash message, got : {reason}"
            ),
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn wrong_length_inference_event_hash_fails() {
        // Field 1 present but only 16 bytes (truncated). Mirrors a malformed
        // SDK that wrote a half-hash by mistake.
        let over_hash = synth_hash("oversight");
        let half = [0xCDu8; 16];
        let stream = frame(&[build_record(
            over_hash,
            [0u8; 32],
            HUMAN_OVERSIGHT_SCHEMA_HASH,
            &oversight_payload(&half),
        )]);
        let r = verify_oversight_binding(&stream);
        match r {
            OversightBindingResult::Failed { reason, .. } => assert!(
                reason.contains("16 bytes") && reason.contains("expected 32"),
                "expected 16-byte length report, got : {reason}"
            ),
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn wrong_type_referent_fails_with_schema_hash_diff() {
        // The referent IS on the chain but is NOT an ai.inference.
        let other_schema_hash = [0xEEu8; 32];
        let other_hash = synth_hash("other");
        let over_hash = synth_hash("oversight");
        let stream = frame(&[
            build_record(other_hash, [0u8; 32], other_schema_hash, &[0x01, 0x02]),
            build_record(
                over_hash,
                other_hash,
                HUMAN_OVERSIGHT_SCHEMA_HASH,
                &oversight_payload(&other_hash),
            ),
        ]);
        let r = verify_oversight_binding(&stream);
        match r {
            OversightBindingResult::Failed {
                chain_index,
                reason,
            } => {
                assert_eq!(chain_index, 1);
                assert!(
                    reason.contains("not") && reason.contains("ai.inference"),
                    "expected not-ai.inference message, got : {reason}"
                );
            }
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn multiple_oversights_one_bad_reports_first_failure() {
        let inf_hash = synth_hash("inference");
        let good_over = synth_hash("good");
        let bad_over = synth_hash("bad");
        let mut dangling = [0u8; 32];
        for b in &mut dangling {
            *b = 0x99;
        }
        let stream = frame(&[
            build_record(inf_hash, [0u8; 32], AI_INFERENCE_SCHEMA_HASH, &[]),
            build_record(
                good_over,
                inf_hash,
                HUMAN_OVERSIGHT_SCHEMA_HASH,
                &oversight_payload(&inf_hash),
            ),
            build_record(
                bad_over,
                good_over,
                HUMAN_OVERSIGHT_SCHEMA_HASH,
                &oversight_payload(&dangling),
            ),
        ]);
        let r = verify_oversight_binding(&stream);
        match r {
            OversightBindingResult::Failed {
                chain_index,
                reason,
            } => {
                assert_eq!(
                    chain_index, 2,
                    "chain_index must point at the bad oversight, not the good one"
                );
                assert!(reason.contains("not present on this chain"));
            }
            _ => panic!("expected Failed, got {r:?}"),
        }
    }

    #[test]
    fn chain_with_no_oversights_verifies_with_count_zero() {
        let inf_hash = synth_hash("inference");
        let stream = frame(&[build_record(
            inf_hash,
            [0u8; 32],
            AI_INFERENCE_SCHEMA_HASH,
            &[],
        )]);
        let r = verify_oversight_binding(&stream);
        assert_eq!(r, OversightBindingResult::Verified { oversight_count: 0 });
    }

    #[test]
    fn empty_stream_verifies_with_count_zero() {
        let r = verify_oversight_binding(&[]);
        assert_eq!(r, OversightBindingResult::Verified { oversight_count: 0 });
    }

    #[test]
    fn truncated_length_prefix_fails_legibly() {
        // Two-byte input — the 4-byte length prefix is truncated.
        let r = verify_oversight_binding(&[0x00, 0x00]);
        match r {
            OversightBindingResult::Failed { reason, .. } => assert!(
                reason.contains("malformed") || reason.contains("truncated"),
                "expected malformed/truncated message, got : {reason}"
            ),
            _ => panic!("expected Failed, got {r:?}"),
        }
    }
}
