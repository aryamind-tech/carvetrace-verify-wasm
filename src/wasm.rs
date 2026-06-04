// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! WebAssembly bindings: a single `verify_ctp(bytes: &[u8])` entry point that
//! returns a JS object the drag-and-drop UI renders. Compiled only when the
//! `wasm` feature flag is on (set by `wasm-pack build`).

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

use crate::ai_act::{
    self, parse_tsa_anchors_from_field, Reason as AiActReason, TsaAnchorDisplay,
    TAMPER_FIELD_POST_DIVERGENCE_ANCHOR, TAMPER_FIELD_PRE_DIVERGENCE_ANCHOR,
};
use crate::frame::parse;
use crate::report::SimpleJson;
#[cfg(feature = "wasm")]
use crate::report::VerificationReport;
#[cfg(feature = "wasm")]
use crate::verifier::verify;

use std::collections::BTreeMap;

/// Entry point exposed to JavaScript. Accepts the raw `.ctp` (or legacy
/// CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — magic-byte input-type sniffer.
///
/// Lets the JS dispatcher route a dropped file to the right verifier without
/// trusting the user-supplied filename. Tiny (~10 LOC), purely structural, no
/// crypto. Recognised types :
///
/// - `"bundle_zip"` — ZIP local-file-header magic `PK\x03\x04`
/// - `"pdf"` — `%PDF-`
/// - `"json"` — leading `{` or `[` after optional whitespace
/// - `"ctp_envelope"` — existing CTP magic via `parse()` would parse OK ;
///   surfaced separately so the JS doesn't need to attempt-and-rollback
/// - `"unknown"` — anything else
///
/// The JS dispatcher uses this for primary routing ; per-format WASM verifiers
/// also do their own format check internally, so this is a guardrail, not a
/// security boundary.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn detect_input_type(data: &[u8]) -> String {
    detect_input_type_core(data).to_string()
}

/// Host-side variant for tests. Same logic, no wasm-bindgen wrapper.
pub fn detect_input_type_core(data: &[u8]) -> &'static str {
    if data.len() >= 4 && data.starts_with(b"PK\x03\x04") {
        return "bundle_zip";
    }
    if data.len() >= 5 && data.starts_with(b"%PDF-") {
        return "pdf";
    }
    if data.starts_with(b"CTP1") {
        return "ctp_envelope";
    }
    // Whitespace-tolerant JSON sniff — landing-page may pass a JSON report.
    let mut i = 0;
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    if i < data.len() && (data[i] == b'{' || data[i] == b'[') {
        return "json";
    }
    "unknown"
}

/// CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — generic ECDSA-P256 signature
/// verification helper, exposed so the JS bundle dispatcher can verify the
/// bundle's `bundle.sig` (a DER-encoded ECDSA signature over the canonical
/// bytes of `manifest.json`) without re-implementing ECDSA in JS via Web
/// Crypto (which would risk byte-identity drift with the Java verifier).
///
/// Returns `"OK"` on success, an error string otherwise. The JS surface
/// translates this to a verdict step entry. Uses the `p256` crate already
/// linked into the WASM bundle — adds no new dependency.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_ecdsa_p256_der(
    payload: &[u8],
    der_signature: &[u8],
    public_key_pem: &str,
) -> String {
    match verify_ecdsa_p256_der_core(payload, der_signature, public_key_pem) {
        Ok(()) => "OK".to_string(),
        Err(e) => e,
    }
}

/// Host-side variant for tests.
pub fn verify_ecdsa_p256_der_core(
    payload: &[u8],
    der_signature: &[u8],
    public_key_pem: &str,
) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let verifying_key = VerifyingKey::from_public_key_pem(public_key_pem)
        .map_err(|e| format!("PEM_PARSE_FAILED: {e}"))?;
    let signature = Signature::from_der(der_signature)
        .map_err(|e| format!("SIGNATURE_DER_PARSE_FAILED: {e}"))?;
    verifying_key
        .verify(payload, &signature)
        .map_err(|e| format!("SIGNATURE_INVALID: {e}"))
}

/// Article 14 first-class binding — entry point for the JS bundle dispatcher.
///
/// Input : the bytes of `raw/events.proto` extracted from the v0.4 bundle ZIP
/// (length-prefixed envelope stream, see [`crate::oversight_binding`] module
/// doc for the wire layout). The dispatcher already verifies this file's
/// SHA-256 against `manifest.json`, so by the time we get here the bytes are
/// known-untampered ; this verifier asserts a SEMANTIC property over them
/// (every `HumanOversightEvent` provably binds to an `ai.inference` referent
/// on the same chain).
///
/// Returns :
/// ```js
/// {
///   "result": "VERIFIED" | "FAILED",
///   "oversight_count": <int>,                // when VERIFIED
///   "chain_index": <int>,                    // when FAILED — zero-based
///   "reason": "<human-readable>"             // when FAILED
/// }
/// ```
///
/// Pre-Article-14-first-class, the JS bundle CLI line 236-237 explicitly
/// noted "per-event chain signatures in raw/events.proto … the v0.4 verifier
/// doesn't iterate them" — oversight binding fell into the same gap. This
/// export closes that gap on the WASM side ; the parallel Java verifier
/// `com.carvetrace.verify.chain.OversightBindingVerifier` does the same on
/// the server side, and the cross-impl harness asserts byte-identity of the
/// verdict shape.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_oversight_binding(events_proto_bytes: &[u8]) -> JsValue {
    simple_to_js(&verify_oversight_binding_core(events_proto_bytes))
}

/// CARVETRACE.FORGEABILITY Phase A.5 — per-event producer-signature authentication
/// for the bundle's `raw/events.proto`. Mirror of Java's
/// `ChainVerifier#verifyAuthenticated` (carvetrace-verify@a039489).
///
/// Input :
///   `events_proto_bytes`   the bytes of `raw/events.proto` extracted from the
///                          bundle ZIP (length-prefixed envelope stream, same as
///                          `verify_oversight_binding`)
///   `public_key_pem`       the producer's public key in PEM-encoded ECDSA-P256
///                          SubjectPublicKeyInfo form (the bundle ships this at
///                          `verification/public-key.pem`)
///
/// Returns :
/// ```js
/// {
///   "result": "VERIFIED" | "FAILED",
///   "events_authenticated": <int>,   // when VERIFIED
///   "chain_index": <int>,            // when FAILED — zero-based
///   "reason": "<human-readable>"     // when FAILED
/// }
/// ```
///
/// Closes the WASM-side half of the integrity gap : pre-A.5 the browser
/// verifier-of-record reached "VERIFIED" without per-event signature validation,
/// trusting only the bundle envelope. The bundle envelope catches POST-bundling
/// tampering (because `bundle.sig` covers `manifest.json` which carries
/// `SHA-256(raw/events.proto)`), but PRE-bundling forged signatures slipped
/// through. This export closes that residual.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_chain_signatures(events_proto_bytes: &[u8], public_key_pem: &str) -> JsValue {
    simple_to_js(&verify_chain_signatures_core(events_proto_bytes, public_key_pem))
}

/// Host-testable core of [`verify_chain_signatures`].
pub fn verify_chain_signatures_core(
    events_proto_bytes: &[u8],
    public_key_pem: &str,
) -> SimpleJson {
    use crate::chain_authentication::{verify_chain_signatures, ChainSignaturesResult};
    let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
    match verify_chain_signatures(events_proto_bytes, public_key_pem) {
        ChainSignaturesResult::Verified { events_authenticated } => {
            map.insert("result".to_string(), SimpleJson::Str("VERIFIED".to_string()));
            map.insert(
                "events_authenticated".to_string(),
                SimpleJson::Number(events_authenticated as i64),
            );
        }
        ChainSignaturesResult::Failed {
            chain_index,
            reason,
        } => {
            map.insert("result".to_string(), SimpleJson::Str("FAILED".to_string()));
            map.insert(
                "chain_index".to_string(),
                SimpleJson::Number(chain_index as i64),
            );
            map.insert("reason".to_string(), SimpleJson::Str(reason));
        }
    }
    SimpleJson::Object(map)
}

/// Host-testable core of [`verify_oversight_binding`] — same projection logic,
/// returns a [`SimpleJson`] so host-side tests don't need the wasm-bindgen
/// runtime.
pub fn verify_oversight_binding_core(events_proto_bytes: &[u8]) -> SimpleJson {
    use crate::oversight_binding::{verify_oversight_binding, OversightBindingResult};
    let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
    match verify_oversight_binding(events_proto_bytes) {
        OversightBindingResult::Verified { oversight_count } => {
            map.insert("result".to_string(), SimpleJson::Str("VERIFIED".to_string()));
            map.insert(
                "oversight_count".to_string(),
                SimpleJson::Number(oversight_count as i64),
            );
        }
        OversightBindingResult::Failed {
            chain_index,
            reason,
        } => {
            map.insert("result".to_string(), SimpleJson::Str("FAILED".to_string()));
            map.insert(
                "chain_index".to_string(),
                SimpleJson::Number(chain_index as i64),
            );
            map.insert("reason".to_string(), SimpleJson::Str(reason));
        }
    }
    SimpleJson::Object(map)
}

/// `.ctp`) bytes (typically supplied via `await file.arrayBuffer()` then
/// `new Uint8Array(buffer)`) and returns a structured object:
///
/// ```js
/// {
///   "result": "VERIFIED" | "FAILED" | "ERROR",
///   "checks": { "signature": "PASS", ... },
///   "subject": { "log", "producer_id", "event_count", "from_hlc", "to_hlc" },
///   "events_verified": <int>,
///   "warnings": [string],
///   "failure": { "check", "reason", "attribution" }   // present only on failure
/// }
/// ```
///
/// Network access is never invoked: the function is pure, runs entirely on
/// the bytes the page hands it. Verifiable in browser devtools by watching
/// the network tab during a verification.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_ctp(bytes: &[u8]) -> JsValue {
    let report = match parse(bytes) {
        Ok(file) => verify(&file),
        Err(parse_err) => {
            // Render a parse failure with the same structure as a crypto
            // failure so the UI has one rendering path.
            let mut rb = VerificationReport::builder();
            rb.fail(
                "file_format",
                parse_err.to_string(),
                parse_err.attribution(),
            );
            rb.build()
        }
    };
    simple_to_js(&report.as_simple_map())
}

/// Read-only structural summary for the chain visualisation. Re-parses the
/// `.ctp` (cheap, the verifier already does this internally) and projects
/// the structural fields needed by the SVG into a flat JS object. This is
/// the data the new dynamic chain viz consumes; it does NOT invoke the
/// verifier. Verification status is the responsibility of [`verify_ctp`].
///
/// Returns:
/// ```js
/// {
///   "parse_ok": true | false,
///   "total_events": <int>,
///   "anchor_count": <int>,
///   "spotlighted_index": <int>,        // index of spotlighted anchor; -1 if empty
///   "from_hash":   "<12-char hex>",    // truncated prefix, "" if absent
///   "to_hash":     "<12-char hex>",
///   "anchors":     [ { "index": <int>, "hash": "<12-char hex>",
///                       "is_spotlighted": <bool>, "is_anchor": <bool> } ]
/// }
/// ```
///
/// The wasm-bindgen wrapper here is a one-line shim around
/// [`chain_summary_core`] — the pure-Rust core is the host-testable
/// implementation. **This is a structural projection, not a verifier
/// change.** The verifier (`crate::verifier::verify`) is untouched.
#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn chain_summary(bytes: &[u8]) -> JsValue {
    simple_to_js(&chain_summary_core(bytes))
}

/// Pure-Rust core of [`chain_summary`] — same projection logic, but returns
/// a [`SimpleJson`] tree instead of a `JsValue` so host-side tests can call
/// it without the wasm-bindgen runtime. The wasm wrapper above is a
/// one-liner that converts the tree to a `JsValue`.
///
/// This split exists for testability; it does not modify verifier logic.
/// `chain_summary` is a read-only structural export; the verifier is
/// invoked only by [`verify_ctp`].
pub fn chain_summary_core(bytes: &[u8]) -> SimpleJson {
    let file = match parse(bytes) {
        Ok(f) => f,
        Err(_) => {
            let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
            map.insert("parse_ok".to_string(), SimpleJson::Number(0));
            return SimpleJson::Object(map);
        }
    };

    let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
    map.insert("parse_ok".to_string(), SimpleJson::Number(1));

    let proof = &file.proof;
    if let Some(s) = &proof.subject {
        map.insert(
            "total_events".to_string(),
            SimpleJson::Number(s.event_count),
        );
        map.insert(
            "from_hash".to_string(),
            SimpleJson::Str(truncate_hex(&s.from_hash)),
        );
        map.insert(
            "to_hash".to_string(),
            SimpleJson::Str(truncate_hex(&s.to_hash)),
        );
    } else {
        map.insert("total_events".to_string(), SimpleJson::Number(0));
        map.insert("from_hash".to_string(), SimpleJson::Str(String::new()));
        map.insert("to_hash".to_string(), SimpleJson::Str(String::new()));
    }

    // Anchor list. Every entry in `chain_proof.anchors` is, by definition
    // in CTP §5.2, an anchor — so `is_anchor` is always true in the current
    // model. The field is forward-compatible: a future export could surface
    // individual events alongside anchors, and the renderer would key on
    // this flag to style them differently. The spotlighted anchor is the
    // last one (= `to_hash`, the proof end hash).
    let raw_anchors: &[Vec<u8>] = match &proof.chain_proof {
        Some(cp) => &cp.anchors,
        None => &[],
    };
    let anchor_count = raw_anchors.len();
    let spotlighted_index: i64 = if anchor_count == 0 {
        -1
    } else {
        (anchor_count - 1) as i64
    };
    let anchors: Vec<SimpleJson> = raw_anchors
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let mut entry: BTreeMap<String, SimpleJson> = BTreeMap::new();
            entry.insert("index".to_string(), SimpleJson::Number(i as i64));
            entry.insert("hash".to_string(), SimpleJson::Str(truncate_hex(a)));
            entry.insert(
                "is_spotlighted".to_string(),
                SimpleJson::Number(if (i as i64) == spotlighted_index { 1 } else { 0 }),
            );
            entry.insert("is_anchor".to_string(), SimpleJson::Number(1));
            SimpleJson::Object(entry)
        })
        .collect();
    map.insert(
        "anchor_count".to_string(),
        SimpleJson::Number(anchor_count as i64),
    );
    map.insert(
        "spotlighted_index".to_string(),
        SimpleJson::Number(spotlighted_index),
    );
    map.insert("anchors".to_string(), SimpleJson::Array(anchors));

    SimpleJson::Object(map)
}

/// Render a 12-hex-character prefix of `bytes` (= 6 bytes) for compact UI
/// display. Empty input returns an empty string (caller decides how to
/// handle "no data"). 12 chars hits the editorial sweet spot of "readable
/// at a glance, collision-resistant enough for visual chain orientation".
pub fn truncate_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(12);
    for b in bytes.iter().take(6) {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

#[cfg(feature = "wasm")]
fn simple_to_js(value: &SimpleJson) -> JsValue {
    // Hand-roll a JsValue tree because pulling serde-wasm-bindgen would
    // bloat the bundle. The structure is small (≤ 7 keys at the top level)
    // so the explicit walk is cheap.
    match value {
        SimpleJson::Str(s) => JsValue::from_str(s),
        SimpleJson::Number(n) => JsValue::from_f64(*n as f64),
        SimpleJson::Null => JsValue::NULL,
        SimpleJson::Bool(b) => JsValue::from_bool(*b),
        SimpleJson::Object(map) => {
            let obj = js_sys::Object::new();
            for (k, v) in map {
                let key = JsValue::from_str(k);
                let val = simple_to_js(v);
                js_sys::Reflect::set(&obj, &key, &val).expect("Reflect.set on plain object");
            }
            obj.into()
        }
        SimpleJson::Array(arr) => {
            let js_arr = js_sys::Array::new_with_length(arr.len() as u32);
            for (i, v) in arr.iter().enumerate() {
                js_arr.set(i as u32, simple_to_js(v));
            }
            js_arr.into()
        }
    }
}

// ============================================================================
// CARVETRACE.WASM.SCOPE_A_AND_B — v0.3 report entry point
// ============================================================================
//
// `verify_v03_report(bytes, public_key_pem)` is the JS-facing entry for the
// v0.3 AI Act + TamperReport family. It auto-detects the schema_version (field
// 1 of the proto), dispatches to the matching ai_act verifier, parses any
// TsaAnchor entries embedded in the report, and surfaces the Bitcoin block
// reference (fields 5-9) in the result JSON with explorer cross-check URLs.
//
// **What this verifier does NOT verify** (per Scope A "displayed, not
// verified" honesty rule, captured in the JSON output's per-anchor disclosure):
//   - RFC 3161 CMS signature inside `tsa_token_der` (deferred — wasm32-friendly
//     CMS crate not available)
//   - OpenTimestamps Bitcoin proof tree (deferred — Scope C v0.4 candidate)
//
// **What this verifier DOES verify** :
//   - Schema version matches a known v0.3 type
//   - canonical_hash = SHA-256(report bytes \ attestation field)
//   - ECDSA-P256 signature over the signed_payload (per type's spec)
//   - signature_algorithm == "ECDSA-P256-SHA256"
//
// The cryptographic guarantee that the Bitcoin block fields (5-9) have NOT
// been tampered with after producer signing comes from the canonical hash
// check above — those fields are inside the proto bytes that feed canonical_hash.

const ANNEX_IV_TSA_ANCHORS_FIELD: u32 = 22;
const ARTICLE_12_TSA_ANCHORS_FIELD: u32 = 14;

/// Auto-detected report type for the report verifier entry point.
///
/// CARVETRACE.V04.REBRAND — the v0.4 rebrand renamed two proto types AND their
/// schema_version strings :
///   Article12CoverageReport      ↔ AiEvidenceCoverageReport  (article-12-coverage.v1 ↔ ai-evidence-coverage.v1)
///   AnnexIvAuditTrailSupplement  ↔ AiDecisionAuditReport     (annex-iv-supplement.v1 ↔ ai-decision-audit.v1)
/// Proto field numbers were preserved across the rename, so the existing
/// `verify_article_12_coverage` / `verify_annex_iv` verification logic is
/// byte-identical against either schema. This dispatcher routes BOTH strings
/// to the same verifier.
///
/// Pre-fix versions of the WASM verifier rejected v0.4 schema strings as
/// `SchemaVersionUnknown`, silently breaking bundle attestation verification
/// on verify.carvetrace.com. Fixed by accepting all 4 strings (2 v0.3 legacy +
/// 2 v0.4 generic-naming). Mirrors the Java `AiEvidenceCoverageReportVerifier`
/// + `AiDecisionAuditVerifier` dual-schema acceptance.
fn detect_v03_schema(bytes: &[u8]) -> &'static str {
    // schema_version is on field 1 of every report we handle.
    // Pull it via the wire-scanner — we want the actual string, not a guess.
    if let Some(schema) = ai_act::peek_schema_version(bytes) {
        if schema == ai_act::TAMPER_REPORT_SCHEMA {
            return "tamper-report";
        }
        // v0.3 legacy OR v0.4 generic-naming for the same Article 12 / AI Evidence
        // Coverage wire type.
        if schema == ai_act::ARTICLE_12_COVERAGE_SCHEMA
            || schema == ai_act::AI_EVIDENCE_COVERAGE_SCHEMA
        {
            return "article-12-coverage";
        }
        // v0.3 legacy OR v0.4 generic-naming for the same Annex IV / AI Decision
        // Audit wire type.
        if schema == ai_act::ANNEX_IV_SCHEMA || schema == ai_act::AI_DECISION_AUDIT_SCHEMA {
            return "annex-iv-supplement";
        }
    }
    "unknown"
}

/// Pure-Rust core of [`verify_v03_report`] — same logic, returns a [`SimpleJson`]
/// tree so host-side tests can call without the wasm-bindgen runtime.
pub fn verify_v03_report_core(bytes: &[u8], public_key_pem: &str) -> SimpleJson {
    let detected = detect_v03_schema(bytes);
    let (verdict, anchors_field, type_label): (ai_act::AiActVerifyResult, Option<u32>, &str) =
        match detected {
            "tamper-report" => (
                ai_act::verify_tamper_report(bytes, public_key_pem),
                None, // TamperReport has fields 16 + 17 (single, not repeated)
                "TamperReport",
            ),
            "article-12-coverage" => (
                ai_act::verify_article_12_coverage(bytes, public_key_pem),
                Some(ARTICLE_12_TSA_ANCHORS_FIELD),
                "Article12CoverageReport",
            ),
            "annex-iv-supplement" => (
                ai_act::verify_annex_iv(bytes, public_key_pem),
                Some(ANNEX_IV_TSA_ANCHORS_FIELD),
                "AnnexIvAuditTrailSupplement",
            ),
            _ => {
                let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
                map.insert("result".to_string(), SimpleJson::Str("ERROR".to_string()));
                map.insert(
                    "reason".to_string(),
                    SimpleJson::Str("UNKNOWN_SCHEMA_VERSION".to_string()),
                );
                map.insert(
                    "detail".to_string(),
                    SimpleJson::Str(
                        "Report's schema_version is not a known v0.3 type. Known: \
                         carvetrace.tamper-report.v1, carvetrace.article-12-coverage.v1, \
                         carvetrace.annex-iv-supplement.v1."
                            .to_string(),
                    ),
                );
                return SimpleJson::Object(map);
            }
        };

    // Collect TsaAnchor entries appropriate to the report type.
    let anchors: Vec<TsaAnchorDisplay> = if detected == "tamper-report" {
        // TamperReport carries `pre_divergence_anchor = 16` and
        // `post_divergence_anchor = 17` as singular (not repeated) fields.
        let mut a = parse_tsa_anchors_from_field(bytes, TAMPER_FIELD_PRE_DIVERGENCE_ANCHOR);
        a.extend(parse_tsa_anchors_from_field(
            bytes,
            TAMPER_FIELD_POST_DIVERGENCE_ANCHOR,
        ));
        a
    } else if let Some(field) = anchors_field {
        parse_tsa_anchors_from_field(bytes, field)
    } else {
        Vec::new()
    };

    let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
    map.insert("type".to_string(), SimpleJson::Str(type_label.to_string()));
    map.insert(
        "result".to_string(),
        SimpleJson::Str(if verdict.ok {
            "VERIFIED".to_string()
        } else {
            "FAILED".to_string()
        }),
    );
    map.insert(
        "reason".to_string(),
        SimpleJson::Str(reason_label(&verdict.reason).to_string()),
    );
    map.insert("detail".to_string(), SimpleJson::Str(verdict.detail.clone()));

    // tsa_anchors[] : one entry per anchor in the report. Bitcoin block details
    // surface in the per-anchor "bitcoin_block" sub-object when the anchor was
    // upgraded via `tsa-upgrade-ots --write` on the producer side (fields 5-9
    // populated) ; null when the anchor is still a partial OTS proof or RFC 3161.
    let anchor_jsons: Vec<SimpleJson> = anchors.iter().map(tsa_anchor_json).collect();
    map.insert("tsa_anchors".to_string(), SimpleJson::Array(anchor_jsons));

    SimpleJson::Object(map)
}

fn reason_label(reason: &AiActReason) -> &'static str {
    match reason {
        AiActReason::Verified => "VERIFIED",
        AiActReason::SchemaVersionUnknown => "SCHEMA_VERSION_UNKNOWN",
        AiActReason::AttestationMissing => "ATTESTATION_MISSING",
        AiActReason::SignatureAlgorithmUnknown => "SIGNATURE_ALGORITHM_UNKNOWN",
        AiActReason::CanonicalHashMismatch => "CANONICAL_HASH_MISMATCH",
        AiActReason::SignatureInvalid => "SIGNATURE_INVALID",
        AiActReason::Malformed => "MALFORMED",
    }
}

/// JSON render of a single TsaAnchor. The richer "bitcoin_block" structure
/// is present only when the anchor was upgraded into a Bitcoin block AND the
/// producer re-signed to embed the block reference inside the canonical hash.
/// For partial proofs or RFC 3161 anchors, bitcoin_block is `null`.
fn tsa_anchor_json(a: &TsaAnchorDisplay) -> SimpleJson {
    let mut anchor: BTreeMap<String, SimpleJson> = BTreeMap::new();
    anchor.insert("provider".to_string(), SimpleJson::Str(a.tsa_provider.clone()));
    anchor.insert(
        "anchor_time_hlc".to_string(),
        SimpleJson::Number(a.anchor_time_hlc),
    );
    anchor.insert(
        "chain_head_at_anchor".to_string(),
        SimpleJson::Str(a.chain_head_at_anchor_hex.clone()),
    );
    anchor.insert(
        "proof_digest".to_string(),
        SimpleJson::Str(a.proof_digest_hex.clone()),
    );

    if a.bitcoin_upgraded {
        anchor.insert("bitcoin_block".to_string(), bitcoin_block_json(a));
    } else {
        // Honest "null" — neither a half-populated object nor a missing key.
        // The WASM API contract is: bitcoin_block is null iff the anchor is
        // not yet Bitcoin-upgraded (partial OTS proof) OR is RFC 3161.
        anchor.insert("bitcoin_block".to_string(), SimpleJson::Null);
    }

    // CARVETRACE.WASM.ISO_JAVA Phase 3 — RFC 3161 token verification surface.
    // Only attempt when the token bytes are present AND the provider does NOT
    // start "OpenTimestamps:" (OTS tokens use a different proof format ; the
    // rfc3161 verifier would reject them at the ContentInfo step). For OTS
    // entries the verification stays null and the operator-action contract
    // (Bitcoin explorer cross-check) is the trust path.
    anchor.insert(
        "rfc3161_verification".to_string(),
        rfc3161_verification_json(a),
    );
    SimpleJson::Object(anchor)
}

fn rfc3161_verification_json(a: &TsaAnchorDisplay) -> SimpleJson {
    if a.tsa_token_der.is_empty() {
        return SimpleJson::Null;
    }
    if a.tsa_provider.starts_with("OpenTimestamps:") {
        // OTS uses its own proof bytes, not an RFC 3161 token. Surface null —
        // the bitcoin_block sub-object carries the OTS-specific honesty path.
        return SimpleJson::Null;
    }
    // SERVICE_MODE B3 — fail-closed RFC 3161 verification with bundled trust
    // anchors. The compile-time PEM bundle (DigiCert / GlobalSign / Sectigo /
    // FreeTSA + 3 QTSP placeholders the operator backfills out-of-band) is
    // baked in via `include_bytes!` ; no runtime path or HTTP fetch is
    // possible. Mirrors Java's `--allow-unverified-anchors=false` default :
    // tokens whose signing cert does NOT crypto-chain to a bundled root yield
    // `UntrustedTsaCert` and the WASM verdict surfaces `FAILED` /
    // `UNTRUSTED_TSA_CERT`. This closes the v0.3 "trust-store chain
    // validation is a v0.4 follow-up" gap called out in the prior note.
    const BUNDLED_TSA_ROOTS: &[u8] =
        include_bytes!("./bundled_anchors/tsa_roots.pem");
    let result = crate::rfc3161::verify_rfc3161_token_with_anchors(
        &a.tsa_token_der,
        &a.chain_head_at_anchor,
        BUNDLED_TSA_ROOTS,
    );
    let mut out: BTreeMap<String, SimpleJson> = BTreeMap::new();
    out.insert(
        "result".to_string(),
        SimpleJson::Str(if result.ok { "VERIFIED".to_string() } else { "FAILED".to_string() }),
    );
    out.insert(
        "reason".to_string(),
        SimpleJson::Str(rfc3161_reason_label(&result.reason).to_string()),
    );
    out.insert("detail".to_string(), SimpleJson::Str(result.detail.clone()));
    out.insert(
        "verified_by_wasm".to_string(),
        SimpleJson::Bool(result.ok),
    );
    out.insert(
        "gen_time_utc".to_string(),
        match result.gen_time_utc {
            Some(s) => SimpleJson::Str(s),
            None => SimpleJson::Null,
        },
    );
    out.insert(
        "tsa_policy_oid".to_string(),
        match result.tsa_policy_oid {
            Some(s) => SimpleJson::Str(s),
            None => SimpleJson::Null,
        },
    );
    out.insert(
        "note".to_string(),
        SimpleJson::Str(
            "RFC 3161 CMS signature verified under the cert embedded in the token, \
             AND the signing cert's chain validated against the compile-time-bundled \
             TSA trust roots (DigiCert / GlobalSign / Sectigo / FreeTSA + QTSP \
             placeholders). Fail-closed posture — mirrors Java's TsaAnchorVerifier \
             with --allow-unverified-anchors=false : tokens whose chain does not \
             land in a bundled root surface as UNTRUSTED_TSA_CERT."
                .to_string(),
        ),
    );
    SimpleJson::Object(out)
}

fn rfc3161_reason_label(r: &crate::rfc3161::Reason) -> &'static str {
    use crate::rfc3161::Reason as R;
    match r {
        R::Verified => "VERIFIED",
        R::TokenParseFailed => "TOKEN_PARSE_FAILED",
        R::NotATimestampToken => "NOT_A_TIMESTAMP_TOKEN",
        R::HashMismatch => "HASH_MISMATCH",
        R::SignedAttrsMissingRequired => "SIGNED_ATTRS_MISSING_REQUIRED",
        R::SignedAttrsDigestMismatch => "SIGNED_ATTRS_DIGEST_MISMATCH",
        R::NoMatchingCert => "NO_MATCHING_CERT",
        R::CertExpired => "CERT_EXPIRED",
        R::UnsupportedSignatureAlgorithm => "UNSUPPORTED_SIGNATURE_ALGORITHM",
        R::PublicKeyAlgorithmMismatch => "PUBLIC_KEY_ALGORITHM_MISMATCH",
        R::SignatureInvalid => "SIGNATURE_INVALID",
        R::SignatureFailure => "SIGNATURE_FAILURE",
        R::Empty => "EMPTY",
        R::UntrustedTsaCert => "UNTRUSTED_TSA_CERT",
    }
}

fn iso8601_utc(unix_seconds: i64) -> String {
    if unix_seconds <= 0 {
        return String::new();
    }
    // Avoid pulling chrono — hand-roll the YYYY-MM-DDTHH:MM:SSZ format.
    // Algorithm : civil_from_days (Howard Hinnant) for date ; mod 86400 for time.
    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d, hh, mm, ss
    )
}

/// `civil_from_days` per Howard Hinnant ("date algorithms"). Returns
/// (year, month, day-of-month) for the given days-since-1970-01-01 (negative
/// allowed). Stable, branchless, no external dep.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn bitcoin_block_json(a: &TsaAnchorDisplay) -> SimpleJson {
    let block_url_blockstream = format!(
        "https://blockstream.info/block/{}",
        a.btc_block_hash_hex
    );
    let block_url_mempool = format!("https://mempool.space/block/{}", a.btc_block_hash_hex);
    let block_time_utc = iso8601_utc(a.btc_block_time_unix);

    let mut explorer_a: BTreeMap<String, SimpleJson> = BTreeMap::new();
    explorer_a.insert("name".to_string(), SimpleJson::Str("Blockstream".to_string()));
    explorer_a.insert("url".to_string(), SimpleJson::Str(block_url_blockstream));

    let mut explorer_b: BTreeMap<String, SimpleJson> = BTreeMap::new();
    explorer_b.insert(
        "name".to_string(),
        SimpleJson::Str("Mempool.space".to_string()),
    );
    explorer_b.insert("url".to_string(), SimpleJson::Str(block_url_mempool));

    let mut cross_verification: BTreeMap<String, SimpleJson> = BTreeMap::new();
    cross_verification.insert("method".to_string(), SimpleJson::Str("manual".to_string()));
    cross_verification.insert(
        "explorers".to_string(),
        SimpleJson::Array(vec![
            SimpleJson::Object(explorer_a),
            SimpleJson::Object(explorer_b),
        ]),
    );
    cross_verification.insert(
        "instructions".to_string(),
        SimpleJson::Str(
            "Click an explorer link to confirm the Bitcoin block exists with the \
             height and hash shown. The Bitcoin block details are part of the \
             cryptographically signed report — the producer signature already \
             guarantees they were not modified after signing. The explorer page \
             shows the block's actual merkle root (a property of the Bitcoin \
             chain itself, not stored in this proto) so you can confirm the block \
             matches what the verifier reported."
                .to_string(),
        ),
    );

    let mut block: BTreeMap<String, SimpleJson> = BTreeMap::new();
    block.insert(
        "block_hash".to_string(),
        SimpleJson::Str(a.btc_block_hash_hex.clone()),
    );
    block.insert(
        "block_height".to_string(),
        SimpleJson::Number(a.btc_block_height),
    );
    block.insert(
        "block_time_unix".to_string(),
        SimpleJson::Number(a.btc_block_time_unix),
    );
    block.insert(
        "block_time_utc".to_string(),
        SimpleJson::Str(block_time_utc),
    );
    block.insert(
        "ots_upgraded_at_hlc".to_string(),
        SimpleJson::Number(a.ots_upgraded_at_hlc),
    );
    block.insert(
        "ots_upgrade_status".to_string(),
        SimpleJson::Str(a.ots_upgrade_attempts.clone()),
    );
    block.insert(
        "proof_digest".to_string(),
        SimpleJson::Str(a.proof_digest_hex.clone()),
    );
    block.insert(
        "cross_verification".to_string(),
        SimpleJson::Object(cross_verification),
    );
    block.insert(
        "verified_by_wasm".to_string(),
        SimpleJson::Bool(false),
    );
    block.insert(
        "note".to_string(),
        SimpleJson::Str(
            "Bitcoin block details are displayed but NOT independently verified by \
             this WASM verifier (zero-network-after-load promise — see DEPLOYMENT.md). \
             The producer ECDSA-P256 signature already guarantees these fields were \
             unchanged after signing. For independent Bitcoin chain verification, \
             use the Java CLI verifier (`carvetrace verify <file>`) or click an \
             explorer link above."
                .to_string(),
        ),
    );
    SimpleJson::Object(block)
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_v03_report(bytes: &[u8], public_key_pem: &str) -> JsValue {
    simple_to_js(&verify_v03_report_core(bytes, public_key_pem))
}

/// CARVETRACE.WASM.ISO_JAVA Phase 2 — CanonicalReport verifier.
///
/// Verifies a producer-signed `CanonicalReport` + sibling `Attestation` proto-binary
/// pair against an EC P-256 SPKI PEM public key. Two byte blobs because the
/// CanonicalReport carries its Attestation as a SIBLING proto, not an inner
/// field (unlike Article12Coverage / AnnexIv / TamperReport).
///
/// Returns a `{ type, result, reason, detail, tsa_anchors[] }` JS object mirroring
/// the shape `verify_v03_report` emits, so the dispatcher UI has a single
/// rendering path. `tsa_anchors` lists every `TsaAnchor` in the report with
/// Bitcoin-block sub-objects for OTS-upgraded entries (display-only, not
/// independently verified — see `bitcoin_block_json` for the honesty surface).
pub fn verify_canonical_report_core(
    canonical_report_bytes: &[u8],
    attestation_bytes: &[u8],
    public_key_pem: &str,
) -> SimpleJson {
    let verdict = crate::canonical_report::verify_canonical_report_v03(
        canonical_report_bytes,
        attestation_bytes,
        public_key_pem,
    );

    let anchors = parse_tsa_anchors_from_field(
        canonical_report_bytes,
        CANONICAL_REPORT_TSA_ANCHORS_FIELD,
    );
    let anchor_jsons: Vec<SimpleJson> = anchors.iter().map(tsa_anchor_json).collect();

    let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
    map.insert("type".to_string(), SimpleJson::Str("CanonicalReport".to_string()));
    map.insert(
        "result".to_string(),
        SimpleJson::Str(if verdict.ok { "VERIFIED".to_string() } else { "FAILED".to_string() }),
    );
    map.insert(
        "reason".to_string(),
        SimpleJson::Str(canonical_reason_label(&verdict.reason).to_string()),
    );
    map.insert("detail".to_string(), SimpleJson::Str(verdict.detail.clone()));
    map.insert("tsa_anchors".to_string(), SimpleJson::Array(anchor_jsons));
    SimpleJson::Object(map)
}

#[cfg(feature = "wasm")]
#[wasm_bindgen]
pub fn verify_canonical_report(
    canonical_report_bytes: &[u8],
    attestation_bytes: &[u8],
    public_key_pem: &str,
) -> JsValue {
    simple_to_js(&verify_canonical_report_core(
        canonical_report_bytes,
        attestation_bytes,
        public_key_pem,
    ))
}

/// CanonicalReport TsaAnchors live at field 17 — same number as
/// AnnexIvSupplement's tsa_anchors (proto frozen separately, both happen to
/// land on 17 because of how the messages were laid out).
const CANONICAL_REPORT_TSA_ANCHORS_FIELD: u32 = 17;

fn canonical_reason_label(r: &crate::canonical_report::Reason) -> &'static str {
    use crate::canonical_report::Reason as R;
    match r {
        R::Verified => "VERIFIED",
        R::SchemaVersionUnknown => "SCHEMA_VERSION_UNKNOWN",
        R::SignatureAlgorithmUnknown => "SIGNATURE_ALGORITHM_UNKNOWN",
        R::FingerprintMismatch => "FINGERPRINT_MISMATCH",
        R::CanonicalHashMismatch => "CANONICAL_HASH_MISMATCH",
        R::SignatureInvalid => "SIGNATURE_INVALID",
        R::SignatureFailure => "SIGNATURE_FAILURE",
        R::Malformed => "MALFORMED",
    }
}

#[cfg(test)]
mod v03_tests {
    use super::*;

    #[test]
    fn unknown_schema_returns_error_with_known_list() {
        let bytes = [0x0a, 0x05, b'w', b'r', b'o', b'n', b'g'];
        let json = verify_v03_report_core(&bytes, "");
        match &json {
            SimpleJson::Object(map) => {
                let result = match map.get("result") {
                    Some(SimpleJson::Str(s)) => s.as_str(),
                    _ => panic!("missing result"),
                };
                let reason = match map.get("reason") {
                    Some(SimpleJson::Str(s)) => s.as_str(),
                    _ => panic!("missing reason"),
                };
                assert_eq!(result, "ERROR");
                assert_eq!(reason, "UNKNOWN_SCHEMA_VERSION");
            }
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn tamper_report_schema_routes_to_tamper_verifier_returning_attestation_missing() {
        // Schema-only body with no Attestation → tamper verifier returns
        // ATTESTATION_MISSING. Confirms the dispatcher routed correctly.
        let schema = ai_act::TAMPER_REPORT_SCHEMA.as_bytes();
        let mut bytes = vec![0x0a, schema.len() as u8];
        bytes.extend_from_slice(schema);
        let json = verify_v03_report_core(&bytes, "");
        match &json {
            SimpleJson::Object(map) => {
                assert!(matches!(map.get("type"), Some(SimpleJson::Str(s)) if s == "TamperReport"));
                assert!(matches!(map.get("reason"), Some(SimpleJson::Str(s)) if s == "ATTESTATION_MISSING"));
            }
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn iso8601_unix_zero_returns_empty_string() {
        assert_eq!(iso8601_utc(0), "");
        assert_eq!(iso8601_utc(-1), "");
    }

    #[test]
    fn iso8601_known_unix_block_949900_renders_correctly() {
        // Real Bitcoin block 949900 — nTime 1779083245 → 2026-05-13T18:27:25Z.
        // Sanity check against Howard Hinnant civil_from_days.
        let s = iso8601_utc(1779083245);
        assert!(s.starts_with("2026-"), "expected 2026, got {}", s);
        assert!(s.ends_with("Z"), "expected ISO suffix, got {}", s);
        assert_eq!(s.len(), 20, "expected YYYY-MM-DDTHH:MM:SSZ shape, got {}", s);
    }

    #[test]
    fn bitcoin_block_json_includes_explorer_urls_and_honesty_flag() {
        let anchor = TsaAnchorDisplay {
            anchor_time_hlc: 1_000_000,
            chain_head_at_anchor_hex: "38c46ed5994b2ea957108818112a556cde81ff7b87b8ed409bc13fa229f8db6f".to_string(),
            chain_head_at_anchor: vec![0u8; 32],
            tsa_token_der: Vec::new(),
            proof_digest_hex: "abcd".to_string(),
            tsa_provider: "OpenTimestamps:alice".to_string(),
            bitcoin_upgraded: true,
            btc_block_hash_hex: "0000000000000000000088b9cf8db2071ef1ef4708e8492f4ad18c2a61abfcff".to_string(),
            btc_block_height: 949_900,
            btc_block_time_unix: 1_779_083_245,
            ots_upgraded_at_hlc: 1_779_083_500,
            ots_upgrade_attempts: "ok via blockstream+mempool".to_string(),
        };
        let json = bitcoin_block_json(&anchor);
        let map = match &json {
            SimpleJson::Object(m) => m,
            _ => panic!("expected object"),
        };
        // Spot-check the addendum's promised shape.
        assert!(matches!(map.get("block_height"), Some(SimpleJson::Number(n)) if *n == 949_900));
        assert!(matches!(map.get("verified_by_wasm"), Some(SimpleJson::Bool(false))));
        // Explorer URLs include the block_hash directly (ready-to-click).
        let cv = match map.get("cross_verification") {
            Some(SimpleJson::Object(m)) => m,
            _ => panic!("expected cross_verification object"),
        };
        let explorers = match cv.get("explorers") {
            Some(SimpleJson::Array(a)) => a,
            _ => panic!("expected explorers array"),
        };
        assert_eq!(explorers.len(), 2);
        // Both URLs must literally contain the block hash hex.
        for e in explorers {
            let url = match e {
                SimpleJson::Object(m) => match m.get("url") {
                    Some(SimpleJson::Str(s)) => s.as_str(),
                    _ => panic!("missing url"),
                },
                _ => panic!("expected explorer object"),
            };
            assert!(url.contains(&anchor.btc_block_hash_hex), "url should embed hash: {}", url);
        }
    }
}
