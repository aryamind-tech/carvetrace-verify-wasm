// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Cross-impl conformance — D50 ExternalTimeAnchor codec vectors.
//!
//! Reads `carvetrace-verify-python/tests/fixtures/anchor-vectors.json` and
//! asserts every vector parses to the documented field values, and
//! that the verifier surfaces non-PASS for the placeholder TSA tokens
//! (mirrors Java + Python: both surface `EXTERNAL_TIME_ANCHOR_MALFORMED`).
//! Closes D-WASM-2 cross-impl agreement contract per F-15 partial closure.

use std::fs;
use std::path::PathBuf;

use carvetrace_verify_wasm::anchor::{
    parse_external_time_anchor_payload, AttributionCode, Rfc3161AnchorVerifier,
};

fn fixture_path() -> PathBuf {
    if let Ok(env) = std::env::var("CARVETRACE_VERIFY_PYTHON") {
        let mut p = PathBuf::from(env);
        p.push("tests/fixtures/anchor-vectors.json");
        return p;
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("carvetrace-verify-python/tests/fixtures/anchor-vectors.json");
    p
}

fn load_fixture() -> serde_json::Value {
    let path = fixture_path();
    let bytes = fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "missing fixture at {} (set CARVETRACE_VERIFY_PYTHON to override): {e}",
            path.display()
        )
    });
    serde_json::from_slice(&bytes).expect("fixture JSON parses")
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in fixture")
}

#[test]
fn two_anchor_vectors_present() {
    let fx = load_fixture();
    let vectors = fx["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 2, "expected 2 anchor vectors (F + G)");
    let ids: Vec<&str> = vectors.iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"F-anchor-valid-payload"));
    assert!(ids.contains(&"G-anchor-tampered-chain-hash"));
}

#[test]
fn each_vector_codec_layer_parses_with_documented_fields() {
    let fx = load_fixture();
    for v in fx["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let payload = hex(v["payload_hex"].as_str().unwrap());
        let parsed = parse_external_time_anchor_payload(&payload)
            .unwrap_or_else(|e| panic!("codec failure on vector {id}: {e}"));
        let f = &v["fields"];
        assert_eq!(
            hex::encode(&parsed.anchored_chain_hash),
            f["anchored_chain_hash"].as_str().unwrap(),
            "chain hash mismatch on vector {id}"
        );
        assert_eq!(
            hex::encode(&parsed.rfc3161_token),
            f["rfc3161_token_hex"].as_str().unwrap(),
            "token bytes mismatch on vector {id}"
        );
        assert_eq!(
            parsed.tsa_identity,
            f["tsa_identity"].as_str().unwrap(),
            "tsa identity mismatch on vector {id}"
        );
        assert_eq!(
            parsed.anchored_hlc,
            f["anchored_hlc"].as_i64().unwrap(),
            "hlc mismatch on vector {id}"
        );
    }
}

#[test]
fn verifier_surfaces_malformed_for_every_placeholder_fixture() {
    // The F + G vectors use a placeholder TSA token (20 bytes) — neither
    // Java nor Python validate it; both surface EXTERNAL_TIME_ANCHOR_MALFORMED.
    // The WASM codec-only path (D-WASM-3 partial) MUST surface the same
    // attribution code for cross-impl agreement.
    let fx = load_fixture();
    let verifier = Rfc3161AnchorVerifier::new(vec![]);
    for v in fx["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let payload = hex(v["payload_hex"].as_str().unwrap());
        let result = verifier.verify(&payload);
        assert!(
            !result.verified,
            "vector {id}: WASM verifier MUST not PASS placeholder token"
        );
        assert_eq!(
            result.code,
            Some(AttributionCode::ExternalTimeAnchorMalformed),
            "vector {id}: WASM verifier MUST surface MALFORMED on placeholder token"
        );
    }
}

#[test]
fn vector_g_chain_hash_differs_from_vector_f_after_parse() {
    let fx = load_fixture();
    let vectors = fx["vectors"].as_array().unwrap();
    let f = vectors
        .iter()
        .find(|v| v["id"] == "F-anchor-valid-payload")
        .unwrap();
    let g = vectors
        .iter()
        .find(|v| v["id"] == "G-anchor-tampered-chain-hash")
        .unwrap();
    let f_parsed =
        parse_external_time_anchor_payload(&hex(f["payload_hex"].as_str().unwrap())).unwrap();
    let g_parsed =
        parse_external_time_anchor_payload(&hex(g["payload_hex"].as_str().unwrap())).unwrap();
    assert_ne!(
        f_parsed.anchored_chain_hash, g_parsed.anchored_chain_hash,
        "byte flip at offset 16 MUST survive parsing"
    );
    assert_eq!(f_parsed.rfc3161_token, g_parsed.rfc3161_token);
    assert_eq!(f_parsed.tsa_identity, g_parsed.tsa_identity);
    assert_eq!(f_parsed.anchored_hlc, g_parsed.anchored_hlc);
}
