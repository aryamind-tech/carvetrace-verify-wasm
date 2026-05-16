// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Cross-impl conformance — D49 multi-party canonical preimage vectors.
//!
//! Reads `carvetrace-verify-python/tests/fixtures/multi-party-vectors.json` and
//! asserts every listed vector's `preimage_hex` and `expected_hash`
//! match the Rust port. Mirrors the Python conformance test
//! `tests/test_multi_party_vectors.py` and the Java conformance test
//! `MultiPartyVectorsConformanceTest`. Closes D-WASM-1 cross-impl
//! agreement contract per F-15 closure (prompt 09.07.2).
//!
//! Locating the fixture: the test resolves the path via the
//! `CARVETRACE_VERIFY_PYTHON` env var if set (operator override), otherwise
//! falls back to the sibling-checkout convention used by the rest of
//! the cross-impl harness (`../carvetrace-verify-python/...`). When the
//! fixture is unreachable the test panics with a clear hint instead
//! of silently passing.

use std::fs;
use std::path::PathBuf;

use carvetrace_verify_wasm::canonical::{event_hash_multi_party, preimage_multi_party};

fn fixture_path() -> PathBuf {
    if let Ok(env) = std::env::var("CARVETRACE_VERIFY_PYTHON") {
        let mut p = PathBuf::from(env);
        p.push("tests/fixtures/multi-party-vectors.json");
        return p;
    }
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop();
    p.push("carvetrace-verify-python/tests/fixtures/multi-party-vectors.json");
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
    hex_lit_decode(s)
}

fn hex_lit_decode(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in fixture")
}

#[test]
fn six_vectors_present_with_expected_ids() {
    // v0.2.x deferrals-complete : corpus extended from 3 to 6 vectors.
    let fx = load_fixture();
    let vectors = fx["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 6, "expected 6 multi-party vectors");
    let ids: Vec<&str> = vectors.iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"C-required-all-2-of-2"));
    assert!(ids.contains(&"D-threshold-3-of-5"));
    assert!(ids.contains(&"E-tampered-multisig-cosigner-bytefllip"));
    assert!(ids.contains(&"F-required-all-3-of-3"));
    assert!(ids.contains(&"G-tampered-missing-additional-signer"));
    assert!(ids.contains(&"H-tampered-extra-additional-signer"));
}

#[test]
#[allow(non_snake_case)]
fn tampered_f_g_h_hashes_distinct() {
    // G and H are tampered derivatives of F ; cross-impl detection works because the
    // bytewise differences in additional_signers_count cascade through SHA-256.
    let fx = load_fixture();
    let vectors = fx["vectors"].as_array().expect("vectors array");
    let mut f = "";
    let mut g = "";
    let mut h = "";
    for v in vectors {
        match v["id"].as_str().unwrap() {
            "F-required-all-3-of-3" => f = v["expected_hash"].as_str().unwrap(),
            "G-tampered-missing-additional-signer" => g = v["expected_hash"].as_str().unwrap(),
            "H-tampered-extra-additional-signer" => h = v["expected_hash"].as_str().unwrap(),
            _ => {}
        }
    }
    assert_ne!(f, g);
    assert_ne!(f, h);
    assert_ne!(g, h);
}

#[test]
fn each_vector_preimage_and_hash_match_rust_port() {
    let fx = load_fixture();
    for v in fx["vectors"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let f = &v["fields"];
        let parent = hex(f["parent_hash"].as_str().unwrap());
        let hlc = f["hlc"].as_i64().unwrap();
        let schema = hex(f["schema_hash"].as_str().unwrap());
        let fp = hex(f["producer_key_fingerprint"].as_str().unwrap());
        let indicator = f["multi_party_indicator"].as_u64().unwrap() as u8;
        let signers_owned: Vec<Vec<u8>> = f["additional_signers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hex(s.as_str().unwrap()))
            .collect();
        let signers_refs: Vec<&[u8]> = signers_owned.iter().map(|s| s.as_slice()).collect();
        let threshold = f["threshold_required"].as_u64().unwrap() as u32;
        let intended_owned: Vec<Vec<u8>> = f["intended_after"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| hex(s.as_str().unwrap()))
            .collect();
        let intended_refs: Vec<&[u8]> = intended_owned.iter().map(|s| s.as_slice()).collect();
        let payload = hex(f["payload"].as_str().unwrap());

        let pre = preimage_multi_party(
            &parent,
            hlc,
            &schema,
            &fp,
            indicator,
            &signers_refs,
            threshold,
            &payload,
            &intended_refs,
        )
        .unwrap_or_else(|e| panic!("preimage failure on vector {id}: {e}"));
        assert_eq!(
            hex::encode(&pre),
            v["preimage_hex"].as_str().unwrap(),
            "preimage mismatch for vector {id}"
        );

        let h = event_hash_multi_party(
            &parent,
            hlc,
            &schema,
            &fp,
            indicator,
            &signers_refs,
            threshold,
            &payload,
            &intended_refs,
        )
        .unwrap_or_else(|e| panic!("hash failure on vector {id}: {e}"));
        assert_eq!(
            hex::encode(h),
            v["expected_hash"].as_str().unwrap(),
            "hash mismatch for vector {id}"
        );
    }
}

#[test]
fn vector_e_hash_differs_from_vector_c() {
    let fx = load_fixture();
    let vectors = fx["vectors"].as_array().unwrap();
    let c = vectors
        .iter()
        .find(|v| v["id"] == "C-required-all-2-of-2")
        .unwrap();
    let e = vectors
        .iter()
        .find(|v| v["id"] == "E-tampered-multisig-cosigner-bytefllip")
        .unwrap();
    assert_ne!(
        c["expected_hash"], e["expected_hash"],
        "tampered vector E MUST differ from clean vector C"
    );
}
