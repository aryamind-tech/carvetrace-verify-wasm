// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Host-side tests for the structural chain projection exposed to the
//! browser via `chain_summary(bytes)`. The wasm-bindgen wrapper returns a
//! `JsValue` (not available on the host), so we test the pure-Rust core
//! `chain_summary_core(bytes) -> SimpleJson` directly. This is a
//! structural projection, not a verifier change — `crate::verifier::verify`
//! is not invoked in any of these paths.

use std::fs;
use std::path::PathBuf;

use carvetrace_verify_wasm::report::SimpleJson;
use carvetrace_verify_wasm::wasm::{chain_summary_core, truncate_hex};

fn fixture(name: &str) -> Vec<u8> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("tests/fixtures");
    path.push(name);
    fs::read(&path).unwrap_or_else(|e| panic!("missing fixture {name}: {e}"))
}

/// Extract a field from a SimpleJson::Object; panic if missing or wrong shape.
fn get<'a>(obj: &'a SimpleJson, key: &str) -> &'a SimpleJson {
    match obj {
        SimpleJson::Object(map) => map
            .get(key)
            .unwrap_or_else(|| panic!("missing key '{key}' in object: {obj:?}")),
        _ => panic!("expected Object, got: {obj:?}"),
    }
}

fn as_i64(v: &SimpleJson) -> i64 {
    match v {
        SimpleJson::Number(n) => *n,
        _ => panic!("expected Number, got: {v:?}"),
    }
}

fn as_str(v: &SimpleJson) -> &str {
    match v {
        SimpleJson::Str(s) => s.as_str(),
        _ => panic!("expected Str, got: {v:?}"),
    }
}

fn as_arr(v: &SimpleJson) -> &[SimpleJson] {
    match v {
        SimpleJson::Array(a) => a.as_slice(),
        _ => panic!("expected Array, got: {v:?}"),
    }
}

#[test]
fn parse_failure_yields_parse_ok_zero_only() {
    // Garbage bytes — neither a valid CTP1 frame nor a parseable proto.
    let garbage = vec![0u8; 32];
    let out = chain_summary_core(&garbage);
    assert_eq!(as_i64(get(&out, "parse_ok")), 0);
    // No inner data on parse failure — the projection collapses to the
    // single-key form so the JS renderer's `parse_ok` gate is sufficient.
    if let SimpleJson::Object(map) = &out {
        assert_eq!(map.len(), 1, "parse-failure map should be {{parse_ok}} only, got {map:?}");
    } else {
        panic!("expected Object root");
    }
}

#[test]
fn truncate_hex_renders_12_chars_for_6_or_more_bytes_shorter_for_less() {
    // 6 bytes → 12 hex chars.
    let six = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab];
    assert_eq!(truncate_hex(&six), "0123456789ab");

    // 8 bytes → still 12 hex chars (truncated to first 6).
    let eight = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let out = truncate_hex(&eight);
    assert_eq!(out.len(), 12);
    assert_eq!(out, "0123456789ab");

    // 3 bytes → 6 hex chars (no padding, honest "less than ideal" output).
    let three = [0xde, 0xad, 0xbe];
    assert_eq!(truncate_hex(&three), "deadbe");

    // Empty input → empty string.
    assert_eq!(truncate_hex(&[]), "");
}

#[test]
fn valid_fixture_surfaces_anchor_count_and_spotlighted_index() {
    let bytes = fixture("vector_a.ctp");
    let out = chain_summary_core(&bytes);
    assert_eq!(as_i64(get(&out, "parse_ok")), 1, "vector_a.ctp must parse");

    let anchor_count = as_i64(get(&out, "anchor_count"));
    let spotlighted_index = as_i64(get(&out, "spotlighted_index"));
    let anchors = as_arr(get(&out, "anchors"));

    assert_eq!(
        anchors.len() as i64,
        anchor_count,
        "anchors array length must match anchor_count"
    );
    if anchor_count == 0 {
        assert_eq!(spotlighted_index, -1, "empty chain ⇒ spotlighted_index = -1");
    } else {
        assert_eq!(
            spotlighted_index,
            anchor_count - 1,
            "spotlighted index is the last anchor (proof end hash)"
        );
        // The last anchor entry has is_spotlighted=1, every prior one has 0.
        for (i, entry) in anchors.iter().enumerate() {
            let is_spotlighted = as_i64(get(entry, "is_spotlighted"));
            let is_anchor = as_i64(get(entry, "is_anchor"));
            let idx = as_i64(get(entry, "index"));
            assert_eq!(idx, i as i64);
            assert_eq!(is_anchor, 1, "every entry is an anchor in current model");
            let expected_spot = if (i as i64) == spotlighted_index { 1 } else { 0 };
            assert_eq!(is_spotlighted, expected_spot, "spotlight flag at index {i}");
            // Hash field is a hex string of at most 12 chars.
            let hash = as_str(get(entry, "hash"));
            assert!(
                hash.len() <= 12,
                "hash prefix must be ≤ 12 chars, got {} ({hash:?})",
                hash.len()
            );
        }
    }
}
