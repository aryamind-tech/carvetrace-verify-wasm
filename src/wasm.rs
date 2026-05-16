// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! WebAssembly bindings: a single `verify_ctp(bytes: &[u8])` entry point that
//! returns a JS object the drag-and-drop UI renders. Compiled only when the
//! `wasm` feature flag is on (set by `wasm-pack build`).

#[cfg(feature = "wasm")]
use wasm_bindgen::prelude::*;

use crate::frame::parse;
use crate::report::SimpleJson;
#[cfg(feature = "wasm")]
use crate::report::VerificationReport;
#[cfg(feature = "wasm")]
use crate::verifier::verify;

use std::collections::BTreeMap;

/// Entry point exposed to JavaScript. Accepts the raw `.ctp` (or legacy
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
