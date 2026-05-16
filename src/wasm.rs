// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! WebAssembly bindings: a single `verify_ctp(bytes: &[u8])` entry point that
//! returns a JS object the drag-and-drop UI renders. Compiled only when the
//! `wasm` feature flag is on (set by `wasm-pack build`).

use wasm_bindgen::prelude::*;

use crate::frame::parse;
use crate::report::{SimpleJson, VerificationReport};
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
///   "from_hash":   "<8-char hex>",   // truncated, "" if absent
///   "to_hash":     "<8-char hex>",   // truncated, "" if absent
///   "anchors":     [ { "index": <int>, "hash": "<8-char hex>" } ]
/// }
/// ```
#[wasm_bindgen]
pub fn chain_summary(bytes: &[u8]) -> JsValue {
    let file = match parse(bytes) {
        Ok(f) => f,
        Err(_) => {
            let mut map: BTreeMap<String, SimpleJson> = BTreeMap::new();
            map.insert("parse_ok".to_string(), SimpleJson::Number(0));
            return simple_to_js(&SimpleJson::Object(map));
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

    let anchors: Vec<SimpleJson> = match &proof.chain_proof {
        Some(cp) => cp
            .anchors
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let mut entry: BTreeMap<String, SimpleJson> = BTreeMap::new();
                entry.insert("index".to_string(), SimpleJson::Number(i as i64));
                entry.insert("hash".to_string(), SimpleJson::Str(truncate_hex(a)));
                SimpleJson::Object(entry)
            })
            .collect(),
        None => Vec::new(),
    };
    map.insert(
        "anchor_count".to_string(),
        SimpleJson::Number(anchors.len() as i64),
    );
    map.insert("anchors".to_string(), SimpleJson::Array(anchors));

    simple_to_js(&SimpleJson::Object(map))
}

/// Render an 8-hex-character prefix of `bytes` for compact UI display. Empty
/// input returns an empty string (caller decides how to handle "no data").
fn truncate_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(8);
    for b in bytes.iter().take(4) {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn simple_to_js(value: &SimpleJson) -> JsValue {
    // Hand-roll a JsValue tree because pulling serde-wasm-bindgen would
    // bloat the bundle. The structure is small (≤ 6 keys at the top level)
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
