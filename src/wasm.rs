// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! WebAssembly bindings: a single `verify_ctp(bytes: &[u8])` entry point that
//! returns a JS object the drag-and-drop UI renders. Compiled only when the
//! `wasm` feature flag is on (set by `wasm-pack build`).

use wasm_bindgen::prelude::*;

use crate::frame::parse;
use crate::report::{SimpleJson, VerificationReport};
use crate::verifier::verify;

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
