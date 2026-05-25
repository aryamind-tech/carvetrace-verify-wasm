// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.
//
// USER.REPORT.UPGRADE.V2 D8 — single-fixture WASM verifier wrapper.
//
// Driven by carvetrace-verify-python/tools/run_cross_impl.py --wasm-runner.
// Invoked as :
//     node single_fixture.js <path-to-fixture.ctp>
// and emits one compact JSON object on stdout, shape matching the Java
// CLI's --json output :
//     {"result": "VERIFIED" | "FAILED",
//      "failure": {"check": "...", "attribution": "...", "reason": "..."}}
//
// Companion to the existing batch conformance.js — kept separate so the
// batch harness stays one-process for performance, while this wrapper is
// the per-fixture interface the cross-impl harness needs.

const fs = require('fs');
const path = require('path');

const PKG_PATH = path.resolve(__dirname, 'pkg-node', 'carvetrace_verify_wasm.js');
if (!fs.existsSync(PKG_PATH)) {
    process.stderr.write(`ERROR: WASM Node.js bundle missing at ${PKG_PATH}\n`);
    process.stderr.write('Build with: wasm-pack build --target nodejs --out-dir tests/conformance/pkg-node\n');
    process.exit(2);
}
const { verify_ctp } = require(PKG_PATH);

if (process.argv.length < 3) {
    process.stderr.write('Usage: node single_fixture.js <fixture.ctp>\n');
    process.exit(2);
}
const fixturePath = process.argv[2];
const bytes = fs.readFileSync(fixturePath);
let raw;
try {
    raw = verify_ctp(new Uint8Array(bytes));
} catch (e) {
    process.stdout.write(JSON.stringify({
        result: "FAILED",
        failure: { check: "wasm_error", attribution: "", reason: e.message }
    }));
    process.exit(0);
}
// verify_ctp returns a parsed JavaScript object (matches the batch conformance.js
// contract — accesses raw.result / raw.failure directly). The previous wrapper
// assumed a JSON-string return and called JSON.parse on it, which quietly broke
// when the WASM API changed object→string and produced "[object Object]" parse
// errors on every fixture. The typeof guard below also re-parses transparently
// if the API ever flips back to string return.
let parsed;
if (typeof raw === "string") {
    try {
        parsed = JSON.parse(raw);
    } catch (e) {
        process.stdout.write(JSON.stringify({
            result: "FAILED",
            failure: { check: "wasm_parse_error", attribution: "", reason: e.message }
        }));
        process.exit(0);
    }
} else {
    parsed = raw;
}
process.stdout.write(JSON.stringify(parsed));
