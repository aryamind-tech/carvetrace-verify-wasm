/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 *
 * CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — verdict honesty parity test.
 *
 * The CRITICAL non-regression : the web verifier must scope its "VERIFIED"
 * verdict identically to the Java BundleVerificationResult.renderSummary() —
 * same scope text + same "Not yet verified" list. The web verifier MUST NOT
 * show a bare "VERIFIED" that survends what was actually proven (per-event
 * chain signatures + TSA RFC 3161 tokens are NOT verified by either tool in
 * v0.4 ; the auditor must see this surfaced).
 *
 * This test pins :
 *   1. bundle_verifier.js exports the two key functions
 *   2. renderVerdictSummary text contains the exact "Not yet verified" sub-
 *      headers + the three deferred-layer bullets
 *   3. The HTML bundle panel surfaces a "Not yet verified by this tool" block
 *      with the same three bullets
 *   4. New WASM exports are referenced in main.js
 *   5. Sample bundle ZIPs are committed alongside the page
 *
 * Pure Node.js — no JSDOM, no browser, no WASM. The full interactive smoke
 * is operator-run per the cumulative WSL backlog.
 *
 * Invoke: `node tests/web/bundle.test.js`
 * Exit 0 = green, exit 1 = at least one assertion failed.
 */

const fs = require("node:fs");
const path = require("node:path");

let failures = 0;
function check(label, cond, detail) {
  if (cond) {
    console.log("ok  - " + label);
  } else {
    failures += 1;
    console.error("FAIL - " + label + (detail ? " :: " + detail : ""));
  }
}

const webDir = path.resolve(__dirname, "..", "..", "web");
const html = fs.readFileSync(path.join(webDir, "index.html"), "utf8");
const main = fs.readFileSync(path.join(webDir, "main.js"), "utf8");
const verifier = fs.readFileSync(path.join(webDir, "bundle_verifier.js"), "utf8");
const css = fs.readFileSync(path.join(webDir, "style.css"), "utf8");

// ----- 1. bundle_verifier.js exports + uses the right WASM functions -----

check(
  "bundle_verifier.js exports verifyBundle",
  /export\s+async\s+function\s+verifyBundle\b/.test(verifier),
);
check(
  "bundle_verifier.js exports renderVerdictSummary",
  /export\s+function\s+renderVerdictSummary\b/.test(verifier),
);
check(
  "bundle_verifier.js imports verify_ecdsa_p256_der from the WASM pkg",
  /verify_ecdsa_p256_der/.test(verifier) &&
    /from\s+["']\.\/pkg\/carvetrace_verify_wasm\.js["']/.test(verifier),
);
check(
  "bundle_verifier.js imports verify_v03_report for embedded attestation check",
  /verify_v03_report/.test(verifier),
);
check(
  "bundle_verifier.js uses crypto.subtle.digest for SHA-256 (no external dep)",
  /crypto\.subtle\.digest\(["']SHA-256["']/.test(verifier),
);
check(
  "bundle_verifier.js uses DecompressionStream for DEFLATE (browser built-in, no JSZip)",
  /DecompressionStream\(["']deflate-raw["']\)/.test(verifier),
);

// ----- 2. verdict honesty parity : renderVerdictSummary text -----

// These are the exact strings the Java BundleVerificationResult.renderSummary
// emits. Drift here is the flag-qui-ment the operator flagged at the Phase 05
// STOP gate. Any future refactor that softens or removes these must update
// BOTH the Java + JS sides simultaneously.
// CARVETRACE.FORGEABILITY Phase A.5 (2026-06-04) widened the validated scope
// AGAIN : the verifier now ALSO authenticates each event's producer_signature
// against the bundle's verification/public-key.pem (mirror of the CLI's
// `integrity check --producer-public-key`). The per-event ECDSA line moved
// UP from the "Not yet verified" block to the "Scope : verified" block ;
// the punctuation after the embedded-report bullet flipped from "and" to ",".
const REQUIRED_SCOPE_LINES = [
  "Scope : the verifier validated",
  "the bundle envelope (manifest signature + every file's SHA-256),",
  "the embedded report.proto attestation (same producer public key),",
  "every event's producer_signature in raw/events.proto, ECDSA-P256 over the",
  "Article 14 oversight bindings — every HumanOversightEvent in",
  "raw/events.proto provably names an ai.inference event on the same chain.",
  "Not yet verified by this tool (v0.5 work — the bundle still contains the",
  "per-TSA-anchor RFC 3161 token validation against the QTSP certificate",
  "Bitcoin OTS anchor cross-check against a public Bitcoin block explorer.",
];
for (const line of REQUIRED_SCOPE_LINES) {
  check(
    `bundle_verifier.js renderVerdictSummary contains scope-line: ${line.slice(0, 50)}…`,
    verifier.includes(line),
    "verdict-honesty parity regression — see test docstring",
  );
}

// ----- 3. HTML bundle panel surfaces "Not yet verified" honestly -----

const REQUIRED_HTML_DEFERRED = [
  "Not yet verified by this tool",
  // Phase A.5 — per-event ECDSA was moved into the VERIFIED scope ; the deferred
  // block no longer carries that line. Only TSA + Bitcoin OTS remain as residual.
  "RFC 3161",
  "Bitcoin OTS anchor",
];
for (const s of REQUIRED_HTML_DEFERRED) {
  check(
    `index.html bundle-deferred block contains: ${s}`,
    html.includes(s),
    "verdict-honesty parity regression in HTML — see test docstring",
  );
}
check(
  "index.html has the bundle-deferred block element",
  /id="bundle-deferred-block"/.test(html),
);
check(
  "index.html has the bundle-result section (initially hidden)",
  /<section[^>]*id="bundle-result"[^>]*hidden/.test(html),
);

// ----- 4. main.js dispatches on detect_input_type + handles bundle -----

check(
  "main.js imports detect_input_type from the WASM pkg",
  /detect_input_type/.test(main),
);
check(
  "main.js imports verifyBundle from bundle_verifier.js",
  /verifyBundle.*from\s+["']\.\/bundle_verifier\.js["']/s.test(main),
);
check(
  "main.js calls detect_input_type before dispatch",
  /detect_input_type\(bytes\)/.test(main),
);
check(
  "main.js routes bundle_zip files to handleBundleFile",
  /inputType\s*===\s*["']bundle_zip["']/.test(main),
);

// ----- 5. Sample bundles committed (Q7 decision) -----

check(
  "web/sample-evidence-bundle.zip present (v0.4 valid sample)",
  fs.existsSync(path.join(webDir, "sample-evidence-bundle.zip")),
);
check(
  "web/sample-evidence-bundle-tampered.zip present (v0.4 tampered sample)",
  fs.existsSync(path.join(webDir, "sample-evidence-bundle-tampered.zip")),
);
check(
  "index.html links the valid bundle sample",
  /href="\.\/sample-evidence-bundle\.zip"/.test(html),
);
check(
  "index.html links the tampered bundle sample",
  /href="\.\/sample-evidence-bundle-tampered\.zip"/.test(html),
);

// ----- 6. Zero-network promise preserved -----

check(
  "index.html CSP still constrains connect-src to self",
  /connect-src 'self'/.test(html),
);
check(
  "bundle_verifier.js makes no fetch() calls",
  !/\bfetch\(/.test(verifier),
);
check(
  "bundle_verifier.js makes no XMLHttpRequest calls",
  !/XMLHttpRequest/.test(verifier),
);
check(
  "bundle_verifier.js doesn't import from any CDN URL",
  !/from\s+["']https?:/.test(verifier),
);

// ----- Étape 2.5 prod-bug fix : auto-extract public-key.pem AFTER ZIP parse -----
// Background : the original main.js did extractPublicKeyFromBundle() via a linear
// ASCII scan of the raw ZIP bytes looking for the PEM header. That ALWAYS returned
// null because ZIP entries are DEFLATE-compressed — the PEM string never appears
// literally in the buffer. So verify.carvetrace.com would always fail with
// "absent from bundle" even when the bundle clearly shipped its own public-key.pem.
// Fixed by moving the extraction INSIDE verifyBundle, after the ZIP entries are
// properly parsed (mirrors the working pattern in the bundled verify.html).
check(
  "bundle_verifier.js verifyBundle auto-extracts verification/public-key.pem when caller omits the key",
  /entries\.get\(["']verification\/public-key\.pem["']\)/.test(verifier),
  "without this auto-extract, the public web verifier fails 'absent from bundle' even when the bundle ships its own public-key.pem",
);
check(
  "main.js no longer pre-extracts the PEM via a (broken) linear scan on compressed ZIP bytes",
  !main.includes("extractPublicKeyFromBundle"),
  "the linear ASCII scan on DEFLATE'd ZIP bytes always returned null — that was the v0.4 prod bug",
);
check(
  "main.js delegates auto-extraction to verifyBundle (passes null when textarea empty)",
  /publicKeyPem\s*=\s*\([^)]*pubkeyInput[^)]*\)[^;]*\|\|\s*null/.test(main),
);

// ----- 7. Mobile responsiveness sanity (CSS) -----

check(
  "style.css has bundle-specific styles",
  /\.bundle-verdict\b/.test(css) &&
    /\.bundle-deferred\b/.test(css) &&
    /\.bundle-files\b/.test(css),
);
check(
  "style.css has mobile-responsive @media block",
  /@media\s*\(\s*max-width:\s*600px\s*\)/.test(css),
);

if (failures > 0) {
  console.error("\n" + failures + " assertion(s) failed");
  process.exit(1);
}
console.log("\nAll checks passed.");
