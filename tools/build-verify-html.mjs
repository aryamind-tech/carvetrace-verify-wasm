#!/usr/bin/env node
/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 *
 * CARVETRACE.V04.VERIFIER_BRANDING Étape 2 — verify.html builder.
 *
 * Bakes a self-contained verify.html that runs in file:// (no fetch, no
 * external assets) by inlining :
 *   - the wasm-pack web-target glue (pkg-web/carvetrace_verify_wasm.js)
 *   - the WASM binary, base64-encoded into a JS const, instantiated via
 *     WebAssembly.instantiate(Uint8Array, imports) (avoids the default
 *     fetch-based loader that file:// blocks)
 *
 * Output : write verify.html to the path passed as $1 (defaults to a
 * sibling of this script). The output is committed into carvetrace-cli's
 * src/main/resources/verification-kit/ so the BundleBuilder can embed it
 * verbatim in every generated evidence bundle.
 *
 * Re-run this script whenever the WASM crate changes :
 *   wasm-pack build --target web --release --out-dir pkg-web -- --features wasm
 *   node tools/build-verify-html.mjs > /tmp/verify.html
 *   cp /tmp/verify.html ../carvetrace-cli/src/main/resources/verification-kit/verify.html
 *
 * The reason we pre-generate instead of inlining at bundle-build time : keeps
 * the cli's Maven build free of cargo/wasm-pack/Node dependencies. Operators
 * who clone carvetrace-cli alone can build bundles without touching Rust.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const pkgWebDir = resolve(here, "..", "pkg-web");

const webGlueJs = readFileSync(resolve(pkgWebDir, "carvetrace_verify_wasm.js"), "utf8");
const wasmBytes = readFileSync(resolve(pkgWebDir, "carvetrace_verify_wasm_bg.wasm"));
const wasmBase64 = wasmBytes.toString("base64");

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CarveTrace Evidence Bundle Verifier — offline</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="Self-contained offline verifier for a CarveTrace evidence bundle. Runs entirely in your browser, no upload, no network. Open from the bundle's verification/ directory.">
<meta name="robots" content="noindex">
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; max-width: 900px; margin: 32px auto; padding: 0 20px; color: #1f2937; line-height: 1.5; }
  h1 { font-size: 22px; margin: 0 0 8px; }
  .lede { color: #4b5563; font-size: 14px; margin-bottom: 24px; }
  .drop {
    border: 2px dashed #cbd5e1; border-radius: 8px; padding: 32px; text-align: center;
    background: #f8fafc; cursor: pointer; transition: all 0.15s;
  }
  .drop:hover, .drop.dragover { background: #f0f9ff; border-color: #38bdf8; }
  .drop strong { display: block; font-size: 16px; margin-bottom: 4px; }
  .drop p { margin: 4px 0; color: #64748b; font-size: 12px; }
  .drop input[type=file] { display: none; }
  .pubkey {
    margin-top: 16px; border: 1px solid #e5e7eb; border-radius: 6px; padding: 12px;
  }
  .pubkey summary { cursor: pointer; font-weight: 500; font-size: 13px; }
  .pubkey textarea {
    width: 100%; font-family: ui-monospace, monospace; font-size: 11px;
    padding: 8px; border: 1px solid #d1d5db; border-radius: 4px; resize: vertical;
    background: #fafafa; margin-top: 8px; box-sizing: border-box;
  }
  .privacy { font-size: 12px; color: #64748b; margin: 16px 0; }
  .result { margin-top: 24px; padding: 16px; border-radius: 6px; display: none; }
  .result.ok { background: #f0fdf4; border-left: 4px solid #16a34a; }
  .result.fail { background: #fef2f2; border-left: 4px solid #dc2626; }
  .result h2 { margin: 0 0 8px; font-size: 18px; }
  .result.ok h2 { color: #15803d; }
  .result.fail h2 { color: #b91c1c; }
  .result ul { margin: 8px 0; padding-left: 20px; font-size: 13px; }
  .result li.pass::before { content: "✓ "; color: #15803d; font-weight: bold; }
  .result li.fail::before { content: "✗ "; color: #b91c1c; font-weight: bold; }
  .scope {
    margin-top: 16px; padding: 12px; background: #fffbeb;
    border-left: 3px solid #d97706; border-radius: 4px; font-size: 12px; color: #78350f;
  }
  .scope h3 { margin: 0 0 6px; font-size: 13px; color: #92400e; }
  .scope ul { margin: 4px 0; padding-left: 18px; }
  .file-table { width: 100%; margin-top: 12px; font-size: 12px; border-collapse: collapse; }
  .file-table th, .file-table td { text-align: left; padding: 4px 8px; border-bottom: 1px solid #e5e7eb; }
  .file-table th { color: #6b7280; text-transform: uppercase; font-size: 10px; }
  .file-table .mono { font-family: ui-monospace, monospace; }
  .source-note { margin-top: 32px; color: #64748b; font-size: 11px; text-align: center; }
  code { background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 0.9em; }
</style>
</head>
<body>
  <h1>CarveTrace Evidence Bundle Verifier</h1>
  <p class="lede">Drag a CarveTrace evidence bundle (<code>.zip</code>) below to verify its cryptographic integrity. <strong>Everything runs locally</strong> — this page does not make any network requests after loading. Open your browser's network tab to confirm.</p>

  <label class="drop" id="drop">
    <strong>Drop bundle ZIP here</strong>
    <p>or click to choose</p>
    <input type="file" id="picker" accept=".zip,application/zip">
  </label>

  <details class="pubkey" id="pubkey-card">
    <summary>Producer public key (optional — extracted from bundle when omitted)</summary>
    <textarea id="pubkey-input" rows="5" spellcheck="false"
              placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"></textarea>
  </details>

  <p class="privacy">🔒 No upload. No tracking. No network requests after page load. This page contains an embedded WebAssembly module and verifies entirely in your browser.</p>

  <div class="result" id="result">
    <h2 id="result-title"></h2>
    <ul id="result-checks"></ul>
    <table class="file-table" id="file-table" style="display:none">
      <thead><tr><th>File</th><th>Size</th><th>Status</th></tr></thead>
      <tbody id="file-tbody"></tbody>
    </table>
    <div class="scope" id="scope-block" style="display:none">
      <h3>Not yet verified by this tool (v0.5 work)</h3>
      <p>The bundle still contains the underlying data — these checks are deferred to a future verifier release :</p>
      <ul>
        <li>per-event chain signatures in <code>raw/events.proto</code> (every <code>CarveEvent</code> carries its own ECDSA signature ; the v0.4 verifier doesn't iterate them)</li>
        <li>per-TSA-anchor RFC 3161 token validation against the QTSP certificate chain</li>
        <li>Bitcoin OTS anchor cross-check against a public Bitcoin block explorer</li>
      </ul>
    </div>
  </div>

  <p class="source-note">
    Verifier source : <a href="https://github.com/aryamind-tech/carvetrace-verify-wasm">github.com/aryamind-tech/carvetrace-verify-wasm</a>
    · Apache 2.0
  </p>

<script type="module">
// ----- embedded wasm-bindgen web glue -----
const __WASM_BASE64 = "${wasmBase64}";

// Decode WASM bytes once.
const __wasmBytes = Uint8Array.from(atob(__WASM_BASE64), c => c.charCodeAt(0));

// ----- inlined wasm-bindgen web glue (produced by wasm-pack --target web) -----
${webGlueJs.replace(/^export\s+/gm, "").replace(/export\s*\{[^}]*\};?/g, "")}

// ----- initialize WASM from inlined bytes (skips the default fetch path that file:// blocks) -----
await __wbg_init({module_or_path: __wasmBytes});

// ----- minimal ZIP reader (deflate via browser-built-in DecompressionStream) -----
const SIG_EOCD = 0x06054b50, SIG_CDH = 0x02014b50, SIG_LFH = 0x04034b50;
const u16 = (b,o) => b[o]|(b[o+1]<<8);
const u32 = (b,o) => (b[o]|(b[o+1]<<8)|(b[o+2]<<16)|(b[o+3]<<24))>>>0;

async function readZipEntries(zip) {
  let off = -1;
  for (let p = zip.length - 22; p >= Math.max(0, zip.length - 65557); p--) {
    if (u32(zip, p) === SIG_EOCD) { off = p; break; }
  }
  if (off < 0) throw new Error("ZIP EOCD signature not found");
  const cdEntries = u16(zip, off+10);
  let cdOff = u32(zip, off+16);
  const entries = new Map();
  for (let i = 0; i < cdEntries; i++) {
    if (u32(zip, cdOff) !== SIG_CDH) throw new Error("CDH at entry " + i);
    const method = u16(zip, cdOff+10);
    const csz = u32(zip, cdOff+20);
    const fnLen = u16(zip, cdOff+28);
    const exLen = u16(zip, cdOff+30);
    const cmLen = u16(zip, cdOff+32);
    const lfhOff = u32(zip, cdOff+42);
    const name = new TextDecoder().decode(zip.subarray(cdOff+46, cdOff+46+fnLen));
    cdOff += 46 + fnLen + exLen + cmLen;
    if (u32(zip, lfhOff) !== SIG_LFH) throw new Error("LFH for " + name);
    const dataOff = lfhOff + 30 + u16(zip, lfhOff+26) + u16(zip, lfhOff+28);
    const compressed = zip.subarray(dataOff, dataOff+csz);
    let body;
    if (method === 0) body = compressed.slice();
    else if (method === 8) {
      const ds = new DecompressionStream("deflate-raw");
      const w = ds.writable.getWriter(); w.write(compressed); w.close();
      const r = ds.readable.getReader();
      const chunks = []; let total = 0;
      for (;;) { const {value,done} = await r.read(); if (done) break; chunks.push(value); total += value.length; }
      body = new Uint8Array(total); let o = 0; for (const c of chunks) { body.set(c, o); o += c.length; }
    } else throw new Error("unsupported ZIP method " + method + " on " + name);
    entries.set(name, body);
  }
  return entries;
}

async function sha256Hex(b) {
  const h = await crypto.subtle.digest("SHA-256", b);
  return [...new Uint8Array(h)].map(x => x.toString(16).padStart(2,"0")).join("");
}

async function verifyBundle(zipBytes, publicKeyPem) {
  const checks = [], failures = [];
  let entries, manifest;
  try { entries = await readZipEntries(zipBytes); }
  catch (e) { return { ok: false, checks, failures: ["ZIP parse failed: " + e.message], entries: [], manifest: null }; }

  if (!publicKeyPem) {
    const k = entries.get("verification/public-key.pem");
    if (k) publicKeyPem = new TextDecoder().decode(k);
  }
  if (!publicKeyPem) return { ok: false, checks, failures: ["no public key (and bundle's verification/public-key.pem missing)"], entries: [], manifest: null };

  const mBytes = entries.get("manifest.json");
  const sBytes = entries.get("bundle.sig");
  if (!mBytes) return { ok: false, checks, failures: ["manifest.json missing"], entries: [...entries.keys()], manifest: null };
  if (!sBytes) return { ok: false, checks, failures: ["bundle.sig missing"], entries: [...entries.keys()], manifest: null };

  const sigResult = verify_ecdsa_p256_der(mBytes, sBytes, publicKeyPem);
  if (sigResult === "OK") checks.push("manifest.signature : OK");
  else return { ok: false, checks, failures: ["manifest.signature INVALID — " + sigResult], entries: [...entries.keys()], manifest: null };

  manifest = JSON.parse(new TextDecoder().decode(mBytes));
  let matched = 0;
  for (const fe of manifest.files) {
    const declared = (fe.sha256 || "").replace(/^sha256:/, "");
    const body = entries.get(fe.path);
    if (!body) { failures.push("declared file missing: " + fe.path); continue; }
    if (body.length !== fe.size_bytes) { failures.push("size mismatch on " + fe.path); continue; }
    const actual = await sha256Hex(body);
    if (actual.toLowerCase() !== declared.toLowerCase()) { failures.push("sha256 mismatch on " + fe.path); continue; }
    matched++;
  }
  checks.push(\`files : \${matched}/\${manifest.files.length} match manifest\`);

  const reportProto = entries.get("report.proto");
  if (reportProto) {
    const rv = verify_v03_report(reportProto, publicKeyPem);
    if (rv && rv.result === "VERIFIED") checks.push(\`embedded report attestation : OK (\${rv.type})\`);
    else failures.push("embedded report attestation INVALID — " + (rv?.reason || rv?.detail || "unknown"));
  } else {
    checks.push("embedded report attestation : SKIPPED (report.proto absent)");
  }

  return {
    ok: failures.length === 0,
    checks, failures, manifest,
    entries: [...entries.entries()].map(([path, b]) => ({path, size: b.length})),
  };
}

// ----- UI wiring -----
const drop = document.getElementById("drop");
const picker = document.getElementById("picker");
const pubkeyInput = document.getElementById("pubkey-input");
const result = document.getElementById("result");
const resultTitle = document.getElementById("result-title");
const resultChecks = document.getElementById("result-checks");
const fileTable = document.getElementById("file-table");
const fileTbody = document.getElementById("file-tbody");
const scopeBlock = document.getElementById("scope-block");

["dragenter","dragover","drop"].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); ev.stopPropagation(); }));
drop.addEventListener("dragover", () => drop.classList.add("dragover"));
drop.addEventListener("dragleave", () => drop.classList.remove("dragover"));
drop.addEventListener("drop", async e => { drop.classList.remove("dragover"); if (e.dataTransfer.files[0]) await handleFile(e.dataTransfer.files[0]); });
picker.addEventListener("change", async () => { if (picker.files[0]) await handleFile(picker.files[0]); });

function formatBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1024*1024) return (n/1024).toFixed(1) + " KB";
  return (n/(1024*1024)).toFixed(2) + " MB";
}

async function handleFile(file) {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const pubKey = (pubkeyInput.value || "").trim();
  const verdict = await verifyBundle(bytes, pubKey || null);
  renderResult(verdict);
}

function renderResult(v) {
  result.style.display = "block";
  result.className = "result " + (v.ok ? "ok" : "fail");
  resultTitle.textContent = v.ok ? "VERIFIED" : "FAILED";
  resultChecks.innerHTML = "";
  for (const c of v.checks) { const li = document.createElement("li"); li.className = "pass"; li.textContent = c; resultChecks.appendChild(li); }
  for (const f of v.failures) { const li = document.createElement("li"); li.className = "fail"; li.textContent = f; resultChecks.appendChild(li); }
  scopeBlock.style.display = v.ok ? "block" : "none";
  if (v.manifest && Array.isArray(v.entries) && v.entries.length > 0) {
    fileTable.style.display = "table";
    const decl = new Map(v.manifest.files.map(f => [f.path, true]));
    fileTbody.innerHTML = "";
    for (const e of v.entries) {
      const tr = document.createElement("tr");
      tr.innerHTML = \`<td class="mono">\${e.path}</td><td>\${formatBytes(e.size)}</td><td>\${decl.has(e.path) ? "hash matches manifest" : (e.path === "manifest.json" ? "signed" : (e.path === "bundle.sig" ? "signature" : "not declared"))}</td>\`;
      fileTbody.appendChild(tr);
    }
  } else {
    fileTable.style.display = "none";
  }
}
</script>
</body>
</html>
`;

// Write to stdout by default ; --out <path> to write to file.
const outIdx = process.argv.indexOf("--out");
if (outIdx >= 0 && process.argv[outIdx + 1]) {
  writeFileSync(process.argv[outIdx + 1], html);
  console.error(`wrote ${process.argv[outIdx + 1]} (${html.length} bytes)`);
} else {
  process.stdout.write(html);
}
