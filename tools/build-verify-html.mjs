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
 *     __wbg_init({module_or_path: Uint8Array}) (skips the default fetch
 *     loader that file:// blocks)
 *   - a styled brand surface that mirrors verify.carvetrace.com so an
 *     auditor unpacking the bundle sees the SAME UI as the public site
 *     (same teal header band + split wordmark, same card layout, same
 *     verdict palette, same "Not yet verified" scope block)
 *
 * Output : write verify.html to the path passed via --out (defaults to
 * stdout). The output is committed into carvetrace-cli's
 * src/main/resources/verification-kit/ so the BundleBuilder embeds it
 * verbatim in every generated evidence bundle.
 *
 * Re-run this script whenever the WASM crate OR the brand styling
 * changes :
 *   wasm-pack build --target web --release --out-dir pkg-web -- --features wasm
 *   node tools/build-verify-html.mjs --out ../carvetrace-cli/src/main/resources/verification-kit/verify.html
 *
 * The reason we pre-generate instead of inlining at bundle-build time :
 * keeps the cli's Maven build free of cargo/wasm-pack/Node dependencies.
 * Operators who clone carvetrace-cli alone can build bundles without
 * touching Rust.
 *
 * Brand-parity note : the design tokens below were copied from
 * web/style.css :root vars on 2026-05-20. Webfonts (Inter, JetBrains
 * Mono) are NOT embedded here — bundled-mode falls back to the system
 * sans/mono stack so we keep the file under 1 MB. The live site loads
 * the woff2 files from web/fonts/. If you re-style the live site, mirror
 * the changes here.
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
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'">
<meta http-equiv="X-Content-Type-Options" content="nosniff">
<meta http-equiv="Referrer-Policy" content="no-referrer">
<style>
  /* ---------------------------------------------------------------------
   * Brand tokens — copied from carvetrace-verify-wasm/web/style.css :root
   * on 2026-05-20. Kept in sync manually : if you change the live site
   * palette, re-run tools/build-verify-html.mjs to refresh bundled UI.
   * ------------------------------------------------------------------- */
  :root {
    --color-bg: #ffffff;
    --color-page: #fafafa;
    --color-fg: #0a0a0a;
    --color-fg-secondary: #666666;
    --color-fg-tertiary: #737373;
    --color-border: #eaeaea;
    --color-border-strong: #e5e5e5;
    --color-border-soft: #f0f0f0;
    --color-surface-hover: #fafafa;
    --color-success: #0a7c3a;
    --color-success-bg: #f0fdf4;
    --color-error: #cf222e;
    --color-error-bg: #fef2f2;
    --color-warning: #9a6700;
    --color-warning-bg: #fffbeb;
    --color-brand: #0d4f4f;
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    --font-mono: ui-monospace, "SF Mono", "Menlo", "Consolas", monospace;
    --space-1: 4px;
    --space-2: 8px;
    --space-3: 12px;
    --space-4: 16px;
    --space-5: 20px;
    --space-6: 24px;
    --space-8: 32px;
    --space-10: 40px;
  }

  *, *::before, *::after { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  html {
    background: var(--color-page);
    color: var(--color-fg);
    font-family: var(--font-sans);
    font-size: 15px;
    line-height: 1.55;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
  }
  body { background: var(--color-page); color: var(--color-fg); }
  code, .mono { font-family: var(--font-mono); font-size: 13px; }
  a {
    color: var(--color-fg);
    text-decoration: underline;
    text-decoration-color: #d4d4d4;
    text-underline-offset: 3px;
  }
  a:hover { text-decoration-color: var(--color-brand); }

  /* ---------- Brand header band (mirrors live site) ---------- */
  .brand-header {
    background: var(--color-brand);
    color: #ffffff;
    padding: 24px 0;
    border-bottom: 1px solid rgba(0, 0, 0, 0.05);
  }
  .brand-header__inner {
    max-width: 760px;
    margin: 0 auto;
    padding: 0 24px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 48px;
  }
  .brand-wordmark {
    font-size: 22px;
    letter-spacing: -0.01em;
    line-height: 1;
    color: #ffffff;
  }
  .brand-wordmark__carve { font-weight: 400; }
  .brand-wordmark__trace { font-weight: 700; }
  .brand-tagline {
    font-size: 13px;
    opacity: 0.85;
    color: #ffffff;
  }

  /* ---------- Centred content column ---------- */
  main.content {
    max-width: 760px;
    margin: 0 auto;
    padding: 48px 24px;
  }
  .intro {
    color: var(--color-fg-secondary);
    font-size: 15px;
    margin: 0 0 var(--space-6);
  }
  .offline-badge {
    display: inline-block;
    font-size: 12px;
    font-weight: 600;
    color: var(--color-brand);
    background: #e6f0f0;
    padding: 2px 8px;
    border-radius: 4px;
    margin-left: var(--space-2);
    letter-spacing: 0.02em;
  }

  /* ---------- Card primitive ---------- */
  .card {
    background: var(--color-bg);
    border: 1px solid var(--color-border);
    border-radius: 10px;
    padding: 32px;
    margin-bottom: 24px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04), 0 1px 3px rgba(0, 0, 0, 0.03);
  }

  /* ---------- Drop zone ---------- */
  .drop {
    display: block;
    border: 1.5px dashed #d4d4d4;
    border-radius: 10px;
    padding: 48px 32px;
    text-align: center;
    cursor: pointer;
    background: var(--color-bg);
    transition: background 120ms ease, border-color 120ms ease;
    margin-bottom: 24px;
  }
  .drop:hover { background: var(--color-surface-hover); border-color: var(--color-brand); }
  .drop.dragover { border-color: var(--color-brand); background: var(--color-surface-hover); }
  .drop strong {
    display: block;
    font-size: 16px;
    font-weight: 600;
    color: var(--color-fg);
    margin-bottom: var(--space-1);
  }
  .drop p { margin: 0; color: var(--color-fg-secondary); font-size: 14px; }
  .drop input { display: none; }

  /* ---------- Optional public-key card ---------- */
  .pubkey-card { padding: var(--space-4); }
  .pubkey-card summary {
    cursor: pointer;
    font-weight: 500;
    font-size: 14px;
    color: var(--color-fg);
  }
  .pubkey-card .pubkey-body { margin-top: var(--space-3); }
  .pubkey-card .pubkey-hint { font-size: 12px; color: #525252; margin-bottom: var(--space-2); }
  .pubkey-card textarea {
    width: 100%;
    font-family: var(--font-mono);
    font-size: 11px;
    padding: var(--space-2);
    border: 1px solid #d4d4d4;
    border-radius: 4px;
    resize: vertical;
    background: var(--color-page);
    box-sizing: border-box;
  }
  .privacy {
    margin-top: var(--space-3);
    font-size: 13px;
    color: var(--color-fg-secondary);
    text-align: center;
  }

  /* ---------- Verdict banner (mirrors live .verdict) ---------- */
  .bundle-verdict { padding: 32px 40px; }
  .bundle-verdict h2 {
    font-size: 14px;
    margin: 0 0 var(--space-3);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: #525252;
    font-weight: 600;
  }
  .verdict {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: 24px 32px;
    border: 2px solid var(--color-border-strong);
    border-radius: 12px;
    background: var(--color-bg);
    min-height: 96px;
    justify-content: center;
  }
  .verdict-header {
    display: flex;
    align-items: center;
    gap: 16px;
  }
  .verdict-icon {
    flex: 0 0 28px;
    width: 28px;
    height: 28px;
    font-size: 22px;
    line-height: 1;
    font-weight: 700;
  }
  .verdict-label {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.01em;
    line-height: 1.2;
  }
  .verdict-detail {
    color: #333333;
    font-size: 14px;
    line-height: 1.55;
  }
  .verdict.verified {
    border-color: var(--color-success);
    background: var(--color-success-bg);
  }
  .verdict.verified .verdict-label,
  .verdict.verified .verdict-icon { color: var(--color-success); }
  .verdict.failed {
    border-color: var(--color-error);
    background: var(--color-error-bg);
  }
  .verdict.failed .verdict-label,
  .verdict.failed .verdict-icon { color: var(--color-error); }

  /* ---------- Scope card + checks list ---------- */
  .bundle-scope { padding: var(--space-6) var(--space-8); }
  .bundle-scope h2 {
    font-size: 14px;
    margin: 0 0 var(--space-3);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: #525252;
    font-weight: 600;
  }
  .checks-list {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .checks-list li {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: var(--space-3) 0;
    border-bottom: 1px solid var(--color-border-soft);
    font-size: 14px;
  }
  .checks-list li:last-child { border-bottom: 0; }
  .check-name { color: var(--color-fg); }
  .check-badge {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    font-size: 13px;
    font-weight: 600;
  }
  .check-badge.pass { color: var(--color-success); }
  .check-badge.fail { color: var(--color-error); }
  .check-badge.skip { color: var(--color-fg-secondary); }
  .check-badge::before {
    display: inline-block;
    width: 16px;
    text-align: center;
    font-weight: 700;
  }
  .check-badge.pass::before { content: "✓"; }
  .check-badge.fail::before { content: "✗"; }
  .check-badge.skip::before { content: "○"; }

  /* ---------- Failures + deferred-scope blocks ---------- */
  .bundle-failures {
    margin-top: var(--space-4);
    padding: var(--space-3) var(--space-4);
    background: var(--color-error-bg);
    border-left: 3px solid var(--color-error);
    border-radius: 6px;
  }
  .bundle-failures h3 { font-size: 13px; margin: 0 0 var(--space-2); color: var(--color-error); }
  .bundle-failures ul { margin: 0; padding-left: var(--space-4); font-size: 13px; color: #7a1717; }

  .bundle-deferred {
    margin-top: var(--space-4);
    padding: var(--space-4);
    background: #fff7ed;
    border-radius: 6px;
    border-left: 3px solid #c2410c;
  }
  .bundle-deferred h3 {
    font-size: 13px;
    margin: 0 0 var(--space-2);
    color: #9a3412;
    text-transform: uppercase;
    letter-spacing: 0.3px;
  }
  .bundle-deferred .deferred-hint {
    font-size: 12px;
    color: #7c2d12;
    margin: 0 0 var(--space-2);
  }
  .bundle-deferred ul { margin: 0; padding-left: var(--space-4); font-size: 12px; color: #7c2d12; }
  .bundle-deferred li { margin-bottom: var(--space-1); }
  .bundle-deferred code {
    background: #fed7aa;
    padding: 1px 4px;
    border-radius: 2px;
    font-size: 11px;
    color: #7c2d12;
  }

  /* ---------- Bundle file table ---------- */
  .bundle-files { padding: var(--space-6) var(--space-8); }
  .bundle-files h2 {
    font-size: 14px;
    margin: 0 0 var(--space-3);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: #525252;
    font-weight: 600;
  }
  .bundle-file-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  .bundle-file-table th,
  .bundle-file-table td {
    text-align: left;
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--color-border-soft);
  }
  .bundle-file-table tr:last-child td { border-bottom: 0; }
  .bundle-file-table th {
    font-weight: 600;
    color: var(--color-fg-secondary);
    text-transform: uppercase;
    font-size: 10px;
    letter-spacing: 0.5px;
  }
  .bundle-file-table .mono { font-family: var(--font-mono); font-size: 12px; }
  .bundle-file-table .tabular { font-variant-numeric: tabular-nums; color: #525252; }
  .bundle-status.ok { color: var(--color-success); font-weight: 600; }
  .bundle-status.neutral { color: var(--color-fg-secondary); }

  /* ---------- Site footer (mirrors live) ---------- */
  footer.site-footer {
    max-width: 760px;
    margin: 64px auto var(--space-8);
    padding: 0 24px;
    text-align: center;
    font-size: 13px;
    color: #737373;
    line-height: 1.6;
  }
  footer.site-footer p { margin: var(--space-2) 0; }
  footer.site-footer a { color: #737373; text-decoration-color: #d4d4d4; }
  footer.site-footer a:hover { text-decoration-color: var(--color-brand); color: var(--color-brand); }

  /* ---------- Mobile ---------- */
  @media (max-width: 560px) {
    .brand-header__inner { flex-direction: column; align-items: flex-start; gap: 6px; }
    .brand-tagline { font-size: 12px; }
    main.content { padding: 32px 16px; }
    .card { padding: var(--space-5); }
    .drop { padding: 32px 20px; }
    .bundle-verdict, .bundle-scope, .bundle-files { padding: var(--space-5); }
    .verdict { padding: 20px 24px; }
    .verdict-label { font-size: 20px; }
    .bundle-file-table { font-size: 12px; }
    .bundle-file-table th, .bundle-file-table td { padding: var(--space-1) var(--space-2); }
  }
</style>
</head>
<body>
  <header class="brand-header">
    <div class="brand-header__inner">
      <div class="brand-wordmark">
        <span class="brand-wordmark__carve">Carve</span><span class="brand-wordmark__trace">Trace</span>
      </div>
      <div class="brand-tagline">Cryptographic evidence verifier <span class="offline-badge">OFFLINE</span></div>
    </div>
  </header>

  <main class="content">
    <p class="intro">
      Self-contained verifier for a CarveTrace evidence bundle. Drop the
      <code>.zip</code> below to verify its cryptographic integrity.
      <strong>Everything runs locally</strong> &mdash; this page makes no
      network requests after loading. Open your browser's network tab to
      confirm.
    </p>

    <label class="drop" id="drop">
      <strong>Drop bundle ZIP here</strong>
      <p>or click to choose a <code>.zip</code> file</p>
      <input type="file" id="picker" accept=".zip,application/zip">
    </label>

    <details class="pubkey-card card" id="pubkey-card">
      <summary>Producer public key (optional &mdash; auto-extracted from bundle)</summary>
      <div class="pubkey-body">
        <p class="pubkey-hint">
          Bundle ZIPs ship their own <code>verification/public-key.pem</code> ;
          the verifier extracts it automatically when this field is empty.
          Paste a <code>-----BEGIN PUBLIC KEY-----</code> PEM block here only
          if you want to verify against an externally-distributed key.
        </p>
        <textarea id="pubkey-input"
                  placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"
                  spellcheck="false"
                  rows="6"></textarea>
      </div>
    </details>

    <p class="privacy">🔒 No upload. No tracking. No network requests after page load. This page contains an embedded WebAssembly module and verifies entirely in your browser.</p>

    <!-- Bundle verification result. Hidden until the operator drops a file. -->
    <section id="bundle-result" hidden aria-live="polite">
      <section class="bundle-verdict card">
        <h2>Verdict</h2>
        <div class="verdict" id="verdict-banner">
          <div class="verdict-header">
            <span class="verdict-icon" id="verdict-icon" aria-hidden="true"></span>
            <span class="verdict-label" id="verdict-label"></span>
          </div>
          <span class="verdict-detail" id="verdict-detail"></span>
        </div>
      </section>

      <section class="bundle-scope card">
        <h2>Verification scope</h2>
        <ul class="checks-list" id="checks-list"></ul>
        <div class="bundle-failures" id="failures-block" hidden>
          <h3>Failures</h3>
          <ul id="failures-list"></ul>
        </div>
        <!-- Verdict honesty parity : same wording as the live site
             + the Java BundleVerificationResult.renderSummary(). -->
        <div class="bundle-deferred" id="deferred-block" hidden>
          <h3>Not yet verified by this tool (v0.5 work)</h3>
          <p class="deferred-hint">The bundle still contains the underlying data &mdash; these checks are deferred to a future verifier release :</p>
          <ul>
            <li>per-TSA-anchor RFC 3161 token validation against the QTSP certificate chain</li>
            <li>Bitcoin OTS anchor cross-check against a public Bitcoin block explorer</li>
          </ul>
        </div>
      </section>

      <section class="bundle-files card">
        <h2>Bundle contents</h2>
        <table class="bundle-file-table">
          <thead><tr><th>Path</th><th>Size</th><th>Status</th></tr></thead>
          <tbody id="files-tbody"></tbody>
        </table>
      </section>
    </section>
  </main>

  <footer class="site-footer">
    <p>
      CarveTrace Verifier &mdash; this page is a self-contained copy embedded in your evidence bundle.
    </p>
    <p>
      Same source as <a href="https://verify.carvetrace.com">verify.carvetrace.com</a> &middot;
      <a href="https://github.com/aryamind-tech/carvetrace-verify-wasm">github.com/aryamind-tech/carvetrace-verify-wasm</a> &middot;
      Apache 2.0
    </p>
  </footer>

<script type="module">
// ----- WASM bytes (base64-inlined so file:// works) -----
const __WASM_BASE64 = "${wasmBase64}";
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
  if (sigResult === "OK") checks.push({name: "manifest.signature", status: "pass", detail: "OK"});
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
  checks.push({
    name: "envelope files (SHA-256)",
    status: matched === manifest.files.length ? "pass" : "fail",
    detail: matched + "/" + manifest.files.length + " match manifest",
  });

  const reportProto = entries.get("report.proto");
  if (reportProto) {
    const rv = verify_v03_report(reportProto, publicKeyPem);
    if (rv && rv.result === "VERIFIED") checks.push({name: "embedded report attestation", status: "pass", detail: rv.type});
    else { checks.push({name: "embedded report attestation", status: "fail", detail: rv?.reason || rv?.detail || "unknown"}); failures.push("embedded report attestation INVALID — " + (rv?.reason || rv?.detail || "unknown")); }
  } else {
    checks.push({name: "embedded report attestation", status: "skip", detail: "report.proto absent"});
  }

  // CARVETRACE.FORGEABILITY Phase A.5 — per-event producer signature
  // authentication. Same as the live web bundle_verifier.js path.
  const eventsProtoForSig = entries.get("raw/events.proto");
  if (eventsProtoForSig) {
    const cs = verify_chain_signatures(eventsProtoForSig, publicKeyPem);
    if (cs && cs.result === "VERIFIED") {
      checks.push({name: "per-event chain signatures", status: "pass", detail: cs.events_authenticated + " event(s) authenticated"});
    } else {
      const detail = "chain_index=" + (cs?.chain_index ?? "?") + " — " + (cs?.reason || "unknown");
      checks.push({name: "per-event chain signatures", status: "fail", detail});
      failures.push("per-event chain signatures INVALID — " + detail);
    }
  } else {
    checks.push({name: "per-event chain signatures", status: "skip", detail: "raw/events.proto absent (older bundle format)"});
  }

  // Article 14 first-class binding (Piece 1.B). Re-derives "the human oversaw
  // THIS specific decision" prospect-side, not asserted by the producer.
  const eventsProto = entries.get("raw/events.proto");
  if (eventsProto) {
    const ov = verify_oversight_binding(eventsProto);
    if (ov && ov.result === "VERIFIED") {
      checks.push({name: "Article 14 oversight bindings", status: "pass", detail: ov.oversight_count + " HumanOversightEvent(s) bound to ai.inference"});
    } else {
      const detail = "chain_index=" + (ov?.chain_index ?? "?") + " — " + (ov?.reason || "unknown");
      checks.push({name: "Article 14 oversight bindings", status: "fail", detail});
      failures.push("Article 14 oversight binding INVALID — " + detail);
    }
  } else {
    checks.push({name: "Article 14 oversight bindings", status: "skip", detail: "raw/events.proto absent (older bundle format)"});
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
const resultPanel = document.getElementById("bundle-result");
const verdictBanner = document.getElementById("verdict-banner");
const verdictIcon = document.getElementById("verdict-icon");
const verdictLabel = document.getElementById("verdict-label");
const verdictDetail = document.getElementById("verdict-detail");
const checksList = document.getElementById("checks-list");
const failuresBlock = document.getElementById("failures-block");
const failuresList = document.getElementById("failures-list");
const deferredBlock = document.getElementById("deferred-block");
const filesTbody = document.getElementById("files-tbody");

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
  resultPanel.hidden = false;
  verdictBanner.className = "verdict " + (v.ok ? "verified" : "failed");
  verdictIcon.textContent = v.ok ? "✓" : "✗";
  verdictLabel.textContent = v.ok ? "VERIFIED" : "FAILED";
  verdictDetail.textContent = v.ok
    ? "The bundle envelope and embedded report attestation match the producer's signature."
    : (v.failures.length > 0 ? v.failures[0] : "One or more checks failed. See details below.");

  checksList.innerHTML = "";
  for (const c of v.checks) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.className = "check-name";
    name.textContent = c.name;
    const badge = document.createElement("span");
    badge.className = "check-badge " + c.status;
    badge.textContent = c.status === "pass" ? "OK" : (c.status === "fail" ? "FAILED" : c.detail);
    li.appendChild(name);
    li.appendChild(badge);
    checksList.appendChild(li);
  }

  failuresBlock.hidden = v.failures.length === 0;
  failuresList.innerHTML = "";
  for (const f of v.failures) {
    const li = document.createElement("li");
    li.textContent = f;
    failuresList.appendChild(li);
  }

  deferredBlock.hidden = !v.ok;

  filesTbody.innerHTML = "";
  if (v.manifest && Array.isArray(v.entries) && v.entries.length > 0) {
    const decl = new Map(v.manifest.files.map(f => [f.path, true]));
    for (const e of v.entries) {
      const tr = document.createElement("tr");
      const statusText = decl.has(e.path) ? "hash matches manifest"
        : (e.path === "manifest.json" ? "signed envelope"
        : (e.path === "bundle.sig" ? "envelope signature"
        : "not declared"));
      const statusClass = decl.has(e.path) || e.path === "manifest.json" || e.path === "bundle.sig" ? "ok" : "neutral";
      tr.innerHTML = '<td class="mono">' + e.path + '</td><td class="tabular">' + formatBytes(e.size) + '</td><td class="bundle-status ' + statusClass + '">' + statusText + '</td>';
      filesTbody.appendChild(tr);
    }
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
