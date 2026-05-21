/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 */

/*
 * verify.carvetrace.com "no outbound network" trust assertion (D-WASM).
 *
 * Customer-facing trust statement on the site is "verification runs
 * entirely in your browser; your file never leaves your device." The
 * Content Security Policy in index.html enforces `connect-src 'self'`
 * which is the load-bearing protection, but a regression that loosens
 * CSP (or that adds an external <link> / <img src> / <script src>) would
 * still be a trust failure even if `fetch()` is contained.
 *
 * This test loads the deployed page in a real Chromium browser via
 * Playwright, intercepts every outbound request, and FAILS the deploy
 * if any request targets a URL outside the page's own origin.
 *
 * Same-origin (http://127.0.0.1:PORT/) requests are expected and OK —
 * the page loads its own JS, CSS, WASM, and the sample-payments fixtures
 * from the same static origin. data: and blob: URIs are also OK (these
 * are in-memory, never reach the network).
 *
 * Exit codes: 0 = clean (PASS), non-zero = at least one outbound request
 * leaked (FAIL, blocks the deploy).
 *
 * Why a separate test from canary.js: canary.js verifies WASM verdict
 * correctness against the shared fixture corpus (it imports the WASM
 * directly as a Node module, no browser). This file verifies the
 * deployed page's network behaviour (it must use a real browser to
 * exercise CSP, <link>/<img>/<script> tags, and the dynamic WASM fetch).
 */

"use strict";

const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");

const WEB_DIR = path.resolve(__dirname, "..", "..", "web");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".ctp": "application/octet-stream",
  ".json": "application/json",
  ".ico": "image/x-icon",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".woff2": "font/woff2",
};

function startStaticServer(rootDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      let urlPath = decodeURIComponent(req.url.split("?")[0]);
      if (urlPath === "/" || urlPath === "") urlPath = "/index.html";
      const filePath = path.join(rootDir, urlPath);
      // Path-traversal guard.
      if (!filePath.startsWith(rootDir + path.sep) && filePath !== rootDir) {
        res.writeHead(403);
        res.end("forbidden");
        return;
      }
      fs.stat(filePath, (err, stat) => {
        if (err || !stat.isFile()) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        const ext = path.extname(filePath).toLowerCase();
        res.writeHead(200, {
          "Content-Type": MIME[ext] || "application/octet-stream",
          "Content-Length": stat.size,
        });
        fs.createReadStream(filePath).pipe(res);
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function main() {
  let playwright;
  try {
    playwright = require("playwright");
  } catch {
    console.error(
      "ERROR: playwright is not installed. CI is expected to run:\n" +
        "  npm install --no-save playwright\n" +
        "  npx playwright install --with-deps chromium",
    );
    process.exit(2);
  }

  if (!fs.existsSync(path.join(WEB_DIR, "pkg", "carvetrace_verify_wasm.js"))) {
    console.error(
      "ERROR: web/pkg/carvetrace_verify_wasm.js is missing. The deploy workflow " +
        "builds the WASM bundle into web/pkg/ before running this test; " +
        "ensure that step ran (wasm-pack build --target web --out-dir web/pkg).",
    );
    process.exit(2);
  }

  const server = await startStaticServer(WEB_DIR);
  const port = server.address().port;
  const origin = `http://127.0.0.1:${port}`;

  const offending = []; // requests that violate the no-outbound rule

  const browser = await playwright.chromium.launch({ headless: true });
  const context = await browser.newContext();
  const page = await context.newPage();

  page.on("request", (request) => {
    const url = request.url();
    if (url.startsWith(origin + "/")) return; // same-origin static asset
    if (url.startsWith("data:")) return;
    if (url.startsWith("blob:")) return;
    // about:blank fires once before navigation; ignore.
    if (url === "about:blank") return;
    offending.push({ url, resourceType: request.resourceType() });
  });

  // 1. Navigate and wait for the page + its async WASM init.
  await page.goto(origin + "/", { waitUntil: "load", timeout: 15_000 });

  // 2. Give the dynamic WASM import + any onLoad-scheduled work a window
  //    to fire. main.js does a top-level async import of the WASM module;
  //    we want anything it triggers to have happened by the time we
  //    snapshot the request log.
  await page.waitForLoadState("networkidle", { timeout: 15_000 });

  // 3. Simulate the user actually using the page: pick the bundled sample
  //    fixture and trigger verification. This is the realistic worst-case
  //    for accidental outbound calls (e.g. someone adds an analytics ping
  //    on verdict).
  // The pre-2026-05-21 sample was sample-payments.ctp ; the .ctp landing
  // surface was retired in that cleanup, and the bundle sample is now what
  // the browser verifier actually accepts. The network-leak surface is the
  // same regardless of the fixture chosen — we just need a real verification
  // round-trip after page load.
  const sampleFile = path.join(WEB_DIR, "sample-evidence-bundle.zip");
  if (fs.existsSync(sampleFile)) {
    const picker = await page.$("#picker");
    if (picker) {
      await picker.setInputFiles(sampleFile);
      // Wait for the bundle-result banner to populate, then settle the network.
      await page.waitForFunction(
        () => {
          const v = document.querySelector("#bundle-verdict-label");
          return v && v.textContent && v.textContent.trim().length > 0;
        },
        { timeout: 10_000 },
      );
      await page.waitForLoadState("networkidle", { timeout: 5_000 });
    }
  }

  await browser.close();
  server.close();

  if (offending.length > 0) {
    console.error(
      `FAIL: ${offending.length} outbound network request(s) leaked from the deployed page:`,
    );
    for (const r of offending) {
      console.error(`  [${r.resourceType}] ${r.url}`);
    }
    console.error(
      "\nThe customer-facing trust statement is 'verification runs entirely " +
        "in your browser.' Any cross-origin request blocks the deploy. " +
        "Check the latest changes to web/index.html, web/main.js, and " +
        "web/style.css for newly added external assets.",
    );
    process.exit(1);
  }

  console.log(
    `PASS: zero outbound network requests after page load + verify cycle.`,
  );
  process.exit(0);
}

main().catch((err) => {
  console.error("ERROR:", err);
  process.exit(2);
});
