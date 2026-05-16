/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Static-asset smoke test for the verify.carvetrace.com evidence-summary panel
 * (D53.4 / 09.17 Phase 4). Validates:
 *
 *  - The HTML file exists and contains the canonical D53.2 section IDs the
 *    main.js renderer writes into (verdict, header-body, custody-body,
 *    checks-body, attribution, warnings, footer-build).
 *  - The print-pdf and copy-url action buttons are present.
 *  - The verifier-metadata footer is present.
 *  - main.js exists and references the relevant DOM IDs.
 *
 * Pure Node.js (no JSDOM, no Playwright) so this runs without npm-installing
 * a browser engine. The full interactive path is documented as a manual
 * recipe in EXECUTION_NOTES.md per D53.9.
 *
 * Invoke: `node tests/web/index.test.js`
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

// Required DOM IDs the main.js renderer writes into (D53.2).
const requiredIds = [
  "evidence",
  "actions",
  "verdict",
  "verdict-label",
  "verdict-detail",
  "header-body",
  "custody-body",
  "checks-body",
  "attribution",
  "attribution-text",
  "warnings",
  "warnings-list",
  "print-pdf",
  "copy-url",
  "footer-build",
];
for (const id of requiredIds) {
  check(
    "index.html has #" + id,
    html.includes('id="' + id + '"'),
    "missing id attribute",
  );
}

// Section headings for D53.2 content surface.
const requiredHeadings = [
  "Cryptographic Evidence Summary",
  "Chain of Custody",
  "Cryptographic Verification",
  "Verification Trust Model",
];
for (const h of requiredHeadings) {
  check("index.html contains heading: " + h, html.includes(h));
}

// Visual discipline — must declare the design-system sans-serif stack
// (Inter primary), must not introduce gradients / dashboard chrome.
// (Replaces the legacy D53.3 serif assertion as of the Vercel-grade
// redesign; the editorial pass adds an elevated-card surface so the
// box-shadow-free assertion is scoped to the legacy #evidence selector
// rather than the whole stylesheet.)
check(
  "index.html declares Inter as primary body font",
  html.includes("Inter"),
);
check(
  "index.html does not use linear-gradient (visual discipline)",
  !html.includes("linear-gradient"),
);
check(
  "index.html does not use box-shadow on the evidence panel",
  !/#evidence[^}]*box-shadow/.test(html),
);

// CARVETRACE.WASM.EDITORIAL — branded header band with split wordmark.
check(
  "index.html contains the branded header band",
  html.includes('class="brand-header"'),
);
check(
  "index.html splits the wordmark into Carve + Trace spans",
  html.includes('brand-wordmark__carve') && html.includes('brand-wordmark__trace'),
);
check(
  "index.html declares the brand tagline",
  html.includes('Cryptographic evidence verifier'),
);

// Verifier-metadata footer (D53.4).
check(
  "index.html contains the verifier-footer block",
  html.includes("verifier-footer"),
);
check(
  "index.html declares the CTP spec version in footer",
  html.includes("CTP_SPEC v1.1.2"),
);

// main.js: print handler wired to window.print.
check(
  "main.js wires print-pdf to window.print()",
  /printBtn\.addEventListener\([^\)]*\).*window\.print\(/s.test(main),
);

// main.js: writes to the expected DOM IDs.
const usedIds = [
  "verdict",
  "header-body",
  "custody-body",
  "checks-body",
  "attribution",
  "warnings",
];
for (const id of usedIds) {
  check(
    "main.js references getElementById(\"" + id + "\")",
    main.includes('getElementById("' + id + '")'),
  );
}

// CSP / privacy invariants — no telemetry / external script tags.
check(
  "index.html keeps connect-src constrained (no external endpoints)",
  /connect-src 'self'/.test(html),
);
check(
  "index.html does not load external scripts",
  !/script[^>]*src="https?:/.test(html),
);

// 07.03 Phase 2 — external stylesheet must be linked, not just inline.
check(
  "index.html links to ./style.css",
  /<link[^>]*rel="stylesheet"[^>]*href="\.\/style\.css"/.test(html),
);
check(
  "web/style.css exists alongside index.html",
  fs.existsSync(path.join(webDir, "style.css")),
);

// 07.03 Phase 6 — conversion CTA block must be present.
const requiredCtaIds = ["cta", "cta-spec", "cta-brand", "cta-witness"];
for (const id of requiredCtaIds) {
  check(
    "index.html has CTA #" + id,
    html.includes('id="' + id + '"'),
    "missing CTA anchor",
  );
}

// 07.03 Phase 7 — both bundled samples (valid + tampered) must be present
// so the page never sends a visitor to a 404.
check(
  "web/sample-payments.ctp present",
  fs.existsSync(path.join(webDir, "sample-payments.ctp")),
);
check(
  "web/sample-payments-tampered.ctp present",
  fs.existsSync(path.join(webDir, "sample-payments-tampered.ctp")),
);
check(
  "index.html links the valid sample",
  /href="\.\/sample-payments\.ctp"/.test(html),
);
check(
  "index.html links the tampered sample",
  /href="\.\/sample-payments-tampered\.ctp"/.test(html),
);

if (failures > 0) {
  console.error("\n" + failures + " assertion(s) failed");
  process.exit(1);
}
console.log("\nAll checks passed.");
