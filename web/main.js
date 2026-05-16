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

import init, { verify_ctp } from "./pkg/carvetrace_verify_wasm.js";

const drop = document.getElementById("drop");
const picker = document.getElementById("picker");
const evidence = document.getElementById("evidence");
const actions = document.getElementById("actions");
const verdict = document.getElementById("verdict");
const verdictIcon = document.getElementById("verdict-icon");
const verdictLabel = document.getElementById("verdict-label");
const verdictDetail = document.getElementById("verdict-detail");
const headerBody = document.getElementById("header-body");
const custodyBody = document.getElementById("custody-body");
const checksBody = document.getElementById("checks-body");
const attribution = document.getElementById("attribution");
const attributionText = document.getElementById("attribution-text");
const warningsBox = document.getElementById("warnings");
const warningsList = document.getElementById("warnings-list");
const printBtn = document.getElementById("print-pdf");
const copyUrlBtn = document.getElementById("copy-url");
const footerBuild = document.getElementById("footer-build");

// Footer build identifier — pulled from the script's URL so a deploy that
// adds a ?build=<sha> query string surfaces it for auditor reproducibility.
// Falls back to "unknown" when the URL has no ?build= param, which is what
// local file:// loads will see.
(function setBuildFooter() {
  try {
    const scriptEl = document.currentScript ||
      document.querySelector('script[src*="main.js"]');
    const src = scriptEl ? scriptEl.src : window.location.href;
    const url = new URL(src, window.location.href);
    const build = url.searchParams.get("build");
    if (build) {
      footerBuild.textContent = build;
    }
  } catch (e) {
    /* footer.build stays "unknown" */
  }
})();

let wasmReady = init().catch((e) => {
  console.error("WASM init failed", e);
});

function preventDefault(event) {
  event.preventDefault();
  event.stopPropagation();
}

["dragenter", "dragover", "drop"].forEach((evt) => {
  drop.addEventListener(evt, preventDefault);
});

["dragenter", "dragover"].forEach((evt) => {
  drop.addEventListener(evt, () => drop.classList.add("dragover"));
});

["dragleave", "drop"].forEach((evt) => {
  drop.addEventListener(evt, () => drop.classList.remove("dragover"));
});

drop.addEventListener("drop", async (event) => {
  if (!event.dataTransfer.files.length) return;
  await handleFile(event.dataTransfer.files[0]);
});

picker.addEventListener("change", async () => {
  if (!picker.files.length) return;
  await handleFile(picker.files[0]);
});

printBtn.addEventListener("click", () => {
  // window.print() is the robust path: every major browser exposes
  // "Save as PDF" as a destination; no extra JS dependencies; the @media
  // print stylesheet already strips drop-zone / actions / site-footer.
  window.print();
});

copyUrlBtn.addEventListener("click", async () => {
  const url = window.location.href;
  try {
    await navigator.clipboard.writeText(url);
    const original = copyUrlBtn.textContent;
    copyUrlBtn.textContent = "Copied!";
    setTimeout(() => { copyUrlBtn.textContent = original; }, 1500);
  } catch (e) {
    window.prompt("Copy this URL:", url);
  }
});

async function handleFile(file) {
  await wasmReady;
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  const fileSha = await sha256Hex(bytes);
  let result;
  try {
    result = verify_ctp(bytes);
  } catch (e) {
    result = {
      result: "ERROR",
      checks: { file_format: "FAIL" },
      failure: { check: "file_format", reason: String(e), attribution: "wasm" },
      subject: {},
      warnings: [],
      events_verified: 0,
    };
  }
  renderEvidence(file.name, fileSha, result);
}

async function sha256Hex(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function groupHex(hex) {
  let out = "";
  for (let i = 0; i < hex.length; i++) {
    if (i > 0 && i % 8 === 0) out += " ";
    out += hex.charAt(i);
  }
  return out;
}

function formatHlc(hlc) {
  // Proto3 default for an unset i64 is 0. The Rust verifier hands us 0 in
  // that case; we surface an em-dash rather than the legacy "(unset)" string
  // so the absence is visually consistent with other no-data cells.
  if (!hlc) return "—";
  try {
    return new Date(hlc).toISOString();
  } catch (e) {
    return String(hlc);
  }
}

// --------------------------------------------------------------------------
// Design-system primitives
// --------------------------------------------------------------------------

// Inline SVG icons — sized 16x16 unless otherwise stated. Kept as raw markup
// (rather than imported assets) because CSP forbids external resources and
// the icon count is small enough that runtime cost is negligible.
const SVG_ICONS = {
  checkCircle:
    '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
    '<circle cx="8" cy="8" r="7" fill="#0a7c3a"/>' +
    '<path d="M4.5 8.3l2.3 2.2 4.7-4.7" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" fill="none"/>' +
    '</svg>',
  xCircle:
    '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
    '<circle cx="8" cy="8" r="7" fill="#cf222e"/>' +
    '<path d="M5.3 5.3l5.4 5.4M10.7 5.3l-5.4 5.4" stroke="#ffffff" stroke-width="1.6" stroke-linecap="round"/>' +
    '</svg>',
  triangleWarn:
    '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
    '<path d="M8 1.5l7 12H1z" fill="#9a6700"/>' +
    '<rect x="7.25" y="5.5" width="1.5" height="4.5" fill="#ffffff"/>' +
    '<rect x="7.25" y="11" width="1.5" height="1.5" fill="#ffffff"/>' +
    '</svg>',
  verdictCheck:
    '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="10.5" fill="#0a7c3a"/>' +
    '<path d="M7 12.2l3.4 3.3 7-7" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>' +
    '</svg>',
  verdictX:
    '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="10.5" fill="#cf222e"/>' +
    '<path d="M8 8l8 8M16 8l-8 8" stroke="#ffffff" stroke-width="2" stroke-linecap="round"/>' +
    '</svg>',
  verdictWarn:
    '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">' +
    '<path d="M12 2.5l10.5 18h-21z" fill="#9a6700"/>' +
    '<rect x="11.1" y="8.5" width="1.8" height="7" fill="#ffffff"/>' +
    '<rect x="11.1" y="16.6" width="1.8" height="2" fill="#ffffff"/>' +
    '</svg>',
};

// Render a PASS/FAIL/SKIP badge as inline SVG icon + label text. Returns an
// HTMLSpanElement so the caller can append it directly into a list item.
function renderCheckBadge(status) {
  const span = document.createElement("span");
  span.className = "check-badge";
  let icon = SVG_ICONS.triangleWarn;
  let label = "Skip";
  let cls = "skip";
  if (status === "PASS") {
    icon = SVG_ICONS.checkCircle;
    label = "Pass";
    cls = "pass";
  } else if (status === "FAIL") {
    icon = SVG_ICONS.xCircle;
    label = "Fail";
    cls = "fail";
  }
  span.classList.add(cls);
  // Build the badge via a template; the SVG markup is constant and trusted,
  // the status label is constant per branch.
  span.innerHTML = icon + '<span class="check-label">' + label + "</span>";
  return span;
}

// Append a two-column evidence row. `valueHtml` is trusted internal markup
// (built from sanitised strings or groupHex output); user-controlled fields
// must go through rowAppendText instead.
function rowAppend(tbody, label, valueHtml) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  th.textContent = label;
  const td = document.createElement("td");
  td.innerHTML = valueHtml;
  tr.appendChild(th);
  tr.appendChild(td);
  tbody.appendChild(tr);
}

function rowAppendText(tbody, label, valueText) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  th.textContent = label;
  const td = document.createElement("td");
  td.textContent = valueText;
  tr.appendChild(th);
  tr.appendChild(td);
  tbody.appendChild(tr);
}

// Render the verdict header — SVG icon + H2-styled label + supporting prose.
function renderVerdict(r) {
  // Reset state.
  verdict.className = "verdict";
  let verdictClass = "error";
  let verdictIconMarkup = SVG_ICONS.verdictWarn;
  let verdictLabelText = "ERROR";
  let verdictDetailText = "Verification could not run to completion.";
  if (r.result === "VERIFIED") {
    verdictClass = "verified";
    verdictIconMarkup = SVG_ICONS.verdictCheck;
    verdictLabelText = "Verified";
    verdictDetailText = "All cryptographic checks passed.";
  } else if (r.result === "FAILED") {
    verdictClass = "failed";
    verdictIconMarkup = SVG_ICONS.verdictX;
    verdictLabelText = "Failed";
    verdictDetailText = r.failure
      ? r.failure.reason
      : "One or more cryptographic checks failed.";
  } else {
    verdictLabelText = "Error";
  }
  verdict.classList.add(verdictClass);
  verdictIcon.innerHTML = verdictIconMarkup;
  verdictLabel.textContent = verdictLabelText;
  verdictDetail.textContent = verdictDetailText;
}

function renderEvidence(fileName, fileShaHex, r) {
  evidence.classList.add("shown");
  actions.classList.add("shown");

  renderVerdict(r);

  // Header table.
  headerBody.innerHTML = "";
  rowAppendText(headerBody, "File analyzed", fileName);
  rowAppend(
    headerBody,
    "File SHA-256",
    '<span class="hash">' + groupHex(fileShaHex) + "</span>",
  );
  rowAppendText(headerBody, "Generated (UTC)", new Date().toISOString());
  // TSA anchor row — honest no-data path.
  // CtpWitnessProof has no `external_time_anchor` field in the current
  // proto, and verify_ctp() never invokes the TSA verifier path. We surface
  // an em-dash + explicit subtitle rather than fake a check we don't run.
  // Future-proofing: when the Rust report exposes a TSA field (e.g.
  // r.tsa.status / r.tsa.timestamp), this renderer can branch on its
  // presence and emit the real value here without changing the row's
  // visual contract.
  rowAppend(
    headerBody,
    "TSA anchor",
    '<span class="muted">—</span>' +
      '<span class="subtitle">No external time anchor in this proof</span>',
  );
  rowAppendText(headerBody, "Verifier identity", "carvetrace-verify-wasm (browser)");

  // Chain of custody. NOTE: the WASM verifier's exposed JSON does not
  // include the producer key fingerprint or the per-anchor hashes at
  // v0.1.0. The browser surface shows what's available; for a complete
  // forensic-grade summary (including fingerprint and event manifest)
  // run `carvetrace-verify --summary pdf`. This is documented in
  // EXECUTION_NOTES.md and is a tracked v0.2.0 follow-up.
  custodyBody.innerHTML = "";
  const subject = r.subject || {};
  rowAppendText(
    custodyBody,
    "Producer identifier",
    subject.producer_id || "(none)",
  );
  rowAppendText(custodyBody, "Log identifier", subject.log || "(none)");
  rowAppendText(
    custodyBody,
    "Events covered",
    String(subject.event_count ?? 0),
  );
  // HLC range is only meaningful when at least one endpoint is set. Proto3
  // gives us 0 for unset i64; in that case suppress the row entirely rather
  // than render a misleading "0 -> 0" range.
  const fromHlc = subject.from_hlc ?? 0;
  const toHlc = subject.to_hlc ?? 0;
  if (fromHlc !== 0 || toHlc !== 0) {
    rowAppendText(
      custodyBody,
      "HLC range",
      fromHlc +
        " -> " +
        toHlc +
        "  (" +
        formatHlc(fromHlc) +
        " -> " +
        formatHlc(toHlc) +
        ")",
    );
  }
  rowAppendText(
    custodyBody,
    "Producer key fingerprint",
    "(not exposed by browser verifier; run carvetrace-verify --summary pdf for full evidence)",
  );

  // Cryptographic checks — emitted as <li> entries with a name span on the
  // left and a renderCheckBadge() result span on the right.
  checksBody.innerHTML = "";
  for (const [name, status] of Object.entries(r.checks || {})) {
    const li = document.createElement("li");
    const nameSpan = document.createElement("span");
    nameSpan.className = "check-name";
    nameSpan.textContent = name.replace(/_/g, " ");
    li.appendChild(nameSpan);
    li.appendChild(renderCheckBadge(status));
    checksBody.appendChild(li);
  }

  // Failure attribution.
  if (r.failure) {
    attribution.style.display = "block";
    attributionText.textContent =
      " Check: " +
      r.failure.check +
      "; attributed to: " +
      r.failure.attribution +
      "; reason: " +
      r.failure.reason;
  } else {
    attribution.style.display = "none";
  }

  // Warnings.
  if (r.warnings && r.warnings.length) {
    warningsBox.style.display = "block";
    warningsList.innerHTML = "";
    for (const w of r.warnings) {
      const li = document.createElement("li");
      li.textContent = w;
      warningsList.appendChild(li);
    }
  } else {
    warningsBox.style.display = "none";
  }
}
