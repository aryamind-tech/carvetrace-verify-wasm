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

// D53.4 footer build identifier — pulled from the script's URL so a deploy
// that adds a ?build=<sha> query string surfaces it for auditor
// reproducibility. Falls back to "unknown" when the URL has no ?build= param,
// which is what local file:// loads will see.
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

function rowAppend(tbody, label, valueHtml) {
  const tr = document.createElement("tr");
  const th = document.createElement("th");
  th.textContent = label;
  const td = document.createElement("td");
  // valueHtml is trusted internal markup (we hand-build it from sanitized
  // strings or from groupHex output); innerHTML is acceptable here. User-
  // controlled fields go through textContent below.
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

function renderEvidence(fileName, fileShaHex, r) {
  evidence.classList.add("shown");
  actions.classList.add("shown");

  // Verdict banner.
  verdict.className = "verdict";
  let verdictClass = "error";
  let verdictSymbol = "[!]";
  let verdictTextDetail = "Verification could not run to completion.";
  if (r.result === "VERIFIED") {
    verdictClass = "verified";
    verdictSymbol = "[+]";
    verdictTextDetail = "All cryptographic checks passed.";
  } else if (r.result === "FAILED") {
    verdictClass = "failed";
    verdictSymbol = "[!]";
    verdictTextDetail = r.failure
      ? r.failure.reason
      : "One or more cryptographic checks failed.";
  }
  verdict.classList.add(verdictClass);
  verdictLabel.textContent = verdictSymbol + " " + r.result;
  verdictDetail.textContent = verdictTextDetail;

  // Header table.
  headerBody.innerHTML = "";
  rowAppendText(headerBody, "File analyzed", fileName);
  rowAppend(
    headerBody,
    "File SHA-256",
    '<span class="hash">' + groupHex(fileShaHex) + "</span>",
  );
  rowAppendText(headerBody, "Generated (UTC)", new Date().toISOString());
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

  // Cryptographic checks.
  checksBody.innerHTML = "";
  for (const [name, status] of Object.entries(r.checks || {})) {
    const tr = document.createElement("tr");
    const tdName = document.createElement("td");
    tdName.textContent = name.replace(/_/g, " ");
    const tdStatus = document.createElement("td");
    tdStatus.className = "status-" + status.toLowerCase();
    const symbol = status === "PASS" ? "[+]" : status === "FAIL" ? "[!]" : "[-]";
    tdStatus.textContent = symbol + " " + status;
    tr.appendChild(tdName);
    tr.appendChild(tdStatus);
    checksBody.appendChild(tr);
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
