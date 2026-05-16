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

import init, { verify_ctp, chain_summary } from "./pkg/carvetrace_verify_wasm.js";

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
  // chain_summary is a read-only structural projection — never throws when
  // parsing succeeds; on parse failure returns { parse_ok: false }. We pass
  // an empty object to the renderer in that case so it can fall back.
  let chain = { parse_ok: false };
  try {
    chain = chain_summary(bytes);
  } catch (e) {
    /* chain stays { parse_ok: false }; renderer hides the viz */
  }
  renderEvidence(file.name, fileSha, result, chain);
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

// Render the chain visualisation from chain_summary() output. Hidden when
// parse failed or no anchors are present — no inventive content.
//
// Layout strategy:
//   - 1 anchor:    one centred node, labelled with its truncated hash.
//   - 2-5 anchors: evenly spaced along the line; first and last labelled
//                  from the actual hashes; intermediate nodes carry an
//                  ordinal label ("#i").
//   - >5 anchors:  collapse to first, "…", spotlight (last - 1 or middle),
//                  "…", last, plus an "events covered" badge with the
//                  total count.
//
// The spotlighted node is the one that represents the end-of-segment hash
// for this proof (to_hash, last anchor). It's drawn slightly larger and in
// the success accent colour.
function renderChainViz(chain) {
  const host = document.getElementById("chain-viz");
  const card = document.getElementById("chain-viz-card");
  if (!host) return;
  host.innerHTML = "";
  if (!chain || !chain.parse_ok || !chain.anchors || chain.anchors.length === 0) {
    host.hidden = true;
    if (card) card.hidden = true;
    return;
  }
  host.hidden = false;
  if (card) card.hidden = false;

  const anchors = chain.anchors;
  const totalEvents = chain.total_events || 0;
  const anchorCount = anchors.length;

  // Layout coordinates (viewBox 600x120).
  const left = 80;
  const right = 520;
  const cy = 60;
  const labelY = 98;
  const radius = 14;
  const spotlightRadius = 18;

  // Decide which anchors render visually and which labels to attach.
  // We always include the first and last; for >5 we omit middle ones
  // with an ellipsis node.
  let visualNodes;
  if (anchorCount === 1) {
    visualNodes = [{ kind: "node", a: anchors[0], cx: 300, spotlight: true }];
  } else if (anchorCount <= 5) {
    const step = (right - left) / (anchorCount - 1);
    visualNodes = anchors.map((a, i) => ({
      kind: "node",
      a,
      cx: left + step * i,
      spotlight: i === anchorCount - 1,
    }));
  } else {
    // Collapse to: first, …, spotlight, …, last
    const positions = [left, left + (right - left) * 0.25, 300, left + (right - left) * 0.75, right];
    visualNodes = [
      { kind: "node", a: anchors[0], cx: positions[0], spotlight: false },
      { kind: "ellipsis", cx: positions[1] },
      { kind: "node", a: anchors[Math.floor(anchorCount / 2)], cx: positions[2], spotlight: true },
      { kind: "ellipsis", cx: positions[3] },
      { kind: "node", a: anchors[anchorCount - 1], cx: positions[4], spotlight: false },
    ];
  }

  // Build SVG markup.
  const monoStack = "'JetBrains Mono', 'SF Mono', Menlo, monospace";
  let svgInner = "";
  // Connecting line (only when more than 1 node).
  if (visualNodes.length > 1) {
    const firstCx = visualNodes[0].cx;
    const lastCx = visualNodes[visualNodes.length - 1].cx;
    svgInner +=
      '<line x1="' + firstCx + '" y1="' + cy + '" x2="' + lastCx + '" y2="' + cy +
      '" stroke="#e5e5e5" stroke-width="2"/>';
  }
  for (const n of visualNodes) {
    if (n.kind === "ellipsis") {
      svgInner +=
        '<text x="' + n.cx + '" y="' + (cy + 5) + '" text-anchor="middle" font-family="' +
        monoStack + '" font-size="16" fill="#a3a3a3">…</text>';
      continue;
    }
    const r = n.spotlight ? spotlightRadius : radius;
    const fill = n.spotlight ? "#0a7c3a" : "#ffffff";
    const stroke = n.spotlight ? "#0a7c3a" : "#d4d4d4";
    svgInner +=
      '<circle cx="' + n.cx + '" cy="' + cy + '" r="' + r + '" fill="' + fill +
      '" stroke="' + stroke + '" stroke-width="1.5"/>';
    const labelColor = n.spotlight ? "#0a7c3a" : "#737373";
    const labelWeight = n.spotlight ? "600" : "400";
    const labelText = (n.a && n.a.hash) ? (n.a.hash + "…") : "…";
    svgInner +=
      '<text x="' + n.cx + '" y="' + labelY + '" text-anchor="middle" font-family="' +
      monoStack + '" font-size="11" fill="' + labelColor +
      '" font-weight="' + labelWeight + '">' + labelText + "</text>";
  }

  const svg =
    '<svg viewBox="0 0 600 120" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Chain of custody visualisation">' +
    svgInner +
    "</svg>";

  // Caption — describes the structure factually. No "illustrative" hedge.
  const eventsBlurb = totalEvents > 0
    ? totalEvents + " event" + (totalEvents === 1 ? "" : "s")
    : "events";
  const anchorsBlurb = anchorCount + " anchor" + (anchorCount === 1 ? "" : "s");
  const caption =
    '<p class="chain-caption">Chain segment covering ' + eventsBlurb +
    ' across ' + anchorsBlurb + '. Highlighted node is the proof end hash.</p>';

  host.innerHTML = svg + caption;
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

function renderEvidence(fileName, fileShaHex, r, chain) {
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
  // Embedded timestamp row.
  // The .ctp witness-proof format (CtpWitnessProof, proto v1) has no
  // top-level RFC 3161 timestamp field — see RECON_EDITORIAL.md §1.
  // Per-event RFC 3161 tokens may exist inside individual lifecycle / AI
  // event payloads, but those are not decoded by this verifier (full TSA
  // validation lives in the Java/Python verifiers where the RFC 3161 /
  // CMS / ASN.1 stack is available). The honest phrasing — "Not supported
  // by this format version" — beats a misleading em-dash that would read
  // as "no TSA was used at all".
  rowAppend(
    headerBody,
    "Embedded timestamp",
    '<span class="muted">Not supported by this format version</span>' +
      '<span class="subtitle">Per-event RFC 3161 tokens, when present in lifecycle/AI events, are validated by the Java and Python verifiers.</span>',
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

  // Chain visualisation. chain_summary() is read-only and never throws on
  // parse success; on failure the renderer hides the viz entirely rather
  // than show inventive content. When data is present we render the actual
  // anchor count and adapt the SVG layout to it.
  renderChainViz(chain);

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
