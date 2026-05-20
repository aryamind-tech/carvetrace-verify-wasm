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

import init, { verify_ctp, chain_summary, detect_input_type } from "./pkg/carvetrace_verify_wasm.js";
import { verifyBundle } from "./bundle_verifier.js";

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

// CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — public-key + bundle handling.
const pubkeyInput = document.getElementById("pubkey-input");
const pubkeyPicker = document.getElementById("pubkey-picker");
const bundleResultPanel = document.getElementById("bundle-result");
const ctpEvidencePanel = document.getElementById("evidence");

if (pubkeyPicker) {
  pubkeyPicker.addEventListener("change", async () => {
    if (!pubkeyPicker.files.length) return;
    const text = await pubkeyPicker.files[0].text();
    pubkeyInput.value = text;
  });
}

async function handleFile(file) {
  await wasmReady;
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);

  // CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — dispatch on magic bytes.
  // The WASM `detect_input_type` is the authority ; filename extension is a
  // hint we don't trust.
  let inputType = "unknown";
  try {
    inputType = detect_input_type(bytes);
  } catch (e) {
    /* fall through to legacy verify_ctp path which has its own error reporting */
  }

  if (inputType === "bundle_zip") {
    await handleBundleFile(file, bytes);
    return;
  }

  // Legacy .ctp / unknown path : same as before Phase 05.
  if (bundleResultPanel) bundleResultPanel.hidden = true;
  if (ctpEvidencePanel) ctpEvidencePanel.hidden = false;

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

async function handleBundleFile(file, bytes) {
  // Hide the .ctp evidence panel ; show the bundle panel.
  if (ctpEvidencePanel) ctpEvidencePanel.hidden = true;
  if (bundleResultPanel) bundleResultPanel.hidden = false;

  // Public key sourcing : either operator-pasted/dropped in the textarea, OR
  // self-contained from the bundle's verification/public-key.pem (extracted
  // post-parse below). We try operator-supplied first ; if empty, fall back.
  let publicKeyPem = (pubkeyInput?.value ?? "").trim();
  if (!publicKeyPem) {
    publicKeyPem = await extractPublicKeyFromBundle(bytes);
  }
  if (!publicKeyPem) {
    renderBundleVerdict({
      overallVerified: false,
      checks: [],
      failures: [
        "no public key supplied and verification/public-key.pem absent from bundle." +
          " Paste the producer's PEM in the public-key field above and re-drop the bundle.",
      ],
      manifestObject: null,
      entries: [],
    });
    return;
  }

  let verdict;
  try {
    verdict = await verifyBundle(bytes, publicKeyPem);
  } catch (e) {
    verdict = {
      overallVerified: false,
      checks: [],
      failures: [`bundle verification threw: ${e?.message ?? e}`],
      manifestObject: null,
      entries: [],
    };
  }
  renderBundleVerdict(verdict);
}

async function extractPublicKeyFromBundle(zipBytes) {
  // Lightweight pre-parse to extract verification/public-key.pem so the user
  // doesn't need to manually paste it for self-contained bundles. We reuse
  // the same minimal ZIP reader path by importing through bundle_verifier ;
  // here we do a cheap-and-dirty linear scan for the PEM directly inside
  // the ZIP byte buffer to avoid double-parsing.
  const PEM_HEADER = "-----BEGIN PUBLIC KEY-----";
  const PEM_FOOTER = "-----END PUBLIC KEY-----";
  // Linear ASCII scan — the PEM block is small and unique enough that this
  // is faster than a full ZIP parse for this hot path.
  const decoder = new TextDecoder("utf-8", { fatal: false });
  // Decode in chunks to handle large bundles efficiently. For typical bundle
  // sizes (a few hundred KB to a few MB) a single decode is fine.
  const text = decoder.decode(zipBytes);
  const startIdx = text.indexOf(PEM_HEADER);
  if (startIdx < 0) return null;
  const endIdx = text.indexOf(PEM_FOOTER, startIdx);
  if (endIdx < 0) return null;
  return text.substring(startIdx, endIdx + PEM_FOOTER.length);
}

function renderBundleVerdict(verdict) {
  const banner = document.getElementById("bundle-verdict-banner");
  const icon = document.getElementById("bundle-verdict-icon");
  const label = document.getElementById("bundle-verdict-label");
  const detail = document.getElementById("bundle-verdict-detail");
  const checksList = document.getElementById("bundle-checks-list");
  const failuresBlock = document.getElementById("bundle-failures-block");
  const failuresList = document.getElementById("bundle-failures-list");
  const deferredBlock = document.getElementById("bundle-deferred-block");
  const filesBody = document.getElementById("bundle-files-tbody");

  // Verdict banner.
  if (verdict.overallVerified) {
    banner.dataset.state = "ok";
    icon.innerHTML = SVG_ICONS.checkCircle;
    label.textContent = "VERIFIED";
    detail.textContent =
      "Bundle envelope and embedded report attestation cryptographically valid.";
  } else {
    banner.dataset.state = "fail";
    icon.innerHTML = SVG_ICONS.xCircle;
    label.textContent = "FAILED";
    detail.textContent = "See failures below.";
  }

  // Checks list.
  checksList.innerHTML = "";
  for (const c of verdict.checks) {
    const li = document.createElement("li");
    li.className = "check-pass";
    li.textContent = c;
    checksList.appendChild(li);
  }

  // Failures list.
  if (verdict.failures.length > 0) {
    failuresBlock.hidden = false;
    failuresList.innerHTML = "";
    for (const f of verdict.failures) {
      const li = document.createElement("li");
      li.className = "check-fail";
      li.textContent = f;
      failuresList.appendChild(li);
    }
  } else {
    failuresBlock.hidden = true;
  }

  // "Not yet verified" honesty block — only when overall verdict is OK
  // (mirrors the Java BundleVerificationResult.renderSummary pattern).
  deferredBlock.hidden = !verdict.overallVerified;

  // Bundle file browser.
  filesBody.innerHTML = "";
  if (verdict.manifestObject && Array.isArray(verdict.manifestObject.files)) {
    const declaredMap = new Map(
      verdict.manifestObject.files.map((f) => [f.path, f]),
    );
    for (const e of verdict.entries) {
      const tr = document.createElement("tr");
      const declared = declaredMap.get(e.path);
      const tdPath = document.createElement("td");
      tdPath.className = "mono";
      tdPath.textContent = e.path;
      const tdSize = document.createElement("td");
      tdSize.className = "tabular";
      tdSize.textContent = formatBytes(e.sizeBytes);
      const tdStatus = document.createElement("td");
      if (e.path === "manifest.json") {
        tdStatus.innerHTML = '<span class="bundle-status ok">signed</span>';
      } else if (e.path === "bundle.sig") {
        tdStatus.innerHTML = '<span class="bundle-status ok">signature</span>';
      } else if (declared) {
        tdStatus.innerHTML = '<span class="bundle-status ok">hash matches manifest</span>';
      } else {
        tdStatus.innerHTML = '<span class="bundle-status neutral">not declared</span>';
      }
      tr.appendChild(tdPath);
      tr.appendChild(tdSize);
      tr.appendChild(tdStatus);
      filesBody.appendChild(tr);
    }
  }
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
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
// Editorial spec (Phase 6):
//   - viewBox 600x160, breathing room around circles + labels
//   - circle diameter 24px (radius 12) for non-spotlight, 28px (radius 14)
//     for spotlight; spotlight gets an outer ring at 30% opacity for
//     extra weight
//   - lines 2px stroke, #d4d4d4
//   - spotlight: fill #0d4f4f (brand teal), stroke #0d4f4f
//   - non-spotlight: fill #fff, stroke #999, stroke-width 1.5
//   - hash labels: 11px JetBrains Mono, gray #737373
//   - spotlight label: hash + secondary "Verified event" in accent
//   - chain length > 5: 5 circles with the spotlight centred, plus
//     "… X events before" / "… Y events after" textual ellipsis labels
//   - chain length == 1: single centred spotlight circle, "Single-event
//     chain" caption
//   - caption: "Chain of N events. Spotlighted event verified above."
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
  // chain_summary now ships spotlighted_index; fall back to last-anchor
  // if a legacy payload arrives without it.
  const spotIndex = (typeof chain.spotlighted_index === "number" && chain.spotlighted_index >= 0)
    ? chain.spotlighted_index
    : (anchorCount - 1);

  // Layout coordinates (viewBox 600x160 — taller for label breathing room).
  const VB_W = 600;
  const VB_H = 160;
  const left = 80;
  const right = 520;
  const cy = 70;          // centre line slightly above middle to leave room for two label lines
  const labelY = 108;     // primary hash label
  const subLabelY = 128;  // optional "Verified event" line on the spotlight
  const radius = 12;
  const spotlightRadius = 14;

  // Brand palette
  const ACCENT = "#0d4f4f";
  const LINE = "#d4d4d4";
  const RING_BORDER = "#999999";
  const LABEL_GRAY = "#737373";

  // Choose which anchors render visually and where each sits.
  let visualNodes;
  let leadingHidden = 0;   // count of real anchors collapsed before the visible window
  let trailingHidden = 0;  // count of real anchors collapsed after the visible window
  if (anchorCount === 1) {
    visualNodes = [{
      kind: "node",
      a: anchors[0],
      cx: VB_W / 2,
      spotlight: true,
      singleChain: true,
    }];
  } else if (anchorCount <= 5) {
    const step = (right - left) / (anchorCount - 1);
    visualNodes = anchors.map((a, i) => ({
      kind: "node",
      a,
      cx: left + step * i,
      spotlight: i === spotIndex,
    }));
  } else {
    // > 5 anchors: show 5 circles with spotlight centred on spotIndex.
    // The visible window is { spotIndex-2, spotIndex-1, spotIndex,
    // spotIndex+1, spotIndex+2 } clamped to valid indices, with the
    // collapse counts surfaced as textual ellipsis labels.
    const half = 2;
    let start = spotIndex - half;
    let end = spotIndex + half;
    if (start < 0) {
      end += -start;
      start = 0;
    }
    if (end > anchorCount - 1) {
      start -= (end - (anchorCount - 1));
      end = anchorCount - 1;
    }
    if (start < 0) start = 0;
    const visibleCount = end - start + 1; // up to 5
    const step = (right - left) / (visibleCount - 1);
    leadingHidden = start;
    trailingHidden = (anchorCount - 1) - end;
    visualNodes = [];
    for (let i = start; i <= end; i++) {
      visualNodes.push({
        kind: "node",
        a: anchors[i],
        cx: left + step * (i - start),
        spotlight: i === spotIndex,
      });
    }
  }

  const monoStack = "'JetBrains Mono', 'SF Mono', Menlo, monospace";
  let svgInner = "";

  // Connecting line — single straight line under the row of circles.
  if (visualNodes.length > 1) {
    const firstCx = visualNodes[0].cx;
    const lastCx = visualNodes[visualNodes.length - 1].cx;
    svgInner +=
      '<line x1="' + firstCx + '" y1="' + cy + '" x2="' + lastCx + '" y2="' + cy +
      '" stroke="' + LINE + '" stroke-width="2"/>';
  }

  // "Leading" / "trailing" ellipsis labels (only when collapsed).
  if (leadingHidden > 0) {
    const txt = "… " + leadingHidden + " event" + (leadingHidden === 1 ? "" : "s") + " before";
    svgInner +=
      '<text x="' + (left - 8) + '" y="' + (cy + 4) + '" text-anchor="end" font-family="' +
      monoStack + '" font-size="11" fill="' + LABEL_GRAY + '">' + txt + '</text>';
  }
  if (trailingHidden > 0) {
    const txt = "… " + trailingHidden + " event" + (trailingHidden === 1 ? "" : "s") + " after";
    svgInner +=
      '<text x="' + (right + 8) + '" y="' + (cy + 4) + '" text-anchor="start" font-family="' +
      monoStack + '" font-size="11" fill="' + LABEL_GRAY + '">' + txt + '</text>';
  }

  // Draw circles + hash labels.
  for (const n of visualNodes) {
    if (n.spotlight) {
      // Outer ring at 30% opacity for visual weight.
      svgInner +=
        '<circle cx="' + n.cx + '" cy="' + cy + '" r="' + (spotlightRadius + 6) +
        '" fill="' + ACCENT + '" fill-opacity="0.18" stroke="none"/>';
      svgInner +=
        '<circle cx="' + n.cx + '" cy="' + cy + '" r="' + spotlightRadius +
        '" fill="' + ACCENT + '" stroke="' + ACCENT + '" stroke-width="2"/>';
    } else {
      svgInner +=
        '<circle cx="' + n.cx + '" cy="' + cy + '" r="' + radius +
        '" fill="#ffffff" stroke="' + RING_BORDER + '" stroke-width="1.5"/>';
    }
    const labelColor = n.spotlight ? ACCENT : LABEL_GRAY;
    const labelWeight = n.spotlight ? "600" : "400";
    const labelText = (n.a && n.a.hash) ? n.a.hash : "—";
    svgInner +=
      '<text x="' + n.cx + '" y="' + labelY + '" text-anchor="middle" font-family="' +
      monoStack + '" font-size="11" fill="' + labelColor +
      '" font-weight="' + labelWeight + '">' + labelText + '</text>';
    if (n.spotlight) {
      const subText = n.singleChain ? "Single-event chain" : "Verified event";
      svgInner +=
        '<text x="' + n.cx + '" y="' + subLabelY + '" text-anchor="middle" font-family="' +
        monoStack + '" font-size="10" fill="' + ACCENT + '" font-weight="500">' + subText + '</text>';
    }
  }

  const svg =
    '<svg viewBox="0 0 ' + VB_W + ' ' + VB_H + '" preserveAspectRatio="xMidYMid meet" ' +
    'role="img" aria-label="Chain of events visualisation">' +
    svgInner +
    '</svg>';

  // Caption — factual, no "illustrative" hedge.
  const eventsBlurb = totalEvents + " event" + (totalEvents === 1 ? "" : "s");
  const caption =
    '<p class="chain-caption">Chain of ' + eventsBlurb +
    '. Spotlighted event verified above.</p>';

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
