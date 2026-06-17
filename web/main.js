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

import init, { detect_input_type } from "./pkg/carvetrace_verify_wasm.js";
import { verifyBundle } from "./bundle_verifier.js";

const drop = document.getElementById("drop");
const picker = document.getElementById("picker");
const actions = document.getElementById("actions");
const printBtn = document.getElementById("print-pdf");
const copyUrlBtn = document.getElementById("copy-url");
const footerBuild = document.getElementById("footer-build");
const footerBuildWrap = document.getElementById("footer-build-wrap");

// Footer build identifier — pulled from the script's URL so a deploy that
// adds a ?build=<sha> query string surfaces it for auditor reproducibility.
// When no build SHA is in the URL we don't display a placeholder ; an
// "unknown" label on a verifier-of-record reads as a credibility risk.
// Instead, point auditors at the SHA-256 manifest (always-true, always-
// verifiable) and reveal the build chip only when ?build= is supplied.
(function setBuildFooter() {
  try {
    const scriptEl = document.currentScript ||
      document.querySelector('script[src*="main.js"]');
    const src = scriptEl ? scriptEl.src : window.location.href;
    const url = new URL(src, window.location.href);
    const build = url.searchParams.get("build");
    if (build && footerBuildWrap) {
      footerBuild.textContent = build;
      footerBuildWrap.removeAttribute("hidden");
    }
  } catch (e) {
    /* leave the build chip hidden ; the SHA-256 manifest link is the
       always-on integrity handle. */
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
const unsupportedFormatPanel = document.getElementById("format-not-supported");
const unsupportedFormatLabel = document.getElementById("format-not-supported-format");

if (pubkeyPicker) {
  pubkeyPicker.addEventListener("change", async () => {
    if (!pubkeyPicker.files.length) return;
    const text = await pubkeyPicker.files[0].text();
    pubkeyInput.value = text;
  });
}

// Human-facing label for the input-type sniff (`detect_input_type` returns).
// The .ctp path was removed in the 2026-05-21 cleanup ; this map intentionally
// surfaces ".ctp" only as an unsupported-format hint, never as a verifier route.
const FORMAT_LABELS = {
  bundle_zip: ".zip bundle",
  ctp_envelope: ".ctp witness (no longer verified in-browser)",
  pdf: ".pdf report",
  json: ".json report",
  unknown: "this file type",
};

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
    /* inputType stays "unknown" ; the unsupported-format panel below handles it */
  }

  if (inputType === "bundle_zip") {
    await handleBundleFile(file, bytes);
    return;
  }

  // Anything else : render the unsupported-format card. The browser verifier's
  // surface is intentionally narrow ; the carvetrace-verify CLI handles the
  // broader report / raw-event matrix (per-event RFC 3161 token validation
  // requires the BouncyCastle + RFC 5280 stack which we won't carry in WASM).
  renderUnsupportedFormat(inputType);
}

function renderUnsupportedFormat(inputType) {
  if (bundleResultPanel) bundleResultPanel.hidden = true;
  if (unsupportedFormatPanel) unsupportedFormatPanel.hidden = false;
  if (unsupportedFormatLabel) {
    unsupportedFormatLabel.textContent = FORMAT_LABELS[inputType] || FORMAT_LABELS.unknown;
  }
  if (actions) actions.classList.add("shown");
}

async function handleBundleFile(file, bytes) {
  // Hide the unsupported-format panel ; show the bundle panel.
  if (unsupportedFormatPanel) unsupportedFormatPanel.hidden = true;
  if (bundleResultPanel) bundleResultPanel.hidden = false;

  // Public key sourcing : the operator-pasted PEM (if any) takes precedence.
  // When the textarea is empty, verifyBundle auto-extracts verification/public-key.pem
  // from the bundle's ZIP entries AFTER parsing them (ZIP entries are DEFLATE-
  // compressed, so the PEM never appears literally in the raw byte buffer — a
  // pre-extract pass via linear ASCII scan would always return null, which is
  // exactly the production bug Étape 2.5 fixed).
  const publicKeyPem = (pubkeyInput?.value ?? "").trim() || null;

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

// --------------------------------------------------------------------------
// Design-system primitives
// --------------------------------------------------------------------------

// Inline SVG icons consumed by the bundle-result panel. The pre-2026-05-21
// .ctp evidence panel used a larger icon set (triangleWarn, verdictCheck /
// verdictX / verdictWarn) ; those were removed alongside the panel.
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
};
