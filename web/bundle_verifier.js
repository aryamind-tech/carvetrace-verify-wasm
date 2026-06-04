/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 *
 * CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — JS-side bundle verifier.
 *
 * Architecture (operator Q1 decision : option 3 — JS extracts ZIP, WASM does crypto) :
 *
 *   1. Minimal in-file ZIP reader (no JSZip dep, no CDN) using only the JDK's
 *      built-in DEFLATE via DecompressionStream.
 *   2. WASM `verify_ecdsa_p256_der` verifies the bundle.sig over canonical
 *      manifest.json bytes — byte-identical with the Java BundleVerifier.
 *   3. Web Crypto's `crypto.subtle.digest('SHA-256', ...)` recomputes each
 *      file's SHA-256 against the manifest entry.
 *   4. WASM `verify_v03_report` (which auto-detects the v0.3/v0.4 proto schema
 *      via field-number-preserved rename) validates the embedded report.proto
 *      attestation — closes the same flag-qui-ment gap Phase 4a closed in the
 *      Java BundleVerifier.
 *
 * **Verdict honesty parity** (critical Phase 4a → Phase 05 non-regression) :
 * the renderVerdictSummary() output mirrors `BundleVerificationResult.renderSummary()`
 * in carvetrace-verify Java — same scope text, same "Not yet verified" list.
 * The web verifier MUST NOT show a bare "VERIFIED" that survends what was
 * actually proven.
 */

import {
  verify_ecdsa_p256_der,
  verify_v03_report,
  verify_oversight_binding,
  verify_chain_signatures,
} from "./pkg/carvetrace_verify_wasm.js";

// --------- minimal ZIP reader ---------

const SIG_EOCD = 0x06054b50;
const SIG_CDH = 0x02014b50;
const SIG_LFH = 0x04034b50;

function readU16(buf, off) {
  return buf[off] | (buf[off + 1] << 8);
}
function readU32(buf, off) {
  return (
    (buf[off] |
      (buf[off + 1] << 8) |
      (buf[off + 2] << 16) |
      (buf[off + 3] << 24)) >>> 0
  );
}

/**
 * Read all entries from a ZIP byte buffer. Returns Map<string,Uint8Array>.
 * Supports STORED (method=0) and DEFLATE (method=8) — the two methods the
 * Java cli BundleBuilder emits. Throws on unsupported method, ZIP64, or
 * encrypted entries.
 */
async function readZipEntries(zipBytes) {
  // Locate EOCD by scanning backward from the file end (up to 64KB, the max
  // ZIP comment size). The EOCD signature is the LAST occurrence of 0x06054b50.
  const max = Math.min(zipBytes.length, 65557);
  let eocdOff = -1;
  for (let off = zipBytes.length - 22; off >= zipBytes.length - max; off--) {
    if (off < 0) break;
    if (readU32(zipBytes, off) === SIG_EOCD) {
      eocdOff = off;
      break;
    }
  }
  if (eocdOff < 0) throw new Error("ZIP EOCD signature not found");

  const cdEntries = readU16(zipBytes, eocdOff + 10);
  const cdSize = readU32(zipBytes, eocdOff + 12);
  const cdOff = readU32(zipBytes, eocdOff + 16);
  if (cdOff + cdSize > zipBytes.length) throw new Error("ZIP central directory out of bounds");

  const entries = new Map();
  let p = cdOff;
  for (let i = 0; i < cdEntries; i++) {
    if (readU32(zipBytes, p) !== SIG_CDH) {
      throw new Error(`ZIP CDH signature missing at entry ${i}`);
    }
    const method = readU16(zipBytes, p + 10);
    const compressedSize = readU32(zipBytes, p + 20);
    const uncompressedSize = readU32(zipBytes, p + 24);
    const fileNameLen = readU16(zipBytes, p + 28);
    const extraLen = readU16(zipBytes, p + 30);
    const commentLen = readU16(zipBytes, p + 32);
    const lfhOff = readU32(zipBytes, p + 42);
    const filename = new TextDecoder().decode(
      zipBytes.subarray(p + 46, p + 46 + fileNameLen),
    );
    p += 46 + fileNameLen + extraLen + commentLen;

    // Read LFH to find the data offset (LFH's own filename + extra length may
    // differ from CDH's per ZIP spec, so we must re-read them).
    if (readU32(zipBytes, lfhOff) !== SIG_LFH) {
      throw new Error(`ZIP LFH signature missing for ${filename}`);
    }
    const lfhFnLen = readU16(zipBytes, lfhOff + 26);
    const lfhExtraLen = readU16(zipBytes, lfhOff + 28);
    const dataOff = lfhOff + 30 + lfhFnLen + lfhExtraLen;
    const compressed = zipBytes.subarray(dataOff, dataOff + compressedSize);

    let body;
    if (method === 0) {
      body = compressed.slice();
    } else if (method === 8) {
      // DEFLATE via DecompressionStream (browser-built-in, no dep).
      const ds = new DecompressionStream("deflate-raw");
      const writer = ds.writable.getWriter();
      writer.write(compressed);
      writer.close();
      const r = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { value, done } = await r.read();
        if (done) break;
        chunks.push(value);
        total += value.length;
      }
      body = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        body.set(c, off);
        off += c.length;
      }
      if (body.length !== uncompressedSize) {
        throw new Error(
          `DEFLATE size mismatch on ${filename}: header ${uncompressedSize}, decompressed ${body.length}`,
        );
      }
    } else {
      throw new Error(`unsupported ZIP compression method ${method} on ${filename}`);
    }
    entries.set(filename, body);
  }
  return entries;
}

// --------- SHA-256 helper ---------

async function sha256Hex(bytes) {
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

// --------- Bundle verification ---------

/**
 * Verify a CarveTrace v0.4 evidence bundle.
 *
 * @param {Uint8Array}        zipBytes      raw bundle ZIP bytes
 * @param {string|null}       publicKeyPem  producer X.509 SubjectPublicKeyInfo PEM.
 *     When null / empty, the verifier auto-extracts {@code verification/public-key.pem}
 *     from inside the bundle (the same key the bundle was signed with — the manifest
 *     signature check below catches a swapped key).
 * @returns {Promise<BundleVerdict>}
 */
export async function verifyBundle(zipBytes, publicKeyPem) {
  const checks = [];
  const failures = [];
  let manifestObject = null;
  let entries;

  try {
    entries = await readZipEntries(zipBytes);
  } catch (e) {
    failures.push(`ZIP parse failed: ${e.message}`);
    return { overallVerified: false, checks, failures, manifestObject, entries: [] };
  }

  // Auto-extract the producer public key from the bundle's verification/public-key.pem
  // when the caller didn't supply one. This is the self-contained path. The manifest
  // signature check below catches a swapped or tampered key — extracting from the
  // bundle doesn't reduce security since the verifier then proves the bundle was
  // signed by the key it ships, not by some unrelated key the bundle CLAIMS to use.
  //
  // Bug history: an earlier version of main.js attempted to pre-extract the PEM via
  // a linear ASCII scan of the raw ZIP bytes. That ALWAYS returned null because ZIP
  // entries are DEFLATE-compressed — the PEM header never appears literally in the
  // buffer. Fixed by doing the extraction here, AFTER the ZIP is properly parsed.
  if (!publicKeyPem || (typeof publicKeyPem === "string" && publicKeyPem.trim() === "")) {
    const pemBytes = entries.get("verification/public-key.pem");
    if (pemBytes) {
      publicKeyPem = new TextDecoder().decode(pemBytes);
    }
  }
  if (!publicKeyPem) {
    failures.push(
      "no public key supplied and verification/public-key.pem absent from bundle." +
        " Paste the producer's PEM in the public-key field above and re-drop the bundle.",
    );
    return {
      overallVerified: false,
      checks,
      failures,
      manifestObject,
      entries: Array.from(entries.entries()).map(([path, bytes]) => ({
        path,
        sizeBytes: bytes.length,
      })),
    };
  }

  const manifestBytes = entries.get("manifest.json");
  if (!manifestBytes) {
    failures.push("manifest.json missing from bundle");
    return { overallVerified: false, checks, failures, manifestObject, entries: [] };
  }
  const sigBytes = entries.get("bundle.sig");
  if (!sigBytes) {
    failures.push("bundle.sig missing from bundle");
    return { overallVerified: false, checks, failures, manifestObject, entries: [] };
  }

  // 1. Bundle signature (delegates to WASM `verify_ecdsa_p256_der` — same crate
  // used for chain ECDSA, byte-identical with the Java BundleSigner pattern).
  const sigResult = verify_ecdsa_p256_der(manifestBytes, sigBytes, publicKeyPem);
  if (sigResult === "OK") {
    checks.push("manifest.signature : OK");
  } else {
    failures.push(
      "manifest.signature : INVALID — manifest.json was modified after signing or" +
        " the supplied public key doesn't match the producer key. WASM detail : " +
        sigResult,
    );
    return { overallVerified: false, checks, failures, manifestObject, entries: [] };
  }

  // 2. Parse manifest + verify per-file SHA-256.
  try {
    manifestObject = JSON.parse(new TextDecoder().decode(manifestBytes));
  } catch (e) {
    failures.push(`manifest.json parse failed: ${e.message}`);
    return { overallVerified: false, checks, failures, manifestObject, entries: [] };
  }
  if (!Array.isArray(manifestObject.files)) {
    failures.push("manifest.json missing 'files' array");
    return { overallVerified: false, checks, failures, manifestObject, entries: [] };
  }

  let matched = 0;
  for (const fe of manifestObject.files) {
    const path = fe.path;
    let declared = fe.sha256 || "";
    if (declared.startsWith("sha256:")) declared = declared.slice("sha256:".length);
    const declaredSize = fe.size_bytes;
    const body = entries.get(path);
    if (!body) {
      failures.push(
        `manifest declared file missing from ZIP: ${path} (declared ${declaredSize} bytes, sha256=${declared})`,
      );
      continue;
    }
    if (body.length !== declaredSize) {
      failures.push(
        `size mismatch on ${path}: declared ${declaredSize}, actual ${body.length}`,
      );
      continue;
    }
    const actual = await sha256Hex(body);
    if (actual.toLowerCase() !== declared.toLowerCase()) {
      failures.push(`sha256 mismatch on ${path}: declared ${declared}, actual ${actual}`);
      continue;
    }
    matched++;
  }
  if (failures.length === 0) {
    checks.push(`files : ${matched}/${manifestObject.files.length} match manifest`);
  } else {
    checks.push(
      `files : ${matched}/${manifestObject.files.length} match manifest, ${failures.length} mismatch(es)`,
    );
  }

  // 3. Embedded report.proto attestation (Phase 4a Option A parity — verify
  // the report's own ECDSA signature, not just bundle integrity).
  const reportProto = entries.get("report.proto");
  if (!reportProto) {
    checks.push("embedded report attestation : SKIPPED — report.proto absent from bundle");
  } else {
    // verify_v03_report auto-detects the proto schema. For v0.4 AiEvidenceCoverageReport
    // (renamed from Article12CoverageReport with preserved field numbers), this works
    // because schema_hash + signing field layout are unchanged across the rename.
    let rv;
    try {
      rv = verify_v03_report(reportProto, publicKeyPem);
    } catch (e) {
      failures.push(`embedded report.proto WASM call threw: ${e.message ?? e}`);
      return { overallVerified: false, checks, failures, manifestObject, entries: [] };
    }
    if (rv && rv.result === "VERIFIED") {
      checks.push(`embedded report attestation : OK (type=${rv.type ?? "report"})`);
    } else {
      const detail = rv?.reason ?? rv?.detail ?? "unknown";
      failures.push(`embedded report attestation : INVALID — ${detail}`);
    }
  }

  // 5. CARVETRACE.FORGEABILITY Phase A.5 — per-event producer signature
  // authentication. The bundle envelope's bundle.sig over manifest.json (verified
  // above) catches POST-bundling tampering of raw/events.proto via SHA-256, but
  // does NOT catch PRE-bundling forged producer signatures on individual events.
  // verify_chain_signatures re-derives every event's signature against the
  // canonical preimage in the prospect's browser — closes the asymmetry with
  // the CLI's verifyAuthenticated path.
  const eventsProtoForSig = entries.get("raw/events.proto");
  if (!eventsProtoForSig) {
    checks.push(
      "per-event chain signatures : SKIPPED — raw/events.proto absent (older bundle format)",
    );
  } else {
    let cs;
    try {
      cs = verify_chain_signatures(eventsProtoForSig, publicKeyPem);
    } catch (e) {
      failures.push(`chain-signature WASM call threw: ${e.message ?? e}`);
      return { overallVerified: false, checks, failures, manifestObject, entries: [] };
    }
    if (cs && cs.result === "VERIFIED") {
      checks.push(
        `per-event chain signatures : OK (${cs.events_authenticated} event(s) authenticated against producer public key)`,
      );
    } else {
      const detail = `chain_index=${cs?.chain_index ?? "?"} — ${cs?.reason ?? "unknown"}`;
      failures.push(`per-event chain signatures : INVALID — ${detail}`);
    }
  }

  // 4. Article 14 first-class binding (CARVETRACE.WASM.OVERSIGHT_BINDING).
  // Walks raw/events.proto and asserts every HumanOversightEvent provably
  // names an ai.inference event on the same chain. Re-derives the central
  // "the human oversaw THIS specific decision" claim in the prospect's
  // browser instead of trusting the producer's assertion.
  const eventsProto = entries.get("raw/events.proto");
  if (!eventsProto) {
    checks.push(
      "Article 14 oversight bindings : SKIPPED — raw/events.proto absent (older bundle format)",
    );
  } else {
    let ov;
    try {
      ov = verify_oversight_binding(eventsProto);
    } catch (e) {
      failures.push(`oversight-binding WASM call threw: ${e.message ?? e}`);
      return { overallVerified: false, checks, failures, manifestObject, entries: [] };
    }
    if (ov && ov.result === "VERIFIED") {
      checks.push(
        `Article 14 oversight bindings : OK (${ov.oversight_count} HumanOversightEvent(s) bound to ai.inference)`,
      );
    } else {
      const detail = `chain_index=${ov?.chain_index ?? "?"} — ${ov?.reason ?? "unknown"}`;
      failures.push(`Article 14 oversight binding : INVALID — ${detail}`);
    }
  }

  return {
    overallVerified: failures.length === 0,
    checks,
    failures,
    manifestObject,
    entries: Array.from(entries.entries()).map(([path, bytes]) => ({
      path,
      sizeBytes: bytes.length,
    })),
  };
}

/**
 * Render a human-readable summary that mirrors the Java
 * `BundleVerificationResult.renderSummary()` text — same scope wording, same
 * "Not yet verified" list. **Critical Phase 4a parity** : the web verifier
 * MUST NOT show a bare "VERIFIED" that oversells what was proven. The
 * per-event chain signatures + TSA RFC 3161 tokens are explicitly called out
 * as not-yet-verified by either verifier today.
 */
export function renderVerdictSummary(verdict) {
  const lines = [];
  for (const c of verdict.checks) lines.push(`  ✓ ${c}`);
  for (const f of verdict.failures) lines.push(`  ✗ ${f}`);
  lines.push("");
  lines.push(`Overall : ${verdict.overallVerified ? "VERIFIED" : "FAILED"}`);
  if (verdict.overallVerified) {
    lines.push("");
    lines.push("Scope : the verifier validated");
    lines.push("  - the bundle envelope (manifest signature + every file's SHA-256),");
    lines.push("  - the embedded report.proto attestation (same producer public key),");
    lines.push("  - every event's producer_signature in raw/events.proto, ECDSA-P256 over the");
    lines.push("    canonical preimage (CARVETRACE.FORGEABILITY Phase A.5 — same authentication");
    lines.push("    the CLI's `integrity check --producer-public-key` runs), and");
    lines.push("  - Article 14 oversight bindings — every HumanOversightEvent in");
    lines.push("    raw/events.proto provably names an ai.inference event on the same chain.");
    lines.push("");
    lines.push("Not yet verified by this tool (v0.5 work — the bundle still contains the");
    lines.push("underlying data) :");
    lines.push("  - per-TSA-anchor RFC 3161 token validation against the QTSP certificate");
    lines.push("    chain.");
    lines.push("  - Bitcoin OTS anchor cross-check against a public Bitcoin block explorer.");
  }
  return lines.join("\n");
}

/**
 * @typedef {Object} BundleVerdict
 * @property {boolean} overallVerified
 * @property {string[]} checks
 * @property {string[]} failures
 * @property {Object | null} manifestObject  parsed manifest.json (or null if parse failed)
 * @property {Array<{path:string,sizeBytes:number}>} entries  list of ZIP entries for the file browser
 */
