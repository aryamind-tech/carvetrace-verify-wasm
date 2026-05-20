/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 *
 * CARVETRACE.V04.VERIFIER_BRANDING Phase 05 — bug fix regression test.
 *
 * This is the end-to-end test Phase 05 should have shipped but didn't.
 *
 * Background : the original Phase 05 bundle_verifier.js comment claimed
 * "v0.4 AiEvidenceCoverageReport preserves v0.3 field numbers, so the existing
 * verifier works." Empirically WRONG : while the field numbers were preserved,
 * the schema_version STRING was renamed (article-12-coverage.v1 →
 * ai-evidence-coverage.v1), so the WASM dispatcher's strict schema-string
 * comparison rejected every v0.4 bundle's report.proto with
 * SchemaVersionUnknown. The Phase 05 verdict-honesty test only pinned the
 * SHAPE of the verdict, not the END-TO-END verification outcome — the bug
 * passed structural review and shipped live.
 *
 * This test runs the FULL pipeline against real fixtures :
 *   - Valid v0.4 bundle (sample-evidence-bundle.zip from web/)
 *     → manifest.signature OK, all SHA-256 match, report attestation VERIFIED
 *   - Tampered v0.4 bundle (sample-evidence-bundle-tampered.zip)
 *     → returns FAILED on the tampered file's SHA-256
 *
 * If a future refactor reintroduces the schema-string drift, this test fires.
 *
 * Invoke : `node tests/conformance/bundle_e2e.test.js`
 */

const fs = require("node:fs");
const path = require("node:path");

const PKG_PATH = path.resolve(__dirname, "pkg-node", "carvetrace_verify_wasm.js");
if (!fs.existsSync(PKG_PATH)) {
    process.stderr.write(`ERROR: WASM Node.js bundle missing at ${PKG_PATH}\n`);
    process.stderr.write("Build with: npm run build (wasm-pack --target nodejs)\n");
    process.exit(2);
}
const wasm = require(PKG_PATH);

const WEB_DIR = path.resolve(__dirname, "..", "..", "web");
const VALID_FIXTURE = path.join(WEB_DIR, "sample-evidence-bundle.zip");
const TAMPERED_FIXTURE = path.join(WEB_DIR, "sample-evidence-bundle-tampered.zip");

// ---------- minimal ZIP reader (mirrors web/bundle_verifier.js) ----------

const SIG_EOCD = 0x06054b50;
const SIG_CDH = 0x02014b50;
const SIG_LFH = 0x04034b50;
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) =>
    (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

async function readZipEntries(zip) {
    let off = -1;
    for (let p = zip.length - 22; p >= Math.max(0, zip.length - 65557); p--) {
        if (u32(zip, p) === SIG_EOCD) {
            off = p;
            break;
        }
    }
    if (off < 0) throw new Error("EOCD not found");
    const cdEntries = u16(zip, off + 10);
    let cdOff = u32(zip, off + 16);
    const entries = new Map();
    for (let i = 0; i < cdEntries; i++) {
        if (u32(zip, cdOff) !== SIG_CDH) throw new Error(`CDH at ${i}`);
        const method = u16(zip, cdOff + 10);
        const csz = u32(zip, cdOff + 20);
        const fnLen = u16(zip, cdOff + 28);
        const exLen = u16(zip, cdOff + 30);
        const cmLen = u16(zip, cdOff + 32);
        const lfhOff = u32(zip, cdOff + 42);
        const name = new TextDecoder().decode(
            zip.subarray(cdOff + 46, cdOff + 46 + fnLen),
        );
        cdOff += 46 + fnLen + exLen + cmLen;
        if (u32(zip, lfhOff) !== SIG_LFH) throw new Error(`LFH for ${name}`);
        const lfhFn = u16(zip, lfhOff + 26);
        const lfhEx = u16(zip, lfhOff + 28);
        const dataOff = lfhOff + 30 + lfhFn + lfhEx;
        const compressed = zip.subarray(dataOff, dataOff + csz);
        let body;
        if (method === 0) {
            body = compressed.slice();
        } else if (method === 8) {
            const ds = new DecompressionStream("deflate-raw");
            const w = ds.writable.getWriter();
            w.write(compressed);
            w.close();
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
            let o = 0;
            for (const c of chunks) {
                body.set(c, o);
                o += c.length;
            }
        } else {
            throw new Error(`unsupported compression ${method}`);
        }
        entries.set(name, body);
    }
    return entries;
}

async function sha256Hex(b) {
    const h = await crypto.subtle.digest("SHA-256", b);
    return [...new Uint8Array(h)]
        .map((x) => x.toString(16).padStart(2, "0"))
        .join("");
}

// ---------- bundle verification ----------

async function verifyBundle(zipBytes) {
    const entries = await readZipEntries(zipBytes);
    const manifest = entries.get("manifest.json");
    const sig = entries.get("bundle.sig");
    const pem = new TextDecoder().decode(entries.get("verification/public-key.pem"));

    const sigResult = wasm.verify_ecdsa_p256_der(manifest, sig, pem);

    const m = JSON.parse(new TextDecoder().decode(manifest));
    let allFilesMatch = true;
    let firstMismatch = null;
    for (const fe of m.files) {
        const declared = fe.sha256.replace(/^sha256:/, "");
        const body = entries.get(fe.path);
        const actual = await sha256Hex(body);
        if (actual.toLowerCase() !== declared.toLowerCase()) {
            allFilesMatch = false;
            if (!firstMismatch) firstMismatch = fe.path;
            break;
        }
    }

    let reportResult = null;
    const reportProto = entries.get("report.proto");
    if (reportProto) {
        const rv = wasm.verify_v03_report(reportProto, pem);
        reportResult = { type: rv.type, result: rv.result, reason: rv.reason };
    }

    return {
        manifestSigOk: sigResult === "OK",
        allFilesMatch,
        firstMismatch,
        reportResult,
    };
}

// ---------- assertions ----------

let failures = 0;
function check(label, cond, detail) {
    if (cond) {
        console.log("ok  - " + label);
    } else {
        failures += 1;
        console.error("FAIL - " + label + (detail ? " :: " + detail : ""));
    }
}

(async () => {
    if (!fs.existsSync(VALID_FIXTURE)) {
        console.error(`MISSING fixture : ${VALID_FIXTURE}`);
        process.exit(2);
    }
    if (!fs.existsSync(TAMPERED_FIXTURE)) {
        console.error(`MISSING fixture : ${TAMPERED_FIXTURE}`);
        process.exit(2);
    }

    console.log("=== Valid v0.4 bundle ===");
    const validBytes = new Uint8Array(fs.readFileSync(VALID_FIXTURE));
    const valid = await verifyBundle(validBytes);

    check("valid bundle : manifest.signature OK", valid.manifestSigOk);
    check("valid bundle : all declared files match SHA-256", valid.allFilesMatch);
    // The CRITICAL post-fix assertion : v0.4 schema string MUST verify, not ERROR.
    check(
        "valid bundle : embedded report.proto attestation VERIFIED (not ERROR — Phase 05 schema-string fix regression guard)",
        valid.reportResult && valid.reportResult.result === "VERIFIED",
        `got result=${valid.reportResult?.result}, reason=${valid.reportResult?.reason}`,
    );
    // The report type label should be article-12-coverage even though the schema
    // string is the v0.4 ai-evidence-coverage.v1 (the dispatcher routes both to
    // the same verifier — that's the design).
    check(
        "valid bundle : report type label resolved (dispatcher recognized v0.4 schema string)",
        valid.reportResult && valid.reportResult.type,
        `got type=${valid.reportResult?.type}`,
    );

    console.log("\n=== Tampered v0.4 bundle ===");
    const tamperedBytes = new Uint8Array(fs.readFileSync(TAMPERED_FIXTURE));
    const tampered = await verifyBundle(tamperedBytes);

    // The tampered fixture flips a byte in report.pdf. Either the SHA-256 fails
    // (file integrity tier), or — if the tampering also corrupted the report.proto
    // — the attestation fails. Both are acceptable "tampered → FAILED" signals ;
    // we assert NOT-VERIFIED holistically.
    const tamperedOverall =
        !tampered.allFilesMatch ||
        (tampered.reportResult && tampered.reportResult.result !== "VERIFIED");
    check(
        "tampered bundle : verification FAILS (file SHA-256 mismatch OR report attestation failure)",
        tamperedOverall,
        `allFilesMatch=${tampered.allFilesMatch}, reportResult=${tampered.reportResult?.result}, firstMismatch=${tampered.firstMismatch}`,
    );
    // Manifest itself wasn't tampered — only report.pdf inside. Manifest sig
    // should still be OK ; the file-hash tier catches it.
    check(
        "tampered bundle : manifest.signature still OK (only file content was tampered, not manifest)",
        tampered.manifestSigOk,
    );

    console.log("");
    if (failures > 0) {
        console.error(`${failures} assertion(s) failed`);
        process.exit(1);
    }
    console.log("All checks passed.");
})().catch((e) => {
    console.error("test threw:", e);
    process.exit(2);
});
