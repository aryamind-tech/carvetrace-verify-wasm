# WASM Verifier Coverage — v0.3 Partial

This file supersedes the earlier `LEGACY-V02-FROZEN.md` marker. **The
WASM verifier is no longer frozen at v0.2 scope** — it now covers most
v0.3 report formats, with two specific gaps explicitly deferred to
v0.4 candidates.

Last updated : 2026-05-19 (CARVETRACE.WASM.SCOPE_A_AND_B work order).

## Fully verified (cryptographic)

| Format | Notes |
|---|---|
| `.ctp` witness | Legacy v0.2 spec, deprecated in v0.3 — still verifiable for archival audit |
| `AnnexIvAuditTrailSupplement` | v0.3 schema `carvetrace.annex-iv-supplement.v1` |
| `RetentionProof` | v0.3, field-shape based |
| `Article12CoverageReport` | v0.3 schema `carvetrace.article-12-coverage.v1` |
| `TamperReport` | v0.3 schema `carvetrace.tamper-report.v1` — **NEW** in this work order |

All five formats run through the same v0.3 verification pattern :
schema-version pin → recompute `canonical_hash` = SHA-256(report \\
attestation) → ECDSA-P256 signature check on the signed payload. Pure
Rust, hand-rolled wire scanners (no `prost` dependency), suitable for
wasm32 target.

## Displayed but NOT cryptographically verified

| Surface | What WASM does | What WASM does NOT do |
|---|---|---|
| **`TsaAnchor` RFC 3161 token** | Parses `tsa_token_der` bytes ; surfaces them in JSON as `proof_digest` (SHA-256 of the token bytes) | Verify the CMS signature on the token — deferred until a wasm32-friendly CMS Rust crate lands |
| **`TsaAnchor` OpenTimestamps Bitcoin upgrade** | Parses fields 5-9 (`btc_block_hash`, `btc_block_height`, `btc_block_time_unix`, `ots_upgraded_at_hlc`, `ots_upgrade_attempts`) ; surfaces them in JSON as `bitcoin_block` with direct explorer URLs for manual cross-check | Verify the OpenTimestamps proof tree against the Bitcoin chain — deferred (Scope C v0.4 candidate, blocked on the zero-network-after-load privacy promise) |

**The cryptographic guarantee that the Bitcoin block fields were not
tampered with after producer signing** comes from the enclosing report's
`canonical_hash` + ECDSA signature, which IS verified here. The WASM
verifier does the producer-side integrity check ; the operator visits
the explorer link in the JSON output for independent Bitcoin chain
verification.

## How to access the new entry point

```javascript
import init, { verify_v03_report } from "./pkg/carvetrace_verify_wasm.js";

await init();

// `bytes` : Uint8Array of the report proto-binary
// `publicKeyPem` : producer public key as a PEM string
const result = verify_v03_report(bytes, publicKeyPem);

if (result.result === "VERIFIED") {
    for (const anchor of result.tsa_anchors) {
        if (anchor.bitcoin_block) {
            // Honestly-flagged Bitcoin display section :
            // anchor.bitcoin_block.block_height, .block_hash, .block_time_utc
            // anchor.bitcoin_block.verified_by_wasm === false
            // anchor.bitcoin_block.cross_verification.explorers[].url
            //   (ready-to-click URLs for Blockstream + Mempool)
        }
    }
}
```

## JSON output shape

```json
{
  "type": "TamperReport" | "Article12CoverageReport" | "AnnexIvAuditTrailSupplement",
  "result": "VERIFIED" | "FAILED" | "ERROR",
  "reason": "VERIFIED" | "SCHEMA_VERSION_UNKNOWN" | "CANONICAL_HASH_MISMATCH" | "SIGNATURE_INVALID" | ...,
  "detail": "<human-readable string>",
  "tsa_anchors": [
    {
      "provider": "OpenTimestamps:https://alice.btc.calendar.opentimestamps.org/digest",
      "anchor_time_hlc": 1778819133465,
      "chain_head_at_anchor": "<64-hex>",
      "proof_digest": "<64-hex : SHA-256(tsa_token_der)>",
      "bitcoin_block": null | {
        "block_hash": "<64-hex>",
        "block_height": 949900,
        "block_time_unix": 1779083245,
        "block_time_utc": "2026-05-13T18:27:25Z",
        "ots_upgraded_at_hlc": 1779083500,
        "ots_upgrade_status": "ok via blockstream+mempool",
        "proof_digest": "<64-hex>",
        "cross_verification": {
          "method": "manual",
          "explorers": [
            { "name": "Blockstream", "url": "https://blockstream.info/block/<hash>" },
            { "name": "Mempool.space", "url": "https://mempool.space/block/<hash>" }
          ],
          "instructions": "Click an explorer link to confirm the Bitcoin block exists with the height and hash shown..."
        },
        "verified_by_wasm": false,
        "note": "Bitcoin block details are displayed but NOT independently verified by this WASM verifier..."
      }
    }
  ]
}
```

The `bitcoin_block` is **`null`** when the anchor is still a partial OTS
proof (calendar accepted, not yet bundled into a Bitcoin block) OR when
the anchor is a centralised RFC 3161 token (Bitcoin fields not applicable).

## Out of scope for v0.3 WASM

The following remain Java-CLI-only :

- **OpenTimestamps Bitcoin chain verification from the browser** — deferred
  pending an operator product decision on the zero-network-after-load
  privacy promise. Scope C v0.4 candidate. The current Java CLI verifier
  (`carvetrace verify`) provides full end-to-end Bitcoin verification
  including 2-explorer cross-check.
- **RFC 3161 CMS signature verification** — deferred until a
  wasm32-friendly RFC 3161 / CMS Rust crate lands. Codec layer (parses
  `tsa_token_der` into a structured form) is already present in
  `src/anchor.rs` ; signature verification adds ~1-2 KLOC of CMS parsing
  that bitcoin-rs / pkcs7-rs would normally provide but cannot today on
  wasm32.

For complete verification including those two, use the Java CLI verifier
shipped via Maven Central (`com.carvetrace:carvetrace-verify`).

## Zero-network-after-load promise — PRESERVED

This work order added NO network calls to the WASM verifier. The strict
`<meta http-equiv="Content-Security-Policy">` in the static HTML is
unchanged. Verification runs entirely on the bytes the page hands the
WASM module ; cross-checking against Bitcoin explorers is the operator's
manual click, not an automated fetch.
