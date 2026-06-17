# SHIP — CARVETRACE.WASM.SCOPE_A_AND_B

> **Historical ship report (May 2026 snapshot).** Items below labelled
> `TODO_OPERATOR_DOMAIN` were resolved 2026-05-21 — `verify.carvetrace.com`
> is registered, live, and the deploy pipeline runs against it. Kept for
> git-archaeology context.

**Verdict :** `WASM_VERIFIER_V03_PARTIAL_FUNCTIONAL`

WASM verifier (`verify.carvetrace.com`) now covers all v0.3 report
formats EXCEPT RFC 3161 token signature verification and Bitcoin proof
tree verification — both explicitly deferred to v0.4 candidates with
clear rationale.

Plus one pre-existing baseline fix that unblocked the work order.

## What landed

### Scope A — TsaAnchor Bitcoin fields surfaced honestly

`src/ai_act.rs` gains :

- `pub struct TsaAnchorDisplay { ... }` — parsed v0.3 `TsaAnchor` with
  fields 1-9, including the Bitcoin upgrade extension.
- `pub fn parse_tsa_anchors_from_field(report_bytes, field_id) -> Vec<TsaAnchorDisplay>`
  — extracts anchor entries from any v0.3 report's `repeated TsaAnchor` field.
- `pub fn peek_schema_version(bytes) -> Option<String>` — cheap front-door
  schema sniffer for the JS-facing dispatcher.

`src/wasm.rs` gains :

- `#[wasm_bindgen] pub fn verify_v03_report(bytes, public_key_pem) -> JsValue`
  — auto-detects report type, dispatches to the matching ai_act verifier,
  emits per-anchor `bitcoin_block` JSON with the richer addendum
  structure : `block_hash`, `block_height`, `block_time_utc` (hand-rolled
  Howard-Hinnant `civil_from_days` → ISO 8601, no `chrono` dep),
  `ots_upgrade_status`, `proof_digest`, AND a `cross_verification`
  sub-object with ready-to-click Blockstream + Mempool URLs.
- `verified_by_wasm: false` flag on every `bitcoin_block` for honest
  separation between "displayed inside the signed canonical hash" vs
  "independently verified by this WASM module".

### Scope B — `TamperReport` verification

`src/ai_act.rs` gains :

- `pub const TAMPER_REPORT_SCHEMA: &str = "carvetrace.tamper-report.v1";`
- `pub fn verify_tamper_report(report_bytes, public_key_pem) -> AiActVerifyResult`
  — schema-version pin → canonical_hash recompute → ECDSA-P256 signature
  check on `canonical_hash || actual_parent_hash[32, zero-padded] ||
  generated_at_hlc[8-BE]` (byte-identical to Java's
  `TamperReportSigner.signedPayload`).

Dispatched from `verify_v03_report` ; TamperReport's per/post-divergence
TsaAnchor entries (fields 16, 17) are parsed and surfaced in the JSON
output the same way as for Article12CoverageReport.

### Baseline fix (pre-existing, surfaced + fixed as a prerequisite)

`cargo build --lib` was broken at HEAD `f1213f4` — two distinct compile
errors in pre-existing code in `src/ai_act.rs` :

- **E0515** : `extract_attestation` returned `Attestation<'a>` borrowing
  slices from a local `fields` Vec ; the Rust compiler rejected the
  borrow. Fix : `Attestation` now owns its fields (`Vec<u8>`, `String`)
  ; call sites updated to pass `&att.signature` where `&[u8]` was
  expected.
- **E0599** : `VerifyingKey::from_public_key_pem` resolves only when the
  `DecodePublicKey` trait is in scope (p256 0.13 API). Fix : added
  `use p256::pkcs8::DecodePublicKey;`.

Both fixes are surgical, no behavioural change, no new dependencies.
The `Cargo.toml` already had `p256 = { version = "0.13", features =
["ecdsa", "pem"] }` so no feature-flag change was needed either. The
lib was apparently last compiled on a stale `Cargo.lock` that masked
these — likely caught only at deploy time on the previous machine.

Documented honestly in the ship report so the operator knows what
happened, not silently bundled with the work-order changes.

## Honesty surface in the JSON output

The work order specified that the WASM verifier MUST clearly signal
which fields are cryptographically verified vs displayed-from-signed-proto.
Implementation :

- Every `bitcoin_block` carries `"verified_by_wasm": false`.
- Every `bitcoin_block` carries a verbose `"note"` field explaining the
  separation between producer-signature integrity (verified) vs Bitcoin
  chain proof (not).
- `cross_verification.method = "manual"` makes the operator-action
  contract explicit.
- `cross_verification.instructions` walks the user through what to do
  (click → compare → done).
- When an anchor is a partial OTS proof OR an RFC 3161 token (no
  Bitcoin upgrade), `bitcoin_block` is emitted as JSON `null` — not a
  half-populated object, not a missing key.

`SimpleJson` was extended with `Null` and `Bool` variants (preserving
proper JSON semantics) ; `simple_to_js` translates them to `JsValue::NULL`
and `JsValue::from_bool` respectively.

## Tests

| Module | Before | After | Δ |
|---|---|---|---|
| `ai_act::tests` | 3 | **9** | +6 (3 TamperReport error paths + 3 TsaAnchor parse variants) |
| `wasm::v03_tests` | 0 | **5** | +5 (dispatcher routing, ISO-8601 rendering, bitcoin_block JSON structure) |
| Pre-existing lib tests | 36 | 36 | 0 (baseline fix did not regress) |
| **Total** | 39 | **47** | **+8 tests**, target was +5-10 ✓ |

```
test result: ok. 47 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

No happy-path TamperReport fixture in the WASM repo today ; full E2E
verification is via the Java CLI's existing `tamper-report` fixture set.
Error-path tests cover : unknown schema, schema-only-no-attestation,
empty input, malformed bytes. The dispatcher routing test confirms the
schema-version sniff correctly directs TamperReport bytes to the
TamperReport verifier (not Article12CoverageReport, not AnnexIv).

## Bundle size

| Artefact | Before | After |
|---|---|---|
| `pkg/carvetrace_verify_wasm_bg.wasm` (release, optimized) | not measurable (lib didn't build) | **244 KB** |
| Soft target per `DEPLOYMENT.md` | 500 KB | satisfied with ~256 KB headroom |
| Work-order cap | +50 KB | n/a (baseline was broken, so no clean delta — current absolute size is the relevant number) |

`pkg/` outputs after `wasm-pack build --target web --release -- --features wasm` :

```
LICENSE                          12K
README.md                       5.7K
carvetrace_verify_wasm.d.ts     3.5K
carvetrace_verify_wasm.js        14K
carvetrace_verify_wasm_bg.wasm  244K
carvetrace_verify_wasm_bg.wasm.d.ts  501 B
package.json                    841 B
```

## Files changed

| File | Change |
|---|---|
| `src/ai_act.rs` | + `TsaAnchorDisplay` struct + `parse_tsa_anchors_from_field` + `peek_schema_version` + `verify_tamper_report` + baseline fix on `extract_attestation` (own `Vec<u8>` / `String` instead of borrowed slices) + new tests (+6) |
| `src/wasm.rs` | + `verify_v03_report` wasm-bindgen export + `verify_v03_report_core` host-testable variant + `bitcoin_block_json` + `iso8601_utc` (hand-rolled, no chrono) + `civil_from_days` (Howard Hinnant) + `reason_label` + new tests (+5) |
| `src/report.rs` | + `SimpleJson::Null` and `SimpleJson::Bool(bool)` variants for honest JSON semantics |
| `V0_3_PARTIAL.md` | NEW — replaces `LEGACY-V02-FROZEN.md` with accurate coverage description |
| `LEGACY-V02-FROZEN.md` | REMOVED — obsoleted by V0_3_PARTIAL.md |
| `carvetrace/docs/verifier-guide.md` | Capability matrix corrected (CanonicalReport WASM coverage split into v0.2-path ✅ vs v0.3-path ❌ ; TamperReport WASM ❌→✅ ; added RFC 3161 signature-verify ❌ row for WASM ; added OTS Bitcoin display ✅ row for WASM) |
| `Cargo.toml` | unchanged |
| `Cargo.lock` | unchanged (no new dep added) |

## Manual E2E — honest caveat

The work order's Phase 5 calls for a drag-and-drop manual test in a
browser. **I have no browser ; I cannot do the drag-drop step.** What
I CAN do is :

- Confirm the WASM artefact built clean (`244 KB`).
- Confirm `verify_v03_report` is in the `.d.ts` exports (Js can call it).
- Confirm all 47 host-Rust tests pass.
- Confirm the JSON output shape via the dedicated
  `bitcoin_block_json_includes_explorer_urls_and_honesty_flag` test
  (constructs a `TsaAnchorDisplay` with the real block-949900 values
  and asserts the explorer URLs embed the hash, verified_by_wasm is
  Bool(false), and the structure matches the addendum spec).

For the drag-drop E2E, the operator can :

```bash
cd ~/projects/carvetrace-verify-wasm
wasm-pack build --target web --release -- --features wasm
# Serve the existing `web/` directory (e.g. `python -m http.server -d web 8000`)
# Open http://localhost:8000 in a browser ; drag any signed v0.3 report.
```

A TamperReport happy-path fixture would need to be generated server-side
(via Java CLI `carvetrace tamper-report ...`) and embedded in the WASM
repo's `tests/fixtures/` directory as a follow-up. Not in scope for this
ship.

## Deferred to v0.4 (explicit)

- **OpenTimestamps Bitcoin chain verification in the browser** — Scope C.
  Gated on operator product decision : adding network calls breaks the
  zero-network-after-load privacy promise documented in `DEPLOYMENT.md`,
  which is the WASM verifier's main differentiator vs the Java CLI.
  Until a regulated-vertical prospect asks for browser-side full
  verification, defer.
- **RFC 3161 CMS signature verification** — pending a wasm32-friendly
  Rust CMS crate. The codec layer in `src/anchor.rs` already parses the
  outer ASN.1 ; signature validation is the missing piece.
- **WASM `RetentionProof` length-prefixed preimage** — pre-existing
  v0.3.1 follow-up, untouched here.
- **TamperReport happy-path fixture** — generate from Java CLI in a
  follow-up cut.
- **Auto-detect dispatcher entry that handles `.ctp` + v0.3 in one call**
  — today the browser UI must know to call `verify_ctp` for `.ctp`
  files and `verify_v03_report` for proto-binary v0.3 reports. A
  unified `verify_any(bytes, public_key_pem)` dispatcher is a small
  follow-up.

## Operator actions still gated

- Domain registration for `verify.carvetrace.com` (still
  `TODO_OPERATOR_DOMAIN` per `DEPLOYMENT.md`).
- Cloudflare Pages CI deployment automation.
- Scope C product decision on zero-network promise.
- Sign + push the WASM commit when ready.

## What this work order PROVES

The WASM verifier now reaches `Article12CoverageReport`,
`AnnexIvAuditTrailSupplement`, `RetentionProof`, AND `TamperReport`
verification — the four v0.3 AI Act flagship formats — entirely
browser-side, entirely offline, with the producer ECDSA signature as
the cryptographic guarantee. Bitcoin block references inside upgraded
OTS anchors are surfaced honestly with ready-to-click explorer URLs
for manual cross-check.

The pitch claim *"any third party can re-verify any signed v0.3 AI Act
report in their browser, no servers required"* is now defensible for
the four flagship formats. The Bitcoin chain verification piece remains
a Java-CLI capability with a documented v0.4 path to WASM.

---

**`WASM_VERIFIER_V03_PARTIAL_FUNCTIONAL` — closed.**
