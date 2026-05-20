# SHIP — CARVETRACE.WASM.ISO_JAVA Phase 2

**Verdict :** `WASM_VERIFIER_ISO_JAVA_PHASE2_CANONICAL_REPORT_COMPLETE`

The WASM verifier now covers the v0.1.x / v0.3 `CanonicalReport` — the
flagship signed-report format that the rest of the verifier hierarchy
attests to. Byte-for-byte parity with the Java `AttestationVerifier`.

## What landed

### `src/canonical_report.rs` (NEW)

```rust
pub fn verify_canonical_report_v03(
    canonical_report_bytes: &[u8],
    attestation_bytes: &[u8],
    public_key_pem: &str,
) -> CanonicalVerifyResult
```

Five checks, byte-identical to Java `AttestationVerifier.verify()` :

1. **Schema discriminator** — `report.schema_version == "carvetrace.report.v1"`.
2. **Signature algorithm (VCP.ALIGNMENT Axis 7)** — empty (legacy default)
   OR explicit `"ECDSA-P256-SHA256"`. Any other identifier is refused
   outright — a PQC migration must ship a verifier upgrade BEFORE producers
   start signing with the new algorithm.
3. **Producer key fingerprint** — `SHA-256(SPKI DER) == producer_key_fingerprint`.
4. **Canonical hash** — `SHA-256(canonical_report_bytes) == declared canonical_hash`.
   The verifier hashes the bytes IT RECEIVED ; no re-serialization, no
   dependency on deterministic proto3 emit logic. The producer's bytes are
   the ground truth.
5. **ECDSA-P256 signature** over `canonical_hash || chain_root || I64BE(generated_at_hlc)`.
   Byte-identical to Java `AttestationSigner.signedPayload`.

8-variant Reason enum :

| Reason                          | When |
|---------------------------------|------|
| `Verified`                       | All five checks pass |
| `SchemaVersionUnknown`           | `schema_version` not `"carvetrace.report.v1"` |
| `SignatureAlgorithmUnknown`      | Algorithm identifier not in known set |
| `FingerprintMismatch`            | Pubkey doesn't match the report's declared fingerprint |
| `CanonicalHashMismatch`          | Report bytes tampered with after signing |
| `SignatureInvalid`               | ECDSA math says no |
| `SignatureFailure`               | PEM/DER load failed before signature check |
| `Malformed`                      | Proto wire scan failed, missing fields, malformed bytes |

### Two-blob input shape

Unlike the AI Act formats (`Article12CoverageReport`, `AnnexIvAuditTrailSupplement`,
`TamperReport`) which embed their `Attestation` as an inner field of the
report proto, the `CanonicalReport` carries its `Attestation` as a
**sibling** proto message — both serialized side by side into the
rendering envelope (HTML / PDF / MD / JSON). The WASM API therefore takes
two byte blobs : `canonical_report_bytes` + `attestation_bytes`.

**Envelope extraction is the caller's job.** The WASM verifier is the
signature-math core ; HTML script-tag parsing, PDF embedded-file lookup,
MD fenced-block extraction, and JSON sub-object pickup all live in the
browser-side glue code (the existing `web/` directory's drag-drop UI
handles this for `.ctp` already and would gain a similar extractor for
embedded reports).

### `src/wasm.rs` additions

```rust
#[wasm_bindgen]
pub fn verify_canonical_report(
    canonical_report_bytes: &[u8],
    attestation_bytes: &[u8],
    public_key_pem: &str,
) -> JsValue
```

Plus the host-testable `verify_canonical_report_core` returning a
`SimpleJson` tree. The JS-facing JSON has the same shape as
`verify_v03_report` so the dispatcher UI has a single rendering path :

```json
{
  "type": "CanonicalReport",
  "result": "VERIFIED" | "FAILED",
  "reason": "VERIFIED" | "SCHEMA_VERSION_UNKNOWN" | ...,
  "detail": "<human-readable>",
  "tsa_anchors": [ { ..., "bitcoin_block": null|{...} }, ... ]
}
```

`tsa_anchors[]` reuses the existing `parse_tsa_anchors_from_field` +
`tsa_anchor_json` path from Scope A+B, so OTS-upgraded TsaAnchor entries
on a CanonicalReport surface the same Bitcoin block details (with the
same `verified_by_wasm: false` honesty flag) as for the other v0.3
formats.

## Tests — `src/canonical_report.rs::tests` (9 NEW)

| Test | Asserts |
|------|---------|
| `happy_path_explicit_algorithm_verifies` | round-trip sign + verify with `"ECDSA-P256-SHA256"` |
| `happy_path_empty_algorithm_verifies_as_legacy_default` | empty string accepted (back-compat) |
| `unknown_schema_rejected` | `SchemaVersionUnknown` on `"carvetrace.unknown.v9"` |
| `unknown_signature_algorithm_rejected` | `SignatureAlgorithmUnknown` on `"DILITHIUM3-SHAKE256"` |
| `tampered_canonical_hash_rejected` | byte flip in report bytes → rejection |
| `tampered_signature_rejected` | byte flip in attestation bytes → rejection |
| `wrong_public_key_rejected_as_fingerprint_mismatch` | wrong pubkey → `FingerprintMismatch` |
| `malformed_attestation_bytes_returns_malformed` | bad proto → `Malformed` |
| `empty_inputs_return_errors` | empty inputs handled gracefully |

Deterministic keypairs (SHA-256-derived seed bytes → `SigningKey::from_bytes`)
keep tests reproducible without pulling `rand_core` as a dev-dep.

## Bundle size

| Artefact                                                    | Before    | After     |
|-------------------------------------------------------------|----------:|----------:|
| `pkg/carvetrace_verify_wasm_bg.wasm` (release, optimized)   | 244 KB    | **254 KB**|
| Work-order cap                                              | 400 KB    | satisfied |
| `DEPLOYMENT.md` soft target                                  | 500 KB    | satisfied |

Phase 2 added ~10 KB. No new dependencies — reuses existing
`sha2` / `p256` / `ecdsa` / DER. Zero-network-after-load promise preserved.

## Test totals after Phase 2

```
$ cargo test --lib
test result: ok. 75 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ cargo test --test tamper_report_happy
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

Lib tests : 66 → **75** (+9 canonical_report).
Integration tests : 2 (TamperReport fixture self-skip pair).
**Total tests : 77.**

## Files changed

| File                              | Change                                                              |
|-----------------------------------|---------------------------------------------------------------------|
| `src/canonical_report.rs`         | NEW — verifier + 9 tests                                            |
| `src/lib.rs`                      | + `pub mod canonical_report;`                                       |
| `src/wasm.rs`                     | + `verify_canonical_report` wasm-bindgen export + `_core` host shim |
| `Cargo.toml`                      | unchanged                                                           |
| `Cargo.lock`                      | unchanged                                                           |

## What this proves

The WASM verifier can now answer the question : "is this signed
CanonicalReport tamper-free, signed by the claimed producer key, and
addressed to a chain root that the producer committed to at the
declared generation HLC ?"

That's the **central trust anchor** of the whole v0.3 report family —
Article 12 Coverage, Annex IV Supplement, TamperReport, and RetentionProof
all reference a CanonicalReport (directly or transitively) as the
source-of-truth for the chain segment they describe. Until Phase 2,
those formats verified in the browser but the CanonicalReport itself
(the cryptographic centre) did not.

The verifier ALSO handles v0.1.x reports — the proto schema is
backward-compatible (v0.3 additions are purely additive new fields). A
verifier built today can validate any signed report a producer has
emitted since v0.1.1.

## What this does NOT prove

- **Bitcoin chain inclusion** — TsaAnchor OTS-upgrade fields are displayed
  with explorer URLs but NOT independently verified by this WASM module
  (zero-network-after-load promise). Operator clicks Blockstream + Mempool
  links to cross-check. Same honesty flag as Scope A+B (`verified_by_wasm: false`).
- **RFC 3161 TimeStampToken signature** — the producer's ECDSA signature
  guarantees the embedded TSA token bytes are unchanged-since-signing,
  but the TSA's own signature over the chain root has not been verified
  by this WASM. Phase 3 target.
- **Range completeness** — `range_merkle_root` is now check-able via
  Phase 1.B's `range_completeness::verify_range_completeness`, but the
  CanonicalReport verifier does not automatically chain to it. The
  browser UI's dispatcher can run both checks against the same report
  bytes — that wiring is a tiny follow-up.

## Next phase (gated on operator GO)

**Phase 3 — RFC 3161 CMS signature verification.** The minimal-viable
scope :

1. Parse the RFC 3161 `TimeStampToken` (CMS `SignedData` ContentInfo).
2. Extract the `TSTInfo` payload, hash it, compare against the CMS
   `messageDigest` signed attribute.
3. Resolve the TSA signing cert from CMS `certificates` set, verify its
   issuer chain against a bundled trust root list (DigiCert, Sectigo,
   GlobalSign).
4. Verify the CMS `SignerInfo.signature` over the signed attributes.

Crate selection per recon : `cms` + `x509-cert` + maybe `rsa` from the
RustCrypto family. Bundle-size risk : these crates are heavier than the
core sha2/p256 stack — recon flagged ~50-100 KB additional. Budget
remaining after Phase 2 : 400 KB cap - 254 KB current = 146 KB headroom.
Comfortable.

Estimated effort per recon : 20-30 hours.

---

**`WASM_VERIFIER_ISO_JAVA_PHASE2_CANONICAL_REPORT_COMPLETE` — closed.**

Awaiting operator review + GO/no-go for Phase 3.
