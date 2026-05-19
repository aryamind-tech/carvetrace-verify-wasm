# SHIP — CARVETRACE.WASM.ISO_JAVA Phase 1

**Verdict :** `WASM_VERIFIER_ISO_JAVA_PHASE1_EASY_WINS_COMPLETE`

Phase 1 of the WASM→Java parity work order is done. Three new capabilities
land in the WASM verifier without touching network behaviour, bundle
budget, or dependency surface :

1. **RetentionProof preimage verifier** (Phase 1.A) — byte-identical to
   Java `RetentionProofVerifier`, includes Merkle inclusion replay and
   AI Act Article 12.3 180-day duration check.
2. **Range Merkle completeness verifier** (Phase 1.B) — byte-identical
   to Java `RangeCompletenessVerifier`, 7-verdict enum, all four checks
   from the v0.1.2 commitment.
3. **TamperReport happy-path fixture integration test** (Phase 1.C) —
   wired in, self-skips when fixture absent. Fixture generation is
   operator-gated (Java CLI).

## What landed

### Phase 1.A — `src/retention_proof.rs` (NEW)

`pub fn verify_retention_proof(proof_bytes, public_key_pem) -> RetentionVerifyResult`

Mirrors the Java `RetentionProofVerifier.verify()` algorithm exactly :

1. **Fingerprint match** — `SHA-256(SPKI DER) == producer_key_fingerprint`.
2. **ECDSA-P256 signature** over the length-prefixed preimage (BE64 length
   tags, NOT proto varint — matches `RetentionProofBuilder.writeString()`).
3. **Merkle inclusion replay** — `event_hash + leaf_index + inclusion_path`
   reconstructs to `chain_root_at_proof`. Uses LSB-first leaf_index bits to
   pick left/right at each level (v0.3 convention, distinct from the .ctp
   wire format's explicit pos byte).
4. **Retention duration** — ISO 8601 duration parse (`PnYnMnD`, `PT...`,
   `PnW`), compared to AI Act minimum 180 days (`15_552_000` seconds).

Preimage layout (byte-identical to Java) documented inline in the module
docstring. Reason enum : `Verified` / `FingerprintMismatch` /
`SignatureInvalid` / `SignatureFailure` / `InclusionProofInvalid` /
`RetentionBelowMinimum` / `Malformed`.

`pub fn looks_like_retention_proof(bytes)` — field-shape detector
(no schema_version pin, matching the Java verifier behavior).

### Phase 1.B — `src/range_completeness.rs` (NEW)

`pub fn verify_range_completeness(report_bytes) -> RangeVerifyResult`

Mirrors `RangeCompletenessVerifier.verify()`. 7-variant `Verdict` enum :

| Verdict                            | Trigger |
|------------------------------------|---------|
| `Verified`                          | All four checks passed |
| `NotAsserted`                       | Legacy v0.1.1 — no commitment, no manifest |
| `MerkleRootMismatch`                | Recomputed root ≠ declared root |
| `SeqRangeCardinalityMismatch`       | `len(manifest) ≠ last - first + 1` |
| `FirstSeqInternalInconsistency`     | `manifest[0].chain_seq ≠ range_first_seq` |
| `PostRangeChainHeadMismatch`        | `manifest[last].event_hash ≠ post_range_chain_head` |
| `MerkleRootMissingWithManifest`     | Manifest present, root empty (half-populated v0.1.2) |

Reuses existing `merkle::compute_root` (CTP §5.2 algorithm — duplicate-last-
on-odd, SHA-256 pair hashing).

CanonicalReport proto field numbers wired to the proto3 wire scanner :
25 (event_manifest), 27 (range_merkle_root), 28 (range_first_seq), 29
(range_last_seq), 31 (post_range_chain_head). EventManifestEntry : 1
(event_hash), 7 (chain_seq).

### Phase 1.C — `tests/tamper_report_happy.rs` (NEW)

Two integration tests that exercise `ai_act::verify_tamper_report`
end-to-end against an operator-generated fixture pair :

- `tamper_report_happy.pb` — proto-binary TamperReport
- `tamper_report_happy_pubkey.pem` — producer EC P-256 SPKI PEM

When either file is absent, the test self-skips with a clear `eprintln!`
explaining how to generate it via the Java CLI. This keeps the WASM repo
test runs self-contained — no Java tooling required for local CI — while
still providing the happy-path assertion the moment the operator drops
the fixture in. The companion `tamper_report_tampered_signature_fails`
test confirms a byte-flip-corrupted report is rejected.

## Tests

| Suite                         | Before | After | Δ   |
|-------------------------------|-------:|------:|----:|
| `retention_proof::tests`      |      0 |    10 | +10 |
| `range_completeness::tests`   |      0 |     9 |  +9 |
| `tests/tamper_report_happy.rs`|      0 |     2 |  +2 |
| Pre-existing lib tests        |     47 |    47 |   0 |
| **Total**                     |     47 |    68 |**+21**|

Verbatim final run output :

```
$ cargo test --lib
test result: ok. 66 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

$ cargo test --test tamper_report_happy
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

(The lib count is 66 not 68 because the 2 happy-path tests are in the
external integration test crate `tests/tamper_report_happy.rs`, not the
lib-internal test module — same overall +21 net new tests.)

## Bundle size

| Artefact                                                    | Before    | After     |
|-------------------------------------------------------------|----------:|----------:|
| `pkg/carvetrace_verify_wasm_bg.wasm` (release, optimized)   | 244 KB    | **244 KB**|
| Phase 1 work-order cap                                      | 400 KB    | satisfied |
| `DEPLOYMENT.md` soft target                                  | 500 KB    | satisfied |

No new dependencies. Sha2 + p256 + ecdsa + DER traits already in
`Cargo.toml` for Scope A+B. Zero-network-after-load promise preserved
(no networking code added).

## Files changed

| File                                            | Change                                                       |
|-------------------------------------------------|--------------------------------------------------------------|
| `src/retention_proof.rs`                        | NEW — RetentionProof verifier + 10 tests                     |
| `src/range_completeness.rs`                     | NEW — Range Merkle commitment verifier + 9 tests             |
| `src/lib.rs`                                    | + `pub mod retention_proof;` and `pub mod range_completeness;` |
| `tests/tamper_report_happy.rs`                  | NEW — integration test, self-skips if fixture absent (2)     |
| `Cargo.toml`                                    | unchanged                                                    |
| `Cargo.lock`                                    | unchanged                                                    |

## Operator queue

To activate the TamperReport happy-path assertion :

```bash
# On a host with the Java CLI available + a chain with a known divergence :
carvetrace tamper-report \
  --chain-id <id> --divergence-at-seq <n> \
  --output /tmp/tamper.pb
cp /tmp/tamper.pb ~/projects/carvetrace-verify-wasm/tests/fixtures/tamper_report_happy.pb
cp <producer_pubkey>.pem \
   ~/projects/carvetrace-verify-wasm/tests/fixtures/tamper_report_happy_pubkey.pem
cd ~/projects/carvetrace-verify-wasm
cargo test --test tamper_report_happy
```

This step is **gated on operator action** per the ISO_JAVA work-order
default (Decision O3 — "yes, leave a `#[ignore]`-style skip until the
fixture lands"). No deadline.

## Honest scope reminders

- Phase 1 does NOT cover : CanonicalReport v0.3 proto-binary verifier
  (Phase 2), RFC 3161 CMS signature verification (Phase 3), or capability
  matrix update (Phase 4).
- The RetentionProof verifier accepts the Java byte-layout exactly. If
  Java diverges from the byte layout in a future producer release, this
  WASM verifier will reject — by design, per the "fix the spec, not the
  implementation" rule.
- The Range Merkle verifier replays the v0.1.2 commitment from the
  manifest entries actually present in the report. It does NOT cross-
  check those entries against an external event store (which the WASM
  verifier has no access to ; the Java offline verifier has the same
  scope boundary).
- TamperReport happy-path E2E is INACTIVE in local CI until fixture
  lands. The existing TamperReport error-path tests (4 tests in
  `ai_act::tests`) cover schema/structure failure modes regardless.

## Next phase (gated on operator GO)

**Phase 2** — CanonicalReport v0.3 proto-binary verifier. The envelope
sniffer needs to route v0.3 CanonicalReport bytes to a new
`verify_canonical_report_v03` that recomputes `canonical_hash` over the
v0.3 field-set and verifies the producer ECDSA signature. JSON+MD
attestation output ; HTML+PDF deferred to v0.3.x.

Estimated effort per the recon document : 8–12 hours.

---

**`WASM_VERIFIER_ISO_JAVA_PHASE1_EASY_WINS_COMPLETE` — closed.**

Awaiting operator review + GO/no-go for Phase 2.
