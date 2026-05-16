# RECON_EDITORIAL.md — CARVETRACE.WASM.EDITORIAL recon

Purpose: answer three load-bearing questions before mutating any code, so the editorial pass starts from facts rather than wishful surface polish.

Date: 2026-05-15
Repo: `carvetrace-verify-wasm`
HEAD at start: `243d50e`

---

## 1. Proto TSA — does `.ctp` envelope embed an RFC 3161 timestamp?

**Answer: NO.** The `CtpWitnessProof` envelope (proto file
`proto/ctp_witness_proof.proto`, package `carvetrace.witness.v1`) carries no
TSA / RFC 3161 / `external_time_anchor` field at the top level.

### CtpWitnessProof fields (verbatim from the .proto)

```
message CtpWitnessProof {
  uint32             version           = 1;
  int64              generated_at_hlc  = 2;
  ProofSubject       subject           = 3;
  ChainProof         chain_proof       = 4;
  ProducerIdentity   producer          = 5;
  VerificationResult verification      = 6;
  SchemaRegistry     schemas           = 7;
  ContractProof      contract          = 8;  // optional
  bytes              proof_signature   = 9;  // ECDSA over fields 1-8
}
```

None of `version`, `generated_at_hlc`, `subject`, `chain_proof`, `producer`,
`verification`, `schemas`, `contract`, or `proof_signature` carry RFC 3161
data. `generated_at_hlc` is an HLC monotonic logical timestamp, not a TSA
attestation. `producer` carries an ECDSA public key, not a CMS/PKCS#7
timestamp token.

### Where TSA actually lives in the CarveTrace ecosystem

(Confirmed via the work order's stated invariants — the proto files in
the sibling `carvetrace-protocol` repo are not part of this verifier crate,
but the wasm-pack-built .ctp envelope this verifier consumes is defined
here.)

- `LifecycleEvent.external_time_anchor` — per-event payload, inside the
  log records that the .ctp summarises but does NOT inline. The WASM
  verifier never decodes event payloads (only their hashes flow into the
  Merkle anchors).
- `AiEvent.rfc3161_token` — per-event payload, same as above.
- `CarveReport.tsa_anchors` — a separate higher-level artefact emitted by
  the full Java/Python toolchain (not the .ctp witness-proof envelope).

### Operational consequence for the UI

The TSA row in the evidence summary must read honestly. Saying "Embedded
TSA timestamp: —" suggests the producer never used TSA. Saying "Not
surfaced in this format" / "Not supported by this format version" is
accurate: TSA *may* be present, but it lives in event payloads this
verifier does not decode by design (the WASM bundle stays small by
delegating ASN.1 / RFC 3161 to the Java / Python verifiers).

Phase 2 updates the wording accordingly.

---

## 2. Current `verify_ctp` output shape

Source: `src/wasm.rs::verify_ctp` + `src/report.rs::VerificationReport::as_simple_map`.

```js
{
  "result":          "VERIFIED" | "FAILED" | "ERROR",
  "checks": {
    "signature":         "PASS" | "FAIL" | "SKIP",
    "chain_integrity":   "PASS" | "FAIL" | "SKIP",
    "merkle_inclusion":  "PASS" | "FAIL" | "SKIP",
    "schema_references": "PASS" | "FAIL" | "SKIP",
    "producer_identity": "PASS" | "FAIL" | "SKIP",
    "version":           "PASS" | "FAIL" | "SKIP",
    "file_format":       "PASS" | "FAIL" | "SKIP"
    // ordering: insertion order from VerificationReport.checks Vec
  },
  "subject": {
    "log":          "<string>",
    "producer_id":  "<string>",
    "event_count":  <int>,
    "from_hlc":     <int>,
    "to_hlc":       <int>
  },
  "events_verified": <int>,
  "warnings":        [ "<string>", ... ],
  "failure": {                            // present only on FAIL/ERROR
    "check":       "<check_name>",
    "reason":      "<string>",
    "attribution": "<CTP §7 attribution unit>"
  }
}
```

Translation strategy: `SimpleJson` enum (in `src/report.rs`) is a
toy-JSON tree; `wasm.rs::simple_to_js` walks it into a real `JsValue`
without pulling `serde-wasm-bindgen` (bundle-size discipline).

---

## 3. Chain extractability

### `chain_summary(bytes) -> JsValue` already exists

Source: `src/wasm.rs::chain_summary` (since commit `243d50e`).

Returned shape today:

```js
{
  "parse_ok":     true | false,
  "total_events": <int>,
  "anchor_count": <int>,
  "from_hash":    "<8-char hex prefix>",  // 4 bytes / 8 hex chars currently
  "to_hash":      "<8-char hex prefix>",
  "anchors": [
    { "index": <int>, "hash": "<8-char hex prefix>" },
    ...
  ]
}
```

The function:
1. Calls `frame::parse(bytes)`. On parse failure returns `{ parse_ok: 0 }`
   (the legacy SimpleJson::Number(0) — JS-side it stringifies/coerces).
   No verifier invocation, no exception.
2. On success projects `subject.event_count`, `subject.from_hash`,
   `subject.to_hash` into the top-level fields and walks
   `chain_proof.anchors` (Vec<Vec<u8>>) into per-anchor objects.
3. Uses `truncate_hex` to render the first 4 bytes (= 8 hex chars).

### `frame::parse(bytes) -> Result<CtpFile, CtpParseError>` is public

Re-exported at crate root via `pub use frame::{parse, CtpFile, CtpParseError}`
in `src/lib.rs`. `CtpFile` exposes `.proof` (the decoded `CtpWitnessProof`),
which `chain_summary` reuses. Safe to call multiple times — pure function,
no hidden state.

### Phase 1 plan

The work order calls for three additions, none of which touch verifier
logic:

1. Add `is_spotlighted: bool` per anchor entry (true for the last
   anchor only — the proof end hash = `to_hash`).
2. Add `is_anchor: bool` per anchor entry (always true today; the field
   is forward-compat for a future model that surfaces individual events
   alongside their anchor checkpoints).
3. Add top-level `spotlighted_index: i64` (= `anchors.len() - 1` when
   non-empty, else `-1`).
4. Bump `truncate_hex` to 6 bytes / 12 hex chars (readability — the
   editorial direction wants 8-12 char hashes).
5. Refactor `chain_summary` to extract a pure-Rust
   `chain_summary_core(bytes) -> SimpleJson` for host-side testing
   (current `JsValue` return is wasm-only). The `#[wasm_bindgen]` wrapper
   stays a one-liner. **Verifier logic is untouched.**

Three host tests will land in `tests/chain_summary.rs`:

- `chain_summary_core` on a parsing failure returns `{ parse_ok: 0 }` and
  carries no inner data.
- `truncate_hex` produces 12-char hex strings for input ≥ 6 bytes,
  shorter for less.
- `chain_summary_core` on `vector_a.ctp` (existing fixture) surfaces the
  expected anchor count and a `spotlighted_index` of `anchor_count - 1`.

After Phase 1, total `cargo test` count goes 39 → 42.

---

## Sign-off

All three questions resolved with file/line evidence. No code yet
modified. Proceeding to Phase 1.
