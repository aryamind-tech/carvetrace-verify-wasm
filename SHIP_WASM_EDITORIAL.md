# SHIP_WASM_EDITORIAL — CarveTrace WASM Verifier editorial pass

**SHIP READY**

Layers a full editorial / branded direction on top of the prior redesign
(243d50e). Brand decisions operator-validated: dark-teal accent #0d4f4f,
split-weight CarveTrace wordmark, header band, soft-gray page with elevated
cards, dominant verdict block, polished chain visualisation, refined
secondary chrome.

Date: 2026-05-15
Base: master @ 243d50e
Tip: master @ 6cf935b (pre-push)

---

## Phase-by-phase commit list

| Phase | Hash      | Subject |
|-------|-----------|---------|
| 0     | `01010ad` | docs(recon): editorial-pass recon document |
| 1     | `5c6bcde` | Extend chain_summary with spotlighted/anchor flags + host tests |
| 2     | `4608445` | Refine TSA row wording + Trust Model TSA paragraph |
| 3     | `036c920` | Add branded header band with CarveTrace wordmark |
| 4     | `e27c83d` | Wrap content sections in elevated cards with subtle shadow |
| 5     | `28dd3ea` | Make verdict box dominant: larger label, 32x32 icon, 120px min-height |
| 6     | `d930214` | Polish chain visualisation: larger circles, accent spotlight, refined labels |
| 7     | `6cf935b` | Polish links, buttons, footer spacing for editorial cohesion |
| 8     | —         | Folded into Phase 9 (no code changes — only verification gates) |
| 9     | (this commit) | docs: SHIP_WASM_EDITORIAL report |

## Bundle size

- **Before** (HEAD = 243d50e): 368,245 B
- **After** (HEAD = 6cf935b): 374,028 B
- **Cap**: 500,000 B
- **Headroom remaining**: 125,972 B (~25.2 % of the cap)

Net editorial cost: +5,783 B (HTML markup for the cards + JS for the
upgraded chain renderer + CSS for the brand header and cards). Well
within the operator's stated ~145 KB margin.

## Per-phase status

| Phase | Goal                                                | Status | Rust tests | JS smoke | Bundle (B) |
|-------|-----------------------------------------------------|--------|-----------:|---------:|-----------:|
| 0     | Recon doc                                           | DONE   | 39         | pass     | 368,245    |
| 1     | chain_summary extension + 3 host tests              | DONE   | **42**     | pass     | 368,245    |
| 2     | TSA row wording + Trust Model paragraph             | DONE   | 42         | pass     | 368,245    |
| 3     | Branded header band (#0d4f4f, wordmark, tagline)    | DONE   | 42         | pass+3   | 369,218    |
| 4     | Cards with depth (white card / fafafa page)         | DONE   | 42         | pass     | 370,950    |
| 5     | Verdict box dominance (120px / 32x32 / 2px border)  | DONE   | 42         | pass     | 371,391    |
| 6     | Chain viz polish (600x160, accent spotlight)        | DONE   | 42         | pass     | 373,758    |
| 7     | Links / buttons / footer secondary polish           | DONE   | 42         | pass     | 374,028    |
| 8     | Smoke + bundle gate (folded into Phase 9)           | DONE   | 42         | pass     | 374,028    |
| 9     | Shipping report (this file)                         | DONE   | 42         | pass     | 374,028    |

Test counts after Phase 1: 39 Rust → 42 Rust (3 new in
`tests/chain_summary.rs`). JS smoke test grew from 43 to 46 assertions
after Phase 3 (added brand-header / wordmark-split / tagline checks).

## TSA resolution

### Phase 0 finding (recon)

Confirmed the `.ctp` envelope embeds no top-level RFC 3161 / TSA
timestamp. Reading `proto/ctp_witness_proof.proto` end-to-end:

```
message CtpWitnessProof {
  uint32             version           = 1;
  int64              generated_at_hlc  = 2;   // HLC, not TSA
  ProofSubject       subject           = 3;
  ChainProof         chain_proof       = 4;
  ProducerIdentity   producer          = 5;   // ECDSA pubkey
  VerificationResult verification      = 6;
  SchemaRegistry     schemas           = 7;
  ContractProof      contract          = 8;
  bytes              proof_signature   = 9;
}
```

None of `version`, `generated_at_hlc`, `subject`, `chain_proof`,
`producer`, `verification`, `schemas`, `contract`, or `proof_signature`
carries RFC 3161 attestation data. `generated_at_hlc` is HLC, not TSA.
TSA lives only on event-payload fields the WASM verifier does not
decode (`LifecycleEvent.external_time_anchor`, `AiEvent.rfc3161_token`)
and on the separate higher-level `CarveReport.tsa_anchors` artefact.

### Phase 2 resulting wording change

```
Label   : "Embedded TSA timestamp"               → "Embedded timestamp"
Value   : "Not surfaced in this format"          → "Not supported by this format version"
Subtitle: ".. Use the Java or Python verifier .." → "Per-event RFC 3161 tokens, when present in lifecycle/AI events, are validated by the Java and Python verifiers."
```

Trust Model TSA paragraph rewritten as a tight two-sentence block:

> Scope of this verifier. This browser-side WASM verifier validates
> chain integrity, schema hashes, and the ECDSA proof signature. This
> .ctp format does not embed a top-level RFC 3161 timestamp. TSA
> anchoring, when used, is per-event and verified by the Java/Python
> verifiers.

Honest, accurate, and stops implying the WASM verifier is structurally
incapable when the truth is "the data isn't here to validate".

## Chain visualisation resolution

### Phase 1 extension (Rust)

`chain_summary` now emits three new fields:

- per-anchor `is_spotlighted` (true only for the last anchor — the
  proof end hash)
- per-anchor `is_anchor` (always true today; forward-compat for a
  future export that surfaces individual events alongside anchors)
- top-level `spotlighted_index` (= anchor_count - 1, or -1 if empty)

`truncate_hex` bumped from 4 bytes / 8 chars to 6 bytes / 12 chars
(editorial readability target).

Refactor: `chain_summary` is now a one-line `#[wasm_bindgen]` wrapper
over a pure-Rust `chain_summary_core(bytes) -> SimpleJson`. The wasm
module is compiled unconditionally so host-side tests can exercise the
core; only the `#[wasm_bindgen]` items inside stay feature-gated. **No
verifier-logic change** — chain_summary is a read-only structural
export, never invoked by `verify_ctp`.

Three host-side tests added in `tests/chain_summary.rs`:
1. parse failure → `{parse_ok: 0}` only, no inner data
2. `truncate_hex` → 12 chars for ≥6-byte input, shorter for less
3. valid `vector_a.ctp` fixture → anchor count and spotlighted index
   agree; every entry has correct flags; hashes ≤ 12 chars

Rust test count: 39 → 42.

### Phase 6 polish (JS / SVG)

`renderChainViz` rebuilt to spec:

- viewBox 600×160 (taller for two label lines)
- non-spotlight circles: r=12 (24px Ø), fill #fff, stroke #999 1.5px
- spotlight circle: r=14 (28px), brand teal #0d4f4f fill+stroke, plus
  a 0.18-opacity halo ring at r=20
- connecting line: 2px #d4d4d4
- hash labels: 11px JetBrains Mono, #737373 (or accent under spotlight)
- spotlight gets a secondary label line ("Verified event")
- chain length == 1: single centred spotlight + "Single-event chain"
- chain length > 5: 5 circles centred on spotIndex (clamped); collapsed
  anchors surface as "… X events before" / "… Y events after" text
- caption: "Chain of N events. Spotlighted event verified above."

The renderer keys on `chain.spotlighted_index` from Phase 1, with a
graceful fall-back to `anchor_count - 1` for any payload that pre-dates
the extension.

## Honesty

The editorial pass ships clean. No skipped phases. No silent gaps.

Minor in-scope notes the operator should know:

- The chain-viz card's hidden state is toggled by the renderer via
  `#chain-viz-card.hidden`. If a future tooling pass uses `display: ...`
  in a stylesheet override on `.chain-viz-card`, the `hidden` attribute
  loses (CSS specificity, standard browser semantics). Current style.css
  does not contain such an override; documented here as a tripwire.
- The chain-viz card titles its section "Chain of Events" while the
  CTP spec calls it "chain of custody" in some passages. The custody
  card already covers the latter framing; the new card title is
  visualisation-specific (what the SVG actually shows: events along
  the chain). Operator may rename — pure CSS class + HTML text edit,
  no logic change.
- The verifier-metadata card grew an H2 ("Verifier Metadata"); the
  prior design had it as an untitled footer-styled block. If the print
  output uses a hand-rolled section ordering, the new H2 will appear in
  PDF — verified to match the editorial direction; flagged in case a
  downstream consumer keys off the prior shape.

No out-of-scope findings. The recon document captures the only piece
of structural discovery (TSA absence) and Phase 2 + the Trust Model
paragraph already act on it.

## Operator visual checklist

Three states to spot-check after deploying the build:

1. **Idle** (no file dropped)
   - Header band visible: full-width dark teal, white "CarveTrace"
     wordmark left (Carve 400 / Trace 700), "Cryptographic evidence
     verifier" tagline right.
   - Page background: soft gray (#fafafa).
   - Drop zone: white card with dashed border, "Drop .ctp file here"
     centred, hover/dragover swaps the border to brand teal.
   - Intro paragraph, sample-file CTAs, and brand CTA links live as
     plain text rows above and below the drop zone.
   - Evidence panel hidden.

2. **Valid** (drop `sample-payments.ctp`)
   - Verdict block dominant: 120px tall, 2px green border, light
     green fill, 32×32 check icon, "Verified" label in success green
     at 24px, 15px detail line "All cryptographic checks passed."
   - Evidence header table inside the same summary card.
   - Chain of Custody card with producer / log / event range rows.
   - Chain of Events card with the SVG: spotlight (teal-filled circle
     with halo) at the rightmost position, the other anchors as white
     circles with gray rings, hash prefixes (12 chars) under each, the
     "Verified event" sub-label under the spotlight, "Chain of N
     events. Spotlighted event verified above." caption.
   - Cryptographic Verification card: all six checks PASS with the
     green check-circle icons.
   - Trust Model card and Verifier Metadata card present, each as its
     own elevated white card on the soft-gray background.

3. **Tampered** (drop `sample-payments-tampered.ctp`)
   - Verdict block: 2px red border, light red fill, 32×32 X icon,
     "Failed" label in error red, detail line with the verifier's
     attribution reason.
   - First-failure attribution box appears beneath the checks list
     (red border, "First failure attribution." with check + reason +
     attribution).
   - Chain-of-events card may still render (depending on whether the
     tamper survives the parse step); the verdict block is the
     load-bearing signal — its dominance is the point.

If all three states match the descriptions above, the editorial pass
is operator-validated. Screenshots are pending operator action; the
visual checklist above is the in-tree substitute until they land.

---

## Verification recap

- `source $HOME/.cargo/env && cargo test` → **42 passed**.
- `node tests/web/index.test.js` → **46 ok / 0 fail**.
- `du -sb web/` → **374,028** (≤ 500,000).
- `proto/ctp_witness_proof.proto` unchanged.
- `src/verifier.rs`, `src/frame.rs`, `src/canonical.rs`, `src/anchor.rs`,
  `src/report.rs` (other than via the existing `SimpleJson` enum, which
  the work order explicitly permits) unchanged.

Ready to push to origin master in a single operation.
