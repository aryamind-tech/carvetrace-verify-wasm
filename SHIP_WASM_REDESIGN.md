# CarveTrace Verifier — WASM UI Redesign Shipping Report

Phase 0 RECON deliverable lives in `/tmp/RECON.md`. Phases 1 – 8 are tracked
below. Every commit message follows the work-order subject lines verbatim.

## Commits per phase

| Phase | Commit | Subject |
|---|---|---|
| 1 | `a5fd680` | Fix drop-zone border fragment + HLC unset rendering |
| 2 | `9324aba` | Apply Vercel-grade design system: palette, typography, primitives |
| 3 | `6f87b6d` | Refactor verdict/checks renderers to new design primitives |
| 4 | `df003a8` | Add TSA-anchor row to evidence summary (honest no-data path) |
| 5 | `c549deb` | Add illustrative chain visualisation to evidence summary |
| 6 | `76d49e5` | Bundle Inter + JetBrains Mono webfonts (self-hosted, no CDN) |
| 7 | folded into Phase 8 | manual visual smoke deferred to operator |
| 8 | `dcaff13` | docs: SHIP_WASM_REDESIGN report |

## Bundle size

| State | `web/` total bytes | Notes |
|---|---|---|
| Pre-redesign baseline | ~27 KB (26,942 B) | Pre-Phase-1 working tree, no fonts |
| Post-redesign (Phase 6+) | 363,565 B (≈ 355 KB) | Includes 3 webfont files |

CI gate (`deploy-verify-site.yml`) measures only
`web/pkg/carvetrace_verify_wasm_bg.wasm` against the 500 KB cap, but the work
order asks the operator to also verify the whole `web/` tree stays under
500 KB. **Margin: ~137 KB** below the cap.

Per-file breakdown post-redesign:

```
322,556  web/fonts        (3 files)
 14,021  web/main.js
 13,156  web/style.css
  8,484  web/index.html
    626  web/sample-payments.ctp
    626  web/sample-payments-tampered.ctp
```

## Per-feature status

| Item | Status | Notes |
|---|---|---|
| Bug 1 — drop-zone CSS fragment | RESOLVED | Drop-zone border rule consolidated; explicit `border-style` re-declared on `.drop.dragover` so any future shorthand drift is obvious. |
| Bug 2 — HLC "(unset)" rendering | RESOLVED | `formatHlc()` returns `"—"` for falsy HLCs; entire HLC range row is suppressed when `from_hlc === 0 && to_hlc === 0`. |
| TSA anchor row | RESOLVED (honest no-data path) | Always renders `—` + subtitle "No external time anchor in this proof". A `TODO` comment in `main.js` documents the future branch for when the Rust report exposes a TSA field. |
| Chain visualisation | RESOLVED (illustrative) | Inline SVG with 3 nodes (middle highlighted in `#0a7c3a`), caption "Chain structure (illustrative — actual anchor sequence not exposed by WASM verifier)". Hash labels are static placeholders because `ChainProof.anchors` are not projected onto the `VerificationReport`. |
| Webfont bundling | RESOLVED | Inter Regular + SemiBold and JetBrains Mono Regular shipped under `web/fonts/`, referenced via `@font-face` in `style.css`. Files downloaded one-off from rsms.me and the JetBrains repo at build time. SIL OFL 1.1 attribution recorded in the CSS header. CSP `font-src 'self'` forbids any CDN fetch. |

## Test status

| Suite | Count | Status |
|---|---|---|
| Rust host-side (`cargo test`) | 29 + 4 + 3 + 3 = 39 | All passing post-redesign. |
| JS structural smoke (`node tests/web/index.test.js`) | 1 binary | All assertions passing. |
| `tests/web/no-network.test.js` | n/a in this run | Requires `playwright`; CI-only. |
| `tests/web/canary.js` | n/a in this run | Requires a `wasm-pack` Node.js build under `tests/conformance/pkg-node/`; CI-only. |

The legacy D53.3 "serif body font" assertion in `tests/web/index.test.js`
was rewritten to assert the new "Inter" primary font instead. No other test
file was modified.

## Honesty section

1. **Screenshots are deferred to the operator.** A headless CLI cannot
   render a real browser. The structural assertions confirm the markup is
   in the expected shape; the operator must do a manual pass for the three
   verdict states (idle, VERIFIED, FAILED, ERROR) and confirm the visual
   tokens land correctly.
2. **Chain visualisation is illustrative, not forensic.** The SVG shows
   three connected event nodes but the actual `ChainProof.anchors`
   sequence is not exposed by the WASM verifier today. The caption is
   explicit about this. Wiring real anchor hashes is gated on extending
   the Rust `report.rs::as_simple_map` surface, which would have violated
   the work order's "no Rust verification changes" hard rule.
3. **TSA anchor is shown as "—".** `CtpWitnessProof` has no
   `external_time_anchor` field today; `src/anchor.rs` has TSA verifier
   infrastructure but it is unwired. We display the absence honestly with
   an em-dash and an explanatory subtitle, rather than fabricate a
   check we don't run.
4. **Webfonts bundled successfully.** Phase 6 completed; the three
   `.woff2` files live under `web/fonts/` and the design renders in
   Inter / JetBrains Mono when those files load. The page falls back to
   the system sans stack if a font file fails to load (an offline-CSP
   constraint, not a typical browser failure).
5. **Rust source untouched.** No file under `src/` was modified. The
   only Rust-adjacent changes were to `web/`, `tests/web/index.test.js`
   (one assertion rewrite), and this report.

## Complétion — CARVETRACE.WASM.REDESIGN.COMPLETE

A follow-up pass addressing the two deferrals flagged above. Recon
deliverable: `/tmp/RECON_COMPLETE.md`.

### What changed

| Item | Before | After |
|---|---|---|
| Chain visualisation | Static 3-node illustration, captioned "illustrative" | Dynamic, fed by `chain_summary(bytes)` in Rust → actual anchor count + truncated anchor hashes. Layout adapts to 1 / 2–5 / >5 anchors. Last (spotlight) node is the proof end hash. Caption reads "Chain segment covering N events across M anchors. Highlighted node is the proof end hash." |
| Evidence row label | "TSA anchor" with value `—` and subtitle "No external time anchor in this proof" | "Embedded TSA timestamp" with value "Not surfaced in this format" and explicit subtitle stating per-event tokens live inside event payloads + pointer to the Java/Python verifiers |
| Trust Model paragraph | One paragraph on chain integrity + signature | Added second paragraph delimiting WASM scope: no event-payload decode, no RFC 3161 TSA validation, pointer to Java/Python verifiers for full TSA chain validation |

### TSA — verdict

`CtpWitnessProof` (the `.ctp` envelope, proto v1) has **no top-level
TSA / external_time_anchor field**. TSA tokens exist in the broader
CarveTrace data model but live on:

- `LifecycleEvent.external_time_anchor` and `AiEvent.rfc3161_token`
  (per-event payloads, opaque bytes to this verifier)
- `CarveReport.tsa_anchors` (separate higher-level wrapper artifact,
  not what's dropped into this verifier)

The WASM verifier therefore cannot fabricate a TSA verdict from a
`.ctp` drop without decoding event payloads and validating RFC 3161 /
CMS / ASN.1 — out of scope per work order. The row is now labelled
honestly to reflect "not surfaced by this verifier" rather than
"absent in this file".

### Chain — verdict

`ChainProof.anchors` *is* extractable: `frame::parse()` is already
public, exposes the parsed `CtpWitnessProof`, and `chain_proof.anchors`
is a plain `repeated bytes`. A new `chain_summary(bytes) -> JsValue`
export in `src/wasm.rs` returns `{parse_ok, total_events, anchor_count,
from_hash, to_hash, anchors:[{index, hash}]}`. This is **read-only**,
does **not** invoke `verify()`, and does **not** modify the existing
`verify_ctp` contract — fully aligned with the "no Rust verification
changes" hard rule from the original work order.

### Still explicitly deferred (limits of the WASM verifier — by design)

1. **Per-event TSA decode + RFC 3161 validation.** Would require an
   event-payload prost decode pass on top of the chain verifier, an
   RFC 3161 / CMS / ASN.1 verifier targeting `wasm32-unknown-unknown`,
   and TSA trust-root distribution to the browser. Java and Python
   verifiers retain this responsibility (existing `src/anchor.rs`
   contains the scaffolding for a future port).
2. **`CarveReport` ingestion.** The browser accepts `.ctp` only.
   A future UX expansion could accept a `.cr` (CarveReport) wrapper
   that bundles `.ctp` + TSA anchors + producer metadata. Out of
   scope for v0.2.x.
3. **Manual visual screenshot capture.** Still requires a real
   browser session — a headless CLI cannot produce them.

### Pitch alignment

For discovery calls, the verifier's scope is:

> "The WASM verifier validates `.ctp` chain integrity, schema
> commitments, and the producer's ECDSA P-256 proof signature, all in
> the browser with no upload. RFC 3161 TSA tokens are embedded in
> individual event payloads; their validation lives in the Java and
> Python verifiers, which decode payloads end-to-end. The browser
> verifier surfaces the absence honestly so reviewers know to reach
> for the heavier tool when TSA validation matters."

### Phase 0 + 1 + 2 commits (Complétion)

| Phase | Commit | Subject |
|---|---|---|
| Complétion | _see `git log`_ | Expose chain_summary + dynamic chain viz + honest TSA row + Trust Model scope note |

### Test status (Complétion)

| Suite | Count | Status |
|---|---|---|
| Rust host-side | 39 | All passing |
| Node structural smoke | 17 assertions | All passing |
| Bundle size | 368,245 B | Under 500 KB cap |

## Manual visual pass checklist (for operator)

- [ ] Idle state: drop zone renders with 1.5px dashed `#d4d4d4` border, 8 px radius, hover fills `#fafafa`.
- [ ] VERIFIED state: green verdict box (`#f0fdf4` fill), 24×24 SVG check icon, "Verified" semibold label.
- [ ] FAILED state: red verdict box (`#fef2f2` fill), 24×24 SVG x icon, "Failed" semibold label, attribution box appears beneath checks list.
- [ ] ERROR state: amber verdict box (`#fffbeb` fill), 24×24 SVG warning icon, "Error" label.
- [ ] Checks list: each row shows a 16×16 SVG circle (green check or red x) followed by "Pass" / "Fail" / "Skip" — no ASCII `[+]` cruft anywhere.
- [ ] TSA anchor row shows `—` with subtitle "No external time anchor in this proof".
- [ ] Chain viz: three circles, middle one filled `#0a7c3a` with a hash label, caption visible beneath.
- [ ] Body type is Inter (look at the H1, then the body paragraph — both should be a humanist sans, NOT a serif).
- [ ] Hashes render in JetBrains Mono with 8-character grouping.
- [ ] Links are black with a subtle gray underline (NOT blue).
- [ ] Print preview: drop zone / actions / site footer all hidden; evidence panel only.
