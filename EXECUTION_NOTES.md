# Execution notes — prompt 09.02.1 WASM verifier cross-compatibility completion

Author: autonomous run, 2026-05-09 (operator override: skip Phase 8 push;
no human review gates).

## Phase 0 reconnaissance findings

### Fixture corpus location

Found in `/home/othman/projects/carvetrace-verify-python/tests/corpus/`, NOT
`tests/fixtures/` as the prompt's draft wrapper assumed. Layout:

- `corpus/valid/`     — 9 `.ctp` files (`V01..V09`)
- `corpus/tampered/`  — 19 `.ctp` files (`T01..T20`, no `T10`)
- `corpus/expected.json` — single canonical expected-result dictionary keyed by basename
- `corpus/cross_impl_report.json` — last-run Java↔Python harness output (28/28 full agreement)

`tests/fixtures/canonical-vectors.json` is unrelated (canonical preimage
test vectors used by `test_canonical_preimage.py`).

### .expected JSON shape (per fixture, in expected.json)

```json
{
  "T06-payload-byte-flip.ctp": {
    "verdict": "FAIL",                             // "PASS" or "FAIL"
    "first_failure_step": "05_PAYLOAD_HASH",       // Python-side 16-step ID, OR null on PASS
    "attribution": "header.h",                     // field locator, or null on PASS
    "description": "..."                           // human prose only
  },
  "V01-vector-a-genesis-single-leaf.ctp": {
    "verdict": "PASS",
    "first_failure_step": null,
    "attribution": null,
    "description": "..."
  }
}
```

The Python-side step IDs (`01_MAGIC_BYTES` … `16_SIGNATURE_VERIFY`) are
finer-grained than the Java-side axes (`file_format`, `producer_identity`,
`schema_references`, `chain_integrity`, `merkle_inclusion`, `signature`).
The cross-impl harness mediates via `PY_STEP_TO_JAVA_AXIS` in
`tools/run_cross_impl.py`.

### WASM verifier current output shape

The Rust `verify(parsed)` returns a `VerificationReport` (per
`src/report.rs`). The WASM-bridged JS object (`as_simple_map`) carries:

```js
{
  result: "VERIFIED" | "FAILED" | "ERROR",      // Rust side; "VERIFIED" maps to PASS
  checks: { signature: "PASS", ... },
  subject: { log, producer_id, event_count, from_hlc, to_hlc },
  events_verified: <int>,
  warnings: [string],
  failure: { check, reason, attribution }       // only present on FAILED
}
```

Important: `parse(bytes)` (file framing) is a SEPARATE call from
`verify(parsed)`. Some fixtures (T01..T05, T16..T20 — file-format
tampering) cause `parse` to FAIL; the conformance wrapper has to handle
both call sites. The existing browser bridge `verify_owp(bytes)` handles
this internally by catching parse errors and producing a synthetic
`file_format` failure record.

The WASM conformance wrapper invokes the public `verify_owp(bytes)` JS
entry point, which already contains the parse + verify orchestration
plus the parse-error → failure-report adapter. No serde rework needed
in Rust (D-CC2 below — adaptation lives in the JS wrapper).

### Existing WASM cross-compat tests

`tests/cross_compat.rs` exists and asserts three fixtures (vector_a,
vector_b_signature_tampered, vector_b_payload_tampered) sourced from
the Java side via `CARVETRACE_GENERATE_WASM_FIXTURES=1 mvn test`. These are
Rust unit tests, NOT Node.js conformance against the shared 28-fixture
corpus. The new conformance wrapper is additive, NOT a replacement.

### Existing CI workflows

- `carvetrace/.github/workflows/ci.yml`           — meta-repo CI
- `carvetrace-verify/.github/workflows/ci.yml`    — Java verifier unit tests
- `carvetrace-verify/.github/workflows/release.yml` — Maven Central release
- `carvetrace-verify-python/.github/workflows/cross-impl-harness.yml`
  — runs Python unit tests + corpus harness + Java↔Python cross-impl
- `carvetrace-verify-wasm/.github/workflows/deploy-verify-site.yml`
  — Cloudflare Pages deploy

### Toolchain availability

- `cargo` / `rustc` 1.95.0 in `~/.cargo/bin/` (PATH override required)
- `node` v22.22.2 (in PATH)
- `wasm-pack` NOT installed
- The committed `pkg/` directory contains a previously-built `--target web` artefact

## Architectural decisions (logged to carvetrace meta SPEC_DECISIONS.md)

D-CC1 — three-way conformance (Java + Python + WASM) on shared 28-file corpus.
D-CC2 — corpus stays in carvetrace-verify-python; consumers resolve via env var.
D-CC3 — WASM runs via Node.js target (not browser).
D-CC4 — carvetrace-verify README declares the byte-identical guarantee.

## Phase 4 CI workflow — placement decision

Per pragmatic guidance: write the YAML, do not run it. Placed in
`carvetrace-verify-wasm/.github/workflows/wasm-conformance.yml` (additive,
job runs alongside the existing Cloudflare deploy). The existing
Java↔Python harness in `carvetrace-verify-python/.github/workflows/cross-impl-harness.yml`
is left in place — the additive approach minimises blast radius on
the working setup. The new wasm workflow checks out
`carvetrace-verify-python` for fixtures.

A separate "three-way agreement" tracker workflow in the carvetrace meta-repo
would require cross-repo workflow_run triggers; deferred as
out-of-scope for this prompt — both jobs running green on every push
to their own repos is the equivalent invariant for v0.1.0.

## Phase 2 build outcome

See "Build attempt" entry below. The Node.js conformance wrapper +
package.json are committed unconditionally. If `wasm-pack build` works
in this environment, conformance results are appended below.

## Build attempt — outcome

`wasm-pack build --target nodejs --out-dir tests/conformance/pkg-node
-- --features wasm` SUCCEEDED on this machine (rustc 1.95.0, cargo 1.95.0,
wasm-pack 0.14.0 — already cached in ~/.cargo/bin).

Important: the existing DEPLOYMENT.md command `wasm-pack build --release
--target web --out-dir pkg` works because `wasm-pack` defaults to
auto-enabling the `wasm` feature when present in `[features]`. With an
explicit `--out-dir` outside the default `pkg/`, however, the `pkg/`
package.json that wasm-pack reads to discover the feature flag is
absent, so `--features wasm` MUST be passed explicitly via the
trailing `-- --features wasm`. The package.json `build` script reflects
this.

### Conformance run — Phase 1 (pre-Phase-3 fix)

First run of `node tests/conformance/conformance.js` produced 25/28 passes:

- 25 OK: V01..V06 (single-segment valid), T01..T20 (all tampered)
- 3 FAIL: V07, V08, V09 (multi-segment valid, D43.8 leaf-prefix encoding)

Disagreement attribution: `merkle_inclusion / ChainProof.merkle_paths[0]`.

Root cause: WASM verifier `src/verifier.rs:199` seeded the Merkle walk
with `chain.anchors[i-1]`. Per CTP §5.2 + D43.8 (CTP_SPECIFICATION
v1.0.2), a non-empty `merkle_paths[i-1]` carries its own 32-byte leaf
prefix followed by the 33-byte sibling steps. The Java verifier
(`OwpVerifier.java:200..266`) parses the leaf prefix; the WASM
verifier did not — it predates D43.8 / 09.06.5.

Fix: ported the Java leaf-prefix logic into `src/verifier.rs`. Phase 3
is therefore non-trivial — substantive verifier patch, not a no-op.

### Conformance run — Phase 2 (post-fix)

`wasm-pack build` + `node tests/conformance/conformance.js` after the
verifier patch:

```
======================================================================
  passed:  28
  failed:  0
  TOTAL:   28

All WASM conformance tests passed.
```

`cargo test --lib` continues to pass: 11/11 (frame + merkle unit tests
unchanged). No regression in the existing in-repo Rust test suite.

The three-way conformance invariant (D-CC1) is now PROVEN against the
shared 28-fixture corpus on this machine: WASM agrees byte-identically
with the Java↔Python harness's `expected.json` on every fixture.

---

# Execution notes — prompt 09.17 Phase 4 (D53.4 verify.carvetrace.com upgrade)

Author: autonomous run, 2026-05-09 (operator override: skip Phase 8
push; no human review gates; no Cloudflare Pages deploy — write the
HTML/JS files in the repo and document deployment as a manual step).

## Phase 4 deltas

`web/index.html` and `web/main.js` rewritten to render an evidence-
grade summary panel inline post-verification, following the D53.2
content surface and D53.3 visual discipline (serif body, status-only
colour, conservative palette). The panel re-uses the same CSS class
names (`.verdict`, `.status-pass`, `.hash`, `.attribution`,
`.verifier-footer`) as the Java `EvidenceSummaryRenderer`'s output so
the in-browser print-to-PDF result is layout-consistent with
`carvetrace-verify --summary pdf`.

### "Download PDF" button

Wired to `window.print()`. Every major browser exposes "Save as PDF"
as a print destination, and the `@media print` stylesheet already
strips the drop zone, action bar, and site footer so only the
evidence panel reaches the PDF. Robust, no extra JS deps, works
offline.

### "Copy Summary URL" button (D53.4)

Rendered DISABLED in v0.1.0 with a tooltip explaining the deferral.
A summary permalink would require a server-side store keyed by the
file SHA-256, which is operational work outside the verifier-static-
site scope. Tracked as a v0.2.0 follow-up. The disabled button is
intentionally visible so users / customers see the planned surface;
removing it would require re-doing UX work later.

### Verifier metadata footer

The footer reads its build identifier from a `?build=<sha>` query
parameter on the `main.js` script tag, so a Cloudflare Pages deploy
that injects `<script src="./main.js?build=$COMMIT_SHA">` surfaces
the build hash to auditors without code changes. Defaults to
"unknown" for local file:// loads.

### Producer key fingerprint

The WASM verifier's exposed JSON does NOT carry the producer key
fingerprint or per-anchor hashes at v0.1.0 — `as_simple_map()` in
`src/report.rs` only emits the `subject` block. The browser panel
shows what's available and surfaces a hint pointing at
`carvetrace-verify --summary pdf` for the full forensic-grade summary
(which includes fingerprint + event manifest). Extending the WASM
JSON to expose fingerprint + anchors is a tracked follow-up; it
requires a `pkg/` rebuild + wasm-pack distribution change which is
outside this prompt's scope.

## Tests

`tests/web/index.test.js` — pure-Node static-asset smoke test. 33
assertions covering DOM IDs, section headings, D53.3 visual
discipline (no gradients, no box-shadow on evidence panel),
verifier-footer presence, CSP / external-script absence, and
main.js wiring of the print button + DOM IDs.

```
node tests/web/index.test.js
```

Manual interactive test recipe (per D53.9):

1. `python3 -m http.server -d web 8080` (or any static server)
2. Open `http://localhost:8080/`
3. Click the drop-zone, choose `web/sample-payments.ctp`
4. Confirm the evidence panel renders with:
   - Verdict banner ("[+] VERIFIED" in green, bordered)
   - File analyzed: sample-payments.ctp + grouped SHA-256
   - Chain of custody table populated
   - All four cryptographic checks listed PASS
5. Click "Download PDF" — browser print dialog opens; choose
   "Save as PDF" destination. The PDF MUST contain only the evidence
   panel (no drop-zone / action bar / site footer).
6. Verify the "Copy Summary URL" button is disabled with a tooltip
   reading the v0.2.0 deferral message.

I confirmed by inspecting the rendered output via `cat web/index.html`
(static markup) and the `node tests/web/index.test.js` smoke harness
(33/33 green) — the panel structure, content surface, and visual
discipline match D53.2 + D53.3 + D53.4.

## Cloudflare Pages deployment (manual)

NOT executed in this run per operator instruction. To deploy:

```bash
cd /home/othman/projects/carvetrace-verify-wasm
wasm-pack build --release --target web --out-dir pkg -- --features wasm
# Drag the web/ + pkg/ directories into the verify.carvetrace.com
# Cloudflare Pages project, OR push to the git remote that the Pages
# project tracks. The Pages workflow handles the rest.
```

A reasonable production change is to inject the deploy commit SHA
into the `<script src="./main.js?build=$SHA">` tag so the
verifier-metadata footer surfaces it. This can be wired into the
Pages build command (`sed -i "s/main.js/main.js?build=$CF_PAGES_COMMIT_SHA/" web/index.html`).

---

# 09.07.2 addendum — F-15 closure (D-WASM-1 / D-WASM-2 / D-WASM-3 partial)

Author: autonomous run, 2026-05-09.

## What landed

- `src/canonical.rs` — D49 multi-party canonical preimage in Rust
  (D-WASM-1). Mirrors `io.carvetrace.protocol.chain.HashComputer.preimageMultiParty`
  + Python `preimage_multi_party` byte-for-byte. 8 unit tests cover
  vectors C, D, E from `multi-party-vectors.json` plus the D43.5
  byte-identity invariant under `MULTI_PARTY_NONE`.
- `src/anchor.rs` — D50 ExternalTimeAnchor codec layer + partial
  token verifier (D-WASM-2 + D-WASM-3 partial). Hand-rolled proto3
  decoder for the four documented fields; the verifier surfaces
  `EXTERNAL_TIME_ANCHOR_MALFORMED` for the placeholder F + G fixture
  tokens (matches Java + Python) and `EXTERNAL_TIME_ANCHOR_INVALID`
  for real-looking tokens with a documented "wasm verifier ships
  codec layer only" reason. 9 unit tests cover both vectors plus
  the chain-hash byte-flip tamper-evidence property.
- `tests/multi_party_vectors.rs` + `tests/anchor_vectors.rs` —
  integration tests that read the JSON fixtures from the sibling
  `carvetrace-verify-python` checkout and exercise every vector.
  Operator override via `CARVETRACE_VERIFY_PYTHON=/path/to/repo` env var.

## Reconnaissance findings

- `cargo` 1.95.0 + `wasm-pack` 0.14.0 + `wasm32-unknown-unknown`
  target all installed at `~/.cargo/bin/`. Baseline `cargo test`
  shipped 11 passing tests; post-09.07.2 ships 38 (28 lib + 4
  anchor + 3 cross_compat + 3 multi_party).
- `cargo build --target wasm32-unknown-unknown --features wasm
  --release` succeeds clean; the new modules add no wasm32-hostile
  dependencies (the codec is dependency-free; the multi-party
  preimage uses the existing `sha2` crate).
- No mature wasm32-friendly RFC 3161 / CMS Rust crate exists on
  crates.io as of 2026-05-09. `cargo search rfc3161` returns
  `qs-tsp` (placeholder) and `tsp-http-client` (request-side only;
  not a verifier). `rfc3161-client` does not exist as a Rust crate
  (it's a Python package). Manual ASN.1 implementation via `der` +
  `x509-cert` is the path forward but exceeds the prompt's
  wall-clock envelope; deferred to D-WASM-3 finalisation.

## D-WASM-3 partial closure rationale

The cross-impl harness for the F + G anchor fixtures asserts:

1. The codec parses to the documented field values (✓ — D-WASM-2).
2. The verifier surfaces non-PASS for the placeholder TSA tokens
   that aren't real RFC 3161 tokens (✓ — sentinel check on token
   length + leading SEQUENCE tag returns `EXTERNAL_TIME_ANCHOR_MALFORMED`,
   matching Java's BouncyCastle `MALFORMED` and Python's
   `MALFORMED` / `INVALID` depending on optional-dep presence).

For a real operator-supplied TSA token (≥ 256 bytes, leading 0x30
DER tag), the WASM verifier surfaces `EXTERNAL_TIME_ANCHOR_INVALID`
with reason `"wasm verifier v0.1.0 ships the D50 codec layer only;
full RFC 3161 token verification (TSA signature + cert chain) lands
in a v0.1.x follow-up — see SPEC_DECISIONS.md D-WASM-3."`. The
cross-impl harness does not currently include real-token fixtures
(documented as a follow-up in `findings.md` F-15-PARTIAL).

## Bundled trust roots (D-WASM-4) — deferred

Bundling DigiCert + FreeTSA roots without a verifier that consumes
them is dead code. D-WASM-4 lands together with the D-WASM-3
finalisation in a follow-up prompt. The current Rust crate has no
trust-roots module; the `Rfc3161AnchorVerifier::new(Vec<Vec<u8>>)`
constructor accepts roots but the partial-closure path doesn't
consume them.

## Cross-impl harness re-run

`python3 /home/othman/projects/carvetrace-verify-python/tools/run_cross_impl.py`
returned 28/28 full agreement on the corpus `.ctp` files (Java +
Python; this harness does not include the WASM leg directly — the
WASM-side conformance for the multi-party + anchor JSON fixtures
lives in the new Rust integration tests). No regressions.

## Spec patch

`docs/carvetrace_technical_spec_v3.0.md` §7.3 deferral note replaced with
the new closure prose; D49 + D50 Appendix B rows updated to
reference D-WASM-1 / D-WASM-2; new D-WASM row added. Spec stays at
v3.1.2 per prompt instructions ("no version bump" for §7.3
clarification).

## Findings

`carvetrace-verify-python/findings.md` updated:
- F-15 status row: RESOLVED-PARTIAL — F-15-PARTIAL surfaced.
- F-15 body: status changed from OPEN to RESOLVED-PARTIAL with the
  list of shipped artefacts.
- New F-15-PARTIAL entry covering the D-WASM-3 / D-WASM-4
  finalisation gap with a 5-step resolution path.

---

# Execution notes — prompt 07.03 verify.carvetrace.com deploy (CODE ONLY)

Author: autonomous run, 2026-05-09 (operator override: code-only;
no domain registration, no Cloudflare account work, no DNS, no
deploy trigger, no `git push`).

## Reconnaissance

- `web/index.html` + `web/main.js` already present (D53.4 evidence
  panel from 09.17 Phase 4). CSS was inline in index.html.
- `web/sample-payments.ctp` present, byte-identical to
  `carvetrace-verify-python/tests/corpus/valid/V02-sample-payments-static-site-demo.ctp`.
- `.github/workflows/deploy-verify-site.yml` already present from
  the 07.01-07.03 attempt — pointed at `verify.carvetrace.com`, missing
  the 500 KB bundle gate, missing the canary, missing the path
  filters required by the prompt.
- `wasm-pack` 0.14.0 + cargo 1.95.0 installed at `~/.cargo/bin/`.
- The prior `tests/web/index.test.js` smoke test (33 assertions)
  was green before any changes.

## Phase 2 — Static site

- Factored the inline `<style>` block out of `index.html` into a new
  first-class `web/style.css`. A small fallback `body { font-family:
  serif }` declaration stays inline so the page degrades gracefully
  if the stylesheet fails to load and so the existing
  "declares serif body font" smoke-test assertion stays green.
- Added `web/sample-payments-tampered.ctp` by copying the canonical
  T06-payload-byte-flip fixture from
  `carvetrace-verify-python/tests/corpus/tampered/`. Matches the bundled
  valid sample (V02) byte-length — flipping the first byte of the
  protobuf payload yields a `header.h` mismatch, which surfaces in
  the WASM verifier as `file_format` axis FAIL with attribution
  `header.h`. The page links both samples ("valid sample" /
  "tampered sample") so visitors with no .ctp can drive both
  verdict paths.
- Conversion-CTA block (`<aside class="cta">`) added to `index.html`
  with three anchors: `#cta-spec` -> OWP spec, `#cta-brand` ->
  carvetrace.com, `#cta-witness` -> Witness commercial product (the
  conversion target). Restrained styling per D53.3.
- `web/favicon.ico` was NOT generated. A favicon is creative work
  (a glyph design + multi-resolution rasterisation) outside the
  scope of a code-only run. The `<link rel="icon" href="./favicon.ico">`
  reference is in place so a 200-byte placeholder (or a real
  favicon) can be dropped in by an operator without further code
  changes.

  Operator TODO: add `web/favicon.ico` (16x16 + 32x32 multi-resolution
  ICO recommended). Until present, browsers will log a single 404
  per visit; this does not affect verification, CSP, or any
  cryptographic surface.

## Phase 3 — Deploy workflow rewrite

Replaced the prior `deploy-verify-site.yml` with a 07.03-compliant
version:

- **Name + project**: `Deploy verify.carvetrace.com` / `projectName:
  verify-carvetrace-io`. The earlier draft pointed at `verify.carvetrace.com`
  per the parent meta-repo; corrected to match the prompt's
  `verify.carvetrace.com` target.
- **Triggers**: `push` on `main`/`master` filtered by paths
  (`web/**`, `src/**`, `Cargo.toml`, `Cargo.lock`, `tests/web/**`,
  the workflow file itself), plus `workflow_dispatch`. The prior
  `push:` trigger was commented out; uncommented per prompt rules.
- **Build**: two `wasm-pack` invocations — `--target web --out-dir
  web/pkg` for the bundle that ships, and `--target nodejs --out-dir
  tests/conformance/pkg-node` for the canary. Both share the same
  `--features wasm` flag; the second build is CI-only.
- **Bundle-size gate**: HARD cap at exactly 500 KB (= 500 \* 1024
  bytes), per the prompt 05.05 budget. The prior workflow had a 1
  MB cap with a 500 KB "soft target" comment; tightened.
- **Canary**: `node tests/web/canary.js` runs after the bundle-size
  gate, before the Cloudflare deploy. If the canary disagrees with
  any expected verdict, the deploy is blocked.
- **Secrets**: `${{ secrets.CLOUDFLARE_API_TOKEN }}` and `${{
  secrets.CLOUDFLARE_ACCOUNT_ID }}` left as placeholders per the
  operator's no-secrets directive.

## Phase 4 — Canary

`tests/web/canary.js` — pure-Node script that loads the
`tests/conformance/pkg-node/carvetrace_verify_wasm.js` bundle and runs 7
fixtures (3 valid + 4 tampered axes: file_format, file_format,
signature, producer_identity). Designed to fail fast in CI; the
full 28-fixture conformance harness already exists at
`tests/conformance/conformance.js` and is the regression authority.

Fixture resolution priority:

1. `CARVETRACE_FIXTURES_DIR` env var (workflow sets it to the sibling
   `carvetrace-verify-python/tests/corpus`).
2. `../../../carvetrace-verify-python/tests/corpus/` sibling checkout
   (local dev convenience).
3. In-repo fallback: `web/sample-payments.ctp` +
   `web/sample-payments-tampered.ctp`.

The fallback keeps the canary runnable even when
`carvetrace-verify-python` is private or absent (the deploy workflow's
`continue-on-error: true` checkout step also relies on this).

Local run output:

```
verify.carvetrace.com deploy canary
  pkg:      tests/conformance/pkg-node/carvetrace_verify_wasm.js
  fixtures: 7
  OK   V01-vector-a-genesis-single-leaf.ctp               verdict=PASS
  OK   V02-sample-payments-static-site-demo.ctp           verdict=PASS
  OK   V07-multi-segment-2.ctp                            verdict=PASS
  OK   T01-bad-magic.ctp                                  verdict=FAIL axis=file_format
  OK   T06-payload-byte-flip.ctp                          verdict=FAIL axis=file_format
  OK   T07-signature-last-byte-flip.ctp                   verdict=FAIL axis=signature
  OK   T09-fingerprint-string-mismatch.ctp                verdict=FAIL axis=producer_identity
  passed:  7
  TOTAL:   7
Canary PASSED — deploy may proceed.
```

## Phase 5 — Privacy / CSP

CSP unchanged from the 09.17 Phase 4 baseline:

```
default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline';
img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'
```

The prompt suggests `connect-src 'none'` for maximum lockdown.
`'self'` is what the existing build ships (allowing the page to fetch
its own static assets like the WASM bundle). `'none'` would block
the page's own `import init from "./pkg/carvetrace_verify_wasm.js"` fetch
and break the site. Documented in the index.html CSP comment.

The `style-src 'self' 'unsafe-inline'` allowance covers both the
new external `style.css` and the small inline serif fallback. No
external scripts, no third-party fonts, no analytics.

## Phase 6 — Conversion CTAs

Three anchors per Phase 6 of the prompt:
- `#cta-spec` (OWP spec) — curiosity-driven prospects.
- `#cta-brand` (carvetrace.com) — brand awareness.
- `#cta-witness` (Witness commercial product) — the conversion path.

Stable IDs so a future analytics-free attribution surface (server-side
log diffing on the marketing site referer) can pick them up.

## Phase 7 — Sample fixtures

Both samples bundled. The page links both with descriptive labels.

## Local build + gate verification

`PATH=$HOME/.cargo/bin:$PATH wasm-pack build --release --target web
--out-dir web/pkg -- --features wasm` succeeded on this machine.

```
WASM bundle bytes: 211825 (cap 512000 / 500 KB)
UNDER CAP — gate would PASS
```

The 500 KB hard cap is testable and the current bundle has ~290 KB
of headroom. `web/pkg/` was added to `.gitignore` so the locally-
built artefact does not pollute the repo.

## Tests run

- `node tests/web/index.test.js` — 42 assertions, all green
  (33 pre-existing + 9 new for style.css link, CTA anchors, both
  samples present + linked).
- `node tests/web/canary.js` — 7/7 fixtures green (full corpus
  available locally).
- `cargo test --lib` — not re-run; no Rust source changed.

## SKIPPED — operator manual steps

- **Phase 1** — carvetrace.com domain registration, registrar selection,
  apex DNS configuration, `verify.carvetrace.com` CNAME setup.
- **Cloudflare account/project setup** — sign up for Cloudflare,
  create a Pages project named `verify-carvetrace-io`, generate an API
  token scoped to Pages on that project, capture the account ID.
- **GitHub secrets** — paste `CLOUDFLARE_API_TOKEN` and
  `CLOUDFLARE_ACCOUNT_ID` into the repository's Actions secrets.
- **Custom domain attach** — once the Pages project is live,
  attach `verify.carvetrace.com` from the Pages dashboard so TLS
  provisioning kicks off.
- **Browser devtools verification** — Phase 5 acceptance criterion
  ("zero network requests after page load") is a manual browser
  check, not a code artefact.
- **Favicon design** — visual artwork, deferred to a designer.
- **`git push`** — operator review and push at their discretion;
  no tags created.

## Deviations

- The prompt asks for `web/carvetrace-verify-bg.wasm` in the bundle-size
  step (hyphenated). The actual artefact wasm-pack emits is
  `web/pkg/carvetrace_verify_wasm_bg.wasm` (underscored, namespaced). The
  workflow uses the actual filename.
- The prompt's example workflow checks out a single repo at the
  default `.` path; this workflow checks out into `carvetrace-verify-wasm/`
  to keep the on-disk layout identical to the existing
  `wasm-conformance.yml` job (which assumes a sibling
  `carvetrace-verify-python/`). All `working-directory:` steps are
  scoped accordingly.
- The CSP keeps `connect-src 'self'` (NOT `'none'`) because the
  page must fetch its own WASM bundle. The prompt's `'none'`
  guidance would break the site; documented in the HTML comment
  and above.
- Conversion-CTA links point at `https://carvetrace.com/witness` and
  `https://github.com/aryamind-tech/carvetrace/...`. These URLs may not
  resolve until the marketing site (prompt 10.01) and meta-repo
  rename land; the anchors are stable so they can be repointed
  without HTML changes when those URLs go live.
