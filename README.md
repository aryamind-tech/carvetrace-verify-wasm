# CarveTrace Verifier (WebAssembly)

Browser-side verifier for the CarveTrace witness-proof (`.ctp`) file format.
Pure Rust, compiled to WebAssembly via `wasm-pack`.

Forked from `onde-verify-wasm` during the 2026-05-15 Onde→CarveTrace
migration. The wire format is identical and the file magic accepts both
`OWP1` (legacy) and `CTP1` (CarveTrace-branded) prefixes, so existing
`.owp` artefacts verify under this verifier without re-issuance.

## Status

Apache 2.0 licensed. Companion to the Java verifier in
[`carvetrace-verify`](../carvetrace-verify); both implementations conform
to [`OWP_SPECIFICATION.md`](../carvetrace-verify/OWP_SPECIFICATION.md) and
produce byte-for-byte identical PASS/FAIL outcomes for the cross-impl
test vectors.

**Not for evidence-grade verification.** Per spec §7.3, customers running
forensic, audit, regulatory, litigation, or insurance workflows MUST use
the Java CLI in [`carvetrace-verify`](../carvetrace-verify) (full RFC
3161 TSA signature + certificate chain validation) or the Python
reference verifier in `carvetrace-verify-python`. The WASM demo handles
single + multi-segment chain verification with codec-layer parsing of
multi-party signers and external time anchors; full RFC 3161 token
verification on the browser path remains deferred until a
wasm32-friendly CMS crate lands.

## What this is

A drag-and-drop static page that verifies a `.ctp` file entirely in your
browser. No upload, no backend, no analytics, no tracking. Verifiable in
your browser's network devtools by watching the network tab while you
drop a file.

The demo flow:

1. Generate a proof on the server side via `carvetrace-cli witness
   --log=payments --output=demo.ctp` (or equivalent SDK call).
2. Open the deployed static site (the target domain `verify.carvetrace.com`
   is a TODO_OPERATOR_DOMAIN — operator picks the final public hostname)
   or run `python3 -m http.server -d web 8000` for a local preview.
   Deployment instructions: [`DEPLOYMENT.md`](DEPLOYMENT.md).
3. Drag `demo.ctp` onto the page → green VERIFIED badge.
4. Modify one byte → red FAILED badge with the OWP §7 attribution unit
   that caught the tamper.

## Layout

```
proto/                     copy of carvetrace-verify's canonical .proto schemas
src/
  lib.rs                   crate root, re-exports
  spec (generated)         prost-build output, in OUT_DIR
  merkle.rs                port of io.carvetrace.verify.MerkleTree (OWP §5.2)
  frame.rs                 port of io.carvetrace.verify.OwpFileReader (OWP §3, §7 1-6)
  verifier.rs              port of io.carvetrace.verify.OwpVerifier (OWP §7 7-17)
  canonical.rs             single-party + multi-party preimage canonical form
  anchor.rs                D50 ExternalTimeAnchor codec + (partial) RFC 3161 layer
  report.rs                VerificationReport + builder
  wasm.rs                  wasm_bindgen entry point (only compiled with `--features wasm`)
tests/
  cross_compat.rs          integration tests against Java-generated fixtures
  anchor_vectors.rs        D-WASM-2 ExternalTimeAnchor cross-impl vectors
  multi_party_vectors.rs   D-WASM multi-party signing cross-impl vectors
  conformance/             Node.js conformance harness (D-CC3)
  web/                     Playwright + Node.js browser-side smoke tests
  fixtures/                cross-impl fixture corpus (kept on .owp extension
                           for byte-identity with the existing harness)
web/
  index.html               drag-drop UI
  main.js                  loads the WASM bundle, renders the verification report
  style.css                evidence-grade discipline (serif body, no decoration)
  sample-payments.ctp      bundled valid sample
  sample-payments-tampered.ctp  bundled tampered sample for negative-path demo
build.rs                   prost-build invocation with vendored protoc
```

## Build

### Prerequisites

```
rustup target add wasm32-unknown-unknown
cargo install wasm-pack
```

No system protoc needed — `protoc-bin-vendored` ships a static binary used
only at build time.

### Host-side tests

```
cargo test
```

Runs the unit tests (frame.rs magic-byte handling including the CTP1
acceptance check) plus the integration tests under `tests/`. The
cross-compat tests need fixtures under `tests/fixtures/`; regenerate
them from the Java side:

```
CARVETRACE_GENERATE_WASM_FIXTURES=1 mvn -pl carvetrace-verify \
  -Dtest=CrossCompatFixtureGenerator test
```

### WASM bundle

```
wasm-pack build --target web --release
```

Output lands in `pkg/`. The static site under `web/` imports
`./pkg/carvetrace_verify_wasm.js`, which dynamically loads the `.wasm`
next to it.

The release profile is tuned aggressively (`opt-level = "z"`, LTO,
single codegen unit, panic = abort, strip) so the resulting bundle hits
the < 500 KB compressed target.

To inspect the bundle size:

```
wasm-pack build --target web --release
ls -lh pkg/*.wasm
gzip -9 -c pkg/carvetrace_verify_wasm_bg.wasm | wc -c
```

### Local preview

The static page must be served (file:// won't load ES modules). Any
static server works; for example:

```
wasm-pack build --target web --release --out-dir web/pkg
python3 -m http.server -d web 8080
# open http://localhost:8080
```

## Hosting

The static site is intended for GitHub Pages or Cloudflare Pages. No
custom server is required. Deployment notes:

- Mirror `web/index.html`, `web/main.js`, `web/style.css`, the sample
  files, and `web/pkg/` to the document root.
- Set `Content-Type: application/wasm` on the `.wasm` artefact (most
  static hosts do this automatically by extension).
- No analytics, no fonts loaded from CDNs, no third-party JS — the page
  is one HTML file plus the WASM module. The privacy line on the page
  is enforced by the absence of network calls in `main.js`.

## License

Apache 2.0 — see [LICENSE](LICENSE).
