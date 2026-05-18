# carvetrace-verify-wasm — FROZEN at v0.2

**Status as of 2026-05-18 :** **FROZEN — legacy reference implementation.**
No further updates planned.

## What this repo verifies

This WASM verifier covers **v0.2 wire formats only** :

- `.ctp` witness files (v0.2 era, deprecated v0.3)
- `CanonicalReport` proto-binary + rendered (PDF / HTML / MD / JSON) — v0.2 schema only
- `SpotlightProof`
- RFC 3161 `TsaAnchor` validation

## What this repo does NOT verify (Java-only in v0.3+)

The following v0.3 formats are **not** implementable here ; verification
requires the Java verifier (`carvetrace-verify` + `carvetrace-cli`) :

- `AnnexIvAuditTrailSupplement` (Annex IV supplement, AI Act §6)
- `RetentionProof` (Article 12.3 retention with cryptographic proof)
- `TamperReport` (TamperReportVerifier signed envelope)
- `Article12CoverageReport` (on-demand Article 12 audit)
- **OpenTimestamps Bitcoin-upgrade verification** (depends on
  `com.eternitywall:java-opentimestamps:1.20`, LGPL-3, no maintained
  Rust/C/WASM port available today)

## Cross-impl harness implication

The original VCP Axis 5 commitment was *"any third party can re-verify any
signed report without trusting CarveTrace"*. With v0.3 that commitment narrows
to : *"any third party can re-verify any signed v0.3 report **in Java**
without trusting CarveTrace"*.

The Python and WASM ports remain available for **v0.2** customers and for
browser-side audit UIs over **v0.2** artefacts. They will NOT be ported to
v0.3+ schemas. See `docs/verifier-guide.md` in the main `carvetrace` repo for
the explicit capability matrix.

## Operator action

If you need to verify a v0.3+ signed report client-side in a browser :

1. **Today** : run the Java verifier server-side and surface the verdict to
   the browser via your existing CarveTrace UI. Browser-side re-verify is
   limited to v0.2 artefacts via this WASM bundle.
2. **Possible future** : a Rust + wasm-pack OpenTimestamps port + AI Act
   format support is a v0.4+ candidate (note the OpenTimestamps org's Rust
   port has more recent activity than its Java one).

## Why frozen, not deleted

The v0.2 audit trail of any production CarveTrace customer who hasn't migrated
to v0.3 yet is still verifiable here. Deleting the repo would break
reproducibility for those customers' historical reports. Freezing preserves
the artefact ; it does not extend it.

## Contact

`product@aryamind.com` for v0.4+ multi-language SDK feature requests.
