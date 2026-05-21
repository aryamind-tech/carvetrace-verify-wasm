// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! The six envelope verification checks (§4) — Phase D1 stub. Real
//! implementations land in Phase D3.

use crate::envelope::verdict::Failure;
use crate::envelope_proto::CtpEnvelope;

#[derive(Clone, Debug)]
pub struct CheckResult {
    pub status: &'static str, // "PASS" | "FAIL" | "SKIP"
    pub failure: Option<Failure>,
}

/// Check 4 — signatures_valid. Phase D1 stub.
pub fn check_signatures_valid_over_raw_chain(
    _env: &CtpEnvelope,
    _registry: Option<&crate::envelope::cosigner_registry::CoSignerRegistry>,
) -> CheckResult {
    CheckResult { status: "SKIP", failure: None }
}

/// Check 5 — x509_chain_valid. Phase D1 stub.
pub fn check_x509_chain_valid(
    _env: &CtpEnvelope,
    _signer_anchors_pem: Option<&[u8]>,
) -> (CheckResult, Option<String>, Option<String>) {
    (CheckResult { status: "SKIP", failure: None }, None, None)
}

// check_tsa_valid removed in SERVICE_MODE B3 cleanup (2026-05-21) : was a Phase D1
// SKIP stub for the .ctp envelope verifier path ; .ctp was deprecated v0.3 and
// removed v0.4. Real RFC 3161 verification with trust-chain lives in
// `crate::rfc3161::verify_rfc3161_token_with_anchors`, wired into the report-side
// JSON in `wasm.rs::rfc3161_verification_json`. The remaining two stubs
// (check_signatures_valid_over_raw_chain, check_x509_chain_valid) are also dead
// code from the same Phase D1 era ; see TD-ENVELOPE-CHECKS-DEAD-CLEANUP for the
// broader removal pass.
