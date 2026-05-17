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

/// Check 6 — tsa_valid. Phase D1 stub.
pub fn check_tsa_valid(
    _env: &CtpEnvelope,
    _envelope_bytes: &[u8],
    _tsa_anchors_pem: Option<&[u8]>,
) -> (CheckResult, bool, Option<String>, Option<String>) {
    (CheckResult { status: "SKIP", failure: None }, false, None, None)
}
