// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Envelope orchestrator — mirrors Java's `EnvelopeVerifier.verifyEnvelope`
//! and Python's `EnvelopeVerifier._verify_format2`.
//!
//! Phase D1 stub: returns an all-SKIP verdict so callers can wire the API.
//! Phase D3 fills in the real 6-check pipeline.

use prost::Message;

use crate::envelope::trust_stores::TrustStores;
use crate::envelope::verdict::Verdict;
use crate::envelope_proto::CtpEnvelope;

/// Decode the envelope bytes and run the 6-check pipeline.
///
/// `envelope_bytes` is the proto3-serialised `CtpEnvelope` (the inner
/// payload of the `.ctp` frame, i.e. what comes after the CBOR header).
pub fn verify_envelope_payload(envelope_bytes: &[u8], trust_stores: &TrustStores) -> Verdict {
    match CtpEnvelope::decode(envelope_bytes) {
        Ok(env) => verify_envelope(&env, envelope_bytes, trust_stores),
        Err(e) => {
            let mut v = Verdict::new_all_skip();
            v.fail_at(
                "chain_integrity",
                &format!(
                    "envelope payload bytes are not a valid CtpEnvelope: {}",
                    e
                ),
                "CtpEnvelope",
            );
            v
        }
    }
}

/// Run the 6-check envelope pipeline on a parsed `CtpEnvelope`.
pub fn verify_envelope(
    _env: &CtpEnvelope,
    _envelope_bytes: &[u8],
    _trust_stores: &TrustStores,
) -> Verdict {
    // Phase D1 stub: return an all-SKIP verdict. The real pipeline lands
    // in Phase D3.
    Verdict::new_all_skip()
}
