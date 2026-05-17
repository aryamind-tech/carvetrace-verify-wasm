// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Rust envelope verifier — Slice D of CARVETRACE.EVIDENCE.UPGRADE.
//!
//! Mirrors `com.carvetrace.verify.envelope` (Java) and
//! `carvetrace_verify.envelope` (Python) field-for-field. The verdict JSON
//! emitted by [`render_compact`] is byte-identical to both reference
//! implementations on the 4-fixture cross-impl harness.
//!
//! Phase D1 lays down the module skeleton + proto bindings. The verdict /
//! renderer / check implementations land in D2-D3.

pub mod verdict;
pub mod json_renderer;
pub mod iso_utc;
pub mod rfc4514_dn;
pub mod cosigner_registry;
pub mod trust_stores;
pub mod checks;
pub mod verifier;

pub use verdict::{
    AiEvidence, AiModel, CheckStatus, Failure, MultiParty, Result as VerdictResult, Signer, Tsa,
    Verdict,
};
pub use json_renderer::{render_compact, render_pretty};
pub use cosigner_registry::CoSignerRegistry;
pub use trust_stores::TrustStores;
pub use verifier::{verify_envelope, verify_envelope_payload};
