// Copyright (c) 2026 The Onde Authors.
// Licensed under the Apache License, Version 2.0.

//! Browser-side `.owp` verifier. Pure Rust, compiled to WebAssembly via
//! `wasm-pack`. The implementation mirrors the algorithm in
//! `OWP_SPECIFICATION.md` §7 (the canonical spec) and produces byte-for-byte
//! identical PASS/FAIL outcomes to the Java verifier in
//! `io.onde.verify.OwpVerifier`.
//!
//! ## Module layout
//!
//! - [`spec`] — types generated from `proto/onde_witness_proof.proto`.
//! - [`merkle`] — port of `io.onde.verify.MerkleTree` (§5.2).
//! - [`frame`] — port of `io.onde.verify.OwpFileReader` (§3, §7 steps 1–6).
//! - [`verifier`] — port of `io.onde.verify.OwpVerifier` (§7 steps 7–17).
//! - [`wasm`] — `wasm_bindgen` shim that exposes `verify_owp(bytes)` to JS.
//!
//! Cross-compatibility with the Java verifier is verified in `tests/`. If
//! either implementation diverges from the spec, the spec is the arbiter
//! per Prompt 05.05's "fix the spec, not the implementation" rule.

pub mod merkle;
pub mod frame;
pub mod verifier;
pub mod report;
pub mod canonical;
pub mod anchor;

/// Generated Protobuf types — `OndeWitnessProof`, `ProofSubject`, etc. — under
/// the path the .proto file declares (`onde.witness.v1`). Re-exported so
/// downstream callers can write `onde_verify_wasm::spec::OndeWitnessProof`.
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/onde.witness.v1.rs"));
}

#[cfg(feature = "wasm")]
pub mod wasm;

pub use frame::{parse, OwpFile, OwpParseError};
pub use report::{CheckStatus, Failure, VerificationReport, VerificationResult};
pub use verifier::verify;
