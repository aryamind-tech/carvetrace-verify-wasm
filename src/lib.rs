// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Browser-side `.ctp` verifier. Pure Rust, compiled to WebAssembly via
//! `wasm-pack`. The implementation mirrors the algorithm in
//! `OWP_SPECIFICATION.md` §7 (the canonical spec) and produces byte-for-byte
//! identical PASS/FAIL outcomes to the Java verifier in
//! `io.carvetrace.verify.OwpVerifier`.
//!
//! Forked from `onde-verify-wasm` during the 2026-05-15 Onde→CarveTrace
//! migration. The wire format is identical (the file magic accepts both
//! "OWP1" and "CTP1" bytes; the proto namespace `onde.witness.v1` is the
//! canonical schema lineage and stays unchanged).
//!
//! ## Module layout
//!
//! - [`spec`] — types generated from `proto/onde_witness_proof.proto`.
//! - [`merkle`] — port of `io.carvetrace.verify.MerkleTree` (§5.2).
//! - [`frame`] — port of `io.carvetrace.verify.OwpFileReader` (§3, §7 1–6).
//! - [`verifier`] — port of `io.carvetrace.verify.OwpVerifier` (§7 7–17).
//! - [`wasm`] — `wasm_bindgen` shim that exposes `verify_ctp(bytes)` to JS.
//!
//! Cross-compatibility with the Java verifier is verified in `tests/`. If
//! either implementation diverges from the spec, the spec is the arbiter
//! per the "fix the spec, not the implementation" rule.

pub mod merkle;
pub mod frame;
pub mod verifier;
pub mod report;
pub mod canonical;
pub mod anchor;

/// Generated Protobuf types — `OndeWitnessProof`, `ProofSubject`, etc. — under
/// the path the .proto file declares (`onde.witness.v1`, the canonical
/// schema namespace, preserved across the Onde→CarveTrace rename). Re-
/// exported so downstream callers can write
/// `carvetrace_verify_wasm::spec::OndeWitnessProof`.
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/onde.witness.v1.rs"));
}

#[cfg(feature = "wasm")]
pub mod wasm;

pub use frame::{parse, OwpFile, OwpParseError};
pub use report::{CheckStatus, Failure, VerificationReport, VerificationResult};
pub use verifier::verify;
