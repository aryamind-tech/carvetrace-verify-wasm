// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Browser-side `.ctp` verifier. Pure Rust, compiled to WebAssembly via
//! `wasm-pack`. The implementation mirrors the algorithm in
//! `CTP_SPECIFICATION.md` §7 (the canonical spec) and produces byte-for-byte
//! identical PASS/FAIL outcomes to the Java verifier in
//! `io.carvetrace.verify.CtpVerifier`.
//!
//! Forked from the upstream Carvetrace verifier during the 2026-05-15 Carvetrace→CarveTrace
//! migration, then dropped the legacy CTP1 magic-byte acceptance during the
//! CARVETRACE.REBRAND.SHIP no-back-compat pass (2026-05-15). The reader
//! now accepts only the "CTP1" file magic. Proto package is
//! `carvetrace.witness.v1`.
//!
//! ## Module layout
//!
//! - [`spec`] — types generated from `proto/ctp_witness_proof.proto`.
//! - [`merkle`] — port of `io.carvetrace.verify.MerkleTree` (§5.2).
//! - [`frame`] — port of `io.carvetrace.verify.CtpFileReader` (§3, §7 1–6).
//! - [`verifier`] — port of `io.carvetrace.verify.CtpVerifier` (§7 7–17).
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

/// Generated Protobuf types — `CtpWitnessProof`, `ProofSubject`, etc. — under
/// the path the .proto file declares (`carvetrace.witness.v1`, the canonical
/// schema namespace, preserved across the Carvetrace→CarveTrace rename). Re-
/// exported so downstream callers can write
/// `carvetrace_verify_wasm::spec::CtpWitnessProof`.
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/carvetrace.witness.v1.rs"));
}

// The wasm module exposes both the host-side pure-Rust core
// (`chain_summary_core`, `truncate_hex`) and the wasm-bindgen-only
// `verify_ctp` / `chain_summary` shims. Compiling it unconditionally lets
// host tests exercise the core; the `#[wasm_bindgen]` items inside are
// feature-gated so the host build does not pull `wasm-bindgen` /
// `js-sys`.
pub mod wasm;

pub use frame::{parse, CtpFile, CtpParseError};
pub use report::{CheckStatus, Failure, VerificationReport, VerificationResult};
pub use verifier::verify;
