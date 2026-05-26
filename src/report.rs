// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Verification result types — the Rust counterpart of
//! `io.carvetrace.verify.VerificationReport` (Java). Both sides emit the same
//! check names ("signature", "chain_integrity", "merkle_inclusion",
//! "schema_references", "producer_identity", "version", "file_format") and
//! the same attribution units, so cross-language transcripts line up.

use std::collections::BTreeMap;

/// Top-level outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationResult {
    /// Every check ran and every check passed.
    Verified,
    /// At least one cryptographic check FAILed.
    Failed,
    /// Verification could not run to completion — bad inputs, framing error,
    /// untrusted producer key, etc.
    Error,
}

impl VerificationResult {
    pub fn as_str(&self) -> &'static str {
        match self {
            VerificationResult::Verified => "VERIFIED",
            VerificationResult::Failed => "FAILED",
            VerificationResult::Error => "ERROR",
        }
    }
}

/// Per-check status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Skip,
}

impl CheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skip => "SKIP",
        }
    }
}

/// Pinpointed first failure: which check failed, why, and at which CTP §7
/// attribution unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub check: String,
    pub reason: String,
    pub attribution: String,
}

/// Structured outcome of [`crate::verify`].
#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub result: VerificationResult,
    /// Insertion-ordered map of check name → status. The CLI/UI iterate this
    /// directly to render the verification transcript in deterministic order.
    pub checks: Vec<(String, CheckStatus)>,
    pub failure: Option<Failure>,
    pub events_verified: i64,
    pub subject: SubjectSummary,
    pub warnings: Vec<String>,
}

/// Lightweight subset of `ProofSubject` for the report. Avoids exposing the
/// generated prost type across the WASM boundary, which keeps the
/// `serde-wasm-bindgen` payload simple.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectSummary {
    pub log: String,
    pub producer_id: String,
    pub event_count: i64,
    pub from_hlc: i64,
    pub to_hlc: i64,
}

impl VerificationReport {
    pub(crate) fn builder() -> Builder {
        Builder::default()
    }

    /// Render a JSON-shaped object on top of [`serde_json::Value`]-equivalent
    /// primitives. Used by the WASM bindings to hand a plain JS object to the
    /// browser; the host-side test build avoids pulling serde_json by hand-
    /// rolling the small map below.
    pub fn as_simple_map(&self) -> SimpleJson {
        let mut top: BTreeMap<String, SimpleJson> = BTreeMap::new();
        top.insert(
            "result".to_string(),
            SimpleJson::Str(self.result.as_str().to_string()),
        );
        let mut checks_map: BTreeMap<String, SimpleJson> = BTreeMap::new();
        for (k, v) in &self.checks {
            checks_map.insert(k.clone(), SimpleJson::Str(v.as_str().to_string()));
        }
        top.insert("checks".to_string(), SimpleJson::Object(checks_map));

        let mut subject_map: BTreeMap<String, SimpleJson> = BTreeMap::new();
        subject_map.insert("log".to_string(), SimpleJson::Str(self.subject.log.clone()));
        subject_map.insert(
            "producer_id".to_string(),
            SimpleJson::Str(self.subject.producer_id.clone()),
        );
        subject_map.insert(
            "event_count".to_string(),
            SimpleJson::Number(self.subject.event_count),
        );
        subject_map.insert(
            "from_hlc".to_string(),
            SimpleJson::Number(self.subject.from_hlc),
        );
        subject_map.insert(
            "to_hlc".to_string(),
            SimpleJson::Number(self.subject.to_hlc),
        );
        top.insert("subject".to_string(), SimpleJson::Object(subject_map));

        top.insert(
            "events_verified".to_string(),
            SimpleJson::Number(self.events_verified),
        );

        if let Some(failure) = &self.failure {
            let mut fmap: BTreeMap<String, SimpleJson> = BTreeMap::new();
            fmap.insert("check".to_string(), SimpleJson::Str(failure.check.clone()));
            fmap.insert(
                "reason".to_string(),
                SimpleJson::Str(failure.reason.clone()),
            );
            fmap.insert(
                "attribution".to_string(),
                SimpleJson::Str(failure.attribution.clone()),
            );
            top.insert("failure".to_string(), SimpleJson::Object(fmap));
        }

        top.insert(
            "warnings".to_string(),
            SimpleJson::Array(
                self.warnings
                    .iter()
                    .cloned()
                    .map(SimpleJson::Str)
                    .collect(),
            ),
        );

        SimpleJson::Object(top)
    }
}

/// Tiny JSON-shaped enum used for both the WASM bridge and host tests. Avoids
/// pulling serde_json into the host build.
#[derive(Debug, Clone, PartialEq)]
pub enum SimpleJson {
    Str(String),
    Number(i64),
    Object(BTreeMap<String, SimpleJson>),
    Array(Vec<SimpleJson>),
    // CARVETRACE.WASM.SCOPE_A_AND_B — honest JSON semantics for the v0.3
    // entry point's bitcoin_block field (null when no Bitcoin upgrade) and
    // the verified_by_wasm honesty flag (true/false, not 0/1).
    Null,
    Bool(bool),
}

#[derive(Default)]
pub(crate) struct Builder {
    checks: Vec<(String, CheckStatus)>,
    failure: Option<Failure>,
    events_verified: i64,
    subject: SubjectSummary,
    warnings: Vec<String>,
}

impl Builder {
    pub fn pass(&mut self, check: &str) -> &mut Self {
        self.checks.push((check.to_string(), CheckStatus::Pass));
        self
    }

    pub fn fail(&mut self, check: &str, reason: impl Into<String>, attribution: impl Into<String>) -> &mut Self {
        self.checks.push((check.to_string(), CheckStatus::Fail));
        if self.failure.is_none() {
            self.failure = Some(Failure {
                check: check.to_string(),
                reason: reason.into(),
                attribution: attribution.into(),
            });
        }
        self
    }

    pub fn warn(&mut self, msg: impl Into<String>) -> &mut Self {
        self.warnings.push(msg.into());
        self
    }

    pub fn from_proof(&mut self, proof: &crate::spec::CtpWitnessProof) -> &mut Self {
        if let Some(s) = &proof.subject {
            self.subject = SubjectSummary {
                log: s.log.clone(),
                producer_id: s.producer_id.clone(),
                event_count: s.event_count,
                from_hlc: s.from_hlc,
                to_hlc: s.to_hlc,
            };
            self.events_verified = s.event_count;
        }
        self
    }

    /// Build a final report with the inferred outcome (`Failed` if any FAIL
    /// check ran, otherwise `Verified`).
    ///
    /// `VerificationResult::Error` is intentionally never produced internally
    /// — proof-invalid rejections (including producer-identity-level ones like
    /// fingerprint mismatch) collapse to `Failed` to match Java + Python and
    /// to keep the demo's byte-flip moment reading as "proof rejected", not
    /// "verifier crashed" (TD-WASM-VERDICT-LABEL). The `Error` variant stays
    /// on the public enum for callers that want to signal genuine verifier
    /// malfunction (wasm runtime panic, totally unparseable input), but the
    /// canonical `verify()` path no longer reaches it.
    pub fn build(&self) -> VerificationReport {
        let result = if self.failure.is_some() {
            VerificationResult::Failed
        } else {
            VerificationResult::Verified
        };
        VerificationReport {
            result,
            checks: self.checks.clone(),
            failure: self.failure.clone(),
            events_verified: self.events_verified,
            subject: self.subject.clone(),
            warnings: self.warnings.clone(),
        }
    }
}
