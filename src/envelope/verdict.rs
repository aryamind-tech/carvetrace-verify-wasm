// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Verdict POJO — Rust mirror of `com.carvetrace.verify.envelope.Verdict`
//! and `carvetrace_verify.envelope.verdict.Verdict`.
//!
//! Phase D1 declares the type shape so the rest of the module compiles.
//! Phase D2 wires the JSON renderer; Phase D3 fills the orchestrator.

use std::collections::BTreeMap;

/// Top-level verdict per design doc §3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Result {
    Verified,
    Failed,
    Warnings,
}

impl Result {
    pub fn as_str(&self) -> &'static str {
        match self {
            Result::Verified => "VERIFIED",
            Result::Failed => "FAILED",
            Result::Warnings => "WARNINGS",
        }
    }
}

/// Per-check status per design doc §3.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub check: String,
    pub reason: String,
    pub attribution: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tsa {
    pub present: bool,
    pub verified: bool,
    pub timestamp_utc: Option<String>,
    pub authority_subject: Option<String>,
    pub qualified_eidas: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Signer {
    pub leaf_subject_dn: Option<String>,
    pub chain_valid: bool,
    pub chain_trust_anchor: Option<String>,
    pub eidas_qualified: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MultiParty {
    pub signers_present: Vec<String>,
    pub signers_count: i32,
    pub threshold_required: i32,
    pub threshold_met: bool,
    pub required_roles_present: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AiModel {
    pub model_id: Option<String>,
    pub model_hash_hex: Option<String>,
    pub framework: Option<String>,
    pub registered_at_utc: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AiEvidence {
    pub model_registrations_count: i32,
    pub inference_events_count: i32,
    pub models: Vec<AiModel>,
}

/// Top-level verdict struct, mirrors Java + Python POJOs.
///
/// `checks` is a `BTreeMap` for stable alphabetical ordering in the JSON
/// rendering. Java uses `LinkedHashMap` (insertion order) for the runtime
/// representation but renders via `TreeMap` — net effect is the same
/// alphabetical key order in JSON.
#[derive(Clone, Debug)]
pub struct Verdict {
    pub result: Result,
    pub checks: BTreeMap<String, CheckStatus>,
    pub tsa: Option<Tsa>,
    pub signer: Option<Signer>,
    pub multi_party: Option<MultiParty>,
    pub ai_evidence: Option<AiEvidence>,
    pub failure: Option<Failure>,
}

impl Default for Verdict {
    fn default() -> Self {
        Verdict {
            result: Result::Verified,
            checks: BTreeMap::new(),
            tsa: None,
            signer: None,
            multi_party: None,
            ai_evidence: None,
            failure: None,
        }
    }
}

impl Verdict {
    /// Build a fresh Verdict where every check is initialised to SKIP. The
    /// six-check shape mirrors Java's `newSkipVerdict()`.
    pub fn new_all_skip() -> Self {
        let mut v = Verdict::default();
        for k in [
            "chain_integrity",
            "merkle_inclusion",
            "schema_references",
            "signatures_valid",
            "x509_chain_valid",
            "tsa_valid",
        ] {
            v.checks.insert(k.to_string(), CheckStatus::Skip);
        }
        v
    }

    /// Mark a check FAIL with the given failure attribution and flip the
    /// top-level result to FAILED. Mirrors Java's `failedAt` helper.
    pub fn fail_at(&mut self, check: &str, reason: &str, attribution: &str) {
        self.checks
            .insert(check.to_string(), CheckStatus::Fail);
        self.result = Result::Failed;
        self.failure = Some(Failure {
            check: check.to_string(),
            reason: reason.to_string(),
            attribution: attribution.to_string(),
        });
    }
}
