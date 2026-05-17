// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Verdict JSON renderer (Phase D2 stub — filled in D2).
//!
//! Mirrors Java's `VerdictJsonRenderer` and Python's
//! `carvetrace_verify.envelope.verdict.render_compact` byte-for-byte.

use crate::envelope::verdict::Verdict;

/// Compact cross-impl-byte-identity render. Placeholder for Phase D2.
pub fn render_compact(_v: &Verdict) -> String {
    // Filled in Phase D2.
    String::new()
}

/// Pretty render (2-space indent). UI-only — NOT byte-identical.
pub fn render_pretty(_v: &Verdict) -> String {
    String::new()
}
