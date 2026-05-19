// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! v0.1.2+ Range Merkle completeness verifier (CARVETRACE.WASM.ISO_JAVA Phase 1.B).
//!
//! Port of `com.carvetrace.verify.report.RangeCompletenessVerifier` (Java).
//!
//! ## What this verifies
//!
//! A v0.1.2 `CanonicalReport` carries an `event_manifest` (in-order, every event
//! in the report's HLC period) plus a `range_merkle_root` committing to that
//! manifest. Four checks defeat selective-omission, reordering, and bracket-
//! truncation attacks :
//!
//! 1. Recomputed Merkle root over the manifest's `event_hash` leaves equals
//!    `range_merkle_root`.
//! 2. `len(event_manifest) == range_last_seq - range_first_seq + 1`.
//! 3. `event_manifest[0].chain_seq == range_first_seq`.
//! 4. `event_manifest[last].event_hash == post_range_chain_head`.
//!
//! Legacy v0.1.1 reports (no `range_merkle_root`) yield `NotAsserted` — a
//! warning, not a hard fail. A report with manifest entries but no commitment
//! yields `MerkleRootMissingWithManifest` (partially-populated v0.1.2 producer).
//!
//! ## Proto field numbers (carvetrace-protocol `carve_report.proto`)
//!
//! - CanonicalReport field 25 : `repeated EventManifestEntry event_manifest`
//! - CanonicalReport field 27 : `bytes range_merkle_root`
//! - CanonicalReport field 28 : `int64 range_first_seq`
//! - CanonicalReport field 29 : `int64 range_last_seq`
//! - CanonicalReport field 30 : `bytes pre_range_chain_head` (read but not verified here)
//! - CanonicalReport field 31 : `bytes post_range_chain_head`
//! - EventManifestEntry field 1 : `bytes event_hash`
//! - EventManifestEntry field 7 : `int64 chain_seq`

use crate::merkle;

/// 7-variant verdict, mirrors Java `RangeCompletenessVerifier.Verdict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// All four checks passed (v0.1.2+ report).
    Verified,
    /// Legacy v0.1.1 — no commitment present, accepted with warning.
    NotAsserted,
    /// Recomputed Merkle root ≠ declared `range_merkle_root` (selective
    /// omission, reordering, or substitution).
    MerkleRootMismatch,
    /// Manifest length ≠ `range_last_seq - range_first_seq + 1`.
    SeqRangeCardinalityMismatch,
    /// `event_manifest[0].chain_seq ≠ range_first_seq`.
    FirstSeqInternalInconsistency,
    /// `event_manifest[last].event_hash ≠ post_range_chain_head`.
    PostRangeChainHeadMismatch,
    /// Manifest is non-empty but `range_merkle_root` is missing (malformed
    /// half-populated v0.1.2 report).
    MerkleRootMissingWithManifest,
}

#[derive(Debug, Clone)]
pub struct RangeVerifyResult {
    pub verdict: Verdict,
    pub detail: String,
}

impl RangeVerifyResult {
    /// True iff verdict is `Verified`.
    pub fn ok(&self) -> bool {
        self.verdict == Verdict::Verified
    }
    /// True iff verdict is `NotAsserted` (legacy v0.1.1 warning).
    pub fn is_warning(&self) -> bool {
        self.verdict == Verdict::NotAsserted
    }
    fn of(v: Verdict, d: impl Into<String>) -> Self {
        Self { verdict: v, detail: d.into() }
    }
}

// --- proto3 wire scanning (private, mirrors retention_proof.rs style) -------

#[derive(Debug, Clone)]
enum WireValue<'a> {
    Varint(u64),
    Length(&'a [u8]),
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err("varint too long");
        }
    }
    Err("truncated varint")
}

fn scan_fields(buf: &[u8]) -> Result<Vec<(u32, WireValue<'_>)>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let wire_type = (tag & 0x7) as u8;
        let field_number = (tag >> 3) as u32;
        let value = match wire_type {
            0 => WireValue::Varint(read_varint(buf, &mut pos)?),
            1 => {
                if pos + 8 > buf.len() {
                    return Err("truncated i64");
                }
                pos += 8;
                continue;
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return Err("truncated length-delimited");
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                WireValue::Length(slice)
            }
            5 => {
                if pos + 4 > buf.len() {
                    return Err("truncated i32");
                }
                pos += 4;
                continue;
            }
            _ => return Err("unsupported wire type"),
        };
        out.push((field_number, value));
    }
    Ok(out)
}

fn pick_varint(fields: &[(u32, WireValue<'_>)], n: u32) -> Option<u64> {
    for (f, v) in fields {
        if *f == n {
            if let WireValue::Varint(x) = v {
                return Some(*x);
            }
        }
    }
    None
}

fn pick_bytes<'a>(fields: &'a [(u32, WireValue<'a>)], n: u32) -> Option<&'a [u8]> {
    for (f, v) in fields {
        if *f == n {
            if let WireValue::Length(b) = v {
                return Some(*b);
            }
        }
    }
    None
}

fn pick_all_bytes<'a>(fields: &'a [(u32, WireValue<'a>)], n: u32) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    for (f, v) in fields {
        if *f == n {
            if let WireValue::Length(b) = v {
                out.push(*b);
            }
        }
    }
    out
}

// --- CanonicalReport proto field numbers (carve_report.proto) --------------

const F_EVENT_MANIFEST: u32 = 25;
const F_RANGE_MERKLE_ROOT: u32 = 27;
const F_RANGE_FIRST_SEQ: u32 = 28;
const F_RANGE_LAST_SEQ: u32 = 29;
const F_POST_RANGE_CHAIN_HEAD: u32 = 31;

// --- EventManifestEntry field numbers --------------------------------------

const EM_EVENT_HASH: u32 = 1;
const EM_CHAIN_SEQ: u32 = 7;

/// Parsed-out view of a single `EventManifestEntry`. Lifetime tied to the
/// caller-owned manifest bytes — no intermediate `Vec` is created here, which
/// keeps the borrow checker happy when this is returned across the helper.
#[derive(Debug, Clone)]
struct ManifestEntry<'a> {
    event_hash: &'a [u8],
    chain_seq: i64,
}

fn parse_manifest_entry(buf: &[u8]) -> Result<ManifestEntry<'_>, &'static str> {
    let mut event_hash: &[u8] = &[];
    let mut chain_seq: i64 = 0;
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let wire_type = (tag & 0x7) as u8;
        let field_number = (tag >> 3) as u32;
        match wire_type {
            0 => {
                let v = read_varint(buf, &mut pos)?;
                if field_number == EM_CHAIN_SEQ {
                    chain_seq = v as i64;
                }
            }
            1 => {
                if pos + 8 > buf.len() {
                    return Err("truncated i64");
                }
                pos += 8;
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos + len > buf.len() {
                    return Err("truncated length-delimited");
                }
                if field_number == EM_EVENT_HASH {
                    event_hash = &buf[pos..pos + len];
                }
                pos += len;
            }
            5 => {
                if pos + 4 > buf.len() {
                    return Err("truncated i32");
                }
                pos += 4;
            }
            _ => return Err("unsupported wire type"),
        }
    }
    Ok(ManifestEntry { event_hash, chain_seq })
}

/// Verify the range completeness commitment of a `CanonicalReport` proto-binary blob.
///
/// Returns the matching `Verdict` + a human-readable detail string. `Verdict::Verified`
/// means all four checks passed ; `Verdict::NotAsserted` is the legacy v0.1.1 warning ;
/// the remaining five are hard fails distinguishing the failure mode.
pub fn verify_range_completeness(report_bytes: &[u8]) -> RangeVerifyResult {
    let fields = match scan_fields(report_bytes) {
        Ok(f) => f,
        Err(e) => return RangeVerifyResult::of(
            Verdict::MerkleRootMismatch,
            format!("malformed CanonicalReport proto: {e}"),
        ),
    };

    let declared_root = pick_bytes(&fields, F_RANGE_MERKLE_ROOT).unwrap_or(&[]);
    let manifest_bytes = pick_all_bytes(&fields, F_EVENT_MANIFEST);
    let manifest_size = manifest_bytes.len();

    // Legacy v0.1.1 : no commitment.
    if declared_root.is_empty() {
        if manifest_size > 0 {
            return RangeVerifyResult::of(
                Verdict::MerkleRootMissingWithManifest,
                format!(
                    "report carries event_manifest (size={}) but range_merkle_root is empty — \
                     refusing to accept a partially-populated v0.1.2 report",
                    manifest_size
                ),
            );
        }
        return RangeVerifyResult::of(
            Verdict::NotAsserted,
            "range completeness not asserted (legacy v0.1.1-shaped report)",
        );
    }
    if declared_root.len() != 32 {
        return RangeVerifyResult::of(
            Verdict::MerkleRootMismatch,
            format!("range_merkle_root has length {}, expected 32", declared_root.len()),
        );
    }
    if manifest_size == 0 {
        return RangeVerifyResult::of(
            Verdict::MerkleRootMismatch,
            "range_merkle_root is populated but event_manifest is empty",
        );
    }

    // Check 2 — seq-range cardinality.
    let first_seq = pick_varint(&fields, F_RANGE_FIRST_SEQ).unwrap_or(0) as i64;
    let last_seq = pick_varint(&fields, F_RANGE_LAST_SEQ).unwrap_or(0) as i64;
    let expected_cardinality = last_seq - first_seq + 1;
    if expected_cardinality != manifest_size as i64 {
        return RangeVerifyResult::of(
            Verdict::SeqRangeCardinalityMismatch,
            format!(
                "event_manifest has {} entries but range_last_seq - range_first_seq + 1 = {}",
                manifest_size, expected_cardinality
            ),
        );
    }

    // Parse all manifest entries once.
    let mut entries: Vec<ManifestEntry<'_>> = Vec::with_capacity(manifest_size);
    for (i, b) in manifest_bytes.iter().enumerate() {
        match parse_manifest_entry(b) {
            Ok(e) => entries.push(e),
            Err(e) => {
                return RangeVerifyResult::of(
                    Verdict::MerkleRootMismatch,
                    format!("event_manifest[{}] malformed: {}", i, e),
                );
            }
        }
    }

    // Check 3 — first entry's chain_seq agrees with range_first_seq.
    if entries[0].chain_seq != first_seq {
        return RangeVerifyResult::of(
            Verdict::FirstSeqInternalInconsistency,
            format!(
                "event_manifest[0].chain_seq = {} but range_first_seq = {}",
                entries[0].chain_seq, first_seq
            ),
        );
    }

    // Check 4 — last entry's event_hash agrees with post_range_chain_head.
    let last_hash = entries[manifest_size - 1].event_hash;
    let post_chain_head = pick_bytes(&fields, F_POST_RANGE_CHAIN_HEAD).unwrap_or(&[]);
    if last_hash != post_chain_head {
        return RangeVerifyResult::of(
            Verdict::PostRangeChainHeadMismatch,
            "post_range_chain_head does not match event_manifest[last].event_hash",
        );
    }

    // Check 1 — recompute Merkle root and compare.
    let mut leaves: Vec<Vec<u8>> = Vec::with_capacity(manifest_size);
    for (i, e) in entries.iter().enumerate() {
        if e.event_hash.len() != 32 {
            return RangeVerifyResult::of(
                Verdict::MerkleRootMismatch,
                format!("event_manifest[{}].event_hash is {} bytes", i, e.event_hash.len()),
            );
        }
        leaves.push(e.event_hash.to_vec());
    }
    let recomputed = match merkle::compute_root(&leaves) {
        Ok(r) => r,
        Err(e) => {
            return RangeVerifyResult::of(
                Verdict::MerkleRootMismatch,
                format!("merkle root recomputation failed: {e}"),
            );
        }
    };
    if recomputed.as_slice() != declared_root {
        return RangeVerifyResult::of(
            Verdict::MerkleRootMismatch,
            "recomputed Merkle root over event_manifest does not match range_merkle_root — \
             selective omission, reordering, or substitution detected",
        );
    }

    RangeVerifyResult::of(Verdict::Verified, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    // --- proto wire encoders for fixture construction ---------------------

    fn enc_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    fn enc_tag(out: &mut Vec<u8>, field: u32, wire: u8) {
        enc_varint(out, ((field as u64) << 3) | (wire as u64));
    }
    fn enc_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
        enc_tag(out, field, 2);
        enc_varint(out, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }
    fn enc_varint_field(out: &mut Vec<u8>, field: u32, v: u64) {
        enc_tag(out, field, 0);
        enc_varint(out, v);
    }

    fn manifest_entry(event_hash: &[u8], chain_seq: u64) -> Vec<u8> {
        let mut out = Vec::new();
        enc_bytes(&mut out, EM_EVENT_HASH, event_hash);
        enc_varint_field(&mut out, EM_CHAIN_SEQ, chain_seq);
        out
    }

    fn hash_pair(left: &[u8], right: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(left);
        h.update(right);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    fn h32(seed: u8) -> Vec<u8> {
        vec![seed; 32]
    }

    fn build_report(
        manifest: &[(Vec<u8>, u64)],
        merkle_root: Option<&[u8]>,
        first_seq: i64,
        last_seq: i64,
        post_head: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for (h, seq) in manifest {
            let entry = manifest_entry(h, *seq);
            enc_bytes(&mut out, F_EVENT_MANIFEST, &entry);
        }
        if let Some(r) = merkle_root {
            enc_bytes(&mut out, F_RANGE_MERKLE_ROOT, r);
        }
        enc_varint_field(&mut out, F_RANGE_FIRST_SEQ, first_seq as u64);
        enc_varint_field(&mut out, F_RANGE_LAST_SEQ, last_seq as u64);
        enc_bytes(&mut out, F_POST_RANGE_CHAIN_HEAD, post_head);
        out
    }

    #[test]
    fn legacy_v011_no_commitment_no_manifest_is_not_asserted() {
        // No manifest, no root.
        let report = build_report(&[], None, 0, 0, &[]);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::NotAsserted, "detail: {}", r.detail);
        assert!(r.is_warning());
        assert!(!r.ok());
    }

    #[test]
    fn manifest_present_but_no_commitment_is_malformed() {
        // Manifest entries with no range_merkle_root → partially-populated v0.1.2.
        let h = h32(0xaa);
        let report = build_report(&[(h.clone(), 0)], None, 0, 0, &h);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::MerkleRootMissingWithManifest);
    }

    #[test]
    fn two_leaf_happy_path_verifies() {
        let l0 = h32(0x01);
        let l1 = h32(0x02);
        let root = hash_pair(&l0, &l1);
        let manifest = [(l0.clone(), 0u64), (l1.clone(), 1u64)];
        let report = build_report(&manifest, Some(&root), 0, 1, &l1);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::Verified, "detail: {}", r.detail);
        assert!(r.ok());
    }

    #[test]
    fn merkle_root_mismatch_detected() {
        let l0 = h32(0x01);
        let l1 = h32(0x02);
        let manifest = [(l0.clone(), 0u64), (l1.clone(), 1u64)];
        let wrong_root = h32(0xff);
        let report = build_report(&manifest, Some(&wrong_root), 0, 1, &l1);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::MerkleRootMismatch);
    }

    #[test]
    fn seq_range_cardinality_mismatch_detected() {
        // 2 entries but range claims 3.
        let l0 = h32(0x01);
        let l1 = h32(0x02);
        let root = hash_pair(&l0, &l1);
        let manifest = [(l0.clone(), 0u64), (l1.clone(), 1u64)];
        let report = build_report(&manifest, Some(&root), 0, 2, &l1);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::SeqRangeCardinalityMismatch);
    }

    #[test]
    fn first_seq_internal_inconsistency_detected() {
        // First entry chain_seq=5 but range_first_seq=0.
        let l0 = h32(0x01);
        let l1 = h32(0x02);
        let root = hash_pair(&l0, &l1);
        let manifest = [(l0.clone(), 5u64), (l1.clone(), 6u64)];
        let report = build_report(&manifest, Some(&root), 0, 1, &l1);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::FirstSeqInternalInconsistency);
    }

    #[test]
    fn post_range_chain_head_mismatch_detected() {
        let l0 = h32(0x01);
        let l1 = h32(0x02);
        let root = hash_pair(&l0, &l1);
        let manifest = [(l0.clone(), 0u64), (l1.clone(), 1u64)];
        let wrong_head = h32(0xee);
        let report = build_report(&manifest, Some(&root), 0, 1, &wrong_head);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::PostRangeChainHeadMismatch);
    }

    #[test]
    fn three_leaf_odd_count_duplicates_last_and_verifies() {
        let l0 = h32(0x01);
        let l1 = h32(0x02);
        let l2 = h32(0x03);
        // Level 1 : SHA(l0||l1), SHA(l2||l2). Root : SHA(p0||p1).
        let p0 = hash_pair(&l0, &l1);
        let p1 = hash_pair(&l2, &l2);
        let root = hash_pair(&p0, &p1);
        let manifest = [
            (l0.clone(), 10u64),
            (l1.clone(), 11u64),
            (l2.clone(), 12u64),
        ];
        let report = build_report(&manifest, Some(&root), 10, 12, &l2);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::Verified, "detail: {}", r.detail);
    }

    #[test]
    fn wrong_length_merkle_root_returns_mismatch() {
        let l0 = h32(0x01);
        let short_root = vec![0u8; 16];
        let manifest = [(l0.clone(), 0u64)];
        let report = build_report(&manifest, Some(&short_root), 0, 0, &l0);
        let r = verify_range_completeness(&report);
        assert_eq!(r.verdict, Verdict::MerkleRootMismatch);
    }
}
