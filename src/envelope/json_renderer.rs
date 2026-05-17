// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Verdict JSON renderer — cross-impl byte-identity surface.
//!
//! Mirrors `com.carvetrace.verify.envelope.VerdictJsonRenderer` (Java) and
//! `carvetrace_verify.envelope.verdict.render_compact` (Python). The output
//! is the canonical, alphabetically-keyed compact form per design doc §3.5:
//!
//! * Field order: alphabetical at every nesting level (we build the tree
//!   with `BTreeMap<String, serde_json::Value>` which sorts by key).
//! * No trailing newline.
//! * `null` is never emitted — every absent / `None` field is OMITTED.
//! * UTF-8 encoding, no BOM, booleans as `true`/`false`, integers as numbers.
//! * Compact (no whitespace) for the cross-impl harness target;
//!   2-space indent for the optional pretty UI render.

use serde_json::{Map, Value};

use crate::envelope::verdict::{CheckStatus, Verdict};

/// Compact cross-impl-byte-identity render. Bytes identical to Java + Python.
pub fn render_compact(v: &Verdict) -> String {
    serde_json::to_string(&build_tree(v))
        .expect("BTreeMap-backed serde_json tree can't fail")
}

/// Pretty render with 2-space indent. UI-only; NOT cross-impl byte-identical.
pub fn render_pretty(v: &Verdict) -> String {
    serde_json::to_string_pretty(&build_tree(v))
        .expect("BTreeMap-backed serde_json tree can't fail")
}

fn build_tree(v: &Verdict) -> Value {
    // We use serde_json::Map which preserves insertion order. To get
    // alphabetical key order in the output, we insert keys in alphabetical
    // order — the `serde_json::to_string` writer respects Map insertion
    // order. (Java/Python both also use alphabetical-sorted maps so this
    // matches byte-for-byte.)
    //
    // Conveniently, alphabetical at the top level of the verdict is:
    //   ai_evidence < checks < failure < multi_party < signer < tsa < verdict
    let mut root: Map<String, Value> = Map::new();

    if let Some(ai) = v.ai_evidence.as_ref() {
        let mut ai_obj: Map<String, Value> = Map::new();
        ai_obj.insert(
            "inference_events_count".to_string(),
            Value::from(ai.inference_events_count),
        );
        ai_obj.insert(
            "model_registrations_count".to_string(),
            Value::from(ai.model_registrations_count),
        );
        if !ai.models.is_empty() {
            let mut mods_arr = Vec::with_capacity(ai.models.len());
            for m in &ai.models {
                let mut mn: Map<String, Value> = Map::new();
                if let Some(f) = &m.framework {
                    mn.insert("framework".to_string(), Value::from(f.clone()));
                }
                if let Some(h) = &m.model_hash_hex {
                    mn.insert("model_hash_hex".to_string(), Value::from(h.clone()));
                }
                if let Some(id) = &m.model_id {
                    mn.insert("model_id".to_string(), Value::from(id.clone()));
                }
                if let Some(t) = &m.registered_at_utc {
                    mn.insert("registered_at_utc".to_string(), Value::from(t.clone()));
                }
                mods_arr.push(Value::Object(mn));
            }
            ai_obj.insert("models".to_string(), Value::Array(mods_arr));
        }
        root.insert("ai_evidence".to_string(), Value::Object(ai_obj));
    }

    // checks — alphabetical by key (the BTreeMap iterator already does this).
    let mut checks_obj: Map<String, Value> = Map::new();
    for (k, status) in &v.checks {
        checks_obj.insert(k.clone(), Value::from(status_str(*status)));
    }
    root.insert("checks".to_string(), Value::Object(checks_obj));

    if let Some(f) = v.failure.as_ref() {
        let mut fo: Map<String, Value> = Map::new();
        fo.insert(
            "attribution".to_string(),
            Value::from(f.attribution.clone()),
        );
        fo.insert("check".to_string(), Value::from(f.check.clone()));
        fo.insert("reason".to_string(), Value::from(f.reason.clone()));
        root.insert("failure".to_string(), Value::Object(fo));
    }

    if let Some(mp) = v.multi_party.as_ref() {
        let mut mo: Map<String, Value> = Map::new();
        mo.insert(
            "required_roles_present".to_string(),
            Value::from(mp.required_roles_present),
        );
        mo.insert("signers_count".to_string(), Value::from(mp.signers_count));
        let mut arr = Vec::with_capacity(mp.signers_present.len());
        for s in &mp.signers_present {
            arr.push(Value::from(s.clone()));
        }
        mo.insert("signers_present".to_string(), Value::Array(arr));
        mo.insert("threshold_met".to_string(), Value::from(mp.threshold_met));
        mo.insert(
            "threshold_required".to_string(),
            Value::from(mp.threshold_required),
        );
        root.insert("multi_party".to_string(), Value::Object(mo));
    }

    if let Some(s) = v.signer.as_ref() {
        let mut so: Map<String, Value> = Map::new();
        so.insert("chain_valid".to_string(), Value::from(s.chain_valid));
        if s.chain_valid {
            if let Some(a) = &s.chain_trust_anchor {
                so.insert("chain_trust_anchor".to_string(), Value::from(a.clone()));
            }
        }
        so.insert(
            "eidas_qualified".to_string(),
            Value::from(s.eidas_qualified),
        );
        if let Some(dn) = &s.leaf_subject_dn {
            so.insert("leaf_subject_dn".to_string(), Value::from(dn.clone()));
        }
        root.insert("signer".to_string(), Value::Object(so));
    }

    if let Some(t) = v.tsa.as_ref() {
        let mut to: Map<String, Value> = Map::new();
        if t.present {
            if let Some(a) = &t.authority_subject {
                to.insert("authority_subject".to_string(), Value::from(a.clone()));
            }
        }
        to.insert("present".to_string(), Value::from(t.present));
        to.insert(
            "qualified_eidas".to_string(),
            Value::from(t.qualified_eidas),
        );
        if t.present {
            if let Some(ts) = &t.timestamp_utc {
                to.insert("timestamp_utc".to_string(), Value::from(ts.clone()));
            }
        }
        to.insert("verified".to_string(), Value::from(t.verified));
        root.insert("tsa".to_string(), Value::Object(to));
    }

    root.insert("verdict".to_string(), Value::from(v.result.as_str()));

    Value::Object(root)
}

fn status_str(s: CheckStatus) -> &'static str {
    s.as_str()
}
