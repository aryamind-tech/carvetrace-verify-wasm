// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Trust stores consumed by the envelope verifier — loaded at compile time
//! from the `trust-roots` submodule via `include_bytes!`. WASM-friendly: no
//! runtime filesystem, no network.
//!
//! Mirrors the Python `TrustStores` dataclass on the API surface; the
//! anchor lists are pre-parsed at construction time so per-verify calls
//! don't reparse the PEM bundles.

use crate::envelope::cosigner_registry::CoSignerRegistry;

/// Bundled trust anchors + the optional co-signer key registry.
///
/// The PEM bundles can be supplied as raw bytes (typically `include_bytes!`'d
/// from the submodule) or omitted entirely — when omitted, the corresponding
/// check degrades to SKIP (mirrors Python's behaviour: trust-store-less
/// runs are still useful for structural validation).
#[derive(Default, Clone)]
pub struct TrustStores {
    /// PEM-bundle of trust anchors for X.509 signer chain validation. In
    /// production this is the Mozilla CA bundle from `trust-roots/`.
    pub signer_anchors_pem: Option<Vec<u8>>,
    /// PEM-bundle of trust anchors for RFC 3161 TSA verification.
    pub tsa_anchors_pem: Option<Vec<u8>>,
    /// Optional co-signer key registry for `signatures[i]` (i >= 1).
    pub cosigner_registry: Option<CoSignerRegistry>,
}

impl TrustStores {
    pub fn new() -> Self {
        TrustStores::default()
    }
}
