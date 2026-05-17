// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Verifier-side co-signer public key registry. Mirrors the Java reference
//! `com.carvetrace.verify.envelope.CoSignerRegistry` and the Python
//! reference `carvetrace_verify.envelope.cosigner_registry.CoSignerRegistry`.
//!
//! Keyed by `Signature.signer_id` bytes (typically a 32-byte SPKI
//! fingerprint). The producer's key is NOT registered here — it comes from
//! `signer_chain.certs_der[0]` — only co-signers (signatures[i] for i >= 1)
//! are looked up.

use std::collections::HashMap;

use p256::ecdsa::VerifyingKey;

/// Map from `signer_id` -> ECDSA-P256 public key.
#[derive(Default, Clone)]
pub struct CoSignerRegistry {
    by_id: HashMap<Vec<u8>, VerifyingKey>,
}

impl CoSignerRegistry {
    pub fn new() -> Self {
        CoSignerRegistry { by_id: HashMap::new() }
    }

    /// Empty registry. Convenience constructor for callers that have no
    /// co-signers to register.
    pub fn empty() -> Self {
        Self::new()
    }

    /// Register a co-signer's public key under its `signer_id` bytes.
    pub fn register(&mut self, signer_id: &[u8], pubkey: VerifyingKey) -> &mut Self {
        self.by_id.insert(signer_id.to_vec(), pubkey);
        self
    }

    /// Lookup by `signer_id`. Returns `None` for an unknown id.
    pub fn lookup(&self, signer_id: &[u8]) -> Option<&VerifyingKey> {
        self.by_id.get(signer_id)
    }

    pub fn size(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}
