// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! RFC 4514 strict DN formatting per design doc §3.4.
//!
//! Output rules:
//! 1. AttributeType in short form for RFC 4519 OIDs (CN, O, OU, L, ST, C, ...);
//!    long-form attribute names where no short form is defined.
//! 2. AttributeType lowercased (Java uses BCStyle which uppercases; we
//!    post-pass to lowercase). OID-style numeric types untouched.
//! 3. No space around `=`. No space around `,`. Multi-valued RDNs joined with `+`.
//! 4. RDN ordering: as encoded in the certificate (NO reordering).
//! 5. Escape rules: `, + " \ < > ;` -> backslash-escaped. Leading/trailing
//!    space and leading `#` backslash-escaped.
//! 6. UTF-8 emitted verbatim (no `\\xx` hex escaping).
//!
//! Phase D1 stubs; Phase D2 fills the implementation.

/// Format a DER-encoded X.509 Name (the bytes of the `Name` SEQUENCE) per
/// the rules above. Phase D1 stub.
pub fn format(_name_der: &[u8]) -> String {
    // Filled in Phase D2.
    String::new()
}
