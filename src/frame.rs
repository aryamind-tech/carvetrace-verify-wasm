// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Frame parser for the on-disk `.ctp` layout (`CTP_SPECIFICATION.md`
//! §3) and the non-cryptographic checks of §7 steps 1–6 (magic, CBOR header
//! decode, header field validation, file-length check, payload SHA-256 check,
//! payload Protobuf decode).
//!
//! Mirrors `io.carvetrace.verify.CtpFileReader` (Java) byte-for-byte. The
//! cryptographic checks (§7 steps 7–17) live in [`crate::verifier`].

use prost::Message;
use sha2::{Digest, Sha256};

use crate::spec::CtpWitnessProof;

/// Magic prefix per CTP §3.1 — ASCII bytes "CTP1". This is the only magic
/// the reader accepts; the legacy "OWP1" prefix (used by Carvetrace-era files
/// before the 2026-05-15 rebrand) was retired during the
/// CARVETRACE.REBRAND.SHIP no-back-compat pass.
pub const MAGIC: [u8; 4] = *b"CTP1";

/// Header schema version this implementation accepts.
pub const SUPPORTED_HEADER_VERSION: u32 = 1;

/// Hash algorithm identifier this implementation accepts.
pub const EXPECTED_ALGORITHM: &str = "SHA256";

/// Content-type identifier the spec freezes for v1.
pub const EXPECTED_CONTENT_TYPE: &str = "application/carvetrace.witness.v1";

/// Default value of `header.enc` when absent.
pub const DEFAULT_ENCODING: &str = "identity";

/// Parsed view of an `.ctp` file, suitable for input to [`crate::verifier::verify`].
#[derive(Debug)]
pub struct CtpFile {
    pub header_version: u32,
    pub payload_length: u64,
    pub hash_algorithm: String,
    pub payload_hash: [u8; 32],
    pub content_type: String,
    pub encoding: String,
    pub payload_bytes: Vec<u8>,
    pub proof: CtpWitnessProof,
}

/// Frame-level failure with the CTP §7 attribution unit ("file", "header",
/// "header.h", "v", "len", "alg", "ct", "enc", "protobuf"). Every variant
/// preserves the attribution so the JS UI can render it next to the failure
/// message.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CtpParseError {
    #[error("[file] file shorter than 4-byte magic prefix")]
    TooShort,

    #[error("[file] bad magic — not a .ctp file (expected CTP1)")]
    BadMagic,

    #[error("[header] {0}")]
    MalformedHeader(String),

    #[error("[header] CBOR header is not a map")]
    HeaderNotMap,

    #[error("[{key}] CBOR header missing required key '{key}'")]
    MissingKey { key: String },

    #[error("[{key}] CBOR header '{key}' has wrong type ({reason})")]
    WrongType { key: String, reason: String },

    #[error("[v] unsupported header.v: {0} (this verifier supports {SUPPORTED_HEADER_VERSION})")]
    UnsupportedHeaderVersion(u32),

    #[error("[alg] unsupported header.alg: '{0}' (this verifier supports '{EXPECTED_ALGORITHM}')")]
    UnsupportedAlgorithm(String),

    #[error("[ct] unsupported header.ct: '{0}' (this verifier supports '{EXPECTED_CONTENT_TYPE}')")]
    UnsupportedContentType(String),

    #[error(
        "[enc] unsupported header.enc: '{0}' (v1 verifier supports '{DEFAULT_ENCODING}' only)"
    )]
    UnsupportedEncoding(String),

    #[error("[h] header.h must be 32 bytes for SHA256, got {0}")]
    BadHashLength(usize),

    #[error("[file] payload length mismatch: header.len={declared} but file has {actual} trailing bytes")]
    LengthMismatch { declared: u64, actual: u64 },

    #[error("[header.h] header.h does not match SHA-256 over payload bytes")]
    PayloadHashMismatch,

    #[error("[protobuf] malformed protobuf payload: {0}")]
    MalformedPayload(String),
}

impl CtpParseError {
    /// Return the CTP §7 attribution string so the CLI / JS UI can render
    /// `attribution: <unit>` next to the failure reason.
    pub fn attribution(&self) -> &str {
        match self {
            CtpParseError::TooShort | CtpParseError::BadMagic | CtpParseError::LengthMismatch { .. } => "file",
            CtpParseError::MalformedHeader(_) | CtpParseError::HeaderNotMap => "header",
            CtpParseError::MissingKey { key } | CtpParseError::WrongType { key, .. } => key.as_str(),
            CtpParseError::UnsupportedHeaderVersion(_) => "v",
            CtpParseError::UnsupportedAlgorithm(_) => "alg",
            CtpParseError::UnsupportedContentType(_) => "ct",
            CtpParseError::UnsupportedEncoding(_) => "enc",
            CtpParseError::BadHashLength(_) => "h",
            CtpParseError::PayloadHashMismatch => "header.h",
            CtpParseError::MalformedPayload(_) => "protobuf",
        }
    }
}

/// Parse the on-disk byte sequence into a structured [`CtpFile`]. Performs
/// non-cryptographic validation (CTP §7 steps 1–6); cryptographic verification
/// happens in [`crate::verifier::verify`].
pub fn parse(bytes: &[u8]) -> Result<CtpFile, CtpParseError> {
    if bytes.len() < MAGIC.len() {
        return Err(CtpParseError::TooShort);
    }
    if bytes[..MAGIC.len()] != MAGIC {
        return Err(CtpParseError::BadMagic);
    }

    // Streaming-decode exactly one CBOR data item starting at MAGIC.len().
    // ciborium does not expose a "tell" API on Reader directly, so we wrap a
    // counting reader and read the first map item; the wrapper records how
    // many bytes were consumed.
    let header_region = &bytes[MAGIC.len()..];
    let mut reader = CountingReader::new(header_region);
    let header_value: ciborium::Value = ciborium::de::from_reader(&mut reader)
        .map_err(|e| CtpParseError::MalformedHeader(e.to_string()))?;
    let cbor_consumed = reader.consumed();
    let cbor_end = MAGIC.len() + cbor_consumed;

    let header_map = match header_value {
        ciborium::Value::Map(m) => m,
        _ => return Err(CtpParseError::HeaderNotMap),
    };

    let v = take_uint(&header_map, "v")?;
    let len = take_uint(&header_map, "len")?;
    let alg = take_string(&header_map, "alg")?;
    let h = take_bytes(&header_map, "h")?;
    let ct = take_string(&header_map, "ct")?;
    let enc = match find(&header_map, "enc") {
        Some(value) => value_to_string(value, "enc")?,
        None => DEFAULT_ENCODING.to_string(),
    };

    if v as u32 != SUPPORTED_HEADER_VERSION {
        return Err(CtpParseError::UnsupportedHeaderVersion(v as u32));
    }
    if alg != EXPECTED_ALGORITHM {
        return Err(CtpParseError::UnsupportedAlgorithm(alg));
    }
    if ct != EXPECTED_CONTENT_TYPE {
        return Err(CtpParseError::UnsupportedContentType(ct));
    }
    if enc != DEFAULT_ENCODING {
        return Err(CtpParseError::UnsupportedEncoding(enc));
    }
    if h.len() != 32 {
        return Err(CtpParseError::BadHashLength(h.len()));
    }

    let actual_trailing = (bytes.len() - cbor_end) as u64;
    if actual_trailing != len {
        return Err(CtpParseError::LengthMismatch {
            declared: len,
            actual: actual_trailing,
        });
    }

    let payload = &bytes[cbor_end..cbor_end + len as usize];
    let computed_hash = sha256(payload);
    if computed_hash[..] != h[..] {
        return Err(CtpParseError::PayloadHashMismatch);
    }

    let proof = CtpWitnessProof::decode(payload)
        .map_err(|e| CtpParseError::MalformedPayload(e.to_string()))?;

    let mut payload_hash = [0u8; 32];
    payload_hash.copy_from_slice(&h);

    Ok(CtpFile {
        header_version: v as u32,
        payload_length: len,
        hash_algorithm: alg,
        payload_hash,
        content_type: ct,
        encoding: enc,
        payload_bytes: payload.to_vec(),
        proof,
    })
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn find<'a>(
    map: &'a [(ciborium::Value, ciborium::Value)],
    key: &str,
) -> Option<&'a ciborium::Value> {
    map.iter().find_map(|(k, v)| match k {
        ciborium::Value::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn take_uint(map: &[(ciborium::Value, ciborium::Value)], key: &str) -> Result<u64, CtpParseError> {
    let value = find(map, key).ok_or(CtpParseError::MissingKey { key: key.to_string() })?;
    match value {
        ciborium::Value::Integer(i) => {
            let n: i128 = (*i).into();
            if n < 0 {
                Err(CtpParseError::WrongType {
                    key: key.to_string(),
                    reason: "expected unsigned int, got signed".to_string(),
                })
            } else {
                Ok(n as u64)
            }
        }
        _ => Err(CtpParseError::WrongType {
            key: key.to_string(),
            reason: "not an integer".to_string(),
        }),
    }
}

fn take_string(
    map: &[(ciborium::Value, ciborium::Value)],
    key: &str,
) -> Result<String, CtpParseError> {
    let value = find(map, key).ok_or(CtpParseError::MissingKey { key: key.to_string() })?;
    value_to_string(value, key)
}

fn value_to_string(value: &ciborium::Value, key: &str) -> Result<String, CtpParseError> {
    match value {
        ciborium::Value::Text(s) => Ok(s.clone()),
        _ => Err(CtpParseError::WrongType {
            key: key.to_string(),
            reason: "not a text string".to_string(),
        }),
    }
}

fn take_bytes(
    map: &[(ciborium::Value, ciborium::Value)],
    key: &str,
) -> Result<Vec<u8>, CtpParseError> {
    let value = find(map, key).ok_or(CtpParseError::MissingKey { key: key.to_string() })?;
    match value {
        ciborium::Value::Bytes(b) => Ok(b.clone()),
        _ => Err(CtpParseError::WrongType {
            key: key.to_string(),
            reason: "not a byte string".to_string(),
        }),
    }
}

/// Reader wrapper that counts how many bytes the underlying decoder consumed.
/// Required because `ciborium::de::from_reader` does not return the consumed
/// byte count.
struct CountingReader<'a> {
    inner: &'a [u8],
    consumed: usize,
}

impl<'a> CountingReader<'a> {
    fn new(inner: &'a [u8]) -> Self {
        Self { inner, consumed: 0 }
    }

    fn consumed(&self) -> usize {
        self.consumed
    }
}

impl<'a> std::io::Read for CountingReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = std::cmp::min(buf.len(), self.inner.len());
        buf[..n].copy_from_slice(&self.inner[..n]);
        self.inner = &self.inner[n..];
        self.consumed += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_magic_rejected() {
        let bytes = b"NOTAMAGIC".to_vec();
        assert_eq!(parse(&bytes).unwrap_err(), CtpParseError::BadMagic);
    }

    #[test]
    fn legacy_owp1_magic_rejected() {
        // Post-REBRAND.SHIP no-back-compat pass: the legacy "OWP1" magic
        // used by Carvetrace-era files must now be rejected. Regression guard.
        let bytes = b"OWP1\xff\xff".to_vec();
        assert_eq!(parse(&bytes).unwrap_err(), CtpParseError::BadMagic);
    }

    #[test]
    fn truncated_rejected() {
        assert_eq!(parse(b"CT").unwrap_err(), CtpParseError::TooShort);
    }
}
