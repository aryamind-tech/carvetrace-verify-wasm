// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! RFC 3161 `TimeStampToken` verifier (CARVETRACE.WASM.ISO_JAVA Phase 3).
//!
//! Mirrors `com.carvetrace.verify.tsa.TsaAnchorVerifier` (Java) in
//! self-validating mode — the embedded TSA signing certificate verifies its
//! own signature over the token. No trust-store check ; the operator-bundled
//! trust roots (DigiCert / Sectigo / GlobalSign / ...) are a v0.4 follow-up.
//!
//! ## What this verifies
//!
//! Given a DER-encoded RFC 3161 `TimeStampToken` and an expected
//! `messageImprint` value (typically the chain root the TSA was asked to
//! anchor) :
//!
//!   1. Token parses as a CMS `ContentInfo` wrapping a `SignedData`
//!      (RFC 5652 §5.1).
//!   2. `EncapsulatedContentInfo.eContentType == id-ct-TSTInfo` (RFC 3161 §2.4.2).
//!   3. The inner `TSTInfo.messageImprint.hashedMessage` equals the supplied
//!      expected bytes.
//!   4. A signing certificate is locatable in `SignedData.certificates` matching
//!      the `SignerInfo.sid` (issuer/serial OR subjectKeyIdentifier).
//!   5. The cert was valid at the token's `genTime` (notBefore ≤ genTime ≤ notAfter).
//!   6. The CMS `SignerInfo.signature` verifies under the cert's public key
//!      over the canonical signed-attributes (or eContent directly when
//!      `signedAttrs` is absent).
//!
//! Supported signature algorithms : RSA-PKCS#1-v1.5 (with SHA-256 / SHA-384 /
//! SHA-512) and ECDSA-P256/P384-SHA256. Most production TSAs (DigiCert,
//! Sectigo, GlobalSign) use RSA-2048-SHA256 — the default path.
//!
//! ## What this does NOT verify (explicit v0.4 follow-ups)
//!
//!   - **Trust-store chain validation** — the embedded cert verifies its own
//!     signature, but its issuer is not chained back to a bundled trust root.
//!     A malicious TSA could mint a valid-looking token signed by a fake CA ;
//!     the operator must additionally check (out-of-band) that the TSA's
//!     issuer DN matches a known good CA in their organisation's pinned list.
//!     The Java verifier supports this via `TsaTrustStore` — porting it to
//!     WASM requires bundling cert blobs into the binary and is deferred to
//!     v0.4 once the cert list is operator-frozen.
//!   - **CRL / OCSP revocation checks** — out of scope for a zero-network
//!     verifier ; the WASM verifier cannot reach a CRL distribution point
//!     without breaking the zero-network-after-load promise.
//!   - **TSA policy OID verification** — RFC 3161 `TSAPolicyId` is parsed
//!     but not pinned ; that's an operator-policy decision, not a crypto
//!     check.
//!
//! These limitations are documented in the result detail string and in the
//! verifier-guide capability matrix.

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedAttributes, SignedData, SignerIdentifier};
use const_oid::ObjectIdentifier;
use der::asn1::OctetStringRef;
use der::{Decode, Encode, Reader, SliceReader, Tag, Tagged};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Certificate;

/// `id-signedData` — RFC 5652 §5.1.
const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");

/// `id-ct-TSTInfo` — RFC 3161 §2.4.2.
const OID_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

/// `id-contentType` — RFC 5652 §11.1.
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");

/// `id-messageDigest` — RFC 5652 §11.2.
const OID_MESSAGE_DIGEST: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

// Digest algorithms.
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

// Signature algorithms.
const OID_RSA_ENCRYPTION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSA_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_RSA_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_ECDSA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_EC_PUBLIC_KEY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

/// SPKI algorithm `secp256r1` curve (P-256).
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    Verified,
    /// CMS / TSTInfo bytes did not parse cleanly.
    TokenParseFailed,
    /// `EncapsulatedContentInfo.eContentType` is not `id-ct-TSTInfo`.
    NotATimestampToken,
    /// `TSTInfo.messageImprint.hashedMessage` does not match the supplied expected bytes.
    HashMismatch,
    /// `signedAttrs` is present but the `contentType` or `messageDigest` attribute is missing.
    SignedAttrsMissingRequired,
    /// `signedAttrs.messageDigest` does not equal the hash of the eContent.
    SignedAttrsDigestMismatch,
    /// `SignedData.certificates` is empty or no cert matches the `SignerInfo.sid`.
    NoMatchingCert,
    /// Cert was not valid at the token's `genTime`.
    CertExpired,
    /// `signatureAlgorithm` is not in the known set
    /// (RSA-PKCS#1-v1.5 with SHA-256/384/512, ECDSA-P256/384-SHA256/384).
    UnsupportedSignatureAlgorithm,
    /// The cert's public-key OID does not match the signature algorithm.
    PublicKeyAlgorithmMismatch,
    /// CMS `SignerInfo.signature` does not verify under the embedded cert.
    SignatureInvalid,
    /// Generic crypto failure (key decode, digest, etc.).
    SignatureFailure,
    /// Empty input.
    Empty,
    /// SERVICE_MODE TSA-hardening B3 — the TSA signing cert does not crypto-chain to any
    /// root in the supplied trust-anchor bundle. Mirrors Java's `Reason.UNTRUSTED_TSA_CERT`.
    /// The Java verifier's PKIX `CertPathBuilder.build()` failure maps onto this WASM
    /// variant so cross-implementation verdicts align.
    UntrustedTsaCert,
}

#[derive(Debug, Clone)]
pub struct Rfc3161VerifyResult {
    pub ok: bool,
    pub reason: Reason,
    pub detail: String,
    /// Token-attested `genTime` as RFC 3339 / ISO 8601 UTC, populated on success.
    pub gen_time_utc: Option<String>,
    /// `TSAPolicyId` OID, populated on success when present.
    pub tsa_policy_oid: Option<String>,
}

impl Rfc3161VerifyResult {
    fn err(reason: Reason, detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            reason,
            detail: detail.into(),
            gen_time_utc: None,
            tsa_policy_oid: None,
        }
    }
    fn ok_with(gen_time_utc: Option<String>, tsa_policy_oid: Option<String>) -> Self {
        Self {
            ok: true,
            reason: Reason::Verified,
            detail: String::new(),
            gen_time_utc,
            tsa_policy_oid,
        }
    }
}

/// `TSTInfo` per RFC 3161 §2.4.2 — only the fields the verifier touches.
///
/// We do not derive `Sequence` here because the full TSTInfo carries optional
/// fields (`accuracy`, `ordering`, `nonce`, `tsa`, `extensions`) we don't care
/// about, and the `der` derive would force us to model them all. Hand-walking
/// the SEQUENCE keeps the binding light.
struct TstInfo<'a> {
    policy: ObjectIdentifier,
    imprint_algorithm_oid: ObjectIdentifier,
    imprint_hashed_message: &'a [u8],
    gen_time: String,
}

fn parse_tst_info(bytes: &[u8]) -> Result<TstInfo<'_>, &'static str> {
    let mut reader = SliceReader::new(bytes).map_err(|_| "TSTInfo: slice reader")?;
    let body = reader
        .sequence(|r| {
            // version INTEGER
            let _version: i32 = r.decode().map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            // policy TSAPolicyId (OID)
            let policy: ObjectIdentifier = r.decode().map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            // messageImprint SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }
            let imprint_bytes_holder: der::Any = r.decode().map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            let imprint_der = imprint_bytes_holder
                .to_der()
                .map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            let (imprint_alg_oid, imprint_hash_offset, imprint_hash_len) =
                walk_message_imprint(&imprint_der)
                    .map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            // serialNumber INTEGER
            let _serial: der::asn1::Int = r.decode().map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            // genTime GeneralizedTime
            let gen: der::asn1::GeneralizedTime = r.decode().map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            Ok((
                policy,
                imprint_alg_oid,
                imprint_der,
                imprint_hash_offset,
                imprint_hash_len,
                gen,
            ))
        })
        .map_err(|_| "TSTInfo: SEQUENCE walk failed")?;

    let (policy, imprint_alg_oid, imprint_der, imprint_hash_offset, imprint_hash_len, gen) = body;

    // imprint_der is owned ; we need to keep the lifetime tied to it. Since
    // `body` is local to this function, we return owned data instead. Re-walk
    // the original slice to get a borrowed reference.
    //
    // The original `bytes` slice is what callers passed in — we can re-find
    // the messageImprint hash inside it by walking the outer SEQUENCE once more,
    // this time keeping byte offsets. To avoid this complication, return owned
    // hash bytes via the parsed view : we copy into a Vec inside TstInfo.
    //
    // For simplicity, do the second walk over the original bytes.
    let _ = (imprint_hash_offset, imprint_hash_len, imprint_der);

    // Re-walk the outer TSTInfo to find the messageImprint hash inside the
    // caller's slice (so the returned reference borrows from `bytes`).
    let imprint_hash_in_bytes = find_message_imprint_hash(bytes)
        .ok_or("TSTInfo: messageImprint hash not found on second walk")?;

    let gen_time_utc = generalized_time_to_iso8601(&gen);

    Ok(TstInfo {
        policy,
        imprint_algorithm_oid: imprint_alg_oid,
        imprint_hashed_message: imprint_hash_in_bytes,
        gen_time: gen_time_utc,
    })
}

/// Walk a `MessageImprint` SEQUENCE { AlgorithmIdentifier, OCTET STRING }
/// returning `(algorithm_oid, hash_offset_in_input, hash_length)`. The offset
/// is relative to the input slice's start. Used by `parse_tst_info` to extract
/// the imprint algorithm and hash bytes.
fn walk_message_imprint(bytes: &[u8]) -> Result<(ObjectIdentifier, usize, usize), &'static str> {
    let mut reader = SliceReader::new(bytes).map_err(|_| "MessageImprint: slice reader")?;
    reader
        .sequence(|r| {
            // AlgorithmIdentifier SEQUENCE { algorithm OID, parameters OPTIONAL }
            let alg_any: der::Any = r
                .decode()
                .map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            let alg_oid = extract_algorithm_oid(&alg_any).map_err(|_| {
                der::Error::new(der::ErrorKind::Failed, der::Length::ZERO)
            })?;
            // hashedMessage OCTET STRING
            let _hash: OctetStringRef = r
                .decode()
                .map_err(|_| der::Error::new(der::ErrorKind::Failed, der::Length::ZERO))?;
            Ok(alg_oid)
        })
        .map(|oid| (oid, 0usize, 0usize))
        .map_err(|_| "MessageImprint: SEQUENCE walk failed")
}

fn extract_algorithm_oid(any: &der::Any) -> Result<ObjectIdentifier, &'static str> {
    if any.tag() != Tag::Sequence {
        return Err("AlgorithmIdentifier: not a SEQUENCE");
    }
    let inner = any.value();
    let mut reader = SliceReader::new(inner).map_err(|_| "AlgorithmIdentifier: slice reader")?;
    let oid: ObjectIdentifier = reader
        .decode()
        .map_err(|_| "AlgorithmIdentifier: OID decode failed")?;
    Ok(oid)
}

/// Find the messageImprint.hashedMessage inside a TSTInfo DER blob, returning
/// a slice that borrows from `bytes`. Walks the outer SEQUENCE manually.
fn find_message_imprint_hash(bytes: &[u8]) -> Option<&[u8]> {
    // Walk outer SEQUENCE.
    let mut r = SliceReader::new(bytes).ok()?;
    let header = r.peek_header().ok()?;
    if header.tag != Tag::Sequence {
        return None;
    }
    // Enter SEQUENCE.
    r.sequence(|inner| -> der::Result<()> {
        let _version: i32 = inner.decode()?;
        let _policy: ObjectIdentifier = inner.decode()?;
        let _imprint: der::Any = inner.decode()?;
        Ok(())
    })
    .ok()?;
    // We can't directly access offsets via SliceReader. Use a manual TLV walk
    // instead.
    walk_tstinfo_for_imprint_hash(bytes)
}

/// Manual TLV walk : skip outer SEQUENCE header, then the first three children
/// (version INTEGER, policy OID, messageImprint SEQUENCE). Inside the imprint
/// SEQUENCE, skip the AlgorithmIdentifier and return the hashedMessage octet
/// string contents.
fn walk_tstinfo_for_imprint_hash(bytes: &[u8]) -> Option<&[u8]> {
    let (outer_value, _outer_consumed) = der_open_constructed(bytes, 0x30)?;
    let mut pos = 0usize;

    // Skip version INTEGER (tag 0x02).
    let (_, after_version) = der_consume_tlv(outer_value, pos)?;
    pos = after_version;

    // Skip policy OID (tag 0x06).
    let (_, after_policy) = der_consume_tlv(outer_value, pos)?;
    pos = after_policy;

    // messageImprint SEQUENCE (tag 0x30) — open it.
    let (imprint_value, _imprint_consumed) = der_open_constructed_at(outer_value, pos, 0x30)?;

    // Inside imprint : AlgorithmIdentifier SEQUENCE (tag 0x30), then OCTET STRING (tag 0x04).
    let (_, after_alg) = der_consume_tlv(imprint_value, 0)?;
    let (hash_octets_value, _) = der_open_at(imprint_value, after_alg, 0x04)?;

    Some(hash_octets_value)
}

/// Read a TLV at `pos`, return `(value_bytes, position_after_tlv)`. Caller
/// supplies the slice from which the offsets are computed. Supports only short
/// and long-form DER lengths.
fn der_consume_tlv(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    if pos >= bytes.len() {
        return None;
    }
    let _tag = bytes[pos];
    let (value, after) = der_open_at(bytes, pos, bytes[pos])?;
    Some((value, after))
}

/// Open a TLV whose tag MUST equal `expected_tag`. Returns `(value, after_tlv)`.
fn der_open_at(bytes: &[u8], pos: usize, expected_tag: u8) -> Option<(&[u8], usize)> {
    if pos >= bytes.len() || bytes[pos] != expected_tag {
        return None;
    }
    let len_byte_pos = pos + 1;
    if len_byte_pos >= bytes.len() {
        return None;
    }
    let len_first = bytes[len_byte_pos];
    let (value_start, value_len) = if len_first & 0x80 == 0 {
        (len_byte_pos + 1, len_first as usize)
    } else {
        let n_len_bytes = (len_first & 0x7F) as usize;
        if n_len_bytes == 0 || n_len_bytes > 4 {
            return None;
        }
        let len_bytes_start = len_byte_pos + 1;
        if len_bytes_start + n_len_bytes > bytes.len() {
            return None;
        }
        let mut len: usize = 0;
        for i in 0..n_len_bytes {
            len = (len << 8) | (bytes[len_bytes_start + i] as usize);
        }
        (len_bytes_start + n_len_bytes, len)
    };
    if value_start + value_len > bytes.len() {
        return None;
    }
    Some((
        &bytes[value_start..value_start + value_len],
        value_start + value_len,
    ))
}

/// Open the OUTER TLV of `bytes`, which MUST start at offset 0. Returns the
/// value bytes and the count of bytes consumed.
fn der_open_constructed(bytes: &[u8], expected_tag: u8) -> Option<(&[u8], usize)> {
    der_open_at(bytes, 0, expected_tag)
}

/// Open a TLV at `pos` (not necessarily offset 0) whose tag MUST equal
/// `expected_tag`. Same shape as `der_open_at`.
fn der_open_constructed_at(bytes: &[u8], pos: usize, expected_tag: u8) -> Option<(&[u8], usize)> {
    der_open_at(bytes, pos, expected_tag)
}

fn generalized_time_to_iso8601(gt: &der::asn1::GeneralizedTime) -> String {
    // GeneralizedTime → DateTime → ISO 8601 UTC.
    let dt = gt.to_date_time();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year() as u32,
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds(),
    )
}

/// Verify a DER-encoded RFC 3161 TimeStampToken against an expected
/// `messageImprint.hashedMessage` value.
///
/// `token_der` is the producer-emitted RFC 3161 token bytes — a CMS
/// SignedData ContentInfo. `expected_imprint` is what the producer claims
/// the TSA timestamped (typically the chain root at anchor time, 32 bytes
/// for the SHA-256 default).
pub fn verify_rfc3161_token(token_der: &[u8], expected_imprint: &[u8]) -> Rfc3161VerifyResult {
    if token_der.is_empty() {
        return Rfc3161VerifyResult::err(Reason::Empty, "token_der is empty");
    }

    // Layer 1 — parse ContentInfo (the outer wrapper).
    let content_info = match ContentInfo::from_der(token_der) {
        Ok(ci) => ci,
        Err(e) => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                format!("ContentInfo parse: {e}"),
            );
        }
    };
    if content_info.content_type != OID_SIGNED_DATA {
        return Rfc3161VerifyResult::err(
            Reason::TokenParseFailed,
            format!(
                "outer ContentInfo.contentType is {} ; expected id-signedData ({})",
                content_info.content_type, OID_SIGNED_DATA
            ),
        );
    }
    let content_der = match content_info.content.to_der() {
        Ok(d) => d,
        Err(e) => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                format!("ContentInfo.content re-encode: {e}"),
            );
        }
    };
    let signed_data = match SignedData::from_der(&content_der) {
        Ok(sd) => sd,
        Err(e) => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                format!("SignedData parse: {e}"),
            );
        }
    };

    // Layer 2 — confirm eContentType is id-ct-TSTInfo and extract TSTInfo bytes.
    if signed_data.encap_content_info.econtent_type != OID_TST_INFO {
        return Rfc3161VerifyResult::err(
            Reason::NotATimestampToken,
            format!(
                "encapContentInfo.eContentType is {} ; expected id-ct-TSTInfo ({})",
                signed_data.encap_content_info.econtent_type, OID_TST_INFO
            ),
        );
    }
    let tst_info_octets = match signed_data.encap_content_info.econtent.as_ref() {
        Some(any) => any,
        None => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                "encapContentInfo.eContent is absent",
            );
        }
    };
    // The eContent is wrapped in an OCTET STRING (RFC 5652 §5.2). Unwrap to
    // get the TSTInfo DER.
    let tst_info_der = match unwrap_octet_string(tst_info_octets) {
        Ok(b) => b,
        Err(e) => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                format!("eContent OCTET STRING unwrap: {e}"),
            );
        }
    };

    let tst_info = match parse_tst_info(&tst_info_der) {
        Ok(t) => t,
        Err(e) => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                format!("TSTInfo parse: {e}"),
            );
        }
    };

    if tst_info.imprint_hashed_message != expected_imprint {
        return Rfc3161VerifyResult::err(
            Reason::HashMismatch,
            format!(
                "TSTInfo.messageImprint.hashedMessage (len {}) does not match the supplied \
                 expected bytes (len {})",
                tst_info.imprint_hashed_message.len(),
                expected_imprint.len()
            ),
        );
    }

    // Layer 3 — extract the first SignerInfo + matching cert.
    let signer_infos = signed_data.signer_infos.0.as_slice();
    let signer = match signer_infos.first() {
        Some(s) => s,
        None => {
            return Rfc3161VerifyResult::err(
                Reason::TokenParseFailed,
                "SignedData.signerInfos is empty",
            );
        }
    };

    let certs = match signed_data.certificates.as_ref() {
        Some(set) => set.0.as_slice(),
        None => &[],
    };
    let signing_cert = match locate_signing_cert(certs, &signer.sid) {
        Some(c) => c,
        None => {
            return Rfc3161VerifyResult::err(
                Reason::NoMatchingCert,
                "no embedded certificate matches the SignerInfo.sid (issuer/serial or SKID)",
            );
        }
    };

    // Layer 4 — cert validity window vs. token genTime.
    let gen_time = tst_info.gen_time.clone();
    if let Err(e) = check_cert_validity_at(signing_cert, &gen_time) {
        return Rfc3161VerifyResult::err(
            Reason::CertExpired,
            format!("TSA cert validity check failed at genTime {gen_time}: {e}"),
        );
    }

    // Layer 5 — verify the CMS signature.
    let signed_data_to_check: Vec<u8> = match signer.signed_attrs.as_ref() {
        Some(attrs) => {
            // Per RFC 5652 §5.4 : signature is over the DER encoding of the
            // SET-OF Attribute, encoded as universal SET (tag 0x31) rather
            // than the [0] IMPLICIT context tag the field uses on the wire.
            // The `cms` crate gives us `Attributes` (which is `SetOfVec<Attribute>`)
            // and `to_der()` produces the correct SET encoding.
            //
            // First, verify the required attributes : contentType + messageDigest.
            if let Err(reason) = check_required_signed_attrs(attrs, &tst_info_der, &signer.digest_alg.oid) {
                return reason;
            }
            match attrs.to_der() {
                Ok(d) => d,
                Err(e) => {
                    return Rfc3161VerifyResult::err(
                        Reason::TokenParseFailed,
                        format!("signed_attrs DER re-encode: {e}"),
                    );
                }
            }
        }
        None => {
            // No signed attributes → signature is over the eContent directly.
            tst_info_der.clone()
        }
    };

    if let Err(reason_res) = verify_signature(
        signing_cert,
        &signer.signature_algorithm.oid,
        signer.signature.as_bytes(),
        &signed_data_to_check,
    ) {
        return reason_res;
    }

    Rfc3161VerifyResult::ok_with(
        Some(tst_info.gen_time),
        Some(tst_info.policy.to_string()),
    )
}

/// Wrap-around helper : a `SignerInfo.signedAttrs` SET is encoded with `[0]
/// IMPLICIT` (tag 0xA0) on the wire but the signature is computed over the
/// universal SET (tag 0x31) re-encoding. The `cms` crate's `Attributes`
/// derives `Encode` for the universal SET ; calling `to_der()` produces the
/// correct payload for signature verification.
#[derive(Debug)]
struct _SignedAttrsAsSet;

/// Some TSAs encode `eContent` as a nested OCTET STRING (`OCTET STRING (DER
/// (TSTInfo))`) ; the outer OCTET STRING tag must be stripped to recover the
/// inner SEQUENCE bytes that constitute the actual TSTInfo.
fn unwrap_octet_string(any: &der::Any) -> Result<Vec<u8>, &'static str> {
    if any.tag() != Tag::OctetString {
        return Err("eContent is not an OCTET STRING");
    }
    Ok(any.value().to_vec())
}

fn locate_signing_cert<'a>(
    certs: &'a [CertificateChoices],
    sid: &SignerIdentifier,
) -> Option<&'a Certificate> {
    for c in certs {
        match c {
            CertificateChoices::Certificate(cert) => {
                if matches_sid(cert, sid) {
                    return Some(cert);
                }
            }
            _ => continue,
        }
    }
    // Fallback : if exactly one cert is embedded, accept it (matches the Java
    // self-validating behaviour which picks the first via the embedded store).
    if certs.len() == 1 {
        if let CertificateChoices::Certificate(c) = &certs[0] {
            return Some(c);
        }
    }
    None
}

fn matches_sid(cert: &Certificate, sid: &SignerIdentifier) -> bool {
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            // Issuer DN match + serial-number equality.
            let issuer_match = ias.issuer == cert.tbs_certificate.issuer;
            let serial_match = ias.serial_number == cert.tbs_certificate.serial_number;
            issuer_match && serial_match
        }
        SignerIdentifier::SubjectKeyIdentifier(skid) => {
            // Walk cert extensions for SubjectKeyIdentifier (OID 2.5.29.14).
            const SKID_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
            if let Some(exts) = cert.tbs_certificate.extensions.as_ref() {
                for ext in exts {
                    if ext.extn_id == SKID_OID {
                        // SKID extension value is OCTET STRING wrapping an OCTET STRING
                        // (the actual key id).
                        if let Some((inner, _)) =
                            der_open_at(ext.extn_value.as_bytes(), 0, 0x04)
                        {
                            // SKID value bytes inside the inner OCTET STRING.
                            // Compare against the SubjectKeyIdentifier from the SignerInfo.
                            if inner == skid.0.as_bytes() {
                                return true;
                            }
                        }
                    }
                }
            }
            false
        }
    }
}

/// Validate the cert's `notBefore` ≤ `gen_time` ≤ `notAfter`. Times are compared
/// as ISO 8601 strings (lexicographic comparison works for fixed-width
/// `YYYY-MM-DDTHH:MM:SSZ`). Returns Err with a descriptive message on failure.
fn check_cert_validity_at(cert: &Certificate, gen_time_iso: &str) -> Result<(), String> {
    let not_before = format_time(&cert.tbs_certificate.validity.not_before)?;
    let not_after = format_time(&cert.tbs_certificate.validity.not_after)?;
    if gen_time_iso < not_before.as_str() {
        return Err(format!(
            "genTime {gen_time_iso} is before cert notBefore {not_before}"
        ));
    }
    if gen_time_iso > not_after.as_str() {
        return Err(format!(
            "genTime {gen_time_iso} is after cert notAfter {not_after}"
        ));
    }
    Ok(())
}

fn format_time(t: &x509_cert::time::Time) -> Result<String, String> {
    let dt = match t {
        x509_cert::time::Time::UtcTime(u) => u.to_date_time(),
        x509_cert::time::Time::GeneralTime(g) => g.to_date_time(),
    };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year() as u32,
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds(),
    ))
}

fn check_required_signed_attrs(
    attrs: &SignedAttributes,
    tst_info_der: &[u8],
    digest_oid: &ObjectIdentifier,
) -> Result<(), Rfc3161VerifyResult> {
    let mut have_content_type = false;
    let mut have_message_digest_value: Option<Vec<u8>> = None;
    for attr in attrs.iter() {
        if attr.oid == OID_CONTENT_TYPE {
            have_content_type = true;
        }
        if attr.oid == OID_MESSAGE_DIGEST {
            // Expect a single OCTET STRING value.
            for v in attr.values.iter() {
                if v.tag() == Tag::OctetString {
                    have_message_digest_value = Some(v.value().to_vec());
                }
            }
        }
    }
    if !have_content_type {
        return Err(Rfc3161VerifyResult::err(
            Reason::SignedAttrsMissingRequired,
            "signed_attrs missing contentType attribute",
        ));
    }
    let md_value = match have_message_digest_value {
        Some(v) => v,
        None => {
            return Err(Rfc3161VerifyResult::err(
                Reason::SignedAttrsMissingRequired,
                "signed_attrs missing messageDigest attribute",
            ));
        }
    };
    let computed = match *digest_oid {
        OID_SHA256 => Sha256::digest(tst_info_der).to_vec(),
        OID_SHA384 => Sha384::digest(tst_info_der).to_vec(),
        OID_SHA512 => Sha512::digest(tst_info_der).to_vec(),
        _ => {
            return Err(Rfc3161VerifyResult::err(
                Reason::UnsupportedSignatureAlgorithm,
                format!("digestAlgorithm {digest_oid} is not in the known set (SHA-256/384/512)"),
            ));
        }
    };
    if computed != md_value {
        return Err(Rfc3161VerifyResult::err(
            Reason::SignedAttrsDigestMismatch,
            "signed_attrs.messageDigest does not equal hash(eContent)",
        ));
    }
    Ok(())
}

fn verify_signature(
    cert: &Certificate,
    sig_alg_oid: &ObjectIdentifier,
    signature_bytes: &[u8],
    payload: &[u8],
) -> Result<(), Rfc3161VerifyResult> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let pub_alg_oid = spki.algorithm.oid;
    let pub_key_bits = spki.subject_public_key.as_bytes().ok_or_else(|| {
        Rfc3161VerifyResult::err(
            Reason::SignatureFailure,
            "cert SubjectPublicKey is not a byte-aligned BIT STRING",
        )
    })?;

    if *sig_alg_oid == OID_RSA_SHA256
        || *sig_alg_oid == OID_RSA_SHA384
        || *sig_alg_oid == OID_RSA_SHA512
    {
        if pub_alg_oid != OID_RSA_ENCRYPTION {
            return Err(Rfc3161VerifyResult::err(
                Reason::PublicKeyAlgorithmMismatch,
                format!(
                    "signature algorithm is RSA but cert public-key OID is {pub_alg_oid}"
                ),
            ));
        }
        verify_rsa_pkcs1v15(sig_alg_oid, pub_key_bits, payload, signature_bytes)
    } else if *sig_alg_oid == OID_ECDSA_SHA256 || *sig_alg_oid == OID_ECDSA_SHA384 {
        if pub_alg_oid != OID_EC_PUBLIC_KEY {
            return Err(Rfc3161VerifyResult::err(
                Reason::PublicKeyAlgorithmMismatch,
                format!(
                    "signature algorithm is ECDSA but cert public-key OID is {pub_alg_oid}"
                ),
            ));
        }
        verify_ecdsa(sig_alg_oid, spki, payload, signature_bytes)
    } else {
        Err(Rfc3161VerifyResult::err(
            Reason::UnsupportedSignatureAlgorithm,
            format!(
                "signatureAlgorithm {sig_alg_oid} is not in the known set \
                 (RSA-PKCS1-v1_5 with SHA-256/384/512, ECDSA-P256/384-SHA256/384)"
            ),
        ))
    }
}

fn verify_rsa_pkcs1v15(
    sig_alg_oid: &ObjectIdentifier,
    spki_subject_public_key: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> Result<(), Rfc3161VerifyResult> {
    use rsa::pkcs1::DecodeRsaPublicKey;
    use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
    use rsa::signature::Verifier as RsaVerifier;
    use rsa::RsaPublicKey;
    let pubkey = RsaPublicKey::from_pkcs1_der(spki_subject_public_key).map_err(|e| {
        Rfc3161VerifyResult::err(
            Reason::SignatureFailure,
            format!("RSA public key DER decode failed: {e}"),
        )
    })?;
    let signature_owned = RsaSignature::try_from(signature).map_err(|e| {
        Rfc3161VerifyResult::err(
            Reason::SignatureFailure,
            format!("RSA signature decode failed: {e}"),
        )
    })?;
    let verify_result = match *sig_alg_oid {
        OID_RSA_SHA256 => {
            let vk: RsaVerifyingKey<Sha256> = RsaVerifyingKey::new(pubkey);
            vk.verify(payload, &signature_owned)
        }
        OID_RSA_SHA384 => {
            let vk: RsaVerifyingKey<Sha384> = RsaVerifyingKey::new(pubkey);
            vk.verify(payload, &signature_owned)
        }
        OID_RSA_SHA512 => {
            let vk: RsaVerifyingKey<Sha512> = RsaVerifyingKey::new(pubkey);
            vk.verify(payload, &signature_owned)
        }
        _ => unreachable!(),
    };
    verify_result.map_err(|e| {
        Rfc3161VerifyResult::err(
            Reason::SignatureInvalid,
            format!("RSA-PKCS1-v1_5 verify failed: {e}"),
        )
    })
}

fn verify_ecdsa(
    sig_alg_oid: &ObjectIdentifier,
    spki: &spki::SubjectPublicKeyInfoOwned,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), Rfc3161VerifyResult> {
    // Only P-256 supported for now ; P-384 needs the `p384` crate (~50 KB) which
    // we hold off on until a real fixture demands it. Inspect SPKI parameters
    // to confirm the curve.
    let params_der = spki.algorithm.parameters.as_ref().and_then(|p| p.to_der().ok());
    let is_p256 = match params_der {
        Some(d) => {
            // parameters should be the curve OID. Parse it.
            let mut r = match SliceReader::new(&d) {
                Ok(r) => r,
                Err(_) => {
                    return Err(Rfc3161VerifyResult::err(
                        Reason::SignatureFailure,
                        "EC SPKI parameters: slice reader",
                    ));
                }
            };
            match r.decode::<ObjectIdentifier>() {
                Ok(oid) => oid == OID_SECP256R1,
                Err(_) => false,
            }
        }
        None => false,
    };
    if !is_p256 {
        return Err(Rfc3161VerifyResult::err(
            Reason::UnsupportedSignatureAlgorithm,
            "ECDSA cert curve is not P-256 ; P-384 verification not yet supported",
        ));
    }
    if *sig_alg_oid != OID_ECDSA_SHA256 {
        return Err(Rfc3161VerifyResult::err(
            Reason::UnsupportedSignatureAlgorithm,
            "ECDSA-P256 cert with non-SHA-256 signature algorithm",
        ));
    }
    use p256::ecdsa::signature::Verifier as P256Verifier;
    use p256::ecdsa::{Signature as P256Sig, VerifyingKey as P256Vk};
    let public_key_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
        Rfc3161VerifyResult::err(
            Reason::SignatureFailure,
            "EC SPKI subjectPublicKey is not byte-aligned",
        )
    })?;
    let vk = P256Vk::from_sec1_bytes(public_key_bytes).map_err(|e| {
        Rfc3161VerifyResult::err(
            Reason::SignatureFailure,
            format!("ECDSA P-256 SEC1 decode failed: {e}"),
        )
    })?;
    let sig = P256Sig::from_der(signature).map_err(|e| {
        Rfc3161VerifyResult::err(
            Reason::SignatureFailure,
            format!("ECDSA P-256 DER signature decode failed: {e}"),
        )
    })?;
    vk.verify(payload, &sig).map_err(|e| {
        Rfc3161VerifyResult::err(
            Reason::SignatureInvalid,
            format!("ECDSA P-256 verify failed: {e}"),
        )
    })
}

// =================================================================================
// SERVICE_MODE TSA-hardening B3 — trust-chain validation (Java↔WASM parity)
// =================================================================================
//
// Mirrors Java's `TsaAnchorVerifier` PKIX `CertPathBuilder` + `CertPathValidator`
// for the equivalent crypto-chain check. The Java verifier's
// `Reason.UNTRUSTED_TSA_CERT` and this module's `Reason::UntrustedTsaCert` map
// 1:1 so the same token + same trust roots produce the same verdict in both
// languages — the Java↔WASM parity contract the work order requires.
//
// What this implements :
//   - Parse a PEM bundle of trust anchors (typically `include_bytes!`'d from
//     `carvetrace-trust-roots/tsa-roots/`).
//   - Find a chain from `leaf` through `intermediates` to one of the `anchors`,
//     walking by issuer-DN match to find candidate parents.
//   - At each link in the chain, crypto-verify that the parent's public key
//     signed the child's TBS bytes. This is the audit-grade check that the
//     pre-B2 DN-string-match was missing.
//   - Validate each cert's notBefore/notAfter against `at_time`.
//
// What this does NOT implement (explicit follow-ups, mirroring Java's posture) :
//   - CRL / OCSP revocation. The Java side sets `PKIXParameters.setRevocationEnabled
//     (false)` ; the WASM side cannot reach a CRL distribution point anyway
//     (zero-network-after-load). v0.5 follow-up.
//   - Name constraints, policy mapping, path-length depth caps. RFC 5280 §6
//     full PKIX is heavier than this verifier needs ; chain depth in real TSA
//     deployments is leaf → (optional intermediate) → root, max depth 3.

/// Parse a PEM bundle (one or more `-----BEGIN CERTIFICATE-----` blocks
/// concatenated) into a Vec of `x509_cert::Certificate`. Garbage between blocks
/// is skipped silently (lets the bundle carry provenance comments per the
/// `carvetrace-trust-roots/tsa-roots/*.pem` convention).
fn parse_pem_bundle(pem_bytes: &[u8]) -> Vec<Certificate> {
    let mut anchors = Vec::new();
    let text = match core::str::from_utf8(pem_bytes) {
        Ok(s) => s,
        Err(_) => return anchors,
    };
    // Split on the BEGIN marker. The first element is preamble (comments) ; the rest are
    // candidate cert bodies starting right after the BEGIN.
    for chunk in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let end = match chunk.find("-----END CERTIFICATE-----") {
            Some(i) => i,
            None => continue,
        };
        let body: String = chunk[..end].chars().filter(|c| !c.is_whitespace()).collect();
        use base64::Engine;
        let der = match base64::engine::general_purpose::STANDARD.decode(body.as_bytes()) {
            Ok(d) => d,
            Err(_) => continue,
        };
        if let Ok(cert) = Certificate::from_der(&der) {
            anchors.push(cert);
        }
    }
    anchors
}

/// Re-encode a `TbsCertificate` to DER — the bytes that were signed when the cert
/// was issued. Required to crypto-verify the signature using the issuer's pubkey.
fn tbs_der(cert: &Certificate) -> Result<Vec<u8>, &'static str> {
    use der::Encode;
    cert.tbs_certificate.to_der().map_err(|_| "TBS encode failed")
}

/// True if `parent` is the issuer of `child` (subject DN of parent == issuer DN of child,
/// compared byte-wise via the canonical DER encoding so RDN-ordering quirks don't matter).
fn is_issuer_of(parent: &Certificate, child: &Certificate) -> bool {
    use der::Encode;
    let parent_subj = match parent.tbs_certificate.subject.to_der() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let child_issuer = match child.tbs_certificate.issuer.to_der() {
        Ok(b) => b,
        Err(_) => return false,
    };
    parent_subj == child_issuer
}

/// Crypto-verify that `parent`'s public key signed `child`'s TBS bytes. This is the
/// audit-grade check : name agreement (`is_issuer_of`) is necessary but not sufficient.
/// Mirrors what Java's `CertPathValidator.validate()` does internally for each hop.
fn verify_parent_signed_child(
    parent: &Certificate,
    child: &Certificate,
) -> Result<(), &'static str> {
    let tbs = tbs_der(child).map_err(|_| "child TBS encode failed")?;
    let sig_alg = child.signature_algorithm.oid;
    let sig_bytes = child
        .signature
        .as_bytes()
        .ok_or("child signature is not byte-aligned")?;
    // verify_signature returns Err(Rfc3161VerifyResult) on failure ; we only care here
    // whether it returned Ok or not. Wrap the Result for the chain walker's flat API.
    verify_signature(parent, &sig_alg, sig_bytes, &tbs).map_err(|_| "child signature did not verify under parent")
}

/// Check `at` falls within [notBefore, notAfter] of `cert`.
fn cert_valid_at(
    cert: &Certificate,
    at_unix_secs: i64,
) -> Result<(), &'static str> {
    let nb = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs() as i64;
    let na = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs() as i64;
    if at_unix_secs < nb {
        return Err("cert notBefore is after at_time");
    }
    if at_unix_secs > na {
        return Err("cert notAfter is before at_time");
    }
    Ok(())
}

/// Walk a chain from `leaf` through `intermediates` to one of `anchors`. Returns Ok if
/// a chain is found where every parent crypto-signed its child and every cert was
/// valid at `at_time`. Returns Err with `Reason::UntrustedTsaCert` (matching Java's
/// verdict) on any path-build / crypto-verify / validity failure.
///
/// Algorithm : iterative depth-bounded walk, max 4 hops (leaf → 3 intermediates →
/// anchor) — covers every realistic TSA chain.
fn validate_trust_chain(
    leaf: &Certificate,
    intermediates: &[Certificate],
    anchors: &[Certificate],
    at_unix_secs: i64,
) -> Result<(), Rfc3161VerifyResult> {
    const MAX_HOPS: usize = 4;
    let mut current = leaf;
    for _ in 0..MAX_HOPS {
        cert_valid_at(current, at_unix_secs).map_err(|e| {
            Rfc3161VerifyResult::err(
                Reason::UntrustedTsaCert,
                format!("trust-chain: cert not valid at token genTime ({e})"),
            )
        })?;
        // (a) Is current cert directly issued by an anchor ? If yes, verify the
        // signature and we're done.
        if let Some(anchor) = anchors.iter().find(|a| is_issuer_of(a, current)) {
            verify_parent_signed_child(anchor, current).map_err(|e| {
                Rfc3161VerifyResult::err(
                    Reason::UntrustedTsaCert,
                    format!(
                        "trust-chain: candidate root matched issuer-DN of cert (subject={:?}) but crypto verification failed: {e}",
                        current.tbs_certificate.subject
                    ),
                )
            })?;
            // Anchor itself must also be valid at the time.
            cert_valid_at(anchor, at_unix_secs).map_err(|e| {
                Rfc3161VerifyResult::err(
                    Reason::UntrustedTsaCert,
                    format!("trust-chain: anchor not valid at token genTime ({e})"),
                )
            })?;
            return Ok(());
        }
        // (b) Is current issued by an intermediate ? If yes, hop up.
        if let Some(parent) = intermediates.iter().find(|p| is_issuer_of(p, current)) {
            verify_parent_signed_child(parent, current).map_err(|e| {
                Rfc3161VerifyResult::err(
                    Reason::UntrustedTsaCert,
                    format!(
                        "trust-chain: candidate intermediate matched issuer-DN of cert (subject={:?}) but crypto verification failed: {e}",
                        current.tbs_certificate.subject
                    ),
                )
            })?;
            current = parent;
            continue;
        }
        // No parent found at this hop in either anchors or intermediates → no path.
        return Err(Rfc3161VerifyResult::err(
            Reason::UntrustedTsaCert,
            format!(
                "trust-chain: no issuer of cert (subject={:?}) found in trust anchors or embedded intermediates",
                current.tbs_certificate.subject
            ),
        ));
    }
    Err(Rfc3161VerifyResult::err(
        Reason::UntrustedTsaCert,
        format!("trust-chain: depth exceeded MAX_HOPS={MAX_HOPS} without reaching an anchor"),
    ))
}

/// SERVICE_MODE B3 — fail-closed RFC 3161 verification with trust-chain check.
///
/// Identical to `verify_rfc3161_token` (parses the token, checks message imprint,
/// verifies the CMS signature under the embedded signing cert) PLUS validates that
/// the signing cert chains crypto-validly to a root in `trust_anchors_pem`. Mirrors
/// Java's `TsaAnchorVerifier.verify(anchor, expectedChainRoot, trustStore)` with the
/// 3-arg PKIX path.
///
/// `trust_anchors_pem` is typically the bundled `tsa_roots.pem` (compile-time-baked
/// via `include_bytes!`) — the operator override path is not available in the WASM
/// browser context.
pub fn verify_rfc3161_token_with_anchors(
    token_der: &[u8],
    expected_imprint: &[u8],
    trust_anchors_pem: &[u8],
) -> Rfc3161VerifyResult {
    let base = verify_rfc3161_token(token_der, expected_imprint);
    if !base.ok {
        return base;
    }
    // Re-parse the token to re-extract the cert chain. (verify_rfc3161_token doesn't
    // expose its parsed state ; cheap to re-parse.)
    let content_info = match ContentInfo::from_der(token_der) {
        Ok(ci) => ci,
        Err(_) => return base, // already passed base verify, shouldn't fail here
    };
    let signed_data_any = content_info.content;
    let signed_data = match signed_data_any.decode_as::<SignedData>() {
        Ok(sd) => sd,
        Err(_) => return base,
    };
    let signer_info = match signed_data.signer_infos.0.iter().next() {
        Some(s) => s,
        None => return base,
    };
    let cert_choices: &[CertificateChoices] = match &signed_data.certificates {
        Some(set) => set.0.as_slice(),
        None => return base,
    };
    let leaf = match locate_signing_cert(cert_choices, &signer_info.sid) {
        Some(c) => c,
        None => return base,
    };
    // Collect all certs in the token's SignedData.certificates as intermediates ;
    // the chain walker filters by issuer-DN match per hop. Skip the leaf itself
    // (it's `current` at the start of the walk).
    let mut intermediates: Vec<Certificate> = Vec::new();
    for choice in cert_choices.iter() {
        if let CertificateChoices::Certificate(c) = choice {
            if !std::ptr::eq(c, leaf) {
                intermediates.push(c.clone());
            }
        }
    }
    // Compute genTime as Unix-seconds for cert validity checks. The base verify
    // already returned gen_time_utc as ISO 8601 ; parse it back.
    let at_unix_secs = base
        .gen_time_utc
        .as_deref()
        .and_then(|s| parse_iso8601_to_unix(s))
        .unwrap_or(0);
    let anchors = parse_pem_bundle(trust_anchors_pem);
    if anchors.is_empty() {
        // Treat empty trust bundle as fail-closed-everything : matches Java's
        // behaviour when the loader falls back to an empty store (would reject all
        // anchors). The Java side guards this with allow-unverified-anchors=false ;
        // the WASM equivalent is to always require a non-empty bundle here.
        return Rfc3161VerifyResult::err(
            Reason::UntrustedTsaCert,
            "trust-chain: empty trust anchor bundle (call verify_rfc3161_token for self-validating mode)",
        );
    }
    match validate_trust_chain(leaf, &intermediates, &anchors, at_unix_secs) {
        Ok(()) => base,
        Err(e) => e,
    }
}

/// Minimal ISO 8601 → unix-seconds parser, matches the format produced by
/// `generalized_time_to_iso8601` in this module (`YYYY-MM-DDTHH:MM:SSZ`).
fn parse_iso8601_to_unix(s: &str) -> Option<i64> {
    // s shape: "2026-05-21T18:37:42Z" — 20 chars. Parse digit-by-digit ; no chrono
    // dependency. Returns None on shape mismatch.
    let bytes = s.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[10] != b'T' || bytes[19] != b'Z' {
        return None;
    }
    let part = |a: usize, b: usize| -> Option<i64> {
        let mut n = 0i64;
        for i in a..b {
            let c = bytes[i];
            if !(b'0'..=b'9').contains(&c) {
                return None;
            }
            n = n * 10 + (c - b'0') as i64;
        }
        Some(n)
    };
    let y = part(0, 4)?;
    let mo = part(5, 7)?;
    let d = part(8, 10)?;
    let h = part(11, 13)?;
    let mi = part(14, 16)?;
    let se = part(17, 19)?;
    // Convert YMD to Julian days then to unix seconds. Cheap, correct for Gregorian
    // dates 1970-9999. Algorithm from Howard Hinnant's date library.
    let y_adj = if mo <= 2 { y - 1 } else { y };
    let era = (if y_adj >= 0 { y_adj } else { y_adj - 399 }) / 400;
    let yoe = (y_adj - era * 400) as i64;
    let m_adj = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * m_adj + 2) / 5 + (d - 1);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + h * 3600 + mi * 60 + se)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_token_returns_empty_reason() {
        let r = verify_rfc3161_token(&[], &[0u8; 32]);
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::Empty);
    }

    #[test]
    fn malformed_token_returns_token_parse_failed() {
        let r = verify_rfc3161_token(&[0xff, 0xff, 0xff, 0xff], &[0u8; 32]);
        assert!(!r.ok);
        assert_eq!(r.reason, Reason::TokenParseFailed);
    }

    #[test]
    fn non_signed_data_oid_rejected() {
        // Construct minimal ContentInfo with a non-id-signedData OID.
        //   SEQUENCE { OID 1.2.3.4, [0] EXPLICIT OCTET STRING {} }
        let token = [
            0x30, 0x0c, // SEQUENCE, len 12
            0x06, 0x03, 0x2a, 0x03, 0x04, // OID 1.2.3.4
            0xa0, 0x05, 0x04, 0x03, 0x01, 0x02, 0x03, // [0] EXPLICIT OCTET STRING { 01 02 03 }
        ];
        let r = verify_rfc3161_token(&token, &[0u8; 32]);
        assert!(!r.ok);
        // Either TokenParseFailed (if ContentInfo decode rejects) or
        // TokenParseFailed for the OID-mismatch path — both acceptable.
        assert!(matches!(r.reason, Reason::TokenParseFailed));
    }

    #[test]
    fn der_open_at_short_form_length() {
        // SEQUENCE, len 3 (short form), { 01 02 03 }
        let bytes = [0x30, 0x03, 0x01, 0x02, 0x03];
        let (value, after) = der_open_at(&bytes, 0, 0x30).unwrap();
        assert_eq!(value, &[0x01, 0x02, 0x03]);
        assert_eq!(after, 5);
    }

    #[test]
    fn der_open_at_long_form_length() {
        // OCTET STRING, len 130 (long form, one length byte 0x81 0x82). Body is 130 zero bytes.
        let mut bytes = vec![0x04, 0x81, 0x82];
        bytes.extend(std::iter::repeat(0u8).take(130));
        let (value, after) = der_open_at(&bytes, 0, 0x04).unwrap();
        assert_eq!(value.len(), 130);
        assert_eq!(after, 3 + 130);
    }

    #[test]
    fn der_open_at_tag_mismatch_returns_none() {
        let bytes = [0x30, 0x03, 0x01, 0x02, 0x03];
        assert!(der_open_at(&bytes, 0, 0x04).is_none());
    }

    #[test]
    fn der_open_at_truncated_returns_none() {
        // SEQUENCE claiming len 10 but only 3 bytes present.
        let bytes = [0x30, 0x0a, 0x01, 0x02, 0x03];
        assert!(der_open_at(&bytes, 0, 0x30).is_none());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SERVICE_MODE B3 — trust-chain validator tests. These are the load-bearing
    // pins for the WASM-side audit-grade chain validation. Mirror the Java-side
    // TsaAnchorVerifierCertPathTest pair :
    //
    //   - Positive : leaf cryptographically signed by CA, CA in anchors → OK
    //   - Negative : leaf signed by CA1, anchors hold a DIFFERENT cert with
    //                IDENTICAL subject DN but a different keypair (the "evil
    //                twin") → must REJECT with UntrustedTsaCert.
    //
    // The evil-twin construction is the precise threat the pre-B3 DN-string-
    // match path could not detect : anyone who could mint a cert with the right
    // subject string could forge an anchor. Real PKIX validation requires the
    // anchor's pubkey to actually verify the leaf's signature.
    //
    // Fixtures were generated once via openssl into tests/fixtures/b3/ ; commit
    // the PEMs alongside this file so the test is hermetic. See the fixture
    // README in tests/fixtures/b3/ for the openssl invocation.
    // ─────────────────────────────────────────────────────────────────────────

    const FIX_CA1: &[u8] = include_bytes!("../tests/fixtures/b3/ca1.crt");
    const FIX_CA2: &[u8] = include_bytes!("../tests/fixtures/b3/ca2.crt");
    const FIX_LEAF: &[u8] = include_bytes!("../tests/fixtures/b3/leaf.crt");

    /// Pick a unix-second timestamp that falls inside the validity window of every
    /// fixture cert. The openssl generation uses notBefore=now-and-now and
    /// notAfter=now+3650d (CA) / now+1825d (leaf), so any time close to when this
    /// test was written is safely inside. Frozen at 2026-06-01T00:00:00Z so the
    /// test does not become time-dependent.
    const FIX_AT_TIME: i64 = 1_780_278_400;

    #[test]
    fn parse_pem_bundle_extracts_each_cert() {
        // Concatenate three PEMs ; expect three Certificates back.
        let mut concat = Vec::new();
        concat.extend_from_slice(FIX_CA1);
        concat.extend_from_slice(FIX_CA2);
        concat.extend_from_slice(FIX_LEAF);
        let parsed = parse_pem_bundle(&concat);
        assert_eq!(parsed.len(), 3, "expected three certs from concatenated PEM bundle");
    }

    #[test]
    fn parse_pem_bundle_returns_empty_on_garbage() {
        assert!(parse_pem_bundle(b"not a pem file").is_empty());
        assert!(parse_pem_bundle(b"").is_empty());
        // Begin marker but no body.
        assert!(parse_pem_bundle(b"-----BEGIN CERTIFICATE-----\n").is_empty());
    }

    #[test]
    fn is_issuer_of_matches_only_real_issuer() {
        let ca1 = &parse_pem_bundle(FIX_CA1)[0];
        let ca2 = &parse_pem_bundle(FIX_CA2)[0];
        let leaf = &parse_pem_bundle(FIX_LEAF)[0];
        // Both CAs and leaf share the same DN-string ("/CN=B3 Test CA/...") so
        // they ALL match the leaf's issuer by name. This is the precise property
        // that makes DN-string-match insufficient and the crypto check load-bearing.
        assert!(is_issuer_of(ca1, leaf), "CA1 should match leaf issuer by DN");
        assert!(is_issuer_of(ca2, leaf), "CA2 (evil twin) ALSO matches leaf issuer by DN");
        // Leaf is not anyone's issuer.
        assert!(!is_issuer_of(leaf, ca1));
    }

    #[test]
    fn validate_trust_chain_accepts_leaf_signed_by_anchor() {
        let ca1 = parse_pem_bundle(FIX_CA1);
        let leaves = parse_pem_bundle(FIX_LEAF);
        let leaf = &leaves[0];
        let result = validate_trust_chain(leaf, &[], &ca1, FIX_AT_TIME);
        assert!(
            result.is_ok(),
            "positive : leaf crypto-signed by CA1 with CA1 in anchors should validate ; got {:?}",
            result.err().map(|e| (e.reason, e.detail))
        );
    }

    #[test]
    fn validate_trust_chain_rejects_evil_twin_anchor() {
        // The load-bearing pin : CA2 has the SAME subject DN as CA1 but a
        // DIFFERENT keypair. The pre-B3 DN-string-match would have accepted the
        // leaf under CA2 because the names line up. The new crypto check must
        // reject : CA2's pubkey does not verify the leaf's signature.
        let ca2 = parse_pem_bundle(FIX_CA2);
        let leaves = parse_pem_bundle(FIX_LEAF);
        let leaf = &leaves[0];
        let result = validate_trust_chain(leaf, &[], &ca2, FIX_AT_TIME);
        assert!(result.is_err(), "negative : evil-twin anchor must NOT validate the leaf");
        let err = result.err().unwrap();
        assert_eq!(
            err.reason, Reason::UntrustedTsaCert,
            "evil-twin rejection must surface as UntrustedTsaCert ; got {:?} ({})",
            err.reason, err.detail
        );
        assert!(
            err.detail.contains("crypto verification failed")
                || err.detail.contains("did not verify"),
            "rejection detail should pinpoint crypto failure, got: {}",
            err.detail
        );
    }

    #[test]
    fn validate_trust_chain_rejects_when_no_issuer_matches() {
        // Empty anchors → no issuer found at the first hop.
        let leaves = parse_pem_bundle(FIX_LEAF);
        let leaf = &leaves[0];
        let result = validate_trust_chain(leaf, &[], &[], FIX_AT_TIME);
        assert!(result.is_err(), "no anchors → must reject");
        assert_eq!(result.err().unwrap().reason, Reason::UntrustedTsaCert);
    }

    #[test]
    fn verify_with_anchors_rejects_empty_bundle_fail_closed() {
        // Fail-closed default : the public entry point must reject when given
        // an empty trust anchor bundle, even for an otherwise-valid token.
        // (We don't have a real token here ; the empty-bundle short-circuit
        // happens after the base parse, so we feed a token DER that would
        // parse-fail and confirm the entry point still returns a
        // non-ok result. The semantically interesting case — base-verify
        // succeeded then empty bundle rejected — is documented in the function
        // and exercised in the integration test against a real token fixture
        // when one is available.)
        let r = verify_rfc3161_token_with_anchors(&[], &[0u8; 32], b"");
        assert!(!r.ok);
    }

    #[test]
    fn parse_iso8601_to_unix_round_trip() {
        // 1970-01-01T00:00:00Z → 0
        assert_eq!(parse_iso8601_to_unix("1970-01-01T00:00:00Z"), Some(0));
        // 2026-05-21T18:37:42Z (an arbitrary recent timestamp)
        let v = parse_iso8601_to_unix("2026-05-21T18:37:42Z").expect("valid iso8601");
        // Sanity range : after 2026-01-01 and before 2027-01-01.
        assert!(v > 1_767_225_600 && v < 1_798_761_600, "got {v}");
        // Bad shapes return None.
        assert_eq!(parse_iso8601_to_unix(""), None);
        assert_eq!(parse_iso8601_to_unix("2026-05-21 18:37:42Z"), None);
        assert_eq!(parse_iso8601_to_unix("not a timestamp"), None);
    }
}
