// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.

//! Deterministic RFC 3161 CMS signature and message-imprint verification.
//!
//! Parsing and successful cryptography do **not** establish certificate-profile
//! validity, chain validity, TSA trust, or application acceptance. No clock,
//! randomness, network client, or executor is used. Generation time is attested
//! data, not an accepted signing time.
//!
//! Signers are tried in decoded CMS order. Each signer uses the first matching
//! certificate in decoded certificate order (issuer/serial or strictly decoded
//! SKI). The host can reject one candidate under its policy and try the next.
//!
//! ```
//! use contentauth_pki::timestamp::verification::ParsedTimestamp;
//!
//! # fn example(token: &[u8], message: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
//! let parsed = ParsedTimestamp::parse(token)?;
//!
//! let signed = parsed
//!     .verify_signatures()
//!     .next()
//!     .ok_or("no timestamp signer")??;
//!
//! // Inspect signed.generation_time(), signed.signer_validity(), and
//! // signed.accuracy_seconds() under the host's temporal policy.
//! let verified = signed.verify_message_imprint(message)?;
//!
//! // The host must still validate the certificate profile and chain against
//! // its TSA trust anchors before accepting verified.generation_time().
//! let _certificate = verified.signature().signer_certificate();
//!
//! # Ok(())
//! # }
//! ```

use std::{collections::HashSet, str::FromStr};

use bcder::{decode::Constructed, OctetString};
use c2pa_raw_crypto::validator_for_sig_and_hash_algs;
use der::{
    asn1::{Any, AnyRef, ObjectIdentifier, OctetString as DerOctetString},
    Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use thiserror::Error;
use time::OffsetDateTime;

use crate::{
    asn1::rfc3161::{Accuracy, TimeStampResp, TstInfo},
    timestamp::response::{
        signed_data_and_bytes_from_time_stamp_response, signed_data_from_time_stamp_response,
        tst_info_from_signed_data, ContentInfo, SignedData, SignerIdentifier, SignerInfo,
    },
    x509::{
        certificate::subject_key_identifier_matches, profile::ProfileError, CertificateChain,
        ParsedCertificate,
    },
};

/// Stage at which a candidate failed, independent of host status-code policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationStage {
    /// Outer response, token, or CMS decoding.
    Envelope,

    /// Ambiguous duplicate CMS signatures.
    DuplicateSigners,

    /// Missing or unsupported certificate choices.
    Certificates,

    /// No certificate matches this signer's identifier.
    SignerIdentifier,

    /// Missing or malformed timestamp information.
    TimestampInfo,

    /// CMS signed attributes or their digest.
    SignedAttributes,

    /// Signature algorithm, parameters, or public-key compatibility.
    SignatureAlgorithm,

    /// Cryptographic signature validation.
    Signature,

    /// Algorithm or digest of the time-stamped message.
    MessageImprint,
}

/// Typed cryptographic/codec failure, without a profile or trust verdict.
///
/// Additional failure kinds may be introduced; downstream matches must include
/// a wildcard arm.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum VerificationErrorKind {
    /// The encoded data could not be interpreted.
    #[error("decode error ({0})")]
    DecodeError(String),

    /// Signed content or the message imprint does not match.
    #[error("time stamp does not match data")]
    InvalidData,

    /// The algorithm or its parameters are outside the supported profiles.
    #[error("time stamp contains an unsupported algorithm")]
    UnsupportedAlgorithm,

    /// The CMS signature does not verify; this says nothing about TSA trust.
    #[error("timestamp signature did not verify")]
    SignatureMismatch,

    /// This signer has no matching embedded certificate.
    #[error("no matching timestamp signer certificate")]
    NoMatchingCertificate,
}

/// A typed failure with its stage and diagnostic, for host reporting.
#[derive(Debug, Error)]
#[error("{kind}")]
pub struct VerificationError {
    /// Failed operation.
    pub stage: VerificationStage,

    /// Codec or cryptographic failure.
    pub kind: VerificationErrorKind,

    /// Human-readable diagnostic; not an application status code.
    pub diagnostic: &'static str,
}

impl VerificationError {
    fn new(
        stage: VerificationStage,
        kind: VerificationErrorKind,
        diagnostic: &'static str,
    ) -> Self {
        Self {
            stage,
            kind,
            diagnostic,
        }
    }
}

/// Parsed response/token and its embedded certificates, all still unverified.
///
/// Both granted `TimeStampResp` and legacy bare `TimeStampToken` forms are
/// accepted. The original signed-data bytes are retained for signed-attribute
/// fidelity; duplicate signature values are rejected before trying any signer.
pub struct ParsedTimestamp {
    signed_data: SignedData,
    signed_data_bytes: Vec<u8>,
    certificates: Vec<Vec<u8>>,
}

impl ParsedTimestamp {
    /// Parse a timestamp envelope without establishing authenticity.
    ///
    /// The host must bound input size before calling this method, including for
    /// tokens not obtained through the bounded acquisition workflow. Parsing
    /// allocates decoded CMS values and copies embedded certificates.
    pub fn parse(token: &[u8]) -> Result<Self, VerificationError> {
        let (signed_data, signed_data_bytes) =
            signed_data_and_bytes_from_time_stamp_response(token)
                .map_err(|kind| {
                    VerificationError::new(
                        VerificationStage::Envelope,
                        kind,
                        "could not parse timestamp data",
                    )
                })?
                .ok_or_else(|| {
                    VerificationError::new(
                        VerificationStage::Envelope,
                        VerificationErrorKind::DecodeError("unable to find signed data".into()),
                        "could not parse timestamp data",
                    )
                })?;

        let raw = received_signer_infos(&signed_data_bytes);

        if has_duplicate_signatures(&signed_data, raw.as_deref()) {
            return Err(VerificationError::new(
                VerificationStage::DuplicateSigners,
                VerificationErrorKind::DecodeError(
                    "timestamp signer infos contain duplicate signatures".into(),
                ),
                "timestamp signer infos contain duplicate signatures",
            ));
        }

        let certificates = certificate_ders(&signed_data)?.ok_or_else(|| {
            VerificationError::new(
                VerificationStage::Certificates,
                VerificationErrorKind::DecodeError("time stamp contains no certificates".into()),
                "could not parse timestamp data",
            )
        })?;

        Ok(Self {
            signed_data,
            signed_data_bytes,
            certificates,
        })
    }

    /// Verify each CMS signer, preserving decoded order and per-signer failures.
    ///
    /// This checks signed-attribute digests and signature algorithms/parameters,
    /// but not the message imprint, temporal policy, certificate profile, or trust.
    /// A missing matching certificate is a typed per-signer failure, so hosts may
    /// retain their own last-candidate diagnostic semantics.
    pub fn verify_signatures(
        &self,
    ) -> impl Iterator<Item = Result<SignatureVerifiedTimestamp<'_>, VerificationError>> {
        let raw = received_signer_infos(&self.signed_data_bytes);

        self.signed_data
            .signer_infos
            .0
            .iter()
            .map(move |signer| self.verify_signature(signer, raw.as_deref()))
    }

    fn verify_signature(
        &self,
        signer: &SignerInfo,
        raw: Option<&[AnyRef<'_>]>,
    ) -> Result<SignatureVerifiedTimestamp<'_>, VerificationError> {
        let choices = self.signed_data.certificates.as_ref().ok_or_else(|| {
            VerificationError::new(
                VerificationStage::Certificates,
                VerificationErrorKind::DecodeError("time stamp contains no certificates".into()),
                "could not parse timestamp data",
            )
        })?;

        let signer_index = choices
            .iter()
            .position(|choice| signer_certificate_matches(choice, &signer.sid))
            .ok_or_else(|| {
                VerificationError::new(
                    VerificationStage::SignerIdentifier,
                    VerificationErrorKind::NoMatchingCertificate,
                    "no matching timestamp signer certificate",
                )
            })?;

        let certificate =
            ParsedCertificate::from_der(&self.certificates[signer_index]).map_err(|_| {
                VerificationError::new(
                    VerificationStage::Certificates,
                    VerificationErrorKind::DecodeError(
                        "time stamp certificate could not be processed".into(),
                    ),
                    "could not parse timestamp data",
                )
            })?;

        let cert = certificate.parsed();

        let tst = tst_info_from_signed_data(&self.signed_data)
            .map_err(|_| {
                VerificationError::new(
                    VerificationStage::TimestampInfo,
                    VerificationErrorKind::InvalidData,
                    "timestamp response had no TstInfo",
                )
            })?
            .ok_or_else(|| {
                VerificationError::new(
                    VerificationStage::TimestampInfo,
                    VerificationErrorKind::InvalidData,
                    "timestamp response had no TstInfo",
                )
            })?;

        verify_attribute_digest(signer, &self.signed_data)?;

        let tbs = signature_input(signer, &self.signed_data, raw)?;

        let hash_alg = bcder::Oid::from_str(&signer.digest_alg.oid.to_string()).map_err(|_| {
            VerificationError::new(
                VerificationStage::SignatureAlgorithm,
                VerificationErrorKind::DecodeError("timestamp bad tbs certificate".into()),
                "timestamp bad hash alg",
            )
        })?;

        let key = cert.public_key().raw;
        let key_algorithm = spki::SubjectPublicKeyInfoOwned::from_der(key)
            .map_err(|_| {
                VerificationError::new(
                    VerificationStage::SignatureAlgorithm,
                    VerificationErrorKind::DecodeError("timestamp bad tbs certificate".into()),
                    "timestamp bad signing key",
                )
            })?
            .algorithm;

        let algorithm = timestamp_signature_algorithm(signer, &key_algorithm).map_err(|kind| {
            VerificationError::new(
                VerificationStage::SignatureAlgorithm,
                kind,
                "timestamp invalid signature algorithm or parameters",
            )
        })?;

        let signature =
            OctetString::new(bytes::Bytes::copy_from_slice(signer.signature.as_bytes()));

        validate_timestamp_sig(&algorithm, &hash_alg, &signature, &tbs, key).map_err(|_| {
            VerificationError::new(
                VerificationStage::Signature,
                VerificationErrorKind::SignatureMismatch,
                "timestamp signed data did not match signature",
            )
        })?;

        Ok(SignatureVerifiedTimestamp {
            tst,
            certificates: &self.certificates,
            signer_index,
            certificate,
        })
    }
}

/// Facts authenticated by a CMS signature, but not yet bound to the host message.
///
/// This type is not a trusted/accepted signing time. Temporal, profile, and trust
/// checks remain host decisions. In particular, validity bounds are facts rather
/// than an implicit ambient-time or accuracy policy.
pub struct SignatureVerifiedTimestamp<'a> {
    tst: TstInfo,
    certificates: &'a [Vec<u8>],
    signer_index: usize,
    certificate: ParsedCertificate<'a>,
}

impl<'a> SignatureVerifiedTimestamp<'a> {
    /// Time attested by TSTInfo, not a CMS signingTime attribute.
    pub fn generation_time(&self) -> OffsetDateTime {
        self.tst.gen_time.clone().into()
    }

    /// Accuracy margin rounded up to seconds, preserving SDK saturation semantics.
    pub fn accuracy_seconds(&self) -> i64 {
        tst_accuracy_seconds(self.tst.accuracy.as_ref())
    }

    /// Signer certificate validity bounds as Unix seconds (notBefore, notAfter).
    pub fn signer_validity(&self) -> (i64, i64) {
        let validity = self.certificate.parsed().validity();

        (
            validity.not_before.timestamp(),
            validity.not_after.timestamp(),
        )
    }

    /// Selected signer certificate as DER, without profile or trust validation.
    pub fn signer_certificate(&self) -> &[u8] {
        &self.certificates[self.signer_index]
    }

    /// The selected signer, decoded during signature verification.
    ///
    /// Reusing this context establishes no profile validity or trust.
    pub fn parsed_signer_certificate(&self) -> &ParsedCertificate<'a> {
        &self.certificate
    }

    /// Assemble the signer's untrusted candidate chain by decoded name matching.
    ///
    /// All embedded certificates are decoded before ordering, including unrelated
    /// entries. The signer is reused without decoding it again. Certificates
    /// retain the strict parsing already required by the timestamp envelope.
    /// No path is authenticated.
    pub fn certificate_candidates(&self) -> Result<CertificateChain<'a>, ProfileError> {
        let candidates = self
            .certificates
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != self.signer_index)
            .map(|(_, der)| ParsedCertificate::from_der(der))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(self.certificate.clone().candidate_chain(candidates))
    }

    /// All embedded certificates as DER, preserving decoded order.
    ///
    /// These are not a validated or ordered trust chain.
    pub fn certificates(&self) -> &[Vec<u8>] {
        self.certificates
    }

    /// Index of the first matching certificate in [`Self::certificates`].
    pub fn signer_certificate_index(&self) -> usize {
        self.signer_index
    }

    /// Bind this signature-verified timestamp to the supplied message.
    ///
    /// Only SHA-256/384/512 message imprints are accepted. SHA-1 remains supported
    /// for the separate CMS digest for compatibility, not for message imprints.
    pub fn verify_message_imprint(
        self,
        message: &[u8],
    ) -> Result<VerifiedTimestamp<'a>, VerificationError> {
        let imprint = &self.tst.message_imprint;

        let algorithm = DigestAlgorithm::for_message_imprint(&imprint.hash_algorithm.algorithm)
            .ok_or_else(|| {
                VerificationError::new(
                    VerificationStage::MessageImprint,
                    VerificationErrorKind::UnsupportedAlgorithm,
                    "timestamp unknown message digest algorithm",
                )
            })?;

        let mut hasher = algorithm.digester();

        hasher.update(message);

        if hasher.finish().as_ref() != imprint.hashed_message.to_bytes() {
            return Err(VerificationError::new(
                VerificationStage::MessageImprint,
                VerificationErrorKind::InvalidData,
                "timestamp message digest did not match",
            ));
        }

        Ok(VerifiedTimestamp(self))
    }
}

/// A CMS signature and message imprint verified for the supplied message.
///
/// **Not** certificate-profile-valid, chain-valid, trusted, or SDK-accepted.
/// Only the host can establish those independent outcomes.
pub struct VerifiedTimestamp<'a>(SignatureVerifiedTimestamp<'a>);

impl VerifiedTimestamp<'_> {
    /// Cryptographically authenticated facts for host policy evaluation.
    pub fn signature(&self) -> &SignatureVerifiedTimestamp<'_> {
        &self.0
    }

    /// Attested generation time, not an accepted or trusted signing time.
    pub fn generation_time(&self) -> OffsetDateTime {
        self.0.generation_time()
    }

    #[cfg(feature = "sdk-compat")]
    pub(crate) fn legacy_info(&self) -> TstInfo {
        self.0.tst.clone()
    }
}

/// Locate the first signer's certificate without verifying any cryptography.
///
/// Supports response and bare-token forms and the same first-match issuer/serial
/// and strict SKI lookup as verification. `None` means no token, certificates,
/// signer, or matching certificate; it is not a validation success.
pub fn signer_certificate_from_token(token: &[u8]) -> Result<Option<Vec<u8>>, VerificationError> {
    let Some(sd) = signed_data_from_time_stamp_response(token).map_err(|kind| {
        VerificationError::new(
            VerificationStage::Envelope,
            kind,
            "could not parse timestamp data",
        )
    })?
    else {
        return Ok(None);
    };

    let Some(ders) = certificate_ders(&sd)? else {
        return Ok(None);
    };

    let Some(certs) = &sd.certificates else {
        return Ok(None);
    };

    let Some(signer) = sd.signer_infos.0.iter().next() else {
        return Ok(None);
    };

    Ok(certs
        .iter()
        .position(|choice| signer_certificate_matches(choice, &signer.sid))
        .map(|index| ders[index].clone()))
}

/// Extract and encode the bare CMS token from an RFC 3161 response.
///
/// Intended for containers such as COSE `sigTst2`; this only changes the envelope.
/// It does not check the TSA status, message imprint, signature, profile, or trust.
/// Callers retaining a legacy `sigTst` response should preserve its original bytes.
pub fn token_from_response(response: &[u8]) -> Result<Vec<u8>, VerificationErrorKind> {
    let response = Constructed::decode(response, bcder::Mode::Der, TimeStampResp::take_from)
        .map_err(|error| {
            VerificationErrorKind::DecodeError(format!("invalid timestamp response: {error:?}"))
        })?;

    let token = response
        .time_stamp_token
        .ok_or_else(|| VerificationErrorKind::DecodeError("invalid timestamp token".into()))?;

    let content = ContentInfo {
        content_type: ObjectIdentifier::new(&token.content_type.to_string()).map_err(|error| {
            VerificationErrorKind::DecodeError(format!("invalid timestamp content type: {error}"))
        })?,
        content: Any::from_der(token.content.as_ref()).map_err(|error| {
            VerificationErrorKind::DecodeError(format!("invalid timestamp content: {error}"))
        })?,
    };

    content.to_der().map_err(|error| {
        VerificationErrorKind::DecodeError(format!("failed to encode timestamp token: {error:?}"))
    })
}

fn certificate_ders(sd: &SignedData) -> Result<Option<Vec<Vec<u8>>>, VerificationError> {
    let Some(certs) = &sd.certificates else {
        return Ok(None);
    };

    let invalid = || {
        VerificationError::new(
            VerificationStage::Certificates,
            VerificationErrorKind::DecodeError(
                "time stamp certificate could not be processed".into(),
            ),
            "could not parse timestamp data",
        )
    };

    certs
        .iter()
        .map(|choice| certificate_der(choice).ok_or_else(invalid))
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

fn verify_attribute_digest(signer: &SignerInfo, sd: &SignedData) -> Result<(), VerificationError> {
    let Some(attributes) = &signer.signed_attrs else {
        return Ok(());
    };

    let invalid = |kind, diagnostic| {
        VerificationError::new(VerificationStage::SignedAttributes, kind, diagnostic)
    };

    let attrs = attributes;

    let digest = attrs
        .iter()
        .find(|attribute| attribute.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"))
        .ok_or_else(|| {
            invalid(
                VerificationErrorKind::DecodeError("no message imprint".into()),
                "timestamp no message digest",
            )
        })?;

    if digest.values.len() != 1 {
        return Err(invalid(
            VerificationErrorKind::DecodeError(format!(
                "message digest attribute has {} values, should have one",
                digest.values.len(),
            )),
            "timestamp response contained multiple message digests",
        ));
    }

    let value = digest.values.iter().next().ok_or_else(|| {
        invalid(
            VerificationErrorKind::DecodeError("unable to decode message digest".into()),
            "timestamp bad message digest",
        )
    })?;

    let expected = value.decode_as::<DerOctetString>().map_err(|_| {
        invalid(
            VerificationErrorKind::DecodeError("unable to decode signed message data".into()),
            "timestamp could not decode signed message data",
        )
    })?;

    let oid = bcder::Oid::from_str(&signer.digest_alg.oid.to_string()).map_err(|_| {
        invalid(
            VerificationErrorKind::DecodeError("unsupported digest algorithm".into()),
            "timestamp bad message digest algorithm",
        )
    })?;

    let algorithm = DigestAlgorithm::try_from(&oid).map_err(|_| {
        invalid(
            VerificationErrorKind::DecodeError("unsupported digest algorithm".into()),
            "timestamp bad message digest algorithm",
        )
    })?;

    let mut hasher = algorithm.digester();

    if let Some(content) = &sd.encap_content_info.econtent {
        hasher.update(content.as_bytes());
    }

    if expected.as_bytes() != hasher.finish().as_ref() {
        return Err(invalid(
            VerificationErrorKind::InvalidData,
            "timestamp bad message digest",
        ));
    }

    Ok(())
}

// When signed attributes are present, the digest is the DER
// encoding of the SignerInfo SignedAttributes.
fn signature_input(
    signer: &SignerInfo,
    signed_data: &SignedData,
    raw: Option<&[AnyRef<'_>]>,
) -> Result<Vec<u8>, VerificationError> {
    let malformed = |kind, diagnostic| {
        VerificationError::new(VerificationStage::SignedAttributes, kind, diagnostic)
    };

    match signed_attributes_digested_content(signer).map_err(|_| {
        malformed(
            VerificationErrorKind::DecodeError("timestamp signer info malformed".into()),
            "timestamp signer attributes malformed",
        )
    })? {
        // Received bytes support legacy unsorted SETs. If they cannot be matched,
        // use canonical DER; the cryptographic signature must still verify it.
        Some(encoded) => Ok(raw
            .and_then(|entries| received_signed_attributes(entries, signer))
            .unwrap_or(encoded)),

        None => signed_data
            .encap_content_info
            .econtent
            .as_ref()
            .map(|content| content.as_bytes().to_vec())
            .ok_or_else(|| {
                malformed(
                    VerificationErrorKind::DecodeError(
                        "time stamp does not contain digested content".into(),
                    ),
                    "timestamp no message digest",
                )
            }),
    }
}

fn signed_attributes_digested_content(
    signer_info: &SignerInfo,
) -> Result<Option<Vec<u8>>, der::Error> {
    if let Some(signed_attributes) = &signer_info.signed_attrs {
        match signed_attributes.to_der() {
            Ok(encoded) => Ok(Some(encoded)),
            Err(e) => Err(e),
        }
    } else {
        Ok(None)
    }
}

// Decode the raw SignerInfo entries from the same SignedData bytes used by
// the CMS codec. Preserve duplicates here: a SET OF decoder may collapse equal entries.
// Returns None if the entries cannot be parsed, in which case callers fall back
// to the DER re-encoding of each decoded SignerInfo's attributes.
fn received_signer_infos(sd_bytes: &[u8]) -> Option<Vec<AnyRef<'_>>> {
    let sd = AnyRef::from_der(sd_bytes).ok()?;

    if sd.tag() != Tag::Sequence {
        return None;
    }

    let signer_infos = timestamp_asn1_children(sd.value())?.pop()?;

    if signer_infos.tag() != Tag::Set {
        return None;
    }

    let entries = timestamp_asn1_children(signer_infos.value())?;

    for entry in &entries {
        if entry.tag() != Tag::Sequence {
            return None;
        }

        raw_signature(entry)?;
    }

    Some(entries)
}

fn raw_signature<'a>(signer_info: &AnyRef<'a>) -> Option<&'a [u8]> {
    timestamp_asn1_children(signer_info.value())?
        .into_iter()
        .find(|field| field.tag() == Tag::OctetString)
        .map(|field| field.value())
}

// A signature value must identify exactly one SignerInfo. Check the decoded
// entries and, when available, the raw entries, without relying on SET OF decoding.
fn has_duplicate_signatures(sd: &SignedData, raw_signer_infos: Option<&[AnyRef<'_>]>) -> bool {
    let mut decoded = HashSet::new();

    if !sd
        .signer_infos
        .0
        .iter()
        .all(|si| decoded.insert(si.signature.as_bytes()))
    {
        return true;
    }

    let mut raw = HashSet::new();

    raw_signer_infos.is_some_and(|entries| {
        !entries
            .iter()
            .all(|entry| raw_signature(entry).is_some_and(|sig| raw.insert(sig)))
    })
}

fn timestamp_asn1_children(data: &[u8]) -> Option<Vec<AnyRef<'_>>> {
    let mut reader = SliceReader::new(data).ok()?;
    let mut items = Vec::new();

    while !reader.is_finished() {
        items.push(AnyRef::decode(&mut reader).ok()?);
    }

    Some(items)
}

// RFC 5652 section 5.4 requires DER-encoded signed attributes (including sorted
// SET OF order). Accepting an unsorted encoding is an interoperability allowance
// for nonconforming tokens, not an alternative permitted by that RFC.
//
// Replace the IMPLICIT [0] tag with a SET OF header, and require the located bytes
// to decode to the attributes whose message digest was checked.
// Signature values are unique because verify_time_stamp rejects duplicates.
fn received_signed_attributes(
    signer_infos: &[AnyRef<'_>],
    signer_info: &SignerInfo,
) -> Option<Vec<u8>> {
    let signature = signer_info.signature.as_bytes();
    let expected = signer_info.signed_attrs.as_ref()?;
    let mut found: Option<&[u8]> = None;

    for si in signer_infos {
        let fields = timestamp_asn1_children(si.value())?;

        let matches = fields
            .iter()
            .any(|f| f.tag() == Tag::OctetString && f.value() == signature);

        if !matches {
            continue;
        }

        if found.is_some() {
            return None;
        }

        // signedAttrs is a constructed [0]. A subjectKeyIdentifier sid is a
        // primitive [0] and must not be mistaken for the attributes.
        let attrs = fields.iter().find(|f| {
            f.tag()
                == Tag::ContextSpecific {
                    constructed: true,
                    number: TagNumber(0),
                }
        })?;

        found = Some(attrs.value());
    }

    let attrs_body = found?;
    let out = crate::asn1::reconstruct_der_bytes(0x31, attrs_body).ok()?;

    let decoded = cms::signed_data::SignedAttributes::from_der(&out).ok()?;

    if &decoded != expected {
        return None;
    }

    Some(out)
}

fn certificate_der(choice: &Any) -> Option<Vec<u8>> {
    if choice.tag() != der::Tag::Sequence {
        return None;
    }

    let bytes = choice.to_der().ok()?;
    let (rest, _) = x509_parser::parse_x509_certificate(&bytes).ok()?;

    rest.is_empty().then_some(bytes)
}

fn signer_certificate_matches(choice: &Any, sid: &SignerIdentifier) -> bool {
    if choice.tag() != der::Tag::Sequence {
        return false;
    }

    let Ok(bytes) = choice.to_der() else {
        return false;
    };

    let Ok((remaining, cert)) = x509_parser::parse_x509_certificate(&bytes) else {
        return false;
    };

    if !remaining.is_empty() {
        return false;
    }

    match sid {
        SignerIdentifier::IssuerAndSerialNumber(sn) => {
            sn.issuer.to_der().is_ok_and(|issuer| {
                cms::x509_cert::name::Name::from_der(cert.issuer().as_raw())
                    .and_then(|name| name.to_der())
                    .is_ok_and(|expected| issuer == expected)
            }) && x509_parser::num_bigint::BigInt::from_signed_bytes_be(sn.serial_number.as_bytes())
                == x509_parser::num_bigint::BigInt::from_signed_bytes_be(cert.raw_serial())
        }

        SignerIdentifier::SubjectKeyIdentifier(ski) => cert.extensions().iter().any(|extension| {
            extension.oid.to_id_string() == "2.5.29.14"
                && subject_key_identifier_matches(extension.value, ski.0.as_bytes())
        }),
    }
}

const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const RSA_PSS: &str = "1.2.840.113549.1.1.10";
const MGF1: &str = "1.2.840.113549.1.1.8";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const ED25519_SIGNATURE: &str = "1.3.101.112";
const SHA1_DIGEST: &str = "1.3.14.3.2.26";
const SHA256_DIGEST: &str = "2.16.840.1.101.3.4.2.1";
const SHA384_DIGEST: &str = "2.16.840.1.101.3.4.2.2";
const SHA512_DIGEST: &str = "2.16.840.1.101.3.4.2.3";
const RSA_PKCS1_SHA1: &str = "1.2.840.113549.1.1.5";
const RSA_PKCS1_SHA256: &str = "1.2.840.113549.1.1.11";
const RSA_PKCS1_SHA384: &str = "1.2.840.113549.1.1.12";
const RSA_PKCS1_SHA512: &str = "1.2.840.113549.1.1.13";
const ECDSA_SHA1: &str = "1.2.840.10045.4.1";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";

struct PssParameters {
    hash: String,
    mgf_hash: String,
    salt_length: u64,
    trailer: u64,
}

fn pss_parameters(parameters: &Any) -> Result<PssParameters, VerificationErrorKind> {
    let invalid =
        || VerificationErrorKind::DecodeError("invalid timestamp RSA-PSS parameters".into());

    if parameters.tag() != Tag::Sequence {
        return Err(invalid());
    }

    // RFC 4055 defaults apply to fields omitted within the required sequence.
    let mut result = PssParameters {
        hash: SHA1_DIGEST.into(),
        mgf_hash: SHA1_DIGEST.into(),
        salt_length: 20,
        trailer: 1,
    };

    let fields = timestamp_asn1_children(parameters.value()).ok_or_else(invalid)?;
    let mut previous = None;

    for field in fields {
        let tag = match field.tag() {
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(0),
            } => 0,
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(1),
            } => 1,
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(2),
            } => 2,
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(3),
            } => 3,
            _ => return Err(invalid()),
        };

        if previous.is_some_and(|previous| tag <= previous) {
            return Err(invalid());
        }

        previous = Some(tag);
        AnyRef::from_der(field.value()).map_err(|_| invalid())?;

        match tag {
            0 => result.hash = pss_hash_algorithm(field.value())?,
            1 => {
                let mgf = spki::AlgorithmIdentifierOwned::from_der(field.value())
                    .map_err(|_| invalid())?;

                if mgf.oid.to_string() != MGF1 {
                    return Err(VerificationErrorKind::UnsupportedAlgorithm);
                }

                let hash = mgf.parameters.ok_or_else(invalid)?;
                result.mgf_hash = pss_hash_algorithm(&hash.to_der().map_err(|_| invalid())?)?;
            }

            2 => {
                result.salt_length = pss_unsigned_integer(field.value())?;
            }

            3 => result.trailer = pss_unsigned_integer(field.value())?,
            _ => return Err(invalid()),
        }
    }

    Ok(result)
}

fn pss_unsigned_integer(bytes: &[u8]) -> Result<u64, VerificationErrorKind> {
    <u64 as Decode>::from_der(bytes)
        .map_err(|_| VerificationErrorKind::DecodeError("invalid timestamp RSA-PSS integer".into()))
}

fn pss_hash_algorithm(bytes: &[u8]) -> Result<String, VerificationErrorKind> {
    let invalid =
        || VerificationErrorKind::DecodeError("invalid timestamp RSA-PSS hash parameters".into());
    let algorithm = spki::AlgorithmIdentifierOwned::from_der(bytes).map_err(|_| invalid())?;

    if algorithm
        .parameters
        .is_some_and(|parameters| parameters != Any::null())
    {
        return Err(invalid());
    }

    Ok(algorithm.oid.to_string())
}

fn timestamp_signature_algorithm(
    signer: &SignerInfo,
    key: &spki::AlgorithmIdentifierOwned,
) -> Result<bcder::Oid, VerificationErrorKind> {
    let signature = signer.signature_algorithm.oid.to_string();
    let digest = signer.digest_alg.oid.to_string();
    let key_algorithm = key.oid.to_string();
    let mut validator_algorithm = signature.as_str();

    if signature == RSA_PSS {
        if key_algorithm != RSA_ENCRYPTION && key_algorithm != RSA_PSS {
            return Err(VerificationErrorKind::UnsupportedAlgorithm);
        }

        let parameters = signer
            .signature_algorithm
            .parameters
            .as_ref()
            .ok_or_else(|| {
                VerificationErrorKind::DecodeError("missing timestamp RSA-PSS parameters".into())
            })?;

        let pss = pss_parameters(parameters)?;

        let salt_length = match pss.hash.as_str() {
            SHA256_DIGEST => 32,
            SHA384_DIGEST => 48,
            SHA512_DIGEST => 64,
            _ => return Err(VerificationErrorKind::UnsupportedAlgorithm),
        };

        if pss.hash != digest
            || pss.mgf_hash != digest
            || pss.salt_length != salt_length
            || pss.trailer != 1
        {
            return Err(VerificationErrorKind::UnsupportedAlgorithm);
        }

        if key_algorithm == RSA_PSS {
            if let Some(parameters) = &key.parameters {
                let restrictions = pss_parameters(parameters)?;

                // A PSS key's saltLength is a minimum, not an exact signature salt length.
                if restrictions.hash != pss.hash
                    || restrictions.mgf_hash != pss.mgf_hash
                    || restrictions.salt_length > pss.salt_length
                    || restrictions.trailer != pss.trailer
                {
                    return Err(VerificationErrorKind::UnsupportedAlgorithm);
                }
            }
        }
    } else {
        let compatible = match signature.as_str() {
            RSA_ENCRYPTION => key_algorithm == RSA_ENCRYPTION,
            RSA_PKCS1_SHA1 => key_algorithm == RSA_ENCRYPTION && digest == SHA1_DIGEST,
            RSA_PKCS1_SHA256 => key_algorithm == RSA_ENCRYPTION && digest == SHA256_DIGEST,
            RSA_PKCS1_SHA384 => key_algorithm == RSA_ENCRYPTION && digest == SHA384_DIGEST,
            RSA_PKCS1_SHA512 => key_algorithm == RSA_ENCRYPTION && digest == SHA512_DIGEST,
            ECDSA_SHA1 => key_algorithm == EC_PUBLIC_KEY && digest == SHA1_DIGEST,
            ECDSA_SHA256 => key_algorithm == EC_PUBLIC_KEY && digest == SHA256_DIGEST,
            ECDSA_SHA384 => key_algorithm == EC_PUBLIC_KEY && digest == SHA384_DIGEST,
            ECDSA_SHA512 => key_algorithm == EC_PUBLIC_KEY && digest == SHA512_DIGEST,
            ED25519_SIGNATURE => key_algorithm == signature,
            _ => false,
        };

        if !compatible {
            return Err(VerificationErrorKind::UnsupportedAlgorithm);
        }

        if key_algorithm == RSA_ENCRYPTION {
            validator_algorithm = RSA_ENCRYPTION;
        }
    }

    bcder::Oid::from_str(validator_algorithm)
        .map_err(|_| VerificationErrorKind::UnsupportedAlgorithm)
}

#[cfg(test)]
fn generalized_time_to_datetime<T: Into<OffsetDateTime>>(gt: T) -> OffsetDateTime {
    gt.into()
}

/// Represent digest algorithms compatible with bcder OIDs.
#[derive(Clone, Copy, Debug)]
enum DigestAlgorithm {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    fn digester(self) -> Hasher {
        match self {
            // `Sha1` follows the `digest` 0.10 traits, while `Sha2*` follows
            // `digest` 0.11, so each `new()` must be fully qualified to the
            // matching `Digest` trait.
            DigestAlgorithm::Sha1 => Hasher::Sha1(<Sha1 as sha1::Digest>::new()),
            DigestAlgorithm::Sha256 => Hasher::Sha256(<Sha256 as sha2::Digest>::new()),
            DigestAlgorithm::Sha384 => Hasher::Sha384(<Sha384 as sha2::Digest>::new()),
            DigestAlgorithm::Sha512 => Hasher::Sha512(<Sha512 as sha2::Digest>::new()),
        }
    }

    // C2PA 13.1/15.8.2: a messageImprint must use SHA-256/384/512. SHA-1 is only tolerated for the CMS digest.
    fn for_message_imprint(oid: &bcder::Oid) -> Option<Self> {
        Self::try_from(oid)
            .ok()
            .filter(|d| !matches!(d, DigestAlgorithm::Sha1))
    }
}

impl TryFrom<&bcder::Oid> for DigestAlgorithm {
    type Error = ();

    fn try_from(oid: &bcder::Oid) -> Result<Self, Self::Error> {
        let const_oid = ObjectIdentifier::from_bytes(oid.as_ref()).map_err(|_| ())?;

        // The SHA-1 OID is 1.3.14.3.2.26.
        const SHA1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");

        // The SHA-256 OID is 2.16.840.1.101.3.4.2.1.
        const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

        // The SHA-384 OID is 2.16.840.1.101.3.4.2.2.
        const SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");

        // The SHA-512 OID is 2.16.840.1.101.3.4.2.3.
        const SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

        if const_oid == SHA1_OID {
            Ok(DigestAlgorithm::Sha1)
        } else if const_oid == SHA256_OID {
            Ok(DigestAlgorithm::Sha256)
        } else if const_oid == SHA384_OID {
            Ok(DigestAlgorithm::Sha384)
        } else if const_oid == SHA512_OID {
            Ok(DigestAlgorithm::Sha512)
        } else {
            Err(())
        }
    }
}

/// Hold the supported digest implementations.
enum Hasher {
    Sha1(Sha1),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl Hasher {
    fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => {
                use sha1::Digest;
                h.update(data);
            }

            Hasher::Sha256(h) => {
                use sha2::Digest;
                h.update(data);
            }

            Hasher::Sha384(h) => {
                use sha2::Digest;
                h.update(data);
            }

            Hasher::Sha512(h) => {
                use sha2::Digest;
                h.update(data);
            }
        }
    }

    fn finish(self) -> HasherOutput {
        match self {
            Hasher::Sha1(h) => {
                use sha1::Digest;
                HasherOutput(h.finalize().to_vec())
            }

            Hasher::Sha256(h) => {
                use sha2::Digest;
                HasherOutput(h.finalize().to_vec())
            }

            Hasher::Sha384(h) => {
                use sha2::Digest;
                HasherOutput(h.finalize().to_vec())
            }

            Hasher::Sha512(h) => {
                use sha2::Digest;
                HasherOutput(h.finalize().to_vec())
            }
        }
    }
}

/// Wrap hash output to implement AsRef<[u8]>.
struct HasherOutput(Vec<u8>);

impl AsRef<[u8]> for HasherOutput {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Interpret the bcder integer bytes as a non-negative, big-endian value.
///
/// This preserves the SDK's legacy accuracy interpretation, including zero for
/// values wider than eight bytes; a signed `TryFrom` would change that behavior.
fn integer_to_i64(int: &bcder::Integer) -> i64 {
    let bytes = int.as_slice();

    if bytes.is_empty() || bytes.len() > 8 {
        return 0;
    }

    let mut result = 0i64;

    for &b in bytes {
        result = (result << 8) | (b as i64);
    }

    result
}

/// Convert a TSTInfo Accuracy value to a whole-second margin (ceiling).
fn tst_accuracy_seconds(accuracy: Option<&Accuracy>) -> i64 {
    let Some(acc) = accuracy else {
        return 0;
    };

    let secs = acc.seconds.as_ref().map(integer_to_i64).unwrap_or(0);
    let millis = acc.millis.as_ref().map(integer_to_i64).unwrap_or(0);
    let micros = acc.micros.as_ref().map(integer_to_i64).unwrap_or(0);

    let total_micros = secs
        .saturating_mul(1_000_000)
        .saturating_add(millis.saturating_mul(1_000))
        .saturating_add(micros);

    // Round up to full seconds.
    total_micros.saturating_add(999_999) / 1_000_000
}

fn validate_timestamp_sig(
    sig_alg: &bcder::Oid,
    hash_alg: &bcder::Oid,
    sig_val: &OctetString,
    tbs: &[u8],
    signing_key_der: &[u8],
) -> Result<(), VerificationErrorKind> {
    let Some(validator) = validator_for_sig_and_hash_algs(
        &c2pa_raw_crypto::Oid::new(sig_alg.as_ref()),
        &c2pa_raw_crypto::Oid::new(hash_alg.as_ref()),
    ) else {
        return Err(VerificationErrorKind::UnsupportedAlgorithm);
    };

    validator
        .validate(&sig_val.to_bytes(), tbs, signing_key_der)
        .map_err(|_| VerificationErrorKind::InvalidData)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::DigestAlgorithm;

    fn oid(s: &str) -> Result<bcder::Oid, Box<dyn std::error::Error>> {
        Ok(bcder::Oid::from_str(s)?)
    }

    #[test]
    fn message_imprint_rejects_sha1_and_unlisted_algorithms(
    ) -> Result<(), Box<dyn std::error::Error>> {
        for o in [
            "1.3.14.3.2.26",          // This is SHA-1.
            "2.16.840.1.101.3.4.2.4", // This is SHA-224.
            "2.16.840.1.101.3.4.2.8", // This is SHA3-256.
            "1.2.840.113549.2.5",     // This is MD5.
        ] {
            assert!(
                DigestAlgorithm::for_message_imprint(&oid(o)?).is_none(),
                "{o}"
            );
        }

        Ok(())
    }

    #[test]
    fn message_imprint_accepts_sha2() -> Result<(), Box<dyn std::error::Error>> {
        for o in [
            "2.16.840.1.101.3.4.2.1",
            "2.16.840.1.101.3.4.2.2",
            "2.16.840.1.101.3.4.2.3",
        ] {
            assert!(DigestAlgorithm::for_message_imprint(&oid(o)?).is_some());
        }

        Ok(())
    }

    #[test]
    fn cms_digest_still_accepts_sha1() -> Result<(), Box<dyn std::error::Error>> {
        assert!(DigestAlgorithm::try_from(&oid("1.3.14.3.2.26")?).is_ok());

        Ok(())
    }

    #[test]
    fn digesters_match_published_abc_vectors_across_updates() {
        for (algorithm, expected) in [
            (DigestAlgorithm::Sha1, "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (DigestAlgorithm::Sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (DigestAlgorithm::Sha384, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
            (DigestAlgorithm::Sha512, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        ] {
            let mut hasher = algorithm.digester();
            hasher.update(b"a");
            hasher.update(b"bc");

            assert_eq!(hex::encode(hasher.finish().as_ref()), expected);
        }
    }

    #[test]
    fn accuracy_rounds_up_subseconds_and_saturates() {
        use super::{integer_to_i64, tst_accuracy_seconds, Accuracy};

        assert_eq!(tst_accuracy_seconds(None), 0);

        let mut accuracy = Accuracy {
            seconds: None,
            millis: None,
            micros: None,
        };

        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), 0);
        accuracy.micros = Some(1.into());

        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), 1);
        accuracy.seconds = Some(2.into());
        accuracy.millis = Some(999.into());
        accuracy.micros = Some(999.into());

        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), 3);
        accuracy.seconds = Some(i64::MAX.into());

        assert_eq!(tst_accuracy_seconds(Some(&accuracy)), i64::MAX / 1_000_000);
        assert_eq!(integer_to_i64(&bcder::Integer::from(-1)), 255);
    }

    #[test]
    fn timestamp_conversions_preserve_utc_and_generalized_dates(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use time::macros::datetime;

        use super::generalized_time_to_datetime;

        let utc = datetime!(2020-01-01 0:00 UTC);
        assert_eq!(
            generalized_time_to_datetime(crate::asn1::GeneralizedTime::from_der_bytes(
                b"\x18\x0f20200101000000Z"
            )?),
            utc
        );

        Ok(())
    }
}

#[cfg(test)]
mod rsa_pss_ski_regression {
    //! Regression coverage for timestamp RSA-PSS profiles and strict SKI lookup.

    use super::*;
    use crate::timestamp::response::SignerInfos;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    trait Required<T> {
        fn required(self) -> TestResult<T>;
    }

    impl<T, E: std::fmt::Debug> Required<T> for Result<T, E> {
        fn required(self) -> TestResult<T> {
            self.map_err(|error| std::io::Error::other(format!("{error:?}")).into())
        }
    }

    impl<T> Required<T> for Option<T> {
        fn required(self) -> TestResult<T> {
            self.ok_or_else(|| std::io::Error::other("missing timestamp fixture value").into())
        }
    }

    const DATA: &[u8] = b"RSA timestamp regression";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    const SHA512: &str = "2.16.840.1.101.3.4.2.3";
    const PS256: &[u8] = include_bytes!("../../tests/fixtures/time_stamp/ps256.tst");
    const PS384: &[u8] = include_bytes!("../../tests/fixtures/time_stamp/ps384.tst");
    const PS512: &[u8] = include_bytes!("../../tests/fixtures/time_stamp/ps512.tst");
    const PKCS1: &[u8] = include_bytes!("../../tests/fixtures/time_stamp/rsa-pkcs1.tst");

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut output = vec![tag];
        let length = body.len();

        if length < 128 {
            output.push(length as u8);
        } else if length < 256 {
            output.extend([0x81, length as u8]);
        } else {
            output.extend([0x82, (length >> 8) as u8, length as u8]);
        }

        output.extend(body);
        output
    }

    fn algorithm(
        oid: &str,
        parameters: Option<Vec<u8>>,
    ) -> TestResult<spki::AlgorithmIdentifierOwned> {
        Ok(spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new(oid)?,
            parameters: parameters.map(|value| Any::from_der(&value)).transpose()?,
        })
    }

    fn hash_algorithm(hash: &str) -> TestResult<Vec<u8>> {
        Ok(der::Encode::to_der(&algorithm(hash, Some(vec![5, 0]))?)?)
    }

    fn pss(hash: &str, mgf_hash: &str, salt: u8, trailer: Option<u8>) -> TestResult<Vec<u8>> {
        let mut fields = tlv(0xa0, &hash_algorithm(hash)?);

        fields.extend(tlv(
            0xa1,
            &der::Encode::to_der(&algorithm(MGF1, Some(hash_algorithm(mgf_hash)?))?)?,
        ));

        fields.extend(tlv(0xa2, &tlv(2, &[salt])));

        if let Some(trailer) = trailer {
            fields.extend(tlv(0xa3, &tlv(2, &[trailer])));
        }

        Ok(tlv(0x30, &fields))
    }

    fn decode(token: &[u8]) -> TestResult<SignedData> {
        signed_data_from_time_stamp_response(token)?.required()
    }

    fn encode(sd: &SignedData) -> TestResult<Vec<u8>> {
        let mut content = ContentInfo::from_der(PS256)?;
        content.content = Any::from_der(&sd.to_der()?)?;

        Ok(content.to_der()?)
    }

    fn certificate(sd: &SignedData) -> TestResult<x509_cert::Certificate> {
        let certificate = sd
            .certificates
            .as_ref()
            .required()?
            .iter()
            .next()
            .required()?;

        Ok(<x509_cert::Certificate as x509_cert::der::Decode>::from_der(&certificate.to_der()?)?)
    }

    fn key_algorithm(sd: &SignedData) -> TestResult<spki::AlgorithmIdentifierOwned> {
        Ok(spki::AlgorithmIdentifierOwned::from_der(
            &x509_cert::der::Encode::to_der(
                &certificate(sd)?
                    .tbs_certificate
                    .subject_public_key_info
                    .algorithm,
            )?,
        )?)
    }

    fn change_certificate(
        sd: &mut SignedData,
        change: impl FnOnce(&mut x509_cert::Certificate) -> TestResult,
    ) -> TestResult {
        let mut cert = certificate(sd)?;
        change(&mut cert)?;
        sd.certificates =
            Some(vec![Any::from_der(&x509_cert::der::Encode::to_der(&cert)?)?].try_into()?);

        Ok(())
    }

    fn verify(token: &[u8]) -> Result<(), VerificationError> {
        let parsed = ParsedTimestamp::parse(token)?;

        let signed = parsed.verify_signatures().next().ok_or_else(|| {
            VerificationError::new(
                VerificationStage::SignerIdentifier,
                VerificationErrorKind::NoMatchingCertificate,
                "fixture has no signer",
            )
        })??;

        signed.verify_message_imprint(DATA)?;

        Ok(())
    }

    #[test]
    fn envelope_and_certificate_failures_have_distinct_stages() -> TestResult {
        for token in [b"invalid DER".as_slice(), &[0x30, 5, 0x30, 3, 2, 1, 0]] {
            let error = ParsedTimestamp::parse(token).err().required()?;

            assert_eq!(error.stage, VerificationStage::Envelope);
            assert!(matches!(error.kind, VerificationErrorKind::DecodeError(_)));
        }

        let mut sd = decode(PS256)?;
        sd.certificates = None;

        let error = ParsedTimestamp::parse(&encode(&sd)?).err().required()?;

        assert_eq!(error.stage, VerificationStage::Certificates);
        assert!(matches!(error.kind, VerificationErrorKind::DecodeError(_)));
        assert!(signer_certificate_from_token(&encode(&sd)?)?.is_none());

        sd.certificates = Some(vec![Any::from_der(&[0x30, 0])?].try_into()?);

        let error = ParsedTimestamp::parse(&encode(&sd)?).err().required()?;

        assert_eq!(error.stage, VerificationStage::Certificates);

        let mut sd = decode(PS256)?;
        sd.signer_infos = crate::timestamp::response::SignerInfos(Vec::new().try_into()?);
        let token = encode(&sd)?;
        let parsed = ParsedTimestamp::parse(&token)?;

        assert!(parsed.verify_signatures().next().is_none());
        assert!(signer_certificate_from_token(&token)?.is_none());

        Ok(())
    }

    #[test]
    fn missing_or_malformed_timestamp_info_precedes_signature_verification() -> TestResult {
        for content in [None, Some(DerOctetString::new(vec![0])?)] {
            let mut sd = decode(PS256)?;
            sd.encap_content_info.econtent = content;

            let error = verify(&encode(&sd)?).err().required()?;

            assert_eq!(error.stage, VerificationStage::TimestampInfo);
            assert_eq!(error.kind, VerificationErrorKind::InvalidData);
        }

        let mut sd = decode(PS256)?;
        sd.encap_content_info.econtent_type = ObjectIdentifier::new("1.2.3")?;

        assert_eq!(
            verify(&encode(&sd)?).err().required()?.stage,
            VerificationStage::TimestampInfo
        );

        Ok(())
    }

    #[test]
    fn signed_digest_cardinality_encoding_and_mismatch_are_rejected() -> TestResult {
        for variant in 0..4 {
            let mut sd = decode(PS256)?;
            let mut signer = sd.signer_infos.0.iter().next().required()?.clone();
            let mut attributes: Vec<_> = signer
                .signed_attrs
                .as_ref()
                .required()?
                .iter()
                .cloned()
                .collect();
            let index = attributes
                .iter()
                .position(|attribute| {
                    attribute.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4")
                })
                .required()?;

            match variant {
                0 => {
                    attributes.remove(index);
                }

                1 => {
                    attributes[index].values =
                        vec![Any::from_der(&[0x04, 1, 0])?, Any::from_der(&[0x04, 1, 1])?]
                            .try_into()?
                }

                2 => attributes[index].values = vec![Any::from_der(&[0x05, 0])?].try_into()?,

                _ => attributes[index].values = vec![Any::from_der(&[0x04, 1, 0])?].try_into()?,
            }

            signer.signed_attrs = Some(attributes.try_into()?);
            sd.signer_infos = crate::timestamp::response::SignerInfos(vec![signer].try_into()?);
            let error = verify(&encode(&sd)?).err().required()?;

            assert_eq!(error.stage, VerificationStage::SignedAttributes);

            if variant == 3 {
                assert_eq!(error.kind, VerificationErrorKind::InvalidData);
            } else {
                assert!(matches!(error.kind, VerificationErrorKind::DecodeError(_)));
            }
        }

        Ok(())
    }

    #[test]
    fn canonical_signature_input_fallback_still_requires_valid_signature() -> TestResult {
        let parsed = ParsedTimestamp::parse(PS256)?;
        let signer = parsed.signed_data.signer_infos.0.iter().next().required()?;

        parsed.verify_signature(signer, None)?;

        let unsorted = ParsedTimestamp::parse(include_bytes!(
            "../../tests/fixtures/time_stamp/unsorted_signed_attrs.tst"
        ))?;
        let signer = unsorted
            .signed_data
            .signer_infos
            .0
            .iter()
            .next()
            .required()?;
        let error = unsorted.verify_signature(signer, None).err().required()?;

        assert_eq!(error.stage, VerificationStage::Signature);
        assert_eq!(error.kind, VerificationErrorKind::SignatureMismatch);

        Ok(())
    }

    #[test]
    fn imprint_algorithm_failures_remain_distinct_from_signature_failures() -> TestResult {
        let parsed = ParsedTimestamp::parse(PS256)?;
        let mut signed = parsed.verify_signatures().next().required()??;

        signed.tst.message_imprint.hash_algorithm.algorithm = "1.3.14.3.2.26".parse()?;

        let error = signed.verify_message_imprint(DATA).err().required()?;

        assert_eq!(error.stage, VerificationStage::MessageImprint);
        assert_eq!(error.kind, VerificationErrorKind::UnsupportedAlgorithm);

        Ok(())
    }

    #[test]
    fn rsa_pss_profiles_with_rsa_encryption_spki_and_legacy_pkcs1_verify() -> TestResult {
        for token in [PS256, PS384, PS512, PKCS1] {
            let sd = decode(token)?;

            assert_eq!(
                certificate(&sd)?
                    .tbs_certificate
                    .subject_public_key_info
                    .algorithm
                    .oid
                    .to_string(),
                RSA_ENCRYPTION
            );

            verify(token)?;

            if token != PKCS1 {
                let signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0];
                let key = &certificate(&sd)?.tbs_certificate.subject_public_key_info;

                let tbs = signed_attributes_digested_content(signer)
                    .required()?
                    .required()?;

                let signature =
                    OctetString::new(bytes::Bytes::copy_from_slice(signer.signature.as_bytes()));

                assert!(
                    validate_timestamp_sig(
                        &bcder::Oid::from_str(RSA_ENCRYPTION).required()?,
                        &bcder::Oid::from_str(&signer.digest_alg.oid.to_string()).required()?,
                        &signature,
                        &tbs,
                        &x509_cert::der::Encode::to_der(key).required()?,
                    )
                    .is_err(),
                    "the previous SPKI-based selection must reproduce the failure"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn legacy_rsa_signature_oids_preserve_pkcs1_and_require_matching_digest() -> TestResult {
        let mut sd = decode(PKCS1)?;
        let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();

        let key = key_algorithm(&sd)?;

        for (signature, hash) in [
            ("1.2.840.113549.1.1.5", "1.3.14.3.2.26"),
            ("1.2.840.113549.1.1.11", SHA256),
            ("1.2.840.113549.1.1.12", SHA384),
            ("1.2.840.113549.1.1.13", SHA512),
        ] {
            signer.signature_algorithm = algorithm(signature, Some(vec![5, 0]))?;
            signer.digest_alg = algorithm(hash, None)?;

            assert_eq!(
                timestamp_signature_algorithm(&signer, &key)
                    .required()?
                    .to_string(),
                RSA_ENCRYPTION
            );

            signer.digest_alg = algorithm("1.2.3.4", None)?;

            assert!(timestamp_signature_algorithm(&signer, &key).is_err());
        }

        signer.signature_algorithm = algorithm("1.2.840.113549.1.1.11", Some(vec![5, 0]))?;
        signer.digest_alg = algorithm(SHA256, None)?;
        sd.signer_infos = SignerInfos(vec![signer].try_into()?);
        verify(&encode(&sd)?)?;

        Ok(())
    }

    #[test]
    fn pss_signature_parameters_are_required_and_strictly_parsed() -> TestResult {
        let sd = decode(PS256)?;
        let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();

        let key = key_algorithm(&sd)?;

        signer.signature_algorithm.parameters = None;

        assert!(matches!(
            timestamp_signature_algorithm(&signer, &key),
            Err(VerificationErrorKind::DecodeError(_))
        ));

        for parameters in [
            vec![5, 0],
            vec![4, 0],
            vec![0x30, 1, 0],
            tlv(0x30, &tlv(0xa4, &tlv(2, &[1]))),
            tlv(0x30, &tlv(0x82, &[32])),
            tlv(0x30, &tlv(0xa2, &tlv(2, &[0xff]))),
            tlv(0x30, &tlv(0xa2, &tlv(2, &[]))),
            tlv(0x30, &tlv(0xa2, &tlv(2, &[0, 32]))),
            tlv(0x30, &tlv(0xa2, &tlv(2, &[1, 0, 0, 0, 0, 0, 0, 0, 0]))),
            tlv(
                0x30,
                &tlv(
                    0xa0,
                    &der::Encode::to_der(&algorithm(SHA256, Some(vec![4, 0]))?).required()?,
                ),
            ),
            tlv(0x30, &tlv(0xa2, &[2, 1, 32, 5, 0])),
            tlv(
                0x30,
                &[
                    tlv(0xa0, &hash_algorithm(SHA256)?),
                    tlv(0xa0, &hash_algorithm(SHA256)?),
                ]
                .concat(),
            ),
            tlv(
                0x30,
                &[
                    tlv(0xa2, &tlv(2, &[32])),
                    tlv(0xa0, &hash_algorithm(SHA256)?),
                ]
                .concat(),
            ),
            [pss(SHA256, SHA256, 32, None)?, vec![5, 0]].concat(),
            tlv(
                0x30,
                &tlv(
                    0xa1,
                    &der::Encode::to_der(&algorithm(MGF1, None)?).required()?,
                ),
            ),
        ] {
            let Ok(parameters_value) = Any::from_der(&parameters) else {
                assert!(Any::from_der(&parameters).is_err());
                continue;
            };
            signer.signature_algorithm.parameters = Some(parameters_value);

            assert!(
                matches!(
                    timestamp_signature_algorithm(&signer, &key),
                    Err(VerificationErrorKind::DecodeError(_))
                ),
                "{parameters:02x?}"
            );
        }

        Ok(())
    }

    #[test]
    fn pss_profiles_reject_unsupported_and_inconsistent_parameters() -> TestResult {
        let mut sd = decode(PS256)?;
        let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();

        for parameters in [
            vec![0x30, 0],
            pss("1.3.14.3.2.26", "1.3.14.3.2.26", 20, None)?,
            pss("2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.4", 28, None)?,
            pss(SHA384, SHA384, 48, None)?,
            pss(SHA256, SHA384, 32, None)?,
            pss(SHA256, SHA256, 0, None)?,
            pss(SHA256, SHA256, 33, None)?,
            pss(SHA256, SHA256, 32, Some(2))?,
            tlv(0x30, &tlv(0xa0, &hash_algorithm(SHA256)?)),
            tlv(
                0x30,
                &[
                    tlv(0xa0, &hash_algorithm(SHA256)?),
                    tlv(
                        0xa1,
                        &der::Encode::to_der(&algorithm("1.2.3.4", Some(hash_algorithm(SHA256)?))?)
                            .required()?,
                    ),
                    tlv(0xa2, &tlv(2, &[32])),
                ]
                .concat(),
            ),
        ] {
            let Ok(parameters_value) = Any::from_der(&parameters) else {
                assert!(Any::from_der(&parameters).is_err());
                continue;
            };
            signer.signature_algorithm.parameters = Some(parameters_value);

            assert!(
                matches!(
                    timestamp_signature_algorithm(&signer, &key_algorithm(&sd)?),
                    Err(VerificationErrorKind::UnsupportedAlgorithm)
                ),
                "{parameters:02x?}"
            );

            sd.signer_infos = SignerInfos(vec![signer.clone()].try_into()?);
            let error = verify(&encode(&sd)?).err().required()?;

            assert_eq!(error.stage, VerificationStage::SignatureAlgorithm);
            assert_eq!(error.kind, VerificationErrorKind::UnsupportedAlgorithm);
        }

        Ok(())
    }

    #[test]
    fn pss_parameter_defaults_and_null_or_absent_hash_parameters() -> TestResult {
        for (hash, salt) in [(SHA256, 32), (SHA384, 48), (SHA512, 64)] {
            let sd = decode(PS256)?;

            let key = key_algorithm(&sd)?;

            let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();

            signer.digest_alg = algorithm(hash, None)?;
            signer.signature_algorithm = algorithm(RSA_PSS, Some(pss(hash, hash, salt, None)?))?;

            assert!(timestamp_signature_algorithm(&signer, &key).is_ok());

            let hash_der = der::Encode::to_der(&algorithm(hash, None)?).required()?;

            let fields = [
                tlv(0xa0, &hash_der),
                tlv(
                    0xa1,
                    &der::Encode::to_der(&algorithm(MGF1, Some(hash_der))?).required()?,
                ),
                tlv(0xa2, &tlv(2, &[salt])),
            ]
            .concat();

            signer.signature_algorithm.parameters = Some(Any::from_der(&tlv(0x30, &fields))?);

            assert!(timestamp_signature_algorithm(&signer, &key).is_ok());
        }

        let defaults = pss_parameters(&Any::from_der(&[0x30, 0])?).required()?;

        assert_eq!(defaults.hash, "1.3.14.3.2.26");
        assert_eq!(defaults.mgf_hash, "1.3.14.3.2.26");
        assert_eq!(defaults.salt_length, 20);
        assert_eq!(defaults.trailer, 1);

        Ok(())
    }

    #[test]
    fn pss_actual_salt_must_match_the_declared_profile() -> TestResult {
        for token in [
            include_bytes!("../../tests/fixtures/time_stamp/ps256-salt0.tst").as_slice(),
            include_bytes!("../../tests/fixtures/time_stamp/ps256-saltmax.tst").as_slice(),
        ] {
            let error = verify(token).err().required()?;

            assert_eq!(error.stage, VerificationStage::SignatureAlgorithm);
            assert_eq!(error.kind, VerificationErrorKind::UnsupportedAlgorithm);

            let mut sd = decode(token)?;
            let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();
            signer.signature_algorithm = algorithm(RSA_PSS, Some(pss(SHA256, SHA256, 32, None)?))?;
            sd.signer_infos = SignerInfos(vec![signer].try_into()?);
            let error = verify(&encode(&sd)?).err().required()?;

            assert_eq!(error.stage, VerificationStage::Signature);
            assert_eq!(error.kind, VerificationErrorKind::SignatureMismatch);
        }

        Ok(())
    }

    #[test]
    fn pss_actual_hash_must_match_the_declared_profile() -> TestResult {
        let sd = decode(PS384)?;
        let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();
        signer.digest_alg = algorithm(SHA256, None)?;
        signer.signature_algorithm = algorithm(RSA_PSS, Some(pss(SHA256, SHA256, 32, None)?))?;
        let key = &certificate(&sd)?.tbs_certificate.subject_public_key_info;
        let signature_algorithm =
            timestamp_signature_algorithm(&signer, &key_algorithm(&sd)?).required()?;

        let tbs = signed_attributes_digested_content(&signer)
            .required()?
            .required()?;

        let signature =
            OctetString::new(bytes::Bytes::copy_from_slice(signer.signature.as_bytes()));

        assert!(validate_timestamp_sig(
            &signature_algorithm,
            &bcder::Oid::from_str(SHA256).required()?,
            &signature,
            &tbs,
            &x509_cert::der::Encode::to_der(key).required()?,
        )
        .is_err());

        Ok(())
    }

    #[test]
    fn pss_spki_restrictions_and_key_compatibility() -> TestResult {
        let sd = decode(PS256)?;
        let signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();

        for parameters in [
            None,
            Some(pss(SHA256, SHA256, 32, None)?),
            Some(pss(SHA256, SHA256, 20, None)?),
        ] {
            let key = algorithm(RSA_PSS, parameters.clone())?;

            assert!(timestamp_signature_algorithm(&signer, &key).is_ok());

            let mut changed = sd.clone();

            change_certificate(&mut changed, |cert| {
                cert.tbs_certificate.subject_public_key_info.algorithm =
                    x509_cert::der::Decode::from_der(&key.to_der()?)?;

                Ok(())
            })?;

            verify(&encode(&changed)?)?;
        }

        for parameters in [
            vec![0x30, 0],
            pss(SHA384, SHA384, 48, None)?,
            pss(SHA256, SHA384, 32, None)?,
            pss(SHA256, SHA256, 33, None)?,
            pss(SHA256, SHA256, 32, Some(2))?,
            vec![5, 0],
        ] {
            assert!(
                timestamp_signature_algorithm(&signer, &algorithm(RSA_PSS, Some(parameters))?)
                    .is_err()
            );
        }

        for incompatible in [EC_PUBLIC_KEY, "1.3.101.112"] {
            assert!(
                timestamp_signature_algorithm(&signer, &algorithm(incompatible, None)?).is_err()
            );
        }

        let legacy = decode(PKCS1)?;

        assert!(timestamp_signature_algorithm(
            legacy.signer_infos.0.iter().collect::<Vec<_>>()[0],
            &algorithm(RSA_PSS, None)?,
        )
        .is_err());

        Ok(())
    }

    #[test]
    fn both_signer_lookup_sites_accept_ski_and_preserve_issuer_serial() -> TestResult {
        let mut sd = decode(PS256)?;

        let expected = signer_certificate_from_token(PS256)
            .required()?
            .required()?;

        verify(PS256)?;

        let extension = certificate(&sd)?
            .tbs_certificate
            .extensions
            .as_ref()
            .required()?
            .iter()
            .find(|extension| extension.extn_id.to_string() == "2.5.29.14")
            .required()?
            .extn_value
            .clone();

        let identifier = DerOctetString::from_der(extension.as_bytes()).required()?;

        let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();
        signer.version = cms::content_info::CmsVersion::V3;
        signer.sid = SignerIdentifier::SubjectKeyIdentifier(identifier.clone().into());
        sd.signer_infos = SignerInfos(vec![signer.clone()].try_into()?);
        let token = encode(&sd)?;

        assert_eq!(
            signer_certificate_from_token(&token).required()?,
            Some(expected)
        );

        verify(&token)?;

        for value in [
            None,
            Some(vec![4, 1, 0]),
            Some(identifier.as_bytes().to_vec()),
            Some(vec![4, 20, 1]),
            Some(vec![5, 0]),
            Some([extension.as_bytes().to_vec(), vec![5, 0]].concat()),
        ] {
            let mut changed = sd.clone();

            change_certificate(&mut changed, |cert| {
                let extensions = cert.tbs_certificate.extensions.as_mut().required()?;

                if let Some(value) = value {
                    let extension = extensions
                        .iter_mut()
                        .find(|extension| extension.extn_id.to_string() == "2.5.29.14")
                        .required()?;

                    extension.extn_value = x509_cert::der::asn1::OctetString::new(value)?;
                } else {
                    extensions.retain(|extension| extension.extn_id.to_string() != "2.5.29.14");
                }

                Ok(())
            })?;

            let token = encode(&changed)?;

            assert!(signer_certificate_from_token(&token).required()?.is_none());

            let error = verify(&token).err().required()?;

            assert_eq!(error.stage, VerificationStage::SignerIdentifier);
            assert_eq!(error.kind, VerificationErrorKind::NoMatchingCertificate);
        }

        signer.sid = SignerIdentifier::SubjectKeyIdentifier(
            DerOctetString::new(extension.as_bytes())?.into(),
        );
        sd.signer_infos = SignerInfos(vec![signer].try_into()?);
        let token = encode(&sd)?;

        assert!(signer_certificate_from_token(&token).required()?.is_none());

        let error = verify(&token).err().required()?;

        assert_eq!(error.stage, VerificationStage::SignerIdentifier);
        assert_eq!(error.kind, VerificationErrorKind::NoMatchingCertificate);

        Ok(())
    }

    #[test]
    fn valid_signature_does_not_establish_message_imprint() -> TestResult {
        let parsed = ParsedTimestamp::parse(PS256)?;
        let signed = parsed.verify_signatures().next().required()??;

        let error = signed
            .verify_message_imprint(b"not the timestamped message")
            .err()
            .required()?;

        assert_eq!(error.stage, VerificationStage::MessageImprint);

        assert_eq!(error.kind, VerificationErrorKind::InvalidData);

        Ok(())
    }

    #[test]
    fn valid_timestamp_cryptography_does_not_validate_certificate_signature_or_profile(
    ) -> TestResult {
        let mut sd = decode(PS256)?;

        change_certificate(&mut sd, |cert| {
            cert.signature =
                x509_cert::der::asn1::BitString::from_bytes(&vec![
                    0;
                    cert.signature.raw_bytes().len()
                ])?;
            cert.tbs_certificate.extensions = None;

            Ok(())
        })?;

        // Issuer/serial lookup and CMS cryptography do not validate the certificate.
        verify(&encode(&sd)?)?;

        Ok(())
    }
}

#[cfg(test)]
mod signed_attrs_tests {
    use super::*;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const DATA: &[u8] = b"some sample content to sign";
    const FORGED_DATA: &[u8] = b"attacker-controlled content";
    const TOKEN: &[u8] =
        include_bytes!("../../tests/fixtures/time_stamp/unsorted_signed_attrs.tst");

    // Fixed variant of TOKEN, signed once with the same fixture key over DER-sorted
    // attributes. Tests need no signing provider, private key or runtime randomness.
    const SORTED_TOKEN: &[u8] =
        include_bytes!("../../tests/fixtures/time_stamp/sorted_signed_attrs.tst");

    fn required<T>(value: Option<T>) -> TestResult<T> {
        value.ok_or_else(|| std::io::Error::other("missing timestamp test fixture field").into())
    }

    fn any(bytes: &[u8]) -> TestResult<AnyRef<'_>> {
        Ok(AnyRef::from_der(bytes)?)
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();

        if len < 0x80 {
            out.push(len as u8);
        } else {
            let length: Vec<_> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|byte| *byte == 0)
                .collect();

            out.push(0x80 | length.len() as u8);

            out.extend_from_slice(&length);
        }

        out.extend_from_slice(body);
        out
    }

    fn tlv_of(item: &AnyRef<'_>) -> TestResult<Vec<u8>> {
        Ok(item.to_der()?)
    }

    // Re-encoding SignedData through the CMS codec would silently sort the signed attributes.
    // Rebuild only the envelope, retaining the exact received SignerInfo encodings.
    fn rebuild_token(
        token: &[u8],
        content: Option<&[u8]>,
        signer_infos: &[Vec<u8>],
    ) -> TestResult<Vec<u8>> {
        let outer = any(token)?;
        let ci = required(timestamp_asn1_children(outer.value()))?;
        let sd = any(ci[1].value())?;
        let sd_items = required(timestamp_asn1_children(sd.value()))?;
        let (_, head) = required(sd_items.split_last())?;
        let mut sd_body = Vec::new();

        for (index, item) in head.iter().enumerate() {
            if let (2, Some(content)) = (index, content) {
                let eci = required(timestamp_asn1_children(item.value()))?;
                let mut body = tlv_of(&eci[0])?;
                body.extend(tlv(0xa0, &tlv(0x04, content)));
                sd_body.extend(tlv(0x30, &body));
            } else {
                sd_body.extend(tlv_of(item)?);
            }
        }

        sd_body.extend(tlv(0x31, &signer_infos.concat()));
        let mut ci_body = tlv_of(&ci[0])?;
        ci_body.extend(tlv(0xa0, &tlv(0x30, &sd_body)));

        Ok(tlv(0x30, &ci_body))
    }

    fn original_signer_info(token: &[u8]) -> TestResult<Vec<u8>> {
        let (_, bytes) = required(signed_data_and_bytes_from_time_stamp_response(token)?)?;
        let entries = required(received_signer_infos(&bytes))?;

        tlv_of(required(entries.first())?)
    }

    fn replace_hash(bytes: &mut [u8], old: &[u8], new: &[u8]) {
        let positions: Vec<_> = bytes
            .windows(old.len())
            .enumerate()
            .filter_map(|(index, window)| (window == old).then_some(index))
            .collect();

        assert_eq!(positions.len(), 1);

        assert_eq!(old.len(), new.len());

        let start = positions[0];
        bytes[start..start + old.len()].copy_from_slice(new);
    }

    // Modify the imprint and messageDigest without the TSA key, retaining the
    // genuine signature. An optional original signer carries the same signature.
    fn forged_token(
        token: &[u8],
        keep_original: bool,
        original_first: bool,
    ) -> TestResult<Vec<u8>> {
        use sha2::Digest;

        let sd = required(signed_data_from_time_stamp_response(token)?)?;
        let original_content = required(sd.encap_content_info.econtent)?
            .as_bytes()
            .to_vec();
        let mut forged_content = original_content.clone();

        replace_hash(
            &mut forged_content,
            &Sha256::digest(DATA),
            &Sha256::digest(FORGED_DATA),
        );

        let original = original_signer_info(token)?;
        let mut forged = original.clone();

        replace_hash(
            &mut forged,
            &Sha256::digest(&original_content),
            &Sha256::digest(&forged_content),
        );

        let mut signers = vec![forged];

        if keep_original {
            signers.push(original);

            if original_first {
                signers.reverse();
            }
        }

        rebuild_token(token, Some(&forged_content), &signers)
    }

    fn assert_crypto_verified(token: &[u8]) -> TestResult {
        let parsed = ParsedTimestamp::parse(token)?;
        let mut candidates = parsed.verify_signatures();
        let signed = required(candidates.next())??;
        let verified = signed.verify_message_imprint(DATA)?;

        assert!(!verified.signature().signer_certificate().is_empty());
        assert!(candidates.next().is_none());

        // Neither successful stage establishes certificate profile, chain or trust.
        Ok(())
    }

    fn assert_duplicate_rejected(token: &[u8]) -> TestResult {
        let error = required(ParsedTimestamp::parse(token).err())?;

        assert_eq!(error.stage, VerificationStage::DuplicateSigners);
        assert!(matches!(error.kind, VerificationErrorKind::DecodeError(_)));

        Ok(())
    }

    #[test]
    fn verifies_signed_attributes_in_encoded_order() -> TestResult {
        let (sd, bytes) = required(signed_data_and_bytes_from_time_stamp_response(TOKEN)?)?;
        let signers = sd.signer_infos.0.iter().collect::<Vec<_>>();
        let signer = required(signers.first())?;
        let raw = required(received_signer_infos(&bytes))?;
        let encoded = required(received_signed_attributes(&raw, signer))?;
        let sorted = der::Encode::to_der(required(signer.signed_attrs.as_ref())?)?;

        assert_ne!(encoded, sorted);
        assert_crypto_verified(TOKEN)
    }

    #[test]
    fn verifies_signed_attributes_in_timestamp_response() -> TestResult {
        let mut response = tlv(0x30, &tlv(0x02, &[0]));
        response.extend_from_slice(TOKEN);
        assert_crypto_verified(&tlv(0x30, &response))
    }

    #[test]
    fn verifies_der_sorted_signed_attributes() -> TestResult {
        let (sd, bytes) = required(signed_data_and_bytes_from_time_stamp_response(
            SORTED_TOKEN,
        )?)?;

        let signers = sd.signer_infos.0.iter().collect::<Vec<_>>();
        let signer = required(signers.first())?;
        let raw = required(received_signer_infos(&bytes))?;

        assert_eq!(
            required(received_signed_attributes(&raw, signer))?,
            der::Encode::to_der(required(signer.signed_attrs.as_ref())?)?
        );

        assert_crypto_verified(SORTED_TOKEN)
    }

    #[test]
    fn rejects_token_with_duplicated_signature() -> TestResult {
        for token in [TOKEN, SORTED_TOKEN] {
            // The unmodified token must verify; duplicated signers alone cause the
            // rejection, including the sorted-input DER fallback regression.
            assert_crypto_verified(token)?;
            let signer = original_signer_info(token)?;
            assert_duplicate_rejected(&rebuild_token(token, None, &[signer.clone(), signer])?)?;
        }

        Ok(())
    }

    #[test]
    fn rejects_forged_timestamp_with_copied_signature() -> TestResult {
        for original in [TOKEN, SORTED_TOKEN] {
            for original_first in [false, true] {
                let token = forged_token(original, true, original_first)?;
                let sd = required(signed_data_from_time_stamp_response(&token)?)?;
                let mut matching_digests = 0;

                for signer in sd.signer_infos.0.iter().collect::<Vec<_>>() {
                    if verify_attribute_digest(signer, &sd).is_ok() {
                        matching_digests += 1;
                    }
                }

                // The forged messageDigest matches its forged content, so rejection
                // must happen for ambiguity, not merely a content digest mismatch.
                assert_eq!(matching_digests, 1);
                assert_duplicate_rejected(&token)?;
            }
        }

        Ok(())
    }

    #[test]
    fn rejects_forged_timestamp_with_only_modified_signer() -> TestResult {
        for original in [TOKEN, SORTED_TOKEN] {
            let token = forged_token(original, false, false)?;
            let parsed = ParsedTimestamp::parse(&token)?;
            let signers = parsed.signed_data.signer_infos.0.iter().collect::<Vec<_>>();
            let signer = required(signers.first())?;
            verify_attribute_digest(signer, &parsed.signed_data)?;

            // The attacker also supplied the right imprint for its own data.
            let tst = required(tst_info_from_signed_data(&parsed.signed_data)?)?;
            let mut hasher = DigestAlgorithm::Sha256.digester();
            hasher.update(FORGED_DATA);

            assert_eq!(
                tst.message_imprint.hashed_message.to_bytes(),
                hasher.finish().as_ref()
            );

            let mut candidates = parsed.verify_signatures();
            let error = required(required(candidates.next())?.err())?;

            assert_eq!(error.stage, VerificationStage::Signature);
            assert_eq!(error.kind, VerificationErrorKind::SignatureMismatch);
            assert!(candidates.next().is_none());
        }

        Ok(())
    }

    #[test]
    fn detects_duplicate_signatures_without_raw_signer_infos() -> TestResult {
        for original in [TOKEN, SORTED_TOKEN] {
            let genuine = required(signed_data_from_time_stamp_response(original)?)?;

            assert!(!has_duplicate_signatures(&genuine, None));

            let token = forged_token(original, true, false)?;
            let forged = required(signed_data_from_time_stamp_response(&token)?)?;

            assert!(has_duplicate_signatures(&forged, None));
        }

        Ok(())
    }

    #[test]
    fn locates_unsorted_attributes_with_subject_key_identifier() -> TestResult {
        let sd = required(signed_data_from_time_stamp_response(TOKEN)?)?;
        let certificates = required(sd.certificates.as_ref())?;
        let encoded = required(certificates.iter().next())?.to_der()?;
        let (_, certificate) = x509_parser::parse_x509_certificate(&encoded)?;
        let extension = required(
            certificate
                .extensions()
                .iter()
                .find(|extension| extension.oid.to_id_string() == "2.5.29.14"),
        )?;
        let ski = DerOctetString::from_der(extension.value)?;
        let original = original_signer_info(TOKEN)?;
        let raw_signer = any(&original)?;
        let fields = required(timestamp_asn1_children(raw_signer.value()))?;
        let mut body = tlv(0x02, &[3]);
        body.extend(tlv(0x80, ski.as_bytes()));

        for field in &fields[2..] {
            body.extend(tlv_of(field)?);
        }

        let token = rebuild_token(TOKEN, None, &[tlv(0x30, &body)])?;
        let (sd, bytes) = required(signed_data_and_bytes_from_time_stamp_response(&token)?)?;
        let signers = sd.signer_infos.0.iter().collect::<Vec<_>>();
        let signer = required(signers.first())?;

        assert!(matches!(
            signer.sid,
            SignerIdentifier::SubjectKeyIdentifier(_)
        ));

        let raw = required(received_signer_infos(&bytes))?;

        assert_ne!(
            required(received_signed_attributes(&raw, signer))?,
            der::Encode::to_der(required(signer.signed_attrs.as_ref())?)?
        );

        assert_eq!(
            signer_certificate_from_token(&token)?,
            signer_certificate_from_token(TOKEN)?
        );

        assert_crypto_verified(&token)
    }

    #[test]
    fn rejects_encoded_attributes_that_differ_from_signer_info() -> TestResult {
        let (sd, bytes) = required(signed_data_and_bytes_from_time_stamp_response(TOKEN)?)?;
        let raw = required(received_signer_infos(&bytes))?;
        let signers = sd.signer_infos.0.iter().collect::<Vec<_>>();
        let mut signer = (*required(signers.first())?).clone();

        assert!(received_signed_attributes(&raw, &signer).is_some());

        let attrs = required(signer.signed_attrs.take())?;
        let mut attrs: Vec<_> = attrs.iter().cloned().collect();
        required(attrs.pop())?;
        signer.signed_attrs = Some(attrs.try_into()?);

        assert!(received_signed_attributes(&raw, &signer).is_none());

        Ok(())
    }

    #[test]
    fn legacy_cms_decoder_preserves_signed_attribute_signature_input() -> TestResult {
        use bcder::{decode::Constructed, encode::Values, Mode};

        use crate::asn1::rfc5652::{ContentInfo, SignedData, SignerInfo};

        for token in [TOKEN, SORTED_TOKEN] {
            let original = original_signer_info(token)?;
            let raw_signer = any(&original)?;
            let fields = required(timestamp_asn1_children(raw_signer.value()))?;

            let body: Vec<_> = fields
                .iter()
                .enumerate()
                .filter(|(index, _)| *index != 3)
                .map(|(_, field)| tlv_of(field))
                .collect::<TestResult<Vec<_>>>()?
                .concat();

            // This variant exercises codec behavior only, not signature validity.
            let without_attrs = rebuild_token(token, None, &[tlv(0x30, &body)])?;

            for (has_attrs, token) in [(true, token), (false, without_attrs.as_slice())] {
                let content = required(Constructed::decode(
                    token,
                    Mode::Der,
                    ContentInfo::take_opt_from,
                )?)?;

                let legacy = Constructed::decode(
                    content.content.as_slice(),
                    Mode::Der,
                    SignedData::take_from,
                )?;

                let (current, bytes) =
                    required(signed_data_and_bytes_from_time_stamp_response(token)?)?;

                assert_eq!(legacy.signer_infos.len(), 1);

                assert_eq!(legacy.digest_algorithms.len(), 1);

                let signers = current.signer_infos.0.iter().collect::<Vec<_>>();
                let signer = required(signers.first())?;
                let raw = required(received_signer_infos(&bytes))?;

                let expected = if has_attrs {
                    Some(required(received_signed_attributes(&raw, signer))?)
                } else {
                    assert!(signed_attributes_digested_content(signer)?.is_none());
                    None
                };

                let mut legacy_signer = required(legacy.signer_infos.first())?.clone();

                assert_eq!(
                    legacy_signer.signed_attributes_digested_content()?,
                    expected
                );

                legacy_signer.signed_attributes_data = None;

                if has_attrs {
                    // Captured input is lossless; regenerating it uses the legacy
                    // encoder's extra primitive SEQUENCE wrapper.
                    assert_ne!(
                        legacy_signer.signed_attributes_digested_content()?,
                        expected
                    );
                } else {
                    assert!(legacy_signer
                        .signed_attributes_digested_content()?
                        .is_none());
                }

                let mut encoded = Vec::new();

                legacy_signer
                    .encode_ref()
                    .write_encoded(Mode::Der, &mut encoded)?;

                let roundtrip =
                    Constructed::decode(encoded.as_slice(), Mode::Der, SignerInfo::take_opt_from);

                if has_attrs {
                    assert!(roundtrip.is_err());
                } else {
                    let roundtrip = required(roundtrip?)?;

                    assert_eq!(roundtrip.signature, legacy_signer.signature);
                    assert_eq!(roundtrip.sid, legacy_signer.sid);
                    assert_eq!(roundtrip.signed_attributes_digested_content()?, expected);
                }
            }
        }

        Ok(())
    }
}
