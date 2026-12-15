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

//! Deterministic OCSP discovery, request encoding, and response verification.
//!
//! Parsed statuses are claims, not acceptance decisions. A verified signature
//! authenticates the responder and its claims, not its authority, profile,
//! trust, or freshness. The host selects roles, policy, and time, and commits
//! its own diagnostics only after accepting the responder. No I/O is performed.

use std::str::FromStr;

use c2pa_raw_crypto::RawSignatureValidationError;
use der::{
    asn1::{Any, Int, ObjectIdentifier, OctetString},
    Decode, Encode, SliceReader,
};
use sha1::Digest;
use thiserror::Error;
use time::OffsetDateTime;
use x509_parser::{
    der_parser::{oid, Oid},
    extensions::{GeneralName, ParsedExtension},
    prelude::{FromDer, X509Certificate},
};

use crate::{
    ocsp::asn1::{
        BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponseStatus, Request,
        ResponderId, TbsRequest,
    },
    x509::{chain::ParsedChain, ParsedCertificate},
};

mod asn1;

pub mod acquisition;
pub mod checking;

const SHA1_OID: &str = "1.3.14.3.2.26";
const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
const SHA384_OID: &str = "2.16.840.1.101.3.4.2.2";
const SHA512_OID: &str = "2.16.840.1.101.3.4.2.3";

const AUTHORITY_INFO_ACCESS_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .1 .1);
const AD_OCSP_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .48 .1);

/// A failure to discover OCSP responder URI facts in a parsed certificate.
#[derive(Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// Duplicate extensions make the extension map ambiguous.
    #[error("Duplicate certificate extensions")]
    DuplicateExtensions,

    /// The authority information access extension could not be decoded.
    #[error("Malformed authority information access extension")]
    MalformedAuthorityInfoAccess,
}

impl ParsedCertificate<'_> {
    /// Return OCSP URI facts in certificate order, preserving duplicates.
    ///
    /// Missing or empty AIA, or AIA without OCSP URIs, returns an empty vector.
    /// URI syntax, schemes, responder selection, and transport remain host decisions.
    /// Discovery establishes no certificate authenticity, responder authority, or trust.
    pub fn ocsp_responder_uris(&self) -> Result<Vec<String>, DiscoveryError> {
        let extensions = self
            .parsed()
            .extensions_map()
            .map_err(|_| DiscoveryError::DuplicateExtensions)?;

        let Some(extension) = extensions.get(&AUTHORITY_INFO_ACCESS_OID) else {
            return Ok(Vec::new());
        };

        let ParsedExtension::AuthorityInfoAccess(aia) = extension.parsed_extension() else {
            return Err(DiscoveryError::MalformedAuthorityInfoAccess);
        };

        Ok(aia
            .accessdescs
            .iter()
            .filter_map(|description| match description.access_location {
                GeneralName::URI(uri) if description.access_method == AD_OCSP_OID => {
                    Some(uri.to_owned())
                }
                _ => None,
            })
            .collect())
    }
}

/// A failure to decode certificate inputs or encode an OCSP request.
#[derive(Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum RequestError {
    /// The subject certificate could not be decoded by the request codec.
    #[error("Malformed OCSP subject certificate")]
    MalformedSubject,

    /// The issuer certificate could not be decoded by the request codec.
    #[error("Malformed OCSP issuer certificate")]
    MalformedIssuer,

    /// The issuer name or request could not be DER encoded.
    #[error("Could not encode OCSP request")]
    Encoding,
}

/// Encode one unsigned, nonce-free OCSP request using a SHA-1 CertID.
///
/// The issuer name is DER re-encoded and the issuer key's raw bit-string bytes
/// are hashed, preserving the migrated SDK request codec's signed serial
/// semantics. Inputs must contain one complete certificate without trailing
/// bytes. SHA-1 parameters are explicitly NULL for responder compatibility.
/// This does not check issuer linkage, certificate authorization, or trust.
/// Hosts select the certificate pair and own URI/HTTP encoding and all policy;
/// constructing a request is not evidence of a valid response or status.
pub fn request_der(subject_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>, RequestError> {
    CertificateIdInputs::from_der(subject_der, issuer_der)?.request_der()
}

struct CertificateIdInputs {
    serial: Vec<u8>,
    issuer_name: Vec<u8>,
    issuer_key: Vec<u8>,
}

impl CertificateIdInputs {
    fn request_der(&self) -> Result<Vec<u8>, RequestError> {
        let algorithm = ObjectIdentifier::new_unwrap(SHA1_OID);
        let req_cert = CertId {
            issuer_name_hash: OctetString::new(
                hash_by_oid(&algorithm, &self.issuer_name).ok_or(RequestError::Encoding)?,
            )
            .map_err(|_| RequestError::Encoding)?,
            issuer_key_hash: OctetString::new(
                hash_by_oid(&algorithm, &self.issuer_key).ok_or(RequestError::Encoding)?,
            )
            .map_err(|_| RequestError::Encoding)?,
            serial_number: Int::new(&self.serial).map_err(|_| RequestError::MalformedSubject)?,
            hash_algorithm: spki::AlgorithmIdentifierOwned {
                oid: algorithm,
                parameters: Some(Any::null()),
            },
        };

        let request = OcspRequest {
            tbs_request: TbsRequest {
                version: None,
                requestor_name: None,
                request_list: vec![Request {
                    req_cert,
                    single_request_extensions: None,
                }],
                request_extensions: None,
            },
            optional_signature: None,
        };

        request.to_der().map_err(|_| RequestError::Encoding)
    }

    fn from_der(subject_der: &[u8], issuer_der: &[u8]) -> Result<Self, RequestError> {
        let (remaining, subject) =
            X509Certificate::from_der(subject_der).map_err(|_| RequestError::MalformedSubject)?;

        if !remaining.is_empty() {
            return Err(RequestError::MalformedSubject);
        }

        let (remaining, issuer) =
            X509Certificate::from_der(issuer_der).map_err(|_| RequestError::MalformedIssuer)?;

        if !remaining.is_empty() {
            return Err(RequestError::MalformedIssuer);
        }

        Self::from_certificates(&subject, &issuer)
    }

    fn from_certificates(
        subject: &X509Certificate<'_>,
        issuer: &X509Certificate<'_>,
    ) -> Result<Self, RequestError> {
        Ok(Self {
            serial: subject.raw_serial().to_vec(),
            issuer_name: crate::asn1::canonical_name_der(issuer.subject().as_raw())
                .map_err(|_| RequestError::Encoding)?,
            issuer_key: issuer.public_key().subject_public_key.data.to_vec(),
        })
    }
}

/// A failure to interpret the response or its signature algorithm.
#[derive(Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ParseError {
    /// The response envelope or basic response could not be decoded.
    #[error("Malformed OCSP response")]
    MalformedResponse,

    /// The responder did not report successful processing.
    #[error("OCSP response was not successful")]
    UnsuccessfulResponse,

    /// A successful response contained no response bytes.
    #[error("Missing OCSP response bytes")]
    MissingResponse,

    /// The signature algorithm is not supported by the existing OCSP verifier.
    #[error("Unsupported OCSP signature algorithm")]
    UnsupportedAlgorithm,
}

/// A failure to authenticate a response's signer.
#[derive(Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum VerificationError {
    /// An opaque embedded certificate could not be decoded; ignore the response.
    #[error("Invalid embedded OCSP certificate")]
    InvalidEmbeddedCertificate,

    /// A candidate certificate could not be decoded or encoded.
    #[error("Invalid certificate detected")]
    InvalidCertificate,

    /// No embedded signer matched and no issuing certificate was supplied.
    #[error("Missing issuing certificate")]
    MissingIssuer,

    /// Responder identification, issuance, or signature verification failed.
    #[error("Unauthenticated OCSP response")]
    UnauthenticatedResponse,
}

/// An uninterpretable time in a matching single response.
#[derive(Debug, Eq, Error, PartialEq)]
#[error("Invalid OCSP status time")]
pub struct InvalidStatusTime;

/// A decoded response carrying no authenticity or acceptance guarantee.
pub struct ParsedOcspResponse<'response_der> {
    /// Host-supplied original encoding.
    der: &'response_der [u8],

    /// Private decoded claims, including embedded candidate certificates.
    basic: BasicOcspResponse,

    /// Existing OCSP signature algorithm and paired digest.
    signature_algorithm: bcder::Oid,

    /// Digest selected by the existing signature compatibility mapping.
    hash_algorithm: bcder::Oid,

    /// Received TBS input, not the entire response envelope.
    signed_data: Vec<u8>,
}

impl<'response_der> ParsedOcspResponse<'response_der> {
    /// Decode a response without verifying its claims.
    ///
    /// Preserves the SDK's envelope and algorithm compatibility, including its
    /// basic-response decoding without an additional response-type selector.
    pub fn from_der(der: &'response_der [u8]) -> Result<Self, ParseError> {
        let response = asn1::Response::decode(
            &mut SliceReader::new(der).map_err(|_| ParseError::MalformedResponse)?,
        )
        .map_err(|_| ParseError::MalformedResponse)?;

        if response.response_status != OcspResponseStatus::Successful {
            return Err(ParseError::UnsuccessfulResponse);
        }

        let bytes = response.response_bytes.ok_or(ParseError::MissingResponse)?;

        let (basic, signed_data) =
            BasicOcspResponse::decode_with_signed_data(bytes.response.as_bytes())
                .map_err(|_| ParseError::MalformedResponse)?;

        let signed_data = signed_data.to_vec();

        if basic.signature.as_bytes().is_none() {
            return Err(ParseError::MalformedResponse);
        }

        let signature_algorithm = bcder::Oid::from_str(&basic.signature_algorithm.oid.to_string())
            .map_err(|_| ParseError::UnsupportedAlgorithm)?;

        let hash_algorithm = hash_alg_for_sig_alg(&basic.signature_algorithm.oid)
            .ok_or(ParseError::UnsupportedAlgorithm)?;

        Ok(Self {
            der,
            basic,
            signature_algorithm,
            hash_algorithm,
            signed_data,
        })
    }

    /// Original unverified response encoding.
    pub fn response_der(&self) -> &'response_der [u8] {
        self.der
    }

    /// Inspect unverified claims; no status is authenticated by this iterator.
    pub fn claimed_responses(&self) -> impl Iterator<Item = SingleResponse<'_>> {
        self.basic
            .tbs_response_data
            .responses
            .iter()
            .map(|response| SingleResponse { response })
    }

    #[cfg(any(test, feature = "sdk-compat"))]
    pub(crate) fn verify_signature_legacy(
        self,
        signing_chain: &[Vec<u8>],
    ) -> Result<SignatureVerifiedOcspResponse<'response_der>, VerificationError> {
        let certificates = if let Some(certificates) = self.verify_embedded_responder()? {
            if signing_chain.get(1) == certificates.first()
                && !signing_chain
                    .first()
                    .is_some_and(|leaf| certificate_issued_by(leaf, &certificates[0]))
            {
                return Err(VerificationError::UnauthenticatedResponse);
            }

            certificates
        } else {
            let issuer_der = signing_chain
                .get(1)
                .ok_or(VerificationError::MissingIssuer)?;
            let (remaining, issuer) = X509Certificate::from_der(issuer_der)
                .map_err(|_| VerificationError::InvalidCertificate)?;

            if !remaining.is_empty() {
                return Err(VerificationError::InvalidCertificate);
            }

            if !signing_chain
                .first()
                .is_some_and(|leaf| certificate_issued_by(leaf, issuer_der))
            {
                return Err(VerificationError::UnauthenticatedResponse);
            }

            self.verify_issuer_signature(&issuer)?;
            signing_chain[1..].to_vec()
        };

        Ok(SignatureVerifiedOcspResponse {
            parsed: self,
            certificates,
        })
    }

    /// Authenticate a response using an already parsed signing chain.
    ///
    /// Reuses parsed leaf and issuer certificates without checking the signing
    /// chain's trust, profile, or validity. Embedded responder candidates remain
    /// unordered and untrusted. OCSP's existing strict certificate-encoding and
    /// direct-issuance checks also apply to SDK compatibility-parsed chains.
    ///
    /// If no embedded candidate authenticates, the signing leaf's issuer may
    /// sign directly, including without embedded certificates. Its direct
    /// issuance of the leaf and CA authority are checked in that case.
    /// Delegated role/profile checks remain host-side.
    pub fn verify_signature(
        self,
        signing_chain: &ParsedChain<'_>,
    ) -> Result<SignatureVerifiedOcspResponse<'response_der>, VerificationError> {
        let embedded = self.verify_embedded_responder()?;
        let issuer_der = signing_chain.certificates().nth(1);

        if embedded.is_none()
            || issuer_der
                == embedded
                    .as_ref()
                    .and_then(|certs| certs.first().map(Vec::as_slice))
        {
            let issuer_der = issuer_der.ok_or(VerificationError::MissingIssuer)?;

            // Fallback parse failures differ from rejection of an embedded issuer.
            let issuer = signing_chain
                .parsed_certificate(1)
                .ok()
                .filter(|issuer| issuer.parsed().as_ref().len() == issuer_der.len())
                .ok_or(if embedded.is_some() {
                    VerificationError::UnauthenticatedResponse
                } else {
                    VerificationError::InvalidCertificate
                })?;
            let leaf = signing_chain.leaf();

            if leaf.parsed().as_ref().len() != leaf.certificate_der().len()
                || !leaf.is_issued_by(issuer)
            {
                return Err(VerificationError::UnauthenticatedResponse);
            }

            if embedded.is_none() {
                self.verify_issuer_signature(issuer.parsed())?;
            }
        }

        let certificates = embedded.unwrap_or_else(|| {
            signing_chain
                .certificates()
                .skip(1)
                .map(<[u8]>::to_vec)
                .collect()
        });

        Ok(SignatureVerifiedOcspResponse {
            parsed: self,
            certificates,
        })
    }

    fn verify_embedded_responder(&self) -> Result<Option<Vec<Vec<u8>>>, VerificationError> {
        let mut certificates = self
            .basic
            .certs
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|cert| {
                cert.to_der()
                    .map_err(|_| VerificationError::InvalidCertificate)
            })
            .collect::<Result<Vec<_>, _>>()?;

        if certificates.iter().any(|der| {
            !X509Certificate::from_der(der).is_ok_and(|(remaining, _)| remaining.is_empty())
        }) {
            return Err(VerificationError::InvalidEmbeddedCertificate);
        }

        let signature = bcder::OctetString::new(bytes::Bytes::copy_from_slice(
            self.basic.signature.raw_bytes(),
        ));

        let responder_id = &self.basic.tbs_response_data.responder_id;

        let responder_index = certificates.iter().position(|der| {
            let Ok((_, cert)) = X509Certificate::from_der(der) else {
                return false;
            };

            responder_id_matches(responder_id, &cert)
                && self
                    .validate_signature_with_key(&signature, cert.public_key().raw)
                    .is_ok()
        });

        if let Some(index) = responder_index {
            let responder = certificates.remove(index);
            certificates.insert(0, responder);

            Ok(Some(certificates))
        } else {
            Ok(None)
        }
    }

    fn verify_issuer_signature(
        &self,
        issuer: &X509Certificate<'_>,
    ) -> Result<(), VerificationError> {
        if !responder_id_matches(&self.basic.tbs_response_data.responder_id, issuer) {
            return Err(VerificationError::UnauthenticatedResponse);
        }

        let signature = bcder::OctetString::new(bytes::Bytes::copy_from_slice(
            self.basic.signature.raw_bytes(),
        ));

        self.validate_signature_with_key(&signature, issuer.public_key().raw)
            .map_err(|_| VerificationError::UnauthenticatedResponse)
    }

    fn validate_signature_with_key(
        &self,
        signature: &bcder::OctetString,
        signing_key_der: &[u8],
    ) -> Result<(), RawSignatureValidationError> {
        if let Some(validator) = c2pa_raw_crypto::validator_for_sig_and_hash_algs(
            &c2pa_raw_crypto::Oid::new(self.signature_algorithm.as_ref()),
            &c2pa_raw_crypto::Oid::new(self.hash_algorithm.as_ref()),
        ) {
            validator
                .validate(&signature.to_bytes(), &self.signed_data, signing_key_der)
                .map_err(|e| RawSignatureValidationError::CryptoLibraryError(e.to_string()))
        } else {
            Err(RawSignatureValidationError::UnsupportedAlgorithm)
        }
    }
}

/// Responder-identifying, signature-verified evidence, not an accepted response.
///
/// Construction checks the response signature, not delegated authorization,
/// certificate profile/validity, path trust, freshness, or host acceptance.
pub struct SignatureVerifiedOcspResponse<'response_der> {
    /// Claims whose response signature was authenticated.
    parsed: ParsedOcspResponse<'response_der>,

    /// Authenticated responder first, followed by untrusted path candidates.
    certificates: Vec<Vec<u8>>,
}

impl<'response_der> SignatureVerifiedOcspResponse<'response_der> {
    /// Original response whose received TBS signature was authenticated.
    ///
    /// The verifier preserves the received TBS signature input; it
    /// does not promise canonical encoding of the original envelope.
    pub fn response_der(&self) -> &'response_der [u8] {
        self.parsed.der
    }

    /// Candidate path with the authenticated responder first.
    ///
    /// Remaining certificates are untrusted path-building input. For a direct
    /// issuer response this is the supplied signing chain without its leaf.
    pub fn responder_certificates(&self) -> &[Vec<u8>] {
        &self.certificates
    }

    /// Signature-authenticated `producedAt` claim; freshness remains unverified.
    pub fn produced_at(&self) -> OffsetDateTime {
        self.parsed.basic.tbs_response_data.produced_at.datetime
    }

    /// Authenticated claims whose serial and both issuer hashes match the host's
    /// supplied leaf and issuer. SHA-1 and SHA-256 CertIDs retain SDK support.
    ///
    /// Missing/malformed certificates and unsupported hash algorithms produce
    /// no matching claim, not a Good status. Binding does not prove trust or
    /// delegated authority. Status times are decoded lazily so the host can
    /// retain its existing error and time-filtering precedence.
    ///
    /// This compatibility entry point accepts raw chain inputs. Prefer
    /// [`Self::responses_for_chain`] to reuse a parsed signing chain.
    pub fn responses_for_certificate<'response>(
        &'response self,
        signing_chain: &'response [Vec<u8>],
    ) -> impl Iterator<Item = CertificateBoundResponse<'response>> {
        self.responses_with_inputs(move || {
            CertificateIdInputs::from_der(signing_chain.first()?, signing_chain.get(1)?).ok()
        })
    }

    /// Authenticated claims bound to the leaf and issuer of a parsed chain.
    ///
    /// Reuses the parsed certificates for serial and issuer-hash matching.
    /// Missing or malformed issuers produce no matching claim. No trust,
    /// delegated authority, freshness, or host acceptance is established.
    pub fn responses_for_chain<'response, 'chain_der>(
        &'response self,
        signing_chain: &'response ParsedChain<'chain_der>,
    ) -> impl Iterator<Item = CertificateBoundResponse<'response>>
           + use<'response, 'chain_der, 'response_der> {
        self.responses_with_inputs(move || {
            let issuer = signing_chain.parsed_certificate(1).ok()?;
            let leaf = signing_chain.leaf();

            if leaf.parsed().as_ref().len() != leaf.certificate_der().len()
                || issuer.parsed().as_ref().len() != issuer.certificate_der().len()
            {
                return None;
            }

            CertificateIdInputs::from_certificates(leaf.parsed(), issuer.parsed()).ok()
        })
    }

    fn responses_with_inputs<'response>(
        &'response self,
        mut prepare: impl FnMut() -> Option<CertificateIdInputs> + 'response,
    ) -> impl Iterator<Item = CertificateBoundResponse<'response>> + 'response {
        let mut inputs = None;

        self.parsed
            .basic
            .tbs_response_data
            .responses
            .iter()
            .filter(move |response| {
                inputs
                    .get_or_insert_with(&mut prepare)
                    .as_ref()
                    .is_some_and(|inputs| response.cert_id.matches_inputs(inputs))
            })
            .map(|response| CertificateBoundResponse {
                claim: SingleResponse { response },
            })
    }
}

/// A signature-authenticated claim bound to the supplied certificate's CertID.
///
/// This type cannot be constructed from a merely parsed claim. Binding checks
/// serial, issuer-name hash, and issuer-key hash, but grants no responder
/// authorization, profile validity, trust, freshness, or host acceptance.
pub struct CertificateBoundResponse<'claim> {
    /// Claim produced only by signature verification and CertID matching.
    claim: SingleResponse<'claim>,
}

impl CertificateBoundResponse<'_> {
    /// Inspect the authenticated, certificate-bound claims without accepting them.
    pub fn claims(&self) -> &SingleResponse<'_> {
        &self.claim
    }
}

/// A single response claim; authenticity depends on the iterator producing it.
pub struct SingleResponse<'claim> {
    /// Private decoded claim; the producing iterator establishes its provenance.
    response: &'claim asn1::SingleResponse,
}

/// The responder's claimed certificate status, not a host revocation verdict.
#[derive(Debug, Eq, PartialEq)]
pub enum ClaimedStatus {
    /// The responder claims the certificate is good.
    Good,

    /// The responder claims revocation at the supplied time.
    Revoked {
        /// Claimed revocation time, with existing whole-second compatibility.
        revocation_time: OffsetDateTime,

        /// RFC 5280 CRL reason code, if supplied; 8 is removeFromCRL.
        reason: Option<u8>,
    },

    /// The responder cannot determine the certificate status.
    Unknown,
}

impl SingleResponse<'_> {
    /// Decimal serial number claimed by this response.
    pub fn certificate_serial_number(&self) -> String {
        x509_parser::num_bigint::BigInt::from_signed_bytes_be(
            self.response.cert_id.serial_number.as_bytes(),
        )
        .to_string()
    }

    /// Claimed start time; fractional status times retain SDK rejection.
    pub fn this_update(&self) -> Result<OffsetDateTime, InvalidStatusTime> {
        status_time(&self.response.this_update)
    }

    /// Claimed end time, without applying a fallback or freshness rule.
    pub fn next_update(&self) -> Result<Option<OffsetDateTime>, InvalidStatusTime> {
        self.response
            .next_update
            .as_ref()
            .map(status_time)
            .transpose()
    }

    /// Decode the claimed status without applying signing-time policy.
    pub fn status(&self) -> Result<ClaimedStatus, InvalidStatusTime> {
        match &self.response.cert_status {
            CertStatus::Good(()) => Ok(ClaimedStatus::Good),
            CertStatus::Revoked(info) => Ok(ClaimedStatus::Revoked {
                revocation_time: status_time(&info.revocation_time)?,
                reason: info.revocation_reason.map(|reason| reason as u8),
            }),
            CertStatus::Unknown(()) => Ok(ClaimedStatus::Unknown),
        }
    }
}

fn status_time(time: &asn1::OcspGeneralizedTime) -> Result<OffsetDateTime, InvalidStatusTime> {
    if time.datetime.nanosecond() != 0 {
        return Err(InvalidStatusTime);
    }

    Ok(time.datetime)
}

#[cfg(any(test, feature = "sdk-compat"))]
pub(crate) fn certificate_issued_by(cert_der: &[u8], issuer_der: &[u8]) -> bool {
    let (Ok(cert), Ok(issuer)) = (
        ParsedCertificate::from_der(cert_der),
        ParsedCertificate::from_der(issuer_der),
    ) else {
        return false;
    };

    cert.is_issued_by(&issuer)
}

fn responder_id_matches(id: &ResponderId, cert: &X509Certificate<'_>) -> bool {
    match id {
        ResponderId::ByName(name) => name.to_der().is_ok_and(|name| {
            let expected = crate::asn1::canonical_name_der(cert.subject().as_raw());
            let actual = crate::asn1::canonical_name_der(&name);

            matches!((actual, expected), (Ok(actual), Ok(expected)) if actual == expected)
        }),
        ResponderId::ByKey(hash) => {
            hash.as_bytes()
                == sha1::Sha1::digest(&cert.public_key().subject_public_key.data).as_slice()
        }
    }
}

impl CertId {
    fn matches_inputs(&self, inputs: &CertificateIdInputs) -> bool {
        // serialNumber identifies the end-entity certificate.
        if x509_parser::num_bigint::BigInt::from_signed_bytes_be(self.serial_number.as_bytes())
            != x509_parser::num_bigint::BigInt::from_signed_bytes_be(&inputs.serial)
        {
            return false;
        }

        // issuerNameHash and issuerKeyHash are computed over the issuer using the
        // hash algorithm named in the response's certId (this matches how the OCSP
        // request is constructed in `ocsp/fetch.rs`).
        let Some(expected_name_hash) = hash_by_oid(&self.hash_algorithm.oid, &inputs.issuer_name)
        else {
            return false;
        };

        let Some(expected_key_hash) = hash_by_oid(&self.hash_algorithm.oid, &inputs.issuer_key)
        else {
            return false;
        };

        self.issuer_name_hash.as_bytes() == expected_name_hash.as_slice()
            && self.issuer_key_hash.as_bytes() == expected_key_hash.as_slice()
    }
}

fn hash_by_oid(alg: &ObjectIdentifier, data: &[u8]) -> Option<Vec<u8>> {
    match alg.to_string().as_str() {
        SHA1_OID => Some(sha1::Sha1::digest(data).to_vec()),
        SHA256_OID => Some(sha2::Sha256::digest(data).to_vec()),
        _ => None,
    }
}

fn hash_alg_for_sig_alg(sig_alg: &ObjectIdentifier) -> Option<bcder::Oid> {
    let hash = match sig_alg.to_string().as_str() {
        "1.2.840.10045.4.3.2" | "1.2.840.113549.1.1.11" => SHA256_OID,
        "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => SHA384_OID,
        "1.2.840.10045.4.3.4" | "1.2.840.113549.1.1.13" | "1.3.101.112" => SHA512_OID,
        _ => return None,
    };

    bcder::Oid::from_str(hash).ok()
}

#[cfg(test)]
mod tests {
    use x509_cert::{
        der::{Decode as FixtureDecode, Encode as FixtureEncode},
        Certificate,
    };

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const GOOD: &[u8] = include_bytes!("../../sdk/tests/fixtures/crypto/ocsp/response_good.der");

    fn chain() -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
        Ok(pem::parse_many(include_bytes!(
            "../../sdk/tests/fixtures/crypto/ocsp/ocsp_chain.pem"
        ))?
        .into_iter()
        .map(|pem| pem.into_contents())
        .collect())
    }

    #[test]
    fn discovery_preserves_uri_facts_and_rejects_ambiguous_extensions() -> TestResult {
        let chain = chain()?;
        let mut certificate = Certificate::from_der(&chain[0])?;
        let extensions = certificate
            .tbs_certificate
            .extensions
            .as_mut()
            .ok_or("missing extensions")?;

        let index = extensions
            .iter()
            .position(|e| e.extn_id.to_string() == "1.3.6.1.5.5.7.1.1")
            .ok_or("missing AIA")?;

        let mut aia = extensions.remove(index);
        let without_aia = certificate.to_der()?;

        assert!(ParsedCertificate::from_der(&without_aia)?
            .ocsp_responder_uris()?
            .is_empty());

        // OCSP URI, CA-issuer URI, OCSP DNS name, invalid URL, and duplicate URI.
        let description = |method: u8, tag: u8, value: &[u8]| {
            let mut der = vec![
                0x30,
                (12 + value.len()) as u8,
                0x06,
                0x08,
                0x2b,
                0x06,
                0x01,
                0x05,
                0x05,
                0x07,
                0x30,
                method,
                tag,
                value.len() as u8,
            ];

            der.extend_from_slice(value);
            Any::from_der(&der)
        };

        let entries = vec![
            description(1, 0x86, b"http://first.test")?,
            description(2, 0x86, b"http://issuer.test")?,
            description(1, 0x82, b"dns.test")?,
            description(1, 0x86, b"not a URL")?,
            description(1, 0x86, b"http://first.test")?,
        ];

        let cases = [
            (
                entries.to_der()?,
                Ok(vec![
                    "http://first.test".to_owned(),
                    "not a URL".to_owned(),
                    "http://first.test".to_owned(),
                ]),
            ),
            (vec![0x30, 0], Ok(vec![])),
            (entries[1..3].to_vec().to_der()?, Ok(vec![])),
            (
                vec![0xff],
                Err(DiscoveryError::MalformedAuthorityInfoAccess),
            ),
        ];

        for (value, expected) in cases {
            aia.extn_value = x509_cert::der::asn1::OctetString::new(value)?;
            certificate.tbs_certificate.extensions = Some(vec![aia.clone()]);
            let mut der = certificate.to_der()?;
            der.extend_from_slice(b"trailing");

            assert!(ParsedCertificate::from_der(&der).is_err());

            let parsed = ParsedCertificate::parse(&der, true)?;

            assert_eq!(parsed.ocsp_responder_uris(), expected);
        }

        certificate.tbs_certificate.extensions = Some(vec![aia.clone(), aia]);
        let der = certificate.to_der()?;

        assert_eq!(
            ParsedCertificate::from_der(&der)?.ocsp_responder_uris(),
            Err(DiscoveryError::DuplicateExtensions)
        );

        Ok(())
    }

    #[test]
    fn request_preserves_codec_serial_name_and_raw_key_bits() -> TestResult {
        let chain = chain()?;
        let mut subject_fields: Vec<Any> = Any::from_der(&chain[0])?.decode_as()?;
        let mut tbs_fields: Vec<Any> = subject_fields[0].decode_as()?;
        let serial = Int::new(&[0xff, 0x7f])?;
        tbs_fields[1] = Any::encode_from(&serial)?;
        subject_fields[0] = Any::encode_from(&tbs_fields)?;
        let subject_der = subject_fields.to_der()?;
        let mut issuer = Certificate::from_der(&chain[1])?;

        let key = &mut issuer
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key;

        let mut key_bytes = key.raw_bytes().to_vec();
        let last = key_bytes.last_mut().ok_or("missing key bytes")?;
        *last &= 0xfe;
        *key = x509_cert::der::asn1::BitString::new(1, key_bytes)?;

        let expected_name_hash =
            sha1::Sha1::digest(issuer.tbs_certificate.subject.to_der()?).to_vec();

        let issuer_der = issuer.to_der()?;
        let (_, decoded_issuer) = X509Certificate::from_der(&issuer_der)?;
        let expected_key_hash =
            sha1::Sha1::digest(decoded_issuer.public_key().subject_public_key.data.as_ref())
                .to_vec();

        let der = request_der(&subject_der, &issuer_der)?;
        let request = OcspRequest::from_der(&der)?;
        let id = &request.tbs_request.request_list[0].req_cert;
        assert_eq!(id.serial_number, serial);
        assert_eq!(id.issuer_name_hash.as_bytes(), expected_name_hash);
        assert_eq!(id.issuer_key_hash.as_bytes(), expected_key_hash);

        let (_, decoded_subject) = X509Certificate::from_der(&subject_der)?;

        assert!(id.matches_inputs(&CertificateIdInputs::from_certificates(
            &decoded_subject,
            &decoded_issuer,
        )?));
        assert!(id.matches_inputs(&CertificateIdInputs::from_der(&subject_der, &issuer_der)?));

        assert_eq!(
            id.hash_algorithm
                .parameters
                .as_ref()
                .map(Encode::to_der)
                .transpose()?,
            Some(vec![0x05, 0x00])
        );

        assert_eq!(request.tbs_request.request_list.len(), 1);

        assert!(request.tbs_request.request_list[0]
            .single_request_extensions
            .is_none());

        assert!(request.tbs_request.request_extensions.is_none());
        assert!(request.tbs_request.requestor_name.is_none());
        assert!(request.optional_signature.is_none());

        let mut trailing_subject = subject_der.clone();
        trailing_subject.extend_from_slice(b"trailing");
        let mut trailing_issuer = issuer_der.clone();
        trailing_issuer.extend_from_slice(b"trailing");

        assert_eq!(
            request_der(&trailing_subject, &issuer_der),
            Err(RequestError::MalformedSubject)
        );

        assert_eq!(
            request_der(&subject_der, &trailing_issuer),
            Err(RequestError::MalformedIssuer)
        );

        assert_eq!(
            request_der(&[], &issuer_der),
            Err(RequestError::MalformedSubject)
        );

        assert_eq!(
            request_der(&subject_der, &[]),
            Err(RequestError::MalformedIssuer)
        );

        Ok(())
    }

    #[test]
    fn parsed_claims_and_authenticated_bound_facts_are_distinct() -> TestResult {
        let parsed = ParsedOcspResponse::from_der(GOOD)?;

        assert_eq!(parsed.response_der(), GOOD);

        assert_eq!(
            parsed
                .claimed_responses()
                .next()
                .ok_or("missing claim")?
                .status()?,
            ClaimedStatus::Good
        );

        let signing_chain = chain()?;
        let context = ParsedChain::from_der(&signing_chain[0], &signing_chain[1..])?;
        let verified = parsed.verify_signature(&context)?;

        assert_eq!(verified.response_der(), GOOD);
        assert!(!verified.responder_certificates().is_empty());

        let response = verified
            .responses_for_certificate(&signing_chain)
            .next()
            .ok_or("missing bound claim")?;

        assert_eq!(response.claims().status()?, ClaimedStatus::Good);
        assert!(!response.claims().certificate_serial_number().is_empty());
        assert!(response.claims().this_update()? <= verified.produced_at());
        assert_eq!(response.claims().next_update()?, None);
        assert_eq!(verified.responses_for_certificate(&[]).count(), 0);

        assert_eq!(
            verified
                .responses_for_certificate(&signing_chain[..1])
                .count(),
            0
        );

        // A parsed Good claim cannot manufacture signature-verified evidence.
        let mut damaged = ParsedOcspResponse::from_der(GOOD)?;
        damaged.basic.signature = der::asn1::BitString::from_bytes(&[0; 64])?;

        assert!(matches!(
            damaged.verify_signature(&context),
            Err(VerificationError::UnauthenticatedResponse)
        ));

        Ok(())
    }

    #[test]
    fn parsed_chain_reuses_signing_certificates_for_signature_and_binding() -> TestResult {
        let chain = chain()?;
        let context = ParsedChain::from_der(&chain[0], &chain[1..])?;
        let raw = ParsedOcspResponse::from_der(GOOD)?.verify_signature_legacy(&chain)?;
        let typed = ParsedOcspResponse::from_der(GOOD)?.verify_signature(&context)?;

        assert_eq!(typed.response_der(), raw.response_der());
        assert_eq!(typed.responder_certificates(), raw.responder_certificates());

        let raw_claim = raw
            .responses_for_certificate(&chain)
            .next()
            .ok_or("missing raw-chain claim")?;
        let typed_claim = typed
            .responses_for_chain(&context)
            .next()
            .ok_or("missing parsed-chain claim")?;

        assert_eq!(typed_claim.claims().status()?, raw_claim.claims().status()?);
        assert_eq!(
            typed_claim.claims().certificate_serial_number(),
            raw_claim.claims().certificate_serial_number()
        );

        let leaf_only = ParsedChain::from_der(&chain[0], &[])?;

        assert_eq!(typed.responses_for_chain(&leaf_only).count(), 0);

        let mut no_embedded_signer = ParsedOcspResponse::from_der(GOOD)?;
        no_embedded_signer.basic.certs = None;

        assert!(matches!(
            no_embedded_signer.verify_signature(&leaf_only),
            Err(VerificationError::MissingIssuer)
        ));

        let mut damaged = ParsedOcspResponse::from_der(GOOD)?;
        damaged.basic.signature = der::asn1::BitString::from_bytes(&[0; 64])?;

        assert!(matches!(
            damaged.verify_signature(&context),
            Err(VerificationError::UnauthenticatedResponse)
        ));

        Ok(())
    }

    #[test]
    fn response_iterators_prepare_binding_inputs_lazily_once() -> TestResult {
        let chain = chain()?;
        let context = ParsedChain::from_der(&chain[0], &chain[1..])?;
        let mut verified = ParsedOcspResponse::from_der(GOOD)?.verify_signature(&context)?;
        let original = verified.parsed.basic.tbs_response_data.responses[0].clone();
        let inputs = CertificateIdInputs::from_der(&chain[0], &chain[1])?;
        let mut sha256 = original.clone();
        sha256.cert_id.hash_algorithm.oid = ObjectIdentifier::new(SHA256_OID)?;
        sha256.cert_id.issuer_name_hash =
            OctetString::new(sha2::Sha256::digest(&inputs.issuer_name).to_vec())?;
        sha256.cert_id.issuer_key_hash =
            OctetString::new(sha2::Sha256::digest(&inputs.issuer_key).to_vec())?;

        let mut unsupported = original.clone();
        unsupported.cert_id.hash_algorithm.oid = ObjectIdentifier::new("1.2.3.4")?;
        let mut wrong_serial = original.clone();
        wrong_serial.cert_id.serial_number = Int::new(&[0])?;
        verified.parsed.basic.tbs_response_data.responses = vec![
            unsupported,
            original.clone(),
            wrong_serial,
            sha256,
            original,
        ];

        assert_eq!(verified.responses_for_certificate(&chain).count(), 3);
        assert_eq!(verified.responses_for_chain(&context).count(), 3);

        for valid_inputs in [true, false] {
            let preparations = std::cell::Cell::new(0);

            let responses = verified.responses_with_inputs(|| {
                preparations.set(preparations.get() + 1);

                valid_inputs
                    .then(|| CertificateIdInputs::from_der(&chain[0], &chain[1]).ok())
                    .flatten()
            });

            assert_eq!(preparations.get(), 0);
            assert_eq!(responses.count(), if valid_inputs { 3 } else { 0 });
            assert_eq!(preparations.get(), 1);
        }

        verified.parsed.basic.tbs_response_data.responses.clear();
        let preparations = std::cell::Cell::new(0);

        let mut responses = verified.responses_with_inputs(|| {
            preparations.set(preparations.get() + 1);
            None
        });

        assert!(responses.next().is_none());
        assert_eq!(preparations.get(), 0);

        Ok(())
    }

    #[test]
    #[cfg(feature = "sdk-compat")]
    fn raw_chain_compatibility_does_not_eagerly_parse_unused_certificates() -> TestResult {
        let chain = chain()?;
        let malformed = [chain[0].clone(), vec![0xde, 0xad]];
        let verified = crate::sdk_compat::verify_ocsp_signature(
            ParsedOcspResponse::from_der(GOOD)?,
            &malformed,
        )?;

        assert_eq!(verified.responses_for_certificate(&malformed).count(), 0);
        assert!(
            crate::sdk_compat::verify_ocsp_signature(ParsedOcspResponse::from_der(GOOD)?, &[])
                .is_ok()
        );

        Ok(())
    }

    #[test]
    #[cfg(feature = "sdk-compat")]
    fn parsed_compatibility_chain_retains_ocsp_trailing_der_rejection() -> TestResult {
        let chain = chain()?;

        for index in [0, 1] {
            let mut trailing = chain.clone();
            trailing[index].extend_from_slice(&[0xde, 0xad]);
            let context = crate::sdk_compat::parse_chain(&trailing[0], &trailing[1..])?;
            let verified = ParsedOcspResponse::from_der(GOOD)?.verify_signature(&context)?;

            assert_eq!(verified.responses_for_chain(&context).count(), 0);
            assert_eq!(verified.responses_for_certificate(&trailing).count(), 0);
        }

        Ok(())
    }

    #[test]
    fn cert_id_requires_serial_both_issuer_hashes_and_supported_algorithm() -> TestResult {
        let chain = chain()?;
        let parsed = ParsedOcspResponse::from_der(GOOD)?;
        let original = parsed.basic.tbs_response_data.responses[0].cert_id.clone();

        let inputs = CertificateIdInputs::from_der(&chain[0], &chain[1])?;

        assert!(original.matches_inputs(&inputs));

        let verified = ParsedOcspResponse::from_der(GOOD)?.verify_signature_legacy(&chain)?;

        for invalid_chain in [
            vec![],
            chain[..1].to_vec(),
            vec![vec![0], chain[1].clone()],
            vec![chain[0].clone(), vec![0]],
        ] {
            assert_eq!(
                verified.responses_for_certificate(&invalid_chain).count(),
                0
            );
        }

        let mut wrong_serial = original.clone();
        wrong_serial.serial_number = der::asn1::Int::new(&[0])?;

        let mut wrong_name = original.clone();
        wrong_name.issuer_name_hash = der::asn1::OctetString::new(vec![0; 20])?;

        let mut wrong_key = original.clone();
        wrong_key.issuer_key_hash = der::asn1::OctetString::new(vec![0; 20])?;

        let mut unsupported = original.clone();
        unsupported.hash_algorithm.oid = ObjectIdentifier::new("1.2.3.4")?;

        for invalid in [wrong_serial, wrong_name, wrong_key, unsupported] {
            assert!(!invalid.matches_inputs(&inputs));
        }

        let (_, issuer) = X509Certificate::from_der(&chain[1])?;
        let mut sha256 = original;
        sha256.hash_algorithm.oid = ObjectIdentifier::new("2.16.840.1.101.3.4.2.1")?;
        sha256.issuer_name_hash = der::asn1::OctetString::new(
            sha2::Sha256::digest(crate::asn1::canonical_name_der(issuer.subject().as_raw())?)
                .to_vec(),
        )?;

        sha256.issuer_key_hash = der::asn1::OctetString::new(
            sha2::Sha256::digest(&issuer.public_key().subject_public_key.data).to_vec(),
        )?;

        assert!(sha256.matches_inputs(&inputs));

        Ok(())
    }

    #[test]
    fn malformed_and_unsupported_inputs_remain_typed() -> TestResult {
        assert!(matches!(
            ParsedOcspResponse::from_der(b"not DER"),
            Err(ParseError::MalformedResponse)
        ));

        let mut malformed = asn1::Response::from_der(GOOD)?;
        malformed
            .response_bytes
            .as_mut()
            .ok_or("missing basic response")?
            .response = der::asn1::OctetString::new(vec![0xde, 0xad])?;

        assert!(matches!(
            ParsedOcspResponse::from_der(&malformed.to_der()?),
            Err(ParseError::MalformedResponse)
        ));

        let mut response = asn1::Response::from_der(GOOD)?;
        response.response_status = OcspResponseStatus::Unauthorized;

        assert!(matches!(
            ParsedOcspResponse::from_der(&response.to_der()?),
            Err(ParseError::UnsuccessfulResponse)
        ));

        response.response_status = OcspResponseStatus::Successful;
        response.response_bytes = None;

        assert!(matches!(
            ParsedOcspResponse::from_der(&response.to_der()?),
            Err(ParseError::MissingResponse)
        ));

        let mut response = asn1::Response::from_der(GOOD)?;
        let bytes = response
            .response_bytes
            .as_mut()
            .ok_or("missing basic response")?;

        let mut basic: BasicOcspResponse = BasicOcspResponse::from_der(bytes.response.as_bytes())?;
        basic.signature_algorithm.oid = ObjectIdentifier::new("1.2.3.4")?;
        bytes.response = der::asn1::OctetString::new(basic.to_der()?)?;

        assert!(matches!(
            ParsedOcspResponse::from_der(&response.to_der()?),
            Err(ParseError::UnsupportedAlgorithm)
        ));

        let mut unsupported = ParsedOcspResponse::from_der(GOOD)?;
        unsupported.signature_algorithm = "1.2.3.4".parse()?;
        unsupported.hash_algorithm = "1.2.3.4".parse()?;

        assert_eq!(
            unsupported
                .validate_signature_with_key(&bcder::OctetString::new(bytes::Bytes::new()), b"key"),
            Err(RawSignatureValidationError::UnsupportedAlgorithm)
        );

        Ok(())
    }

    #[test]
    fn missing_and_malformed_issuer_inputs_do_not_authenticate_claims() -> TestResult {
        let mut envelope = asn1::Response::from_der(GOOD)?;
        let bytes = envelope
            .response_bytes
            .as_mut()
            .ok_or("missing basic response")?;
        let mut basic: BasicOcspResponse = BasicOcspResponse::from_der(bytes.response.as_bytes())?;
        basic.certs = None;
        bytes.response = der::asn1::OctetString::new(basic.to_der()?)?;
        let der = envelope.to_der()?;
        let chain = chain()?;

        for missing_issuer in [vec![], chain[..1].to_vec()] {
            assert!(matches!(
                ParsedOcspResponse::from_der(&der)?.verify_signature_legacy(&missing_issuer),
                Err(VerificationError::MissingIssuer)
            ));
        }

        assert!(matches!(
            ParsedOcspResponse::from_der(&der)?
                .verify_signature_legacy(&[chain[0].clone(), vec![0xde, 0xad]]),
            Err(VerificationError::InvalidCertificate)
        ));

        assert!(!certificate_issued_by(&[0xde, 0xad], &chain[1]));
        assert!(!certificate_issued_by(&chain[0], &[0xde, 0xad]));

        Ok(())
    }

    #[test]
    fn malformed_embedded_certificate_is_distinct_from_invalid_supplied_issuer() -> TestResult {
        let mut envelope = asn1::Response::from_der(GOOD)?;
        let bytes = envelope
            .response_bytes
            .as_mut()
            .ok_or("missing basic response")?;
        let mut basic = BasicOcspResponse::from_der(bytes.response.as_bytes())?;
        basic
            .certs
            .as_mut()
            .ok_or("missing embedded certificate")?
            .push(der::asn1::Any::null());
        bytes.response = der::asn1::OctetString::new(basic.to_der()?)?;
        let der = envelope.to_der()?;

        let chain = chain()?;
        let context = ParsedChain::from_der(&chain[0], &chain[1..])?;

        assert!(matches!(
            ParsedOcspResponse::from_der(&der)?.verify_signature(&context),
            Err(VerificationError::InvalidEmbeddedCertificate)
        ));

        Ok(())
    }

    #[test]
    fn status_time_errors_are_lazy_and_do_not_become_good_claims() -> TestResult {
        let mut parsed = ParsedOcspResponse::from_der(GOOD)?;
        let fractional = asn1::OcspGeneralizedTime::from_der(
            &der::asn1::Any::new(der::Tag::GeneralizedTime, b"20250308000000.500Z".to_vec())?
                .to_der()?,
        )?;

        parsed.basic.tbs_response_data.responses[0].this_update = fractional.clone();

        let claim = parsed.claimed_responses().next().ok_or("missing claim")?;

        assert_eq!(claim.this_update(), Err(InvalidStatusTime));
        assert_eq!(claim.status()?, ClaimedStatus::Good);

        parsed.basic.tbs_response_data.responses[0].cert_status =
            CertStatus::Revoked(asn1::RevokedInfo {
                revocation_time: fractional,
                revocation_reason: None,
            });

        assert_eq!(
            parsed
                .claimed_responses()
                .next()
                .ok_or("missing claim")?
                .status(),
            Err(InvalidStatusTime)
        );

        Ok(())
    }

    #[test]
    fn signature_algorithm_hash_mapping_preserves_compatibility() -> TestResult {
        for (signature, digest) in [
            ("1.2.840.10045.4.3.2", "2.16.840.1.101.3.4.2.1"),
            ("1.2.840.10045.4.3.3", "2.16.840.1.101.3.4.2.2"),
            ("1.2.840.10045.4.3.4", "2.16.840.1.101.3.4.2.3"),
            ("1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.2.1"),
            ("1.2.840.113549.1.1.12", "2.16.840.1.101.3.4.2.2"),
            ("1.2.840.113549.1.1.13", "2.16.840.1.101.3.4.2.3"),
            ("1.3.101.112", "2.16.840.1.101.3.4.2.3"),
        ] {
            let oid = ObjectIdentifier::new(signature)?;

            assert_eq!(
                hash_alg_for_sig_alg(&oid)
                    .ok_or("missing algorithm")?
                    .to_string(),
                digest
            );
        }

        Ok(())
    }
}
