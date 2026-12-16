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

//! Deterministic signing preparation and host-driven orchestration.

use c2pa_raw_crypto::{
    ec_utils::{der_to_p1363, ec_curve_from_public_key_der, parse_ec_der_sig},
    RawSignerError, SigningAlg,
};
use coset::{
    cbor::value::Value,
    iana::{self, EnumI64},
    CborSerializable, CoseSign1, Header, HeaderBuilder, ProtectedHeader, TaggedCborSerializable,
};
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::cose::{certificate_chain, CertificateHeaderPolicy, VerificationError};

pub mod workflow;

/// Content type carried in a certificate-backed signing header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContentType {
    /// A media type string.
    Text(String),

    /// An IANA-registered CoAP content-format number.
    Coap(u16),
}

/// Errors in deterministic certificate-backed Sign1 construction.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SigningError {
    /// The requested signing algorithm is unsupported.
    #[error("unsupported signing algorithm")]
    UnsupportedSigningAlgorithm,

    /// The requested CoAP content format is not registered in the codec.
    #[error("unsupported CoAP content format ({0})")]
    UnsupportedContentFormat(u16),

    /// The host's bytes are not one structurally valid COSE header map.
    #[error("invalid unprotected header ({0})")]
    InvalidUnprotectedHeader(String),

    /// A CBOR value could not be encoded.
    #[error("error while generating CBOR ({0})")]
    CborGenerationError(String),

    /// Certificate-header interpretation failed.
    #[error(transparent)]
    CertificateHeader(#[from] VerificationError),

    /// The signing certificate or its EC public key could not be interpreted.
    #[error("incorrect EC signature format")]
    InvalidEcSignatureFormat,

    /// The raw EC conversion rejected the signature.
    #[error(transparent)]
    RawSignerError(#[from] RawSignerError),
}

/// An opaque protected header for certificate-backed COSE Sign1 signing.
///
/// Construction, signing-input encoding, signature normalization, and envelope
/// encoding are deterministic. The host invokes its signer and decides when to
/// acquire timestamps or attach revocation data. No signer, executor, clock,
/// entropy, or I/O is owned here, and constructing an envelope does not verify it.
pub struct SigningHeader {
    protected: ProtectedHeader,
    algorithm: SigningAlg,
}

impl SigningHeader {
    /// Construct the protected algorithm, x5chain, and optional content type.
    ///
    /// Certificates retain their supplied order and bytes, without parsing or
    /// policy checks. A single certificate is a byte string; zero or multiple
    /// certificates are an array. An empty chain is deliberately not rejected
    /// here, preserving the SDK's lazy certificate/error ordering.
    pub fn new(
        algorithm: SigningAlg,
        certificates: Vec<Vec<u8>>,
        content_type: Option<ContentType>,
    ) -> Result<Self, SigningError> {
        let algorithm_label = algorithm_label(algorithm)?;

        let certificates = match certificates.len() {
            1 => Value::Bytes(certificates[0].clone()),
            _ => Value::Array(certificates.into_iter().map(Value::Bytes).collect()),
        };

        let mut header = HeaderBuilder::new()
            .algorithm(algorithm_label)
            .value(iana::HeaderParameter::X5Chain.to_i64(), certificates);

        header = match content_type {
            Some(ContentType::Text(text)) => header.content_type(text),
            Some(ContentType::Coap(number)) => {
                let format = iana::CoapContentFormat::from_i64(i64::from(number))
                    .ok_or(SigningError::UnsupportedContentFormat(number))?;

                header.content_format(format)
            }

            None => header,
        };

        Ok(Self {
            protected: ProtectedHeader {
                original_data: None,
                header: header.build(),
            },
            algorithm,
        })
    }

    /// Encode the protected map, without its surrounding byte string.
    pub fn protected_header_bytes(&self) -> Result<Vec<u8>, SigningError> {
        self.protected
            .header
            .clone()
            .to_vec()
            .map_err(|error| SigningError::CborGenerationError(error.to_string()))
    }

    /// Prepare a signing request for exactly this header, payload, and external AAD.
    ///
    /// Payload embedding is a separate choice at envelope serialization. The
    /// request retains this immutable header and payload through normalization.
    pub fn prepare<'a>(&'a self, payload: &'a [u8], external_aad: &[u8]) -> SigningRequest<'a> {
        let input = coset::sig_structure_data(
            coset::SignatureContext::CoseSign1,
            self.protected.clone(),
            None,
            external_aad,
            payload,
        );

        SigningRequest {
            header: self,
            payload,
            input,
        }
    }

    /// Normalize a host-produced ECDSA DER signature to fixed-width P1363.
    ///
    /// Non-DER and non-ECDSA signatures pass through unchanged. Only a recognized
    /// DER ECDSA signature causes leaf-certificate parsing; the leaf's actual EC
    /// curve determines the width, not the COSE algorithm. Parsing retains legacy
    /// trailing-certificate-byte acceptance. This performs no signature, key/alg,
    /// certificate profile, chain, or trust validation.
    fn normalize_signature(&self, signature: Vec<u8>) -> Result<Vec<u8>, SigningError> {
        if !matches!(
            self.algorithm,
            SigningAlg::Es256 | SigningAlg::Es384 | SigningAlg::Es512
        ) || parse_ec_der_sig(&signature).is_none()
        {
            return Ok(signature);
        }

        let sign1 = CoseSign1 {
            protected: self.protected.clone(),
            ..Default::default()
        };

        let certificates = certificate_chain(&sign1, CertificateHeaderPolicy::C2pa)?;
        let leaf = certificates
            .first()
            .ok_or_else(|| SigningError::CborGenerationError("bad certificate chain".into()))?;

        let (_, certificate) =
            X509Certificate::from_der(leaf).map_err(|_| SigningError::InvalidEcSignatureFormat)?;

        let curve = ec_curve_from_public_key_der(certificate.public_key().raw)
            .ok_or(SigningError::InvalidEcSignatureFormat)?;

        Ok(der_to_p1363(&signature, curve.p1363_sig_len())?)
    }
}

fn algorithm_label(algorithm: SigningAlg) -> Result<iana::Algorithm, SigningError> {
    match algorithm {
        SigningAlg::Ps256 => Ok(iana::Algorithm::PS256),
        SigningAlg::Ps384 => Ok(iana::Algorithm::PS384),
        SigningAlg::Ps512 => Ok(iana::Algorithm::PS512),
        SigningAlg::Es256 => Ok(iana::Algorithm::ES256),
        SigningAlg::Es384 => Ok(iana::Algorithm::ES384),
        SigningAlg::Es512 => Ok(iana::Algorithm::ES512),
        SigningAlg::Ed25519 => Ok(iana::Algorithm::EdDSA),
        _ => Err(SigningError::UnsupportedSigningAlgorithm),
    }
}

/// Whether to include the signing request's original payload in its envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PayloadStorage {
    /// The payload is supplied separately.
    Detached,

    /// Include the exact payload retained by the signing request, even if empty.
    Embedded,
}

/// A signing input retaining the immutable header and payload it encodes.
///
/// The host signs [`Self::as_bytes`] and returns its result to
/// [`Self::with_signature`]. This API cannot prove the host actually signed those
/// bytes; signature validity remains a separate verification step.
pub struct SigningRequest<'a> {
    header: &'a SigningHeader,
    payload: &'a [u8],
    input: Vec<u8>,
}

impl<'a> SigningRequest<'a> {
    /// Borrow the encoded Sign1 Sig_structure, including the original external AAD.
    pub fn as_bytes(&self) -> &[u8] {
        &self.input
    }

    /// Normalize a host-produced signature under this request's certificate header.
    ///
    /// Consuming the request retains its header and payload in the prepared result.
    /// The existing lazy EC conversion is performed, without verifying that the
    /// signature authenticates the request or validating any certificate policy.
    pub fn with_signature(self, raw: Vec<u8>) -> Result<PreparedSignature<'a>, SigningError> {
        let signature = self.header.normalize_signature(raw)?;

        Ok(PreparedSignature {
            request: self,
            signature,
        })
    }
}

/// A signature prepared for wire encoding, with its original signing context.
///
/// Only [`SigningRequest::with_signature`] constructs this state. It establishes
/// that the compatibility normalization step ran, not cryptographic validity,
/// P1363 validity for legacy passthrough inputs, certificate validity, or trust.
/// The header and embedded payload cannot be replaced during serialization.
///
/// Raw signature bytes cannot bypass preparation:
/// ```compile_fail
/// use contentauth_pki::cose::PreparedSignature;
/// let prepared = PreparedSignature::from(vec![7; 64]);
/// ```
///
/// Serialization accepts typed metadata, not interchangeable byte arrays:
/// ```compile_fail
/// use contentauth_pki::cose::{PayloadStorage, PreparedSignature};
/// fn encode(prepared: &PreparedSignature<'_>) {
///     prepared.to_tagged_vec(&[0xa0], PayloadStorage::Detached);
/// }
/// ```
///
/// A prepared signature cannot be serialized under a different signing header:
/// ```compile_fail
/// use contentauth_pki::cose::{
///     PayloadStorage, PreparedSignature, SigningHeader, UnprotectedHeader,
/// };
/// fn substitute(header: &SigningHeader, prepared: &PreparedSignature<'_>) {
///     header.to_tagged_vec(&UnprotectedHeader::new(), PayloadStorage::Embedded, prepared);
/// }
/// ```
pub struct PreparedSignature<'a> {
    request: SigningRequest<'a>,
    signature: Vec<u8>,
}

impl PreparedSignature<'_> {
    /// Borrow prepared signature bytes, for example for host-selected timestamping.
    pub fn signature_bytes(&self) -> &[u8] {
        &self.signature
    }

    /// Encode a tagged Sign1 using structurally decoded unprotected metadata.
    ///
    /// Repeated calls permit host-side padding estimates. Embedding always uses
    /// the request's original payload. Unprotected metadata is not authenticated.
    pub fn to_tagged_vec(
        &self,
        unprotected_header: &UnprotectedHeader,
        payload: PayloadStorage,
    ) -> Result<Vec<u8>, SigningError> {
        let envelope = CoseSign1 {
            protected: self.request.header.protected.clone(),
            unprotected: unprotected_header.header.clone(),
            payload: (payload == PayloadStorage::Embedded).then(|| self.request.payload.to_vec()),
            signature: self.signature.clone(),
        };

        envelope
            .to_tagged_vec()
            .map_err(|error| SigningError::CborGenerationError(error.to_string()))
    }
}

/// Structurally decoded unprotected COSE metadata, without authenticity guarantees.
///
/// The codec representation is private. Decoding applies the existing header
/// structural rules, not timestamp, OCSP, trust, or padding policy.
#[derive(Clone, Default)]
pub struct UnprotectedHeader {
    header: Header,
}

impl UnprotectedHeader {
    /// Construct an empty unprotected header.
    pub fn new() -> Self {
        Self::default()
    }

    /// Encode the unverified metadata as a COSE header map.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SigningError> {
        self.header
            .clone()
            .to_vec()
            .map_err(|error| SigningError::CborGenerationError(error.to_string()))
    }

    /// Decode one complete COSE header map using the existing structural rules.
    ///
    /// Malformed maps, duplicate labels, and trailing data retain the existing
    /// codec's rejection behavior. No certificate or evidence is authenticated.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, SigningError> {
        let header = Header::from_slice(bytes)
            .map_err(|error| SigningError::InvalidUnprotectedHeader(error.to_string()))?;

        Ok(Self { header })
    }
}

#[cfg(test)]
mod tests {
    use c2pa_raw_crypto::signer_from_private_key;
    use coset::CoseSign1Builder;

    use super::*;
    use crate::cose::{ParsedSign1, Payload};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const DER_SIGNATURE: &[u8] = &[0x30, 6, 2, 1, 1, 2, 1, 2];
    const ES256: &[u8] =
        include_bytes!("../../../sdk/tests/fixtures/crypto/raw_signature/es256.pub");
    const ES384: &[u8] =
        include_bytes!("../../../sdk/tests/fixtures/crypto/raw_signature/es384.pub");
    const ES512: &[u8] =
        include_bytes!("../../../sdk/tests/fixtures/crypto/raw_signature/es512.pub");
    const ED25519: &[u8] =
        include_bytes!("../../../sdk/tests/fixtures/crypto/raw_signature/ed25519.pub");
    const ED25519_KEY: &[u8] =
        include_bytes!("../../../sdk/tests/fixtures/crypto/raw_signature/ed25519.priv");

    #[test]
    fn golden_protected_signing_input_and_detached_envelope() -> TestResult {
        let header = SigningHeader::new(SigningAlg::Es256, vec![vec![1, 2]], None)?;
        assert_eq!(
            hex::encode(header.protected_header_bytes()?),
            "a201261821420102"
        );
        assert_eq!(
            hex::encode(header.prepare(b"payload", b"aad").as_bytes()),
            "846a5369676e61747572653148a20126182142010243616164477061796c6f6164"
        );
        assert_eq!(
            hex::encode(
                header
                    .prepare(b"payload", b"aad")
                    .with_signature(vec![7])?
                    .to_tagged_vec(&UnprotectedHeader::new(), PayloadStorage::Detached)?
            ),
            "d28448a201261821420102a0f64107"
        );

        Ok(())
    }

    #[test]
    fn all_headers_and_envelopes_match_sdk_codec_construction() -> TestResult {
        for (algorithm, label) in [
            (SigningAlg::Es256, iana::Algorithm::ES256),
            (SigningAlg::Es384, iana::Algorithm::ES384),
            (SigningAlg::Es512, iana::Algorithm::ES512),
            (SigningAlg::Ps256, iana::Algorithm::PS256),
            (SigningAlg::Ps384, iana::Algorithm::PS384),
            (SigningAlg::Ps512, iana::Algorithm::PS512),
            (SigningAlg::Ed25519, iana::Algorithm::EdDSA),
        ] {
            for certificates in [vec![], vec![vec![1, 2]], vec![vec![1, 2], vec![3]]] {
                for content_type in [
                    None,
                    Some(ContentType::Text("application/cbor".into())),
                    Some(ContentType::Coap(60)),
                ] {
                    let header =
                        SigningHeader::new(algorithm, certificates.clone(), content_type.clone())?;

                    let mut legacy_header = HeaderBuilder::new().algorithm(label).value(
                        33,
                        match certificates.as_slice() {
                            [certificate] => Value::Bytes(certificate.clone()),
                            _ => Value::Array(
                                certificates.iter().cloned().map(Value::Bytes).collect(),
                            ),
                        },
                    );

                    legacy_header = match content_type {
                        Some(ContentType::Text(text)) => legacy_header.content_type(text),
                        Some(ContentType::Coap(_)) => {
                            legacy_header.content_format(iana::CoapContentFormat::Cbor)
                        }

                        None => legacy_header,
                    };

                    let legacy_header = legacy_header.build();
                    assert_eq!(
                        header.protected_header_bytes()?,
                        legacy_header.clone().to_vec()?
                    );

                    let unprotected = Header {
                        rest: vec![
                            (coset::Label::Text("pad".into()), Value::Bytes(vec![0; 24])),
                            (
                                coset::Label::Text("custom".into()),
                                Value::Integer(1.into()),
                            ),
                            (coset::Label::Text("other".into()), Value::Integer(2.into())),
                        ],
                        ..Default::default()
                    };

                    for payload in [None, Some(b"".as_slice()), Some(b"payload".as_slice())] {
                        let input_payload = payload.unwrap_or(b"payload");
                        let request = header.prepare(input_payload, b"aad");
                        let storage = if payload.is_some() {
                            PayloadStorage::Embedded
                        } else {
                            PayloadStorage::Detached
                        };

                        let mut legacy = CoseSign1Builder::new()
                            .protected(legacy_header.clone())
                            .unprotected(unprotected.clone())
                            .signature(vec![7; 64])
                            .build();

                        legacy.payload = payload.map(<[u8]>::to_vec);

                        assert_eq!(
                            request
                                .with_signature(legacy.signature.clone())?
                                .to_tagged_vec(
                                    &UnprotectedHeader::from_cbor(&unprotected.clone().to_vec()?)?,
                                    storage,
                                )?,
                            legacy.clone().to_tagged_vec()?
                        );

                        legacy.payload = Some(b"payload".to_vec());
                        assert_eq!(
                            header.prepare(b"payload", b"aad").as_bytes(),
                            legacy.tbs_data(b"aad")
                        );
                    }
                }
            }
        }

        Ok(())
    }

    #[test]
    fn normalized_width_comes_from_leaf_and_preserves_legacy_certificate_parsing() -> TestResult {
        for algorithm in [SigningAlg::Es256, SigningAlg::Es384, SigningAlg::Es512] {
            for (certificate, size) in [(ES256, 64), (ES384, 96), (ES512, 132)] {
                let certificate = pem::parse(certificate)?.into_contents();
                let mut trailing = certificate.clone();
                trailing.extend_from_slice(b"trailing");

                for leaf in [certificate, trailing] {
                    let header = SigningHeader::new(algorithm, vec![leaf, vec![0]], None)?;
                    let mut expected = vec![0; size];
                    expected[size / 2 - 1] = 1;
                    expected[size - 1] = 2;

                    assert_eq!(
                        header
                            .prepare(b"payload", b"aad")
                            .with_signature(DER_SIGNATURE.to_vec())?
                            .signature_bytes(),
                        expected
                    );
                }
            }
        }

        Ok(())
    }

    #[test]
    fn certificate_errors_are_lazy_and_typed() -> TestResult {
        for certificates in [vec![], vec![vec![0]]] {
            let header = SigningHeader::new(SigningAlg::Es256, certificates.clone(), None)?;
            for signature in [vec![7; 64], vec![0x30, 1, 0]] {
                assert_eq!(
                    header
                        .prepare(b"payload", b"aad")
                        .with_signature(signature.clone())?
                        .signature_bytes(),
                    signature
                );
            }

            let header = SigningHeader::new(SigningAlg::Ed25519, certificates, None)?;
            assert_eq!(
                header
                    .prepare(b"payload", b"aad")
                    .with_signature(DER_SIGNATURE.to_vec())?
                    .signature_bytes(),
                DER_SIGNATURE
            );
        }

        let empty = SigningHeader::new(SigningAlg::Es256, vec![], None)?;
        assert!(matches!(
            empty
                .prepare(b"payload", b"aad")
                .with_signature(DER_SIGNATURE.to_vec()),
            Err(SigningError::CertificateHeader(
                VerificationError::MissingSigningCertificateChain
            ))
        ));

        for certificate in [vec![0], pem::parse(ED25519)?.into_contents()] {
            let header = SigningHeader::new(SigningAlg::Es256, vec![certificate], None)?;
            assert!(matches!(
                header
                    .prepare(b"payload", b"aad")
                    .with_signature(DER_SIGNATURE.to_vec()),
                Err(SigningError::InvalidEcSignatureFormat)
            ));
        }

        Ok(())
    }

    #[test]
    fn host_signing_binds_payload_aad_and_protected_bytes() -> TestResult {
        let certificate = pem::parse(ED25519)?.into_contents();
        let header = SigningHeader::new(SigningAlg::Ed25519, vec![certificate], None)?;
        let signer = signer_from_private_key(ED25519_KEY, SigningAlg::Ed25519)?;
        let request = header.prepare(b"payload", b"aad");
        let signature = signer.sign(request.as_bytes())?;
        let signature = request.with_signature(signature)?;

        for payload in [None, Some(b"payload".as_slice())] {
            let storage = if payload.is_some() {
                PayloadStorage::Embedded
            } else {
                PayloadStorage::Detached
            };

            let encoded = signature.to_tagged_vec(&UnprotectedHeader::new(), storage)?;
            let parsed = ParsedSign1::from_tagged_slice(&encoded)?;
            let verified = parsed.verify_signature(
                Payload::Detached(b"payload"),
                b"aad",
                CertificateHeaderPolicy::C2pa,
            )?;

            assert_eq!(verified.payload(), b"payload");
            assert_eq!(
                parsed.protected_header_bytes(),
                header.protected_header_bytes()?
            );
            assert_eq!(parsed.embedded_payload(), payload);
            assert!(parsed
                .verify_signature(
                    Payload::Detached(b"payload"),
                    b"wrong aad",
                    CertificateHeaderPolicy::C2pa
                )
                .is_err());
        }

        Ok(())
    }

    #[test]
    fn prepared_signatures_retain_each_requests_original_context() -> TestResult {
        let certificate = pem::parse(ED25519)?.into_contents();
        let first = SigningHeader::new(SigningAlg::Ed25519, vec![certificate.clone()], None)?;
        let second = SigningHeader::new(
            SigningAlg::Ed25519,
            vec![certificate],
            Some(ContentType::Text("application/cbor".into())),
        )?;

        let signer = signer_from_private_key(ED25519_KEY, SigningAlg::Ed25519)?;
        let first_request = first.prepare(b"first payload", b"first aad");
        let second_request = second.prepare(b"second payload", b"second aad");
        let first_raw = signer.sign(first_request.as_bytes())?;
        let second_raw = signer.sign(second_request.as_bytes())?;
        let first_prepared = first_request.with_signature(first_raw)?;
        let second_prepared = second_request.with_signature(second_raw)?;

        for (prepared, header, payload, aad, wrong_aad) in [
            (
                &first_prepared,
                &first,
                b"first payload".as_slice(),
                b"first aad".as_slice(),
                b"second aad".as_slice(),
            ),
            (
                &second_prepared,
                &second,
                b"second payload".as_slice(),
                b"second aad".as_slice(),
                b"first aad".as_slice(),
            ),
        ] {
            let encoded =
                prepared.to_tagged_vec(&UnprotectedHeader::new(), PayloadStorage::Embedded)?;
            let parsed = ParsedSign1::from_tagged_slice(&encoded)?;
            assert_eq!(
                parsed.protected_header_bytes(),
                header.protected_header_bytes()?
            );
            assert_eq!(parsed.embedded_payload(), Some(payload));
            assert_eq!(
                parsed
                    .verify_signature(Payload::Embedded, aad, CertificateHeaderPolicy::C2pa)?
                    .payload(),
                payload
            );
            assert!(parsed
                .verify_signature(Payload::Embedded, wrong_aad, CertificateHeaderPolicy::C2pa)
                .is_err());
            assert!(parsed
                .verify_signature(
                    Payload::Detached(b"substituted payload"),
                    aad,
                    CertificateHeaderPolicy::C2pa
                )
                .is_err());
            assert_eq!(
                prepared.to_tagged_vec(&UnprotectedHeader::new(), PayloadStorage::Embedded)?,
                encoded
            );
        }

        Ok(())
    }

    #[test]
    fn malformed_host_header_is_not_a_valid_envelope() -> TestResult {
        for invalid in [
            b"".as_slice(),
            &[0x80],
            &[0xa0, 0xa0],
            &[0xff],
            &[0xa2, 0x61, b'x', 1, 0x61, b'x', 2],
        ] {
            assert!(matches!(
                UnprotectedHeader::from_cbor(invalid),
                Err(SigningError::InvalidUnprotectedHeader(_))
            ));
        }

        assert!(matches!(
            SigningHeader::new(SigningAlg::Es256, vec![], Some(ContentType::Coap(u16::MAX))),
            Err(SigningError::UnsupportedContentFormat(u16::MAX))
        ));

        Ok(())
    }
}
