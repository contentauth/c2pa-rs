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

//! Legacy COSE compatibility APIs and their shared error type.
//!
//! Deprecated APIs remain operational until their scheduled removal in SDK 0.94.0.

#![allow(
    deprecated,
    reason = "Implement and test the retained legacy COSE APIs."
)]

use std::borrow::Cow;

use async_generic::async_generic;
use c2pa_raw_crypto::{RawSignatureValidationError, RawSignerError, SigningAlg};
use contentauth_pki::{
    cose::{CertificateHeaderPolicy, VerificationError},
    sdk_compat::cose as pki_cose,
    x509::pem::certificate_chain,
};
use coset::CoseSign1;
use thiserror::Error;
use x509_parser::num_bigint::BigUint;

#[cfg(test)]
use crate::crypto::cose::certificate_chain_from_sign1_for_sdk;
use crate::{
    crypto::{
        asn1::rfc3161::TstInfo,
        cose::{parse_cose_sign1_for_sdk, sign1, sigtst},
        ocsp::OcspResponse,
    },
    log_item,
    pki::{
        ocsp::{self, OcspFetchPolicy},
        time_stamp::TimeStampError,
        x509::{
            CertificateInfo, CertificateInput, CertificateProfileError, CertificateRole,
            CertificateTrustError, CertificateTrustPolicy, TrustAnchorType,
        },
    },
    status_tracker::StatusTracker,
    validation_results::validation_codes::{
        ALGORITHM_UNSUPPORTED, CLAIM_SIGNATURE_OUTSIDE_VALIDITY, SIGNING_CREDENTIAL_INVALID,
        SIGNING_CREDENTIAL_TRUSTED, SIGNING_CREDENTIAL_UNTRUSTED,
    },
    Context,
};

/// Check the end-entity profile with SDK-selected policy, time, and reporting.
///
/// Use [`ProfilePolicy::check_certificate`][contentauth_pki::x509::profile::ProfilePolicy::check_certificate]
/// with an explicit [`ProfilePolicy`][contentauth_pki::x509::profile::ProfilePolicy]
/// whose `end_entity` field is `true`. Select role/EKU policy and validation time
/// in the host, parse with [`ParsedCertificate::from_der`][contentauth_pki::x509::ParsedCertificate::from_der],
/// and map parsing/profile failures to host reporting.
#[deprecated(
    since = "0.93.0",
    note = "Use `contentauth_pki::x509::profile::ProfilePolicy::check_certificate()` instead (end_entity = true), with host-selected validation time/reporting. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn check_end_entity_certificate_profile(
    certificate_der: &[u8],
    ctp: &CertificateTrustPolicy,
    validation_log: &mut StatusTracker,
    timestamp: Option<&TstInfo>,
) -> Result<(), CertificateProfileError> {
    ctp.check_profile(
        CertificateInput::Der(certificate_der),
        validation_log,
        timestamp,
        true,
    )
}

/// Check the certificate profile with SDK-selected policy, time, and reporting.
///
/// Use [`ProfilePolicy::check_certificate`][contentauth_pki::x509::profile::ProfilePolicy::check_certificate]
/// with an explicit [`ProfilePolicy`][contentauth_pki::x509::profile::ProfilePolicy]
/// whose `end_entity` field is `false`. Select role/EKU policy and validation time
/// in the host, parse with [`ParsedCertificate::from_der`][contentauth_pki::x509::ParsedCertificate::from_der],
/// and map parsing/profile failures to host reporting.
#[deprecated(
    since = "0.93.0",
    note = "Use `contentauth_pki::x509::profile::ProfilePolicy::check_certificate()` instead (end_entity = false), with host-selected validation time/reporting. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn check_certificate_profile(
    certificate_der: &[u8],
    ctp: &CertificateTrustPolicy,
    validation_log: &mut StatusTracker,
    timestamp: Option<&TstInfo>,
) -> Result<(), CertificateProfileError> {
    ctp.check_profile(
        CertificateInput::Der(certificate_der),
        validation_log,
        timestamp,
        false,
    )
}

/// Parse tagged COSE bytes and bind the supplied payload for SDK processing.
///
/// Logs parsing errors to `validation_log`. This does not verify the signature,
/// authenticate headers, or apply certificate profile or trust policy.
#[deprecated(
    since = "0.93.0",
    note = "For independent COSE parsing, use contentauth_pki::cose::ParsedSign1::from_tagged_slice with host-managed payload binding and reporting. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn parse_cose_sign1(
    cose_bytes: &[u8],
    data: &[u8],
    validation_log: &mut StatusTracker,
) -> Result<CoseSign1, CoseError> {
    sign1::parse_cose_sign1(cose_bytes, data, validation_log)
}

/// Decode the protected algorithm without authenticating the signature.
#[deprecated(
    since = "0.93.0",
    note = "Use contentauth_pki::cose::ParsedSign1::signing_algorithm instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn signing_alg_from_sign1(sign1: &CoseSign1) -> Result<SigningAlg, CoseError> {
    sign1::signing_algorithm_from_sign1_for_sdk(sign1)
}

/// Extract unverified certificate bytes, preferring integer label 33 over "x5chain".
#[deprecated(
    since = "0.93.0",
    note = "Use contentauth_pki::cose::ParsedSign1::certificate_chain with CertificateHeaderPolicy::C2pa instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn cert_chain_from_sign1(sign1: &CoseSign1) -> Result<Vec<Vec<u8>>, CoseError> {
    sign1::certificate_chain_from_sign1_for_sdk(sign1)
}

/// Return the signing time, which must not be used for certificate validation.
#[async_generic]
#[deprecated(
    since = "0.93.0",
    note = "Use high-level SDK validation for timestamp policy and reporting. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn signing_time_from_sign1(
    sign1: &CoseSign1,
    data: &[u8],
    verify_trust: bool,
) -> Option<time::OffsetDateTime> {
    if _sync {
        sign1::signing_time_from_sign1(sign1, data, verify_trust)
    } else {
        sign1::signing_time_from_sign1_async(sign1, data, verify_trust).await
    }
}

/// Extract the first OCSP response from the unprotected "rVals" header.
///
/// The returned DER bytes are unverified metadata.
#[deprecated(
    since = "0.93.0",
    note = "Use high-level SDK validation for revocation reporting; raw OCSP-header extraction has no replacement SDK API. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn get_ocsp_der(sign1: &CoseSign1) -> Option<Vec<u8>> {
    contentauth_pki::sdk_compat::cose::ocsp_response(sign1).map(<[u8]>::to_vec)
}

/// Extract and validate OCSP status under the SDK's configured policy.
#[async_generic(async_signature(
    sign1: &CoseSign1,
    data: &[u8],
    fetch_policy: OcspFetchPolicy,
    ctp: &CertificateTrustPolicy,
    ocsp_responses: Option<&Vec<Vec<u8>>>,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &Context,
))]
#[allow(clippy::too_many_arguments)]
#[deprecated(
    since = "0.93.0",
    note = "Use high-level SDK validation for OCSP policy and reporting. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn check_ocsp_status(
    sign1: &CoseSign1,
    data: &[u8],
    fetch_policy: OcspFetchPolicy,
    ctp: &CertificateTrustPolicy,
    ocsp_responses: Option<&Vec<Vec<u8>>>,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &Context,
) -> Result<OcspResponse, CoseError> {
    if _sync {
        ocsp::check_ocsp_status(
            sign1,
            data,
            fetch_policy,
            ctp,
            ocsp_responses,
            tst_info,
            validation_log,
            context,
        )
    } else {
        ocsp::check_ocsp_status_async(
            sign1,
            data,
            fetch_policy,
            ctp,
            ocsp_responses,
            tst_info,
            validation_log,
            context,
        )
        .await
    }
}

/// Return DER encoded TimeStampToken used by sigTst2 from TimeStampResponse.
#[deprecated(
    since = "0.93.0",
    note = "Use contentauth_pki::timestamp::verification::token_from_response instead. Scheduled for removal in 0.94.0 (mid-March)."
)]
#[allow(
    dead_code,
    reason = "Retained legacy wrapper in a crate-private module until 0.94.0."
)]
pub fn timestamptoken_from_timestamprsp(ts: &[u8]) -> crate::Result<Vec<u8>> {
    sigtst::timestamp_token_from_response(ts)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use coset::{
        cbor::value::Value, iana::Algorithm, HeaderBuilder, Label, ProtectedHeader,
        RegisteredLabelWithPrivate, TaggedCborSerializable,
    };
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::validation_status::CLAIM_SIGNATURE_MISMATCH;

    #[test]
    #[allow(
        deprecated,
        reason = "Exercise the retained public compatibility wrappers."
    )]
    fn deprecated_mechanics_preserve_results_and_typed_failures() {
        use crate::crypto::cose::{cert_chain_from_sign1, signing_alg_from_sign1};

        let mut sign1 = CoseSign1::default();
        sign1.protected.header.alg = Some(RegisteredLabelWithPrivate::Assigned(Algorithm::ES256));
        sign1
            .unprotected
            .rest
            .push((Label::Int(33), Value::Bytes(b"leaf".to_vec())));

        assert_eq!(signing_alg_from_sign1(&sign1).unwrap(), SigningAlg::Es256);
        assert_eq!(
            cert_chain_from_sign1(&sign1).unwrap(),
            vec![b"leaf".to_vec()]
        );

        // Legacy helpers inspect caller-supplied headers without reparsing them.
        sign1.unprotected.rest.push((Label::Int(33), Value::Null));

        assert_eq!(
            cert_chain_from_sign1(&sign1).unwrap(),
            vec![b"leaf".to_vec()]
        );

        sign1.protected.header.alg = None;
        sign1
            .protected
            .header
            .rest
            .push((Label::Int(33), Value::Null));

        assert!(matches!(
            signing_alg_from_sign1(&sign1),
            Err(CoseError::UnsupportedSigningAlgorithm)
        ));
        assert!(matches!(
            cert_chain_from_sign1(&sign1),
            Err(CoseError::MultipleSigningCertificateChains)
        ));
    }

    #[c2pa_macros::c2pa_test_async]
    async fn legacy_token_extraction_rejects_response_without_token() {
        #[expect(
            deprecated,
            reason = "Exercise the legacy token-extraction API until its removal."
        )]
        let legacy_result =
            crate::crypto::cose::timestamptoken_from_timestamprsp(&[0x30, 5, 0x30, 3, 2, 1, 0]);

        assert!(legacy_result.is_err());
    }

    #[c2pa_macros::c2pa_test_async]
    #[allow(
        deprecated,
        reason = "Verify compatibility until the legacy API's scheduled removal."
    )]
    async fn legacy_api_preserves_bytes_metadata_and_missing_timestamp_behavior() {
        use crate::crypto::cose::{
            cert_chain_from_sign1, get_ocsp_der, parse_cose_sign1, signing_alg_from_sign1,
            signing_time_from_sign1, signing_time_from_sign1_async,
        };

        let protected = vec![0xa1, 0x18, 0x01, 0x38, 0x06];
        let inner = CoseSign1 {
            protected: ProtectedHeader {
                original_data: Some(protected.clone()),
                header: HeaderBuilder::new()
                    .algorithm(coset::iana::Algorithm::ES256)
                    .build(),
            },
            unprotected: HeaderBuilder::new()
                .value(33, Value::Bytes(b"leaf".to_vec()))
                .text_value(
                    "rVals".into(),
                    Value::Map(vec![(
                        Value::Text("ocspVals".into()),
                        Value::Array(vec![Value::Bytes(b"ocsp".to_vec())]),
                    )]),
                )
                .build(),
            payload: Some(b"embedded".to_vec()),
            signature: vec![1, 2],
        };
        let encoded = inner.to_tagged_vec().unwrap();
        let mut log = StatusTracker::default();
        let parsed: CoseSign1 = parse_cose_sign1(&encoded, b"supplied", &mut log).unwrap();

        assert_eq!(
            parsed.protected.original_data.as_deref(),
            Some(protected.as_slice())
        );
        assert_eq!(parsed.payload.as_deref(), Some(b"supplied".as_slice()));
        assert_eq!(parsed.signature, [1, 2]);
        assert_eq!(signing_alg_from_sign1(&parsed).unwrap(), SigningAlg::Es256);
        assert_eq!(
            cert_chain_from_sign1(&parsed).unwrap(),
            vec![b"leaf".to_vec()]
        );
        assert_eq!(get_ocsp_der(&parsed), Some(b"ocsp".to_vec()));
        assert!(log.logged_items().is_empty());

        assert!(signing_time_from_sign1(&parsed, b"supplied", false).is_none());
        assert!(signing_time_from_sign1_async(&parsed, b"supplied", false)
            .await
            .is_none());

        let mut log = StatusTracker::default();
        assert!(matches!(
            parse_cose_sign1(&encoded[1..], b"", &mut log),
            Err(CoseError::CborParsingError(_))
        ));
        assert!(log.has_status(CLAIM_SIGNATURE_MISMATCH));
    }

    #[test]
    #[allow(
        deprecated,
        reason = "Verify compatibility until the legacy API's scheduled removal."
    )]
    fn legacy_api_retains_typed_credential_conflicts() {
        use crate::crypto::cose::{
            cert_chain_from_sign1, parse_cose_sign1, signing_alg_from_sign1,
        };

        let inner = CoseSign1 {
            protected: ProtectedHeader {
                header: HeaderBuilder::new()
                    .value(33, Value::Bytes(b"leaf".to_vec()))
                    .build(),
                ..Default::default()
            },
            unprotected: HeaderBuilder::new().value(33, Value::Null).build(),
            ..Default::default()
        };
        let encoded = inner.to_tagged_vec().unwrap();
        let parsed = parse_cose_sign1(&encoded, b"", &mut StatusTracker::default()).unwrap();

        assert!(matches!(
            cert_chain_from_sign1(&parsed),
            Err(CoseError::MultipleSigningCertificateChains)
        ));
        assert!(matches!(
            signing_alg_from_sign1(&parsed),
            Err(CoseError::UnsupportedSigningAlgorithm)
        ));
    }
}

/// Describes errors that can occur when processing or generating [COSE]
/// signatures.
///
/// [COSE]: https://datatracker.ietf.org/doc/rfc9052/
///
/// Use operation-specific errors from [`contentauth_pki::cose::VerificationError`]
/// or [`contentauth_pki::cose::SigningError`] for independent COSE mechanics.
/// Keep high-level SDK errors at the SDK boundary and explicitly map failures
/// into host errors/reporting. There is no drop-in replacement for this combined
/// SDK error type; its variants and conversions remain unchanged during the
/// transition.
#[deprecated(
    since = "0.93.0",
    note = "Use operation-specific contentauth_pki::cose errors with explicit host error/reporting mapping; there is no drop-in replacement. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CoseError {
    /// No signing certificate chain was found.
    #[error("missing signing certificate chain")]
    MissingSigningCertificateChain,

    /// Signing certificates appeared in both protected and unprotected headers.
    #[error("multiple signing certificate chains detected")]
    MultipleSigningCertificateChains,

    /// No time stamp token found.
    #[error("no time stamp token found in sigTst or sigTst2 header")]
    NoTimeStampToken,

    /// Unsupported signing algorithm found.
    #[error("the certificate was signed using an unsupported signature algorithm")]
    UnsupportedSigningAlgorithm,

    /// Could not parse ECDSA signature.
    #[error("could not parse ECDSA signature")]
    InvalidEcdsaSignature,

    /// An error occurred while parsing CBOR.
    #[error("error while parsing CBOR ({0})")]
    CborParsingError(String),

    /// An error occurred while generating CBOR.
    #[error("error while generating CBOR ({0})")]
    CborGenerationError(String),

    /// An error occurred while parsing a time stamp.
    #[error(transparent)]
    TimeStampError(#[from] TimeStampError),

    /// The signing certificate(s) did not match the required certificate
    /// profile.
    #[error(transparent)]
    CertificateProfileError(#[from] CertificateProfileError),

    /// The signing certificate(s) did not match the required trust policy.
    #[error(transparent)]
    CertificateTrustError(#[from] CertificateTrustError),

    /// The box size provided for the signature is too small.
    #[error("the signature box is too small")]
    BoxSizeTooSmall,

    /// An error occurred when generating the underlying raw signature.
    #[error(transparent)]
    RawSignerError(#[from] RawSignerError),

    /// An error occurred when interpreting the underlying raw signature.
    #[error(transparent)]
    RawSignatureValidationError(#[from] RawSignatureValidationError),

    /// An unexpected internal error occurred while requesting the time stamp
    /// response.
    #[error("internal error ({0})")]
    InternalError(String),
}

impl From<contentauth_pki::cose::VerificationError> for CoseError {
    fn from(error: contentauth_pki::cose::VerificationError) -> Self {
        use contentauth_pki::cose::VerificationError;

        match error {
            VerificationError::CborParsingError(error) => Self::CborParsingError(error),
            VerificationError::UnsupportedSigningAlgorithm => Self::UnsupportedSigningAlgorithm,
            VerificationError::MissingSigningCertificateChain => {
                Self::MissingSigningCertificateChain
            }

            VerificationError::MultipleSigningCertificateChains => {
                Self::MultipleSigningCertificateChains
            }

            VerificationError::InvalidEcdsaSignature => Self::InvalidEcdsaSignature,
            VerificationError::InvalidCertificate => {
                Self::CborParsingError("invalid X509 certificate".to_string())
            }

            VerificationError::IncompatibleCertificateKey => {
                Self::RawSignatureValidationError(RawSignatureValidationError::InvalidPublicKey)
            }

            VerificationError::RawSignatureValidationError(error) => {
                Self::RawSignatureValidationError(error)
            }

            // The SDK always supplies a detached payload, including an empty one.
            VerificationError::MissingPayload => {
                Self::CborParsingError("missing embedded payload".to_string())
            }

            error => Self::InternalError(format!("unrecognized COSE verification error: {error}")),
        }
    }
}

impl From<contentauth_pki::cose::SigningError> for CoseError {
    fn from(error: contentauth_pki::cose::SigningError) -> Self {
        use contentauth_pki::cose::SigningError;

        match error {
            SigningError::UnsupportedSigningAlgorithm => Self::UnsupportedSigningAlgorithm,
            SigningError::CertificateHeader(error) => Self::from(error),
            SigningError::InvalidEcSignatureFormat => {
                Self::CborGenerationError("incorrect EC signature format".into())
            }

            SigningError::RawSignerError(error) => Self::RawSignerError(error),
            SigningError::CborGenerationError(error)
            | SigningError::InvalidUnprotectedHeader(error) => Self::CborGenerationError(error),
            error => Self::InternalError(format!("unrecognized COSE signing error: {error}")),
        }
    }
}

/// A `Verifier` reads a COSE signature and reports on its validity.
///
/// It can provide different levels of verification depending on the enum value
/// chosen.
///
/// For independent COSE signature verification, use
/// [`contentauth_pki::cose::ParsedSign1`] and
/// [`contentauth_pki::cose::ParsedSign1::verify_signature`]. Those APIs do not apply SDK
/// certificate role, profile, trust, timestamp, revocation, or reporting policy;
/// hosts must implement those checks explicitly. Use [`crate::Reader`] for
/// high-level C2PA manifest validation. There is no drop-in replacement for this
/// configurable SDK verifier.
#[deprecated(
    since = "0.93.0",
    note = "Use high-level SDK validation or contentauth_pki::cose with explicit host policy/reporting; there is no drop-in replacement. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
#[derive(Debug)]
#[non_exhaustive]
pub enum Verifier<'a> {
    /// Use a [`CertificateTrustPolicy`] to validate the signing certificate's
    /// profile against C2PA requirements _and_ validate the certificate's
    /// membership against a trust configuration.
    ///
    /// The certificate must chain to a [`TrustAnchorType::Manifest`] anchor, as
    /// a claim signer must; use [`Self::VerifyTrustPolicyFor`] for other signers.
    VerifyTrustPolicy(Cow<'a, CertificateTrustPolicy>),

    /// As [`Self::VerifyTrustPolicy`], but the certificate must chain to a trust
    /// anchor of the given type, e.g. [`TrustAnchorType::CAWG`] for a CAWG X.509
    /// identity assertion signer. Anchors of other types do not make it trusted.
    VerifyTrustPolicyFor(Cow<'a, CertificateTrustPolicy>, TrustAnchorType),

    /// Validate the certificate's membership against a trust configuration, but
    /// do not against any trust list. The [`CertificateTrustPolicy`] is used to
    /// enforce EKU (Extended Key Usage) policy only.
    VerifyCertificateProfileOnly(Cow<'a, CertificateTrustPolicy>),

    /// Ignore both trust configuration and trust lists.
    IgnoreProfileAndTrustPolicy,
}

impl Verifier<'_> {
    /// Verify a claim signature with role checks independent of anchor selection.
    #[async_generic]
    pub(crate) fn verify_claim_signature(
        &self,
        cose_sign1: &[u8],
        data: &[u8],
        additional_data: &[u8],
        tst_info: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
    ) -> Result<CertificateInfo, CoseError> {
        if _sync {
            self.verify_signature_for_role(
                CertificateRole::ClaimSigner,
                cose_sign1,
                data,
                additional_data,
                tst_info,
                validation_log,
            )
        } else {
            self.verify_signature_for_role_async(
                CertificateRole::ClaimSigner,
                cose_sign1,
                data,
                additional_data,
                tst_info,
                validation_log,
            )
            .await
        }
    }

    #[async_generic]
    pub(crate) fn verify_signature_for_role(
        &self,
        role: CertificateRole,
        cose_sign1: &[u8],
        data: &[u8],
        additional_data: &[u8],
        tst_info: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
    ) -> Result<CertificateInfo, CoseError> {
        let sign1 = parse_cose_sign1_for_sdk(cose_sign1, data, validation_log)?;
        let mut input = pki_cose::VerificationInput::new(&sign1, CertificateHeaderPolicy::C2pa);

        if !matches!(self, Self::IgnoreProfileAndTrustPolicy) {
            role.check_purpose(input.certificate_chain()?[0], validation_log)?;
        }

        if _sync {
            self.verify_parsed_signature(input, data, additional_data, tst_info, validation_log)
        } else {
            self.verify_parsed_signature_async(
                input,
                data,
                additional_data,
                tst_info,
                validation_log,
            )
            .await
        }
    }

    /// Verify a COSE signature according to the configured policies.
    #[async_generic]
    pub fn verify_signature(
        &self,
        cose_sign1: &[u8],
        data: &[u8],
        additional_data: &[u8],
        tst_info: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
    ) -> Result<CertificateInfo, CoseError> {
        let sign1 = parse_cose_sign1_for_sdk(cose_sign1, data, validation_log)?;
        let input = pki_cose::VerificationInput::new(&sign1, CertificateHeaderPolicy::C2pa);

        if _sync {
            self.verify_parsed_signature(input, data, additional_data, tst_info, validation_log)
        } else {
            self.verify_parsed_signature_async(
                input,
                data,
                additional_data,
                tst_info,
                validation_log,
            )
            .await
        }
    }

    #[async_generic]
    fn verify_parsed_signature(
        &self,
        input: pki_cose::VerificationInput<'_>,
        data: &[u8],
        additional_data: &[u8],
        tst_info: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
    ) -> Result<CertificateInfo, CoseError> {
        let prepared = input.prepare().inspect_err(|error| match error {
            VerificationError::UnsupportedSigningAlgorithm => {
                log_item!(
                    "Cose_Sign1",
                    "unsupported or missing Cose algorithm",
                    "verify_cose"
                )
                .validation_status(ALGORITHM_UNSUPPORTED)
                .failure_no_throw(validation_log, CoseError::UnsupportedSigningAlgorithm);
            }
            VerificationError::InvalidEcdsaSignature => {
                log_item!(
                    "Cose_Sign1",
                    "unsupported signature format (EC signature should be in P1363 r|s format)",
                    "verify_cose"
                )
                .validation_status(SIGNING_CREDENTIAL_INVALID)
                .failure_no_throw(validation_log, CoseError::InvalidEcdsaSignature);
            }
            _ => {}
        })?;

        let alg = prepared.signing_algorithm();
        let certs: Vec<Vec<u8>> = prepared
            .certificate_chain()
            .iter()
            .map(|certificate| certificate.to_vec())
            .collect();

        // check the trust for this item
        let trust_log_start = validation_log.logged_items().len();
        let result = if _sync {
            self.verify_trust_with_chain(&certs, tst_info, validation_log)
        } else {
            self.verify_trust_with_chain_async(&certs, tst_info, validation_log)
                .await
        }; // Ignore errors here - they have already been logged.

        // see if this trusted anchor set had custom EKU overrides
        let override_ekus = match result {
            // only case where we have named trust sets
            Ok((trust_type, Some(trust_uri))) => match self {
                Self::VerifyTrustPolicy(ref ctp) | Self::VerifyTrustPolicyFor(ref ctp, _) => {
                    if let Some(anchor) = ctp.get_anchor_set(trust_type, &trust_uri) {
                        anchor.trust_config.clone()
                    } else {
                        None
                    }
                }
                _ => None,
            },
            _ => None,
        };

        // check the profile of the cert
        let profile_log_start = validation_log.logged_items().len();
        let profile_failed = self
            .verify_profile_with_chain(&certs, tst_info, override_ekus, validation_log)
            .is_err(); // Errors have already been logged.

        // A certificate that fails the profile check is not a trusted signing
        // credential, even when it chains to a trust anchor.
        if profile_failed
            || validation_log.logged_items()[profile_log_start..]
                .iter()
                .any(|item| item.validation_status.as_deref() == Some(SIGNING_CREDENTIAL_INVALID))
        {
            validation_log.remove_status_since(trust_log_start, SIGNING_CREDENTIAL_TRUSTED);
        }

        let verified = prepared
            .verify_signature(data, additional_data)
            .map_err(|error| {
                if matches!(error, VerificationError::IncompatibleCertificateKey) {
                    log_item!(
                        "Cose_Sign1",
                        "certificate key algorithm does not match COSE signing algorithm",
                        "verify_cose"
                    )
                    .validation_status(SIGNING_CREDENTIAL_INVALID)
                    .failure_no_throw(
                        validation_log,
                        CoseError::RawSignatureValidationError(
                            RawSignatureValidationError::InvalidPublicKey,
                        ),
                    );
                }

                CoseError::from(error)
            })?;

        let sign_cert = verified.signer_certificate();

        Ok(CertificateInfo {
            alg: Some(alg),
            date: tst_info.map(|t| t.gen_time.clone().into()),
            cert_serial_number: Some(BigUint::from_bytes_be(sign_cert.serial_number())),
            issuer_org: sign_cert.subject_organization(),
            common_name: sign_cert.subject_common_name(),
            validated: true,
            cert_chain: certificate_chain(certs.iter().map(Vec::as_slice)).into_bytes(),
            // No revocation check runs here, so the status is unknown.
            revocation_status: None,
            ..Default::default()
        })
    }

    /// Verify certificate profile if so configured.
    #[cfg(test)]
    #[async_generic]
    pub(crate) fn verify_profile(
        &self,
        sign1: &CoseSign1,
        tst_info: Option<&TstInfo>,
        additional_ekus: Option<String>,
        validation_log: &mut StatusTracker,
    ) -> Result<(), CoseError> {
        if matches!(self, Self::IgnoreProfileAndTrustPolicy) {
            return Ok(());
        }

        let certs = certificate_chain_from_sign1_for_sdk(sign1)?;

        self.verify_profile_with_chain(&certs, tst_info, additional_ekus, validation_log)
    }

    fn verify_profile_with_chain(
        &self,
        certs: &[Vec<u8>],
        tst_info: Option<&TstInfo>,
        additional_ekus: Option<String>,
        validation_log: &mut StatusTracker,
    ) -> Result<(), CoseError> {
        let ctp = match self {
            Self::VerifyTrustPolicy(ref ctp) => ctp,
            Self::VerifyTrustPolicyFor(ref ctp, _) => ctp,
            Self::VerifyCertificateProfileOnly(ref ctp) => ctp,
            Self::IgnoreProfileAndTrustPolicy => {
                return Ok(());
            }
        };

        let mut effective_policy = Cow::Borrowed(ctp.as_ref());

        if let Some(ekus) = additional_ekus {
            effective_policy.to_mut().add_valid_ekus(ekus.as_bytes());
        }

        Ok(effective_policy.check_profile(
            CertificateInput::Der(&certs[0]),
            validation_log,
            tst_info,
            true,
        )?)
    }

    /// Verify certificate trust if so configured.
    #[cfg(test)]
    #[async_generic]
    pub(crate) fn verify_trust(
        &self,
        sign1: &CoseSign1,
        tst_info_res: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
    ) -> Result<(TrustAnchorType, Option<String>), CoseError> {
        if matches!(
            self,
            Self::VerifyCertificateProfileOnly(_) | Self::IgnoreProfileAndTrustPolicy
        ) {
            return Ok((TrustAnchorType::NoCheck, None));
        }

        let certs = certificate_chain_from_sign1_for_sdk(sign1)?;

        if _sync {
            self.verify_trust_with_chain(&certs, tst_info_res, validation_log)
        } else {
            self.verify_trust_with_chain_async(&certs, tst_info_res, validation_log)
                .await
        }
    }

    #[async_generic]
    fn verify_trust_with_chain(
        &self,
        certs: &[Vec<u8>],
        tst_info_res: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
    ) -> Result<(TrustAnchorType, Option<String>), CoseError> {
        // should be used in conjunction with verify_profile in most cases

        // A claim signer must chain to a manifest trust anchor, not a TSA or CAWG
        // one; other signers say which anchor type they need.
        let (ctp, anchor_type) = match self {
            Self::VerifyTrustPolicy(ref ctp) => (ctp, TrustAnchorType::Manifest),
            Self::VerifyTrustPolicyFor(ref ctp, anchor_type) => (ctp, *anchor_type),

            Self::VerifyCertificateProfileOnly(ref _ctp) => {
                return Ok((TrustAnchorType::NoCheck, None));
            }

            Self::IgnoreProfileAndTrustPolicy => {
                return Ok((TrustAnchorType::NoCheck, None));
            }
        };

        let end_entity_cert_der = &certs[0];
        let chain_der = &certs[1..];

        let signing_time_epoch = tst_info_res.map(|tst_info| {
            let dt: time::OffsetDateTime = tst_info.gen_time.clone().into();
            dt.unix_timestamp()
        });

        let verify_result = if _sync {
            ctp.check_certificate_trust_for(
                Some(anchor_type),
                chain_der,
                end_entity_cert_der,
                signing_time_epoch,
            )
        } else {
            ctp.check_certificate_trust_for_async(
                Some(anchor_type),
                chain_der,
                end_entity_cert_der,
                signing_time_epoch,
            )
            .await
        };

        match verify_result {
            Ok((tat, trust_uri)) => {
                log_item!(
                    "",
                    format!(
                        "signing certificate trusted, found in [{}] trust anchors",
                        &trust_uri
                    ),
                    "verify_cose"
                )
                .validation_status(SIGNING_CREDENTIAL_TRUSTED)
                .set_trust_list_uri(&trust_uri)
                .success(validation_log);

                Ok((tat, Some(trust_uri)))
            }
            Err(e) => {
                // C2PA requires every CA certificate in the chain to be valid at
                // the validation time, and reports a failure as
                // claimSignature.outsideValidity.
                if e == CertificateTrustError::CaCertificateOutsideValidity {
                    log_item!(
                        "",
                        "certificate chain outside validity period",
                        "verify_cose"
                    )
                    .validation_status(CLAIM_SIGNATURE_OUTSIDE_VALIDITY)
                    .failure_no_throw(
                        validation_log,
                        CertificateTrustError::CaCertificateOutsideValidity,
                    );
                }

                Err(
                    log_item!("", "signing certificate untrusted", "verify_cose")
                        .validation_status(SIGNING_CREDENTIAL_UNTRUSTED)
                        .failure_as_err(validation_log, e.into()),
                )
            }
        }
    }
}

impl Default for Verifier<'_> {
    fn default() -> Self {
        Self::VerifyTrustPolicy(Cow::Owned(CertificateTrustPolicy::default()))
    }
}

#[cfg(test)]
mod verifier_tests {
    #![allow(clippy::unwrap_used)]

    use c2pa_raw_crypto::SigningAlg;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    /// A chain whose end-entity certificate carries no `O=` (Organization) attribute.
    const ES256_NO_ORG_CHAIN: &[u8] =
        include_bytes!("../../../tests/fixtures/certs/es256_no_org.pub");
    const ES256_NO_ORG_KEY: &[u8] =
        include_bytes!("../../../tests/fixtures/certs/es256_no_org.pem");

    /// A certificate without an Organization attribute is missing optional
    /// information, not a verification failure (#2262, fixed in #2540).
    ///
    /// `verify_signature` must still succeed, and `issuer_org` must come back as
    /// `None` rather than the whole call erroring out.
    #[c2pa_macros::c2pa_test_async]
    async fn verify_signature_succeeds_without_organization_attribute() {
        use c2pa_raw_crypto::signer_from_private_key;

        use crate::{
            crypto::{
                cert_chain_pem_to_der,
                cose::{sign, TimeStampStorage, Verifier},
            },
            pki::cose::RawSignerCoseSigner,
            status_tracker::StatusTracker,
        };

        let signer = signer_from_private_key(ES256_NO_ORG_KEY, SigningAlg::Es256).unwrap();
        let cert_chain = cert_chain_pem_to_der(ES256_NO_ORG_CHAIN).unwrap();

        let data: &[u8] = b"c2pa certificate info regression payload";
        let cose_sign1 = sign(
            &RawSignerCoseSigner::new(signer.as_ref(), &cert_chain),
            data,
            None,
            TimeStampStorage::V1_sigTst,
            &crate::Context::new(),
        )
        .unwrap();

        let verifier = Verifier::IgnoreProfileAndTrustPolicy;
        for use_async in [false, true] {
            let mut validation_log = StatusTracker::default();
            let cert_info = if use_async {
                verifier
                    .verify_signature_async(&cose_sign1, data, b"", None, &mut validation_log)
                    .await
            } else {
                verifier.verify_signature(&cose_sign1, data, b"", None, &mut validation_log)
            }
            .unwrap();

            assert_eq!(cert_info.issuer_org, None);
            assert_eq!(cert_info.common_name.as_deref(), Some("C2PA Signer"));
            assert!(cert_info.validated);
            assert!(!validation_log.has_any_error());
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn malformed_algorithms_and_signature_formats_fail_with_status() {
        use coset::{iana::Algorithm, RegisteredLabelWithPrivate, TaggedCborSerializable};

        use super::*;
        use crate::{
            crypto::cose::{sign, TimeStampStorage},
            pki::cose::TestSigner,
        };

        let signer = TestSigner::new(SigningAlg::Es256);
        let bytes = sign(
            &signer,
            b"data",
            None,
            TimeStampStorage::V2_sigTst2_CTT,
            &crate::Context::new(),
        )
        .unwrap();
        let original = CoseSign1::from_tagged_slice(&bytes).unwrap();
        let verifier = Verifier::IgnoreProfileAndTrustPolicy;
        for (alg, signature, expected_status) in [
            (None, original.signature.clone(), ALGORITHM_UNSUPPORTED),
            (
                Some(RegisteredLabelWithPrivate::Assigned(Algorithm::ES256)),
                vec![0x30, 6, 2, 1, 1, 2, 1, 2],
                SIGNING_CREDENTIAL_INVALID,
            ),
            (
                Some(RegisteredLabelWithPrivate::Assigned(Algorithm::EdDSA)),
                original.signature.clone(),
                SIGNING_CREDENTIAL_INVALID,
            ),
        ] {
            let mut sign1 = original.clone();
            sign1.protected.original_data = None;
            sign1.protected.header.alg = alg;
            sign1.signature = signature;
            let bytes = sign1.to_tagged_vec().unwrap();
            let mut log = StatusTracker::default();
            assert!(verifier
                .verify_signature(&bytes, b"data", b"", None, &mut log)
                .is_err());
            assert!(log.has_status(expected_status));
            let mut log = StatusTracker::default();
            assert!(verifier
                .verify_signature_async(&bytes, b"data", b"", None, &mut log)
                .await
                .is_err());
            assert!(log.has_status(expected_status));
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn role_and_direct_paths_preserve_failure_precedence() {
        use coset::TaggedCborSerializable;

        use super::*;
        use crate::{
            crypto::cose::{sign, TimeStampStorage},
            pki::{cose::TestSigner, x509::CertificateProfileError},
        };

        let signer = TestSigner::new(SigningAlg::Es256);
        let signature = sign(
            &signer,
            b"data",
            None,
            TimeStampStorage::V2_sigTst2_CTT,
            &crate::Context::new(),
        )
        .unwrap();

        let original = CoseSign1::from_tagged_slice(&signature).unwrap();
        let policy = CertificateTrustPolicy::default();

        for use_async in [false, true] {
            for ignore_policy in [false, true] {
                let verifier = if ignore_policy {
                    Verifier::IgnoreProfileAndTrustPolicy
                } else {
                    Verifier::VerifyCertificateProfileOnly(Cow::Borrowed(&policy))
                };

                for (missing_chain, invalid_encoding) in
                    [(false, false), (true, false), (false, true), (true, true)]
                {
                    let mut sign1 = original.clone();
                    sign1.protected.original_data = None;

                    let expected_status = if invalid_encoding {
                        sign1.signature = vec![0x30, 6, 2, 1, 1, 2, 1, 2];
                        SIGNING_CREDENTIAL_INVALID
                    } else {
                        sign1.protected.header.alg = None;
                        ALGORITHM_UNSUPPORTED
                    };

                    if missing_chain {
                        sign1.protected.header.rest.clear();
                        sign1.unprotected.rest.clear();
                    }

                    let bytes = sign1.to_tagged_vec().unwrap();
                    let mut log = StatusTracker::default();

                    let error = if use_async {
                        verifier
                            .verify_signature_for_role_async(
                                CertificateRole::TimestampSigner,
                                &bytes,
                                b"data",
                                b"",
                                None,
                                &mut log,
                            )
                            .await
                    } else {
                        verifier.verify_signature_for_role(
                            CertificateRole::TimestampSigner,
                            &bytes,
                            b"data",
                            b"",
                            None,
                            &mut log,
                        )
                    }
                    .unwrap_err();

                    if ignore_policy {
                        assert!(matches!(
                            (invalid_encoding, error),
                            (false, CoseError::UnsupportedSigningAlgorithm)
                                | (true, CoseError::InvalidEcdsaSignature)
                        ));
                        assert_eq!(log.logged_items().len(), 1);
                        assert!(log.has_status(expected_status));
                    } else if missing_chain {
                        assert!(matches!(error, CoseError::MissingSigningCertificateChain));
                        assert!(log.logged_items().is_empty());
                    } else {
                        assert!(matches!(
                            error,
                            CoseError::CertificateProfileError(CertificateProfileError::InvalidEku)
                        ));
                        assert_eq!(log.logged_items().len(), 1);
                        assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));
                    }

                    let mut log = StatusTracker::default();

                    let error = if use_async {
                        verifier
                            .verify_signature_async(&bytes, b"data", b"", None, &mut log)
                            .await
                    } else {
                        verifier.verify_signature(&bytes, b"data", b"", None, &mut log)
                    }
                    .unwrap_err();

                    assert!(matches!(
                        (invalid_encoding, error),
                        (false, CoseError::UnsupportedSigningAlgorithm)
                            | (true, CoseError::InvalidEcdsaSignature)
                    ));
                    assert_eq!(log.logged_items().len(), 1);
                    assert!(log.has_status(expected_status));
                }
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn shared_inputs_preserve_results_and_status_order() {
        use coset::TaggedCborSerializable;

        use super::*;
        use crate::{
            crypto::cose::{sign, TimeStampStorage},
            pki::cose::TestSigner,
        };

        let signer = TestSigner::new(SigningAlg::Es256);
        let signature = sign(
            &signer,
            b"data",
            None,
            TimeStampStorage::V2_sigTst2_CTT,
            &crate::Context::new(),
        )
        .unwrap();

        let original = CoseSign1::from_tagged_slice(&signature).unwrap();
        let mut no_chain = original.clone();
        no_chain.protected.original_data = None;
        no_chain.protected.header.rest.clear();
        no_chain.unprotected.rest.clear();

        let mut der_signature = original;
        der_signature.signature = vec![0x30, 6, 2, 1, 1, 2, 1, 2];

        let policy = CertificateTrustPolicy::default();

        for verifier in [
            Verifier::IgnoreProfileAndTrustPolicy,
            Verifier::VerifyCertificateProfileOnly(Cow::Borrowed(&policy)),
            Verifier::VerifyTrustPolicy(Cow::Borrowed(&policy)),
        ] {
            for (bytes, payload, aad, succeeds) in [
                (signature.clone(), b"data".as_slice(), b"".as_slice(), true),
                (signature.clone(), b"tampered", b"", false),
                (signature.clone(), b"data", b"tampered", false),
                (
                    no_chain.clone().to_tagged_vec().unwrap(),
                    b"data",
                    b"",
                    false,
                ),
                (
                    der_signature.clone().to_tagged_vec().unwrap(),
                    b"data",
                    b"",
                    false,
                ),
                (vec![0xff], b"data", b"", false),
            ] {
                for use_async in [false, true] {
                    let mut direct_log = StatusTracker::default();
                    let mut role_log = StatusTracker::default();

                    let (direct, role) = if use_async {
                        (
                            verifier
                                .verify_signature_async(&bytes, payload, aad, None, &mut direct_log)
                                .await,
                            verifier
                                .verify_signature_for_role_async(
                                    CertificateRole::ClaimSigner,
                                    &bytes,
                                    payload,
                                    aad,
                                    None,
                                    &mut role_log,
                                )
                                .await,
                        )
                    } else {
                        (
                            verifier.verify_signature(&bytes, payload, aad, None, &mut direct_log),
                            verifier.verify_signature_for_role(
                                CertificateRole::ClaimSigner,
                                &bytes,
                                payload,
                                aad,
                                None,
                                &mut role_log,
                            ),
                        )
                    };

                    assert_eq!(direct.is_ok(), succeeds);
                    assert_eq!(format!("{direct:?}"), format!("{role:?}"));
                    assert_eq!(
                        direct_log
                            .logged_items()
                            .iter()
                            .map(|item| (&item.validation_status, &item.err_val))
                            .collect::<Vec<_>>(),
                        role_log
                            .logged_items()
                            .iter()
                            .map(|item| (&item.validation_status, &item.err_val))
                            .collect::<Vec<_>>(),
                    );
                }
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn detached_payload_and_failure_mappings_remain_compatible() {
        use coset::{cbor::value::Value, Label, TaggedCborSerializable};

        use super::*;
        use crate::{
            crypto::cose::{sign, TimeStampStorage},
            pki::cose::TestSigner,
        };

        let signer = TestSigner::new(SigningAlg::Es256);
        let signature = sign(
            &signer,
            b"data",
            None,
            TimeStampStorage::V2_sigTst2_CTT,
            &crate::Context::new(),
        )
        .unwrap();
        let mut sign1 = CoseSign1::from_tagged_slice(&signature).unwrap();
        sign1.payload = Some(b"ignored embedded payload".to_vec());
        let signature = sign1.clone().to_tagged_vec().unwrap();
        let verifier = Verifier::IgnoreProfileAndTrustPolicy;

        for result in [
            verifier.verify_signature(
                &signature,
                b"data",
                b"",
                None,
                &mut StatusTracker::default(),
            ),
            verifier
                .verify_signature_async(
                    &signature,
                    b"data",
                    b"",
                    None,
                    &mut StatusTracker::default(),
                )
                .await,
        ] {
            let info = result.unwrap();
            assert!(info.validated);
            assert_eq!(info.alg, Some(SigningAlg::Es256));
            assert_eq!(info.revocation_status, None);
            assert!(info.date.is_none());
            assert!(info.cert_serial_number.is_some());
            assert!(!info.cert_chain.is_empty());
        }

        for (payload, aad) in [(b"changed".as_slice(), b"".as_slice()), (b"data", b"aad")] {
            let mut log = StatusTracker::default();
            assert!(matches!(
                verifier.verify_signature(&signature, payload, aad, None, &mut log),
                Err(CoseError::RawSignatureValidationError(
                    RawSignatureValidationError::SignatureMismatch
                ))
            ));
            assert!(log.logged_items().is_empty());
            assert!(matches!(
                verifier
                    .verify_signature_async(&signature, payload, aad, None, &mut log)
                    .await,
                Err(CoseError::RawSignatureValidationError(
                    RawSignatureValidationError::SignatureMismatch
                ))
            ));
            assert!(log.logged_items().is_empty());
        }

        sign1.protected.header.rest.clear();
        sign1.protected.original_data = None;
        sign1.unprotected.rest.clear();

        for certificate in [None, Some(Value::Bytes(vec![]))] {
            let mut malformed = sign1.clone();

            if let Some(certificate) = certificate {
                malformed
                    .unprotected
                    .rest
                    .push((Label::Int(33), certificate));
            }

            let encoded = malformed.clone().to_tagged_vec().unwrap();
            let mut log = StatusTracker::default();
            let error = verifier
                .verify_signature(&encoded, b"data", b"", None, &mut log)
                .unwrap_err();

            if malformed.unprotected.rest.is_empty() {
                assert!(matches!(error, CoseError::MissingSigningCertificateChain));
            } else {
                assert!(matches!(
                    error,
                    CoseError::CborParsingError(message) if message == "invalid X509 certificate"
                ));
            }

            assert!(log.logged_items().is_empty());

            malformed.signature = vec![0x30, 6, 2, 1, 1, 2, 1, 2];
            let encoded = malformed.to_tagged_vec().unwrap();
            assert!(matches!(
                verifier.verify_signature(&encoded, b"data", b"", None, &mut log),
                Err(CoseError::InvalidEcdsaSignature)
            ));
            assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn profile_only_skips_trust_and_applies_additional_ekus() {
        use std::borrow::Cow;

        use coset::TaggedCborSerializable;

        use super::*;
        use crate::{
            crypto::cose::{sign, TimeStampStorage},
            pki::cose::TestSigner,
        };

        let signer = TestSigner::new(SigningAlg::Ed25519);
        let bytes = sign(
            &signer,
            b"data",
            None,
            TimeStampStorage::V1_sigTst,
            &crate::Context::new(),
        )
        .unwrap();
        let sign1 = CoseSign1::from_tagged_slice(&bytes).unwrap();
        let policy = CertificateTrustPolicy::default();
        let verifier = Verifier::VerifyCertificateProfileOnly(Cow::Borrowed(&policy));
        let mut log = StatusTracker::default();
        assert_eq!(
            verifier.verify_trust(&sign1, None, &mut log).unwrap(),
            (TrustAnchorType::NoCheck, None)
        );
        assert_eq!(
            verifier
                .verify_trust_async(&sign1, None, &mut log)
                .await
                .unwrap(),
            (TrustAnchorType::NoCheck, None)
        );
        assert!(verifier
            .verify_profile(&sign1, None, Some("1.2.3.4".into()), &mut log)
            .is_ok());
        assert!(verifier
            .verify_profile_async(&sign1, None, Some("1.2.3.4".into()), &mut log)
            .await
            .is_ok());
        assert!(!log.has_any_error());
        assert!(matches!(
            Verifier::default(),
            Verifier::VerifyTrustPolicy(_)
        ));
    }

    /// CA validity failures reject trust and report the C2PA 2.5 section 14.8.2 code.
    #[c2pa_macros::c2pa_test_async]
    async fn ca_outside_validity_reports_both_failure_codes() {
        use std::borrow::Cow;

        use coset::cbor::value::Value;

        use super::*;
        use crate::crypto::{
            asn1::{rfc3161::MessageImprint, AlgorithmIdentifier, GeneralizedTime},
            cert_chain_pem_to_der,
        };

        let tst_info = TstInfo {
            version: 1.into(),
            policy: "1.2.3".parse().unwrap(),
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifier {
                    algorithm: "2.16.840.1.101.3.4.2.1".parse().unwrap(),
                },
                hashed_message: bcder::OctetString::new(bytes::Bytes::from_static(&[0; 32])),
            },
            serial_number: 1.into(),
            gen_time: GeneralizedTime::from_der_bytes(b"\x18\x0f20260901000000Z").unwrap(),
            accuracy: None,
            ordering: None,
            nonce: None,
            tsa: None,
            extensions: None,
        };

        for (chain_pem, root_pem, outside_validity) in [
            (
                include_bytes!(
                    "../../../tests/fixtures/crypto/cose/chain_trust_expired_intermediate.pub"
                )
                .as_slice(),
                include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_root.pub")
                    .as_slice(),
                true,
            ),
            (
                include_bytes!(
                    "../../../tests/fixtures/crypto/cose/chain_trust_future_intermediate.pub"
                )
                .as_slice(),
                include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_future_root.pub")
                    .as_slice(),
                true,
            ),
            (
                include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_valid.pub")
                    .as_slice(),
                include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_root.pub")
                    .as_slice(),
                false,
            ),
        ] {
            let certs = cert_chain_pem_to_der(chain_pem).unwrap();
            let mut sign1 = CoseSign1::default();
            sign1.protected.header.rest.push((
                coset::Label::Int(coset::iana::HeaderParameter::X5Chain as i64),
                Value::Array(certs.into_iter().map(Value::Bytes).collect()),
            ));
            let mut policy = CertificateTrustPolicy::new();
            policy
                .add_trust_anchors(
                    root_pem,
                    "http://some_trust_list",
                    TrustAnchorType::Manifest,
                    None,
                )
                .unwrap();
            let verifier = Verifier::VerifyTrustPolicy(Cow::Borrowed(&policy));

            for is_async in [false, true] {
                let mut log = StatusTracker::default();
                let result = if is_async {
                    verifier
                        .verify_trust_async(&sign1, Some(&tst_info), &mut log)
                        .await
                } else {
                    verifier.verify_trust(&sign1, Some(&tst_info), &mut log)
                };
                if outside_validity {
                    assert!(matches!(
                        result,
                        Err(CoseError::CertificateTrustError(
                            CertificateTrustError::CaCertificateOutsideValidity
                        ))
                    ));
                    assert!(log.has_status(CLAIM_SIGNATURE_OUTSIDE_VALIDITY));
                    assert!(log.has_status(SIGNING_CREDENTIAL_UNTRUSTED));
                    assert!(!log.has_status(SIGNING_CREDENTIAL_TRUSTED));
                    assert_eq!(log.logged_items().len(), 2);
                } else {
                    assert_eq!(
                        result.unwrap(),
                        (
                            TrustAnchorType::Manifest,
                            Some("http://some_trust_list".into())
                        )
                    );
                    assert!(log.has_status(SIGNING_CREDENTIAL_TRUSTED));
                    assert!(!log.has_any_error());
                    assert!(!log.has_status(CLAIM_SIGNATURE_OUTSIDE_VALIDITY));
                    assert!(!log.has_status(SIGNING_CREDENTIAL_UNTRUSTED));
                }
            }
        }
    }

    /// A certificate that fails the certificate profile check is not a trusted
    /// signing credential, even when it chains to a trust anchor.
    #[c2pa_macros::c2pa_test_async]
    async fn profile_failure_is_not_trusted() {
        use std::borrow::Cow;

        use c2pa_raw_crypto::signer_from_private_key;

        use super::Verifier;
        use crate::{
            crypto::cert_chain_pem_to_der,
            pki::x509::{CertificateTrustPolicy, TrustAnchorType},
            settings::Settings,
            signer::RawSignerWrapper,
            status_tracker::StatusTracker,
            validation_results::validation_codes::{
                SIGNING_CREDENTIAL_INVALID, SIGNING_CREDENTIAL_TRUSTED,
            },
        };

        // The leaf chains to the root, but its only EKU is id-kp-documentSigning,
        // which this trust policy does not allow, so it fails the certificate profile.
        let cert_chain = include_bytes!("../../../tests/fixtures/crypto/cose/disallowed_eku.pub");
        let private_key = include_bytes!("../../../tests/fixtures/crypto/cose/disallowed_eku.priv");
        let root = include_bytes!("../../../tests/fixtures/crypto/cose/key_usage_root.pub");

        let signer = RawSignerWrapper::new(
            signer_from_private_key(private_key, SigningAlg::Es256).unwrap(),
            cert_chain_pem_to_der(cert_chain).unwrap(),
            None,
        );

        let mut claim = crate::claim::Claim::new("profile_test", Some("contentauth"), 1);
        claim.build().unwrap();
        let claim_bytes = claim.data().unwrap();

        let mut settings = Settings::default();
        settings.verify.verify_trust = false;
        let cose_bytes = crate::cose_sign::sign_claim(
            &claim_bytes,
            &signer,
            10000,
            &crate::Context::new()
                .with_settings(settings.clone())
                .unwrap(),
        )
        .unwrap();

        let sign1 =
            super::parse_cose_sign1(&cose_bytes, &claim_bytes, &mut StatusTracker::default())
                .unwrap();
        for (allow_eku, require_missing_eku) in [(false, false), (true, true), (true, false)] {
            let mut ctp = CertificateTrustPolicy::new();
            ctp.add_trust_anchors(
                root,
                "http://some_trust_list",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
            if allow_eku {
                ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
            }
            if require_missing_eku {
                ctp.add_mandatory_ekus(b"1.3.6.1.5.5.7.3.8");
            }
            let verifier = Verifier::VerifyTrustPolicy(Cow::Owned(ctp));
            let invalid = !allow_eku || require_missing_eku;
            for use_async in [false, true] {
                let mut profile_log = StatusTracker::default();
                let profile = if use_async {
                    verifier
                        .verify_profile_async(&sign1, None, None, &mut profile_log)
                        .await
                } else {
                    verifier.verify_profile(&sign1, None, None, &mut profile_log)
                };
                assert_eq!(profile.is_err(), invalid);
                assert_eq!(profile_log.has_status(SIGNING_CREDENTIAL_INVALID), invalid);

                let mut log = StatusTracker::default();
                crate::log_item!(
                    "previous claim",
                    "trusted",
                    "profile_failure_is_not_trusted"
                )
                .validation_status(SIGNING_CREDENTIAL_TRUSTED)
                .success(&mut log);
                crate::log_item!(
                    "previous claim",
                    "invalid",
                    "profile_failure_is_not_trusted"
                )
                .validation_status(SIGNING_CREDENTIAL_INVALID)
                .failure_no_throw(&mut log, super::CoseError::UnsupportedSigningAlgorithm);
                let verification_log_start = log.logged_items().len();
                let result = if use_async {
                    verifier
                        .verify_signature_async(&cose_bytes, &claim_bytes, b"", None, &mut log)
                        .await
                } else {
                    verifier.verify_signature(&cose_bytes, &claim_bytes, b"", None, &mut log)
                };
                assert!(result.unwrap().validated);
                assert_eq!(
                    log.logged_items()[verification_log_start..]
                        .iter()
                        .any(|item| item.validation_status.as_deref()
                            == Some(SIGNING_CREDENTIAL_INVALID)),
                    invalid
                );
                assert_eq!(
                    log.logged_items()
                        .iter()
                        .filter(|item| item.validation_status.as_deref()
                            == Some(SIGNING_CREDENTIAL_TRUSTED))
                        .count(),
                    if invalid { 1 } else { 2 }
                );
                assert_eq!(log.logged_items()[0].label, "previous claim");
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn per_anchor_eku_additions_are_local_and_backend_independent() {
        use c2pa_raw_crypto::signer_from_private_key;

        use super::*;
        use crate::{
            crypto::{
                cert_chain_pem_to_der,
                cose::{sign, TimeStampStorage},
            },
            pki::cose::RawSignerCoseSigner,
        };

        let certs = cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/cose/disallowed_eku.pub"
        ))
        .unwrap();

        let raw_signer = signer_from_private_key(
            include_bytes!("../../../tests/fixtures/crypto/cose/disallowed_eku.priv"),
            SigningAlg::Es256,
        )
        .unwrap();

        let signer = RawSignerCoseSigner::new(raw_signer.as_ref(), &certs);

        let signature = sign(
            &signer,
            b"claim",
            None,
            TimeStampStorage::V2_sigTst2_CTT,
            &crate::Context::new(),
        )
        .unwrap();

        let sign1 = parse_cose_sign1(&signature, b"claim", &mut StatusTracker::default()).unwrap();

        for use_defaults in [false, true] {
            for config in [None, Some(""), Some("1.3.6.1.5.5.7.3.36")] {
                let mut policy = CertificateTrustPolicy::new();

                if use_defaults {
                    policy.add_default_valid_ekus();
                }

                // This earlier anchor accepts the EKU but cannot validate this chain.
                policy
                    .add_trust_anchors(
                        include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_root.pub"),
                        "urn:test:unrelated",
                        TrustAnchorType::Manifest,
                        Some("1.3.6.1.5.5.7.3.36".into()),
                    )
                    .unwrap();

                policy
                    .add_trust_anchors(
                        include_bytes!("../../../tests/fixtures/crypto/cose/key_usage_root.pub"),
                        "urn:test:matching",
                        TrustAnchorType::Manifest,
                        config.map(str::to_owned),
                    )
                    .unwrap();

                let verifier = Verifier::VerifyTrustPolicy(Cow::Borrowed(&policy));
                let allowed = use_defaults || config == Some("1.3.6.1.5.5.7.3.36");

                for use_async in [false, true] {
                    let mut log = StatusTracker::default();

                    let trust = if use_async {
                        verifier.verify_trust_async(&sign1, None, &mut log).await
                    } else {
                        verifier.verify_trust(&sign1, None, &mut log)
                    };

                    assert_eq!(trust.is_ok(), allowed);

                    if allowed {
                        assert_eq!(
                            trust.unwrap(),
                            (TrustAnchorType::Manifest, Some("urn:test:matching".into()))
                        );
                    } else {
                        assert!(matches!(
                            trust,
                            Err(CoseError::CertificateTrustError(
                                CertificateTrustError::CertificateNotTrusted
                            ))
                        ));
                    }

                    assert_eq!(log.has_status(SIGNING_CREDENTIAL_TRUSTED), allowed);
                    assert_eq!(log.has_status(SIGNING_CREDENTIAL_UNTRUSTED), !allowed);

                    let mut log = StatusTracker::default();

                    let result = if use_async {
                        verifier
                            .verify_signature_async(&signature, b"claim", b"", None, &mut log)
                            .await
                    } else {
                        verifier.verify_signature(&signature, b"claim", b"", None, &mut log)
                    };

                    assert!(result.unwrap().validated);
                    assert_eq!(log.has_status(SIGNING_CREDENTIAL_TRUSTED), allowed);
                    assert_eq!(log.has_status(SIGNING_CREDENTIAL_INVALID), !allowed);
                }
            }
        }
    }

    /// A certificate that chains to a trust anchor but fails a rule only the certificate
    /// profile enforces is not a trusted signing credential.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn profile_failure_without_key_usage_is_not_trusted() {
        use std::borrow::Cow;

        use c2pa_raw_crypto::signer_from_private_key;

        use super::Verifier;
        use crate::{
            crypto::cose::{sign, TimeStampStorage},
            pki::{
                cose::RawSignerCoseSigner,
                x509::{CertificateTrustPolicy, TrustAnchorType},
            },
            status_tracker::StatusTracker,
            utils::ephemeral_cert::generate_ephemeral_chain_with_ee_skip,
            validation_results::validation_codes::{
                SIGNING_CREDENTIAL_INVALID, SIGNING_CREDENTIAL_TRUSTED,
            },
        };

        // The leaf chains to the CA, which is a trust anchor, so the trust check passes
        // and logs signingCredential.trusted. Without a key usage extension it then fails
        // the certificate profile, which only that check enforces. (The rust_native
        // backend trusts this chain; OpenSSL already rejects it at the trust check.)
        let chain =
            generate_ephemeral_chain_with_ee_skip("profile-test.example.com", &["key_usage"])
                .unwrap();
        let raw_signer =
            signer_from_private_key(chain.ee_private_key_pem.as_bytes(), SigningAlg::Ed25519)
                .unwrap();
        let cert_chain = vec![chain.ee_der.clone(), chain.ca_der.clone()];
        // Sign below the layer that checks the certificate profile, which would refuse it.
        let signer = RawSignerCoseSigner::new(raw_signer.as_ref(), &cert_chain);
        let claim_bytes = b"claim";
        let cose_bytes = sign(
            &signer,
            claim_bytes,
            None,
            TimeStampStorage::V2_sigTst2_CTT,
            &crate::Context::new(),
        )
        .unwrap();

        let mut ctp = CertificateTrustPolicy::default();
        ctp.add_trust_anchors(
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                crate::utils::base64::encode(&chain.ca_der)
            )
            .as_bytes(),
            "http://some_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let mut log = StatusTracker::default();
        let _ = Verifier::VerifyTrustPolicy(Cow::Owned(ctp)).verify_signature(
            &cose_bytes,
            claim_bytes,
            b"",
            None,
            &mut log,
        );

        assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));
        assert!(!log.has_status(SIGNING_CREDENTIAL_TRUSTED));
    }
}
