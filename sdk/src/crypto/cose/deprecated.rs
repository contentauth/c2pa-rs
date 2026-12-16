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

//! Legacy COSE API shims retained until their scheduled removal in SDK 0.94.0.

use async_generic::async_generic;
use c2pa_raw_crypto::SigningAlg;
use contentauth_pki::x509::profile::CertificateProfileError;
use coset::CoseSign1;

use crate::{
    crypto::{
        asn1::rfc3161::TstInfo,
        cose::{
            ocsp, sign1, sigtst, CertificateInput, CertificateTrustPolicy, CoseError,
            OcspFetchPolicy,
        },
        ocsp::OcspResponse,
    },
    status_tracker::StatusTracker,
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
