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

//! Codec-independent public boundary for SDK COSE orchestration.

use async_generic::async_generic;
use c2pa_raw_crypto::SigningAlg;
use coset::CoseSign1;

use crate::{
    crypto::{
        asn1::rfc3161::TstInfo,
        cose::{ocsp, sign1, CertificateTrustPolicy, CoseError, OcspFetchPolicy},
        ocsp::OcspResponse,
    },
    status_tracker::StatusTracker,
    Context,
};

/// An opaque parsed COSE signature, without an authenticity or trust guarantee.
///
/// The underlying codec and its mutable header structures are implementation
/// details. Unprotected metadata is not authenticated by the payload signature.
#[derive(Clone, Debug)]
pub struct ParsedCoseSignature {
    pub(crate) inner: CoseSign1,
}

impl ParsedCoseSignature {
    /// Parse tagged bytes and bind the supplied payload, logging decoding errors.
    ///
    /// Parsing establishes no signature, profile, or trust guarantee.
    pub fn from_tagged_slice(
        cose_bytes: &[u8],
        data: &[u8],
        validation_log: &mut StatusTracker,
    ) -> Result<Self, CoseError> {
        sign1::parse_cose_sign1(cose_bytes, data, validation_log).map(|inner| Self { inner })
    }

    /// Signature bytes, without a verification guarantee.
    pub fn signature(&self) -> &[u8] {
        &self.inner.signature
    }

    /// Exact protected-header bytes received during parsing.
    pub fn protected_header_bytes(&self) -> &[u8] {
        self.inner.protected.original_data.as_deref().unwrap_or(&[])
    }

    /// Supplied payload, not authenticated by parsing.
    pub fn payload(&self) -> &[u8] {
        self.inner.payload.as_deref().unwrap_or(&[])
    }

    /// Decode the protected algorithm without authenticating it.
    pub fn signing_algorithm(&self) -> Result<SigningAlg, CoseError> {
        sign1::signing_algorithm_from_sign1_for_sdk(&self.inner)
    }

    /// Extract unverified leaf-first certificate bytes under the SDK's C2PA policy.
    pub fn certificate_chain(&self) -> Result<Vec<Vec<u8>>, CoseError> {
        sign1::certificate_chain_from_sign1_for_sdk(&self.inner)
    }

    /// Return the signing time, which must not be used for certificate validation.
    #[async_generic]
    pub fn signing_time(&self, data: &[u8], verify_trust: bool) -> Option<time::OffsetDateTime> {
        if _sync {
            sign1::signing_time_from_sign1(&self.inner, data, verify_trust)
        } else {
            sign1::signing_time_from_sign1_async(&self.inner, data, verify_trust).await
        }
    }

    /// Extract the first unverified OCSP response from the unprotected "rVals" header.
    pub fn ocsp_response_der(&self) -> Option<Vec<u8>> {
        ocsp::get_ocsp_der(&self.inner)
    }

    /// Extract and validate OCSP status under the SDK's configured policy.
    #[async_generic(async_signature(
        &self,
        data: &[u8],
        fetch_policy: OcspFetchPolicy,
        ctp: &CertificateTrustPolicy,
        ocsp_responses: Option<&Vec<Vec<u8>>>,
        tst_info: Option<&TstInfo>,
        validation_log: &mut StatusTracker,
        context: &Context,
    ))]
    #[allow(clippy::too_many_arguments)]
    pub fn check_ocsp_status(
        &self,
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
                &self.inner,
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
                &self.inner,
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
}

/// Parse tagged COSE bytes and bind the supplied payload for SDK processing.
///
/// Logs parsing errors to `validation_log`. This does not verify the signature,
/// authenticate headers, or apply certificate profile or trust policy.
#[deprecated(
    since = "0.93.0",
    note = "Use ParsedCoseSignature::from_tagged_slice instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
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
    note = "Use ParsedCoseSignature::signing_algorithm instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn signing_alg_from_sign1(sign1: &CoseSign1) -> Result<SigningAlg, CoseError> {
    sign1::signing_algorithm_from_sign1_for_sdk(sign1)
}

/// Extract unverified certificate bytes, preferring integer label 33 over "x5chain".
#[deprecated(
    since = "0.93.0",
    note = "Use ParsedCoseSignature::certificate_chain instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn cert_chain_from_sign1(sign1: &CoseSign1) -> Result<Vec<Vec<u8>>, CoseError> {
    sign1::certificate_chain_from_sign1_for_sdk(sign1)
}

/// Return the signing time, which must not be used for certificate validation.
#[async_generic]
#[deprecated(
    since = "0.93.0",
    note = "Use ParsedCoseSignature::signing_time or signing_time_async instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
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
    note = "Use ParsedCoseSignature::ocsp_response_der instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub fn get_ocsp_der(sign1: &CoseSign1) -> Option<Vec<u8>> {
    ocsp::get_ocsp_der(sign1)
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
    note = "Use ParsedCoseSignature::check_ocsp_status or check_ocsp_status_async instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use coset::{cbor::value::Value, HeaderBuilder, ProtectedHeader, TaggedCborSerializable};
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::validation_status::CLAIM_SIGNATURE_MISMATCH;

    #[c2pa_macros::c2pa_test_async]
    #[allow(
        deprecated,
        reason = "Verify compatibility until the legacy API's scheduled removal."
    )]
    async fn opaque_api_preserves_bytes_metadata_and_missing_timestamp_behavior() {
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
        let parsed =
            ParsedCoseSignature::from_tagged_slice(&encoded, b"supplied", &mut log).unwrap();
        let legacy: CoseSign1 = parse_cose_sign1(&encoded, b"supplied", &mut log).unwrap();

        assert_eq!(parsed.protected_header_bytes(), protected);
        assert_eq!(parsed.payload(), b"supplied");
        assert_eq!(parsed.signature(), &[1, 2]);
        assert_eq!(parsed.signing_algorithm().unwrap(), SigningAlg::Es256);
        assert_eq!(parsed.certificate_chain().unwrap(), vec![b"leaf".to_vec()]);
        assert_eq!(parsed.ocsp_response_der(), Some(b"ocsp".to_vec()));
        assert!(log.logged_items().is_empty());
        assert_eq!(parsed.signature(), legacy.signature);
        assert_eq!(
            parsed.certificate_chain().unwrap(),
            cert_chain_from_sign1(&legacy).unwrap()
        );
        assert_eq!(
            parsed.signing_algorithm().unwrap(),
            signing_alg_from_sign1(&legacy).unwrap()
        );
        assert_eq!(parsed.ocsp_response_der(), get_ocsp_der(&legacy));

        assert!(parsed.signing_time(b"supplied", false).is_none());
        assert!(parsed
            .signing_time_async(b"supplied", false)
            .await
            .is_none());
        assert!(signing_time_from_sign1(&legacy, b"supplied", false).is_none());
        assert!(signing_time_from_sign1_async(&legacy, b"supplied", false)
            .await
            .is_none());

        let mut log = StatusTracker::default();
        assert!(matches!(
            ParsedCoseSignature::from_tagged_slice(&encoded[1..], b"", &mut log),
            Err(CoseError::CborParsingError(_))
        ));
        assert!(log.has_status(CLAIM_SIGNATURE_MISMATCH));
    }

    #[test]
    fn opaque_api_retains_typed_credential_conflicts() {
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
        let parsed =
            ParsedCoseSignature::from_tagged_slice(&encoded, b"", &mut StatusTracker::default())
                .unwrap();

        assert!(matches!(
            parsed.certificate_chain(),
            Err(CoseError::MultipleSigningCertificateChains)
        ));
        assert!(matches!(
            parsed.signing_algorithm(),
            Err(CoseError::UnsupportedSigningAlgorithm)
        ));
    }
}
