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
        cose::{ocsp, sign1, sigtst, CertificateTrustPolicy, CoseError, OcspFetchPolicy},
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
    ctp.check_profile(certificate_der, validation_log, timestamp, true, None)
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
    ctp.check_profile(certificate_der, validation_log, timestamp, false, None)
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
