// Copyright 2024 Adobe. All rights reserved.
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

//! This module provides functions for working with [COSE] signatures.
//!
//! [COSE]: https://datatracker.ietf.org/doc/rfc9052/

#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::x509::CertificateInfo instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::x509::CertificateInfo;

mod cawg;
pub(crate) use cawg::{trusted_cawg_timestamp, trusted_cawg_timestamp_token};

#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::cose::AsyncCoseSigner instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::cose::AsyncCoseSigner;
#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::x509::CertificateProfileError instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::x509::CertificateProfileError;
#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::x509::CertificateTrustError instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::x509::CertificateTrustError;
#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::x509::CertificateTrustPolicy instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::x509::CertificateTrustPolicy;
#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::x509::InvalidCertificateError instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::x509::InvalidCertificateError;
#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::x509::TrustAnchorType instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::x509::TrustAnchorType;

mod deprecated;
#[allow(deprecated, unused_imports)]
pub(crate) use deprecated::timestamptoken_from_timestamprsp;
#[allow(deprecated)]
pub use deprecated::{
    cert_chain_from_sign1, check_certificate_profile, check_end_entity_certificate_profile,
    check_ocsp_status, check_ocsp_status_async, get_ocsp_der, parse_cose_sign1,
    signing_alg_from_sign1, signing_time_from_sign1, signing_time_from_sign1_async, CoseError,
    Verifier,
};

#[deprecated(
    since = "0.93.0",
    note = "Use c2pa::pki::ocsp::OcspFetchPolicy instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub use crate::pki::ocsp::OcspFetchPolicy;

#[allow(deprecated, reason = "Preserve legacy COSE errors in SDK signing.")]
mod sign;
#[allow(
    deprecated,
    reason = "Retain the public COSE payload configuration type."
)]
pub use sign::CosePayload;
pub(crate) use sign::{cose_reserve_size, sign, sign_async};

#[allow(
    deprecated,
    reason = "Preserve legacy COSE errors in SDK signature parsing."
)]
mod sign1;
pub(crate) use sign1::{
    certificate_chain_from_sign1_for_sdk, parse_cose_sign1 as parse_cose_sign1_for_sdk,
    signing_algorithm_from_sign1_for_sdk,
    signing_time_from_sign1 as signing_time_from_sign1_for_sdk,
    signing_time_from_sign1_async as signing_time_from_sign1_for_sdk_async,
};

#[allow(
    deprecated,
    reason = "Preserve legacy COSE errors in SDK timestamp validation."
)]
mod sigtst;
pub(crate) use sigtst::{
    get_cose_tst_info, timestamp_token_bytes_from_sign1, timestamp_token_from_response,
    validate_cose_tst_info, validate_cose_tst_info_async,
};
#[cfg(test)]
pub(crate) use sigtst::{request_signing_timestamp, request_signing_timestamp_async};

mod time_stamp_storage;
#[allow(
    deprecated,
    reason = "Retain the public COSE timestamp configuration type."
)]
pub use time_stamp_storage::TimeStampStorage;
