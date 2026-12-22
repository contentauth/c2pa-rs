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

mod certificate_info;
pub use certificate_info::CertificateInfo;

mod cawg;
pub(crate) use cawg::{trusted_cawg_timestamp, trusted_cawg_timestamp_token};

mod certificate_trust;

mod cose_signer;
pub use cose_signer::AsyncCoseSigner;
pub(crate) use cose_signer::{CoseSigner, RawSignerCoseSigner};

mod certificate_trust_policy;
pub use certificate_trust_policy::{
    CertificateTrustError, CertificateTrustPolicy, InvalidCertificateError, TrustAnchorType,
};

mod certificate_profile;
pub(crate) use certificate_profile::{CertificateInput, CertificateRole};
pub use contentauth_pki::x509::profile::CertificateProfileError;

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

#[allow(
    deprecated,
    reason = "Preserve legacy COSE errors and OCSP responses in SDK OCSP processing."
)]
mod ocsp;
pub use ocsp::OcspFetchPolicy;
pub(crate) use ocsp::{
    check_ocsp_status as check_ocsp_status_for_sdk,
    check_ocsp_status_async as check_ocsp_status_for_sdk_async, fetch_and_check_ocsp_response,
    fetch_and_check_ocsp_response_async,
};

#[allow(deprecated, reason = "Preserve legacy COSE errors in SDK signing.")]
mod sign;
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
pub use time_stamp_storage::TimeStampStorage;
