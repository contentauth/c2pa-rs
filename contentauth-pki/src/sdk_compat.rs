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

//! Provisional timestamp-fact bridge for deferred SDK policy consumers.
//!
//! Enabled only by `sdk-compat`. These decoded values carry no verification,
//! profile-validity, or trust guarantees. This bridge is not a stable public API.

pub use crate::{
    asn1::{reconstruct_der_bytes, AlgorithmIdentifier, GeneralizedTime},
    timestamp::response::{
        EncapsulatedContentInfo, IssuerAndSerialNumber, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};

/// Canonicalize an issuer name using the upstream CMS name representation.
pub fn canonical_name_der(encoded: &[u8]) -> Result<Vec<u8>, der::Error> {
    use der::{Decode, Encode};

    cms::x509_cert::name::Name::from_der(encoded)?.to_der()
}

/// Timestamp structures still consumed by SDK timestamp, OCSP, and acquisition adapters.
pub mod rfc3161 {
    pub use crate::asn1::rfc3161::{Accuracy, MessageImprint, TimeStampReq, TstInfo};
}

/// Adapt fully cryptographically verified facts to the SDK's deferred policy API.
///
/// The returned legacy structure does not establish profile validity or trust.
/// This narrow bridge avoids exposing CMS/signers or raw ASN.1 through the
/// supported verification API, while SDK profile/OCSP consumers still use TstInfo.
pub fn verified_timestamp_info(
    timestamp: &crate::timestamp::verification::VerifiedTimestamp<'_>,
) -> rfc3161::TstInfo {
    timestamp.legacy_info()
}

/// Parse using the SDK's legacy certificate DER and RSA-PSS/profile rules.
///
/// Original signed bytes, including trailing certificate bytes, are retained.
/// This opt-in does not affect strict CMS timestamp decoding or verification.
pub fn parse_certificate(
    der: &[u8],
) -> Result<crate::x509::ParsedCertificate<'_>, crate::x509::profile::ProfileError> {
    crate::x509::ParsedCertificate::parse(der, true)
}

/// Translate a purpose admitted by the SDK's existing OID configuration parser.
///
/// Tolerated but noncanonical/invalid-arc spellings remain inert, not dropped or
/// canonicalized into newly accepted purposes. Unparseable values are errors.
/// Supported PKI hosts construct validated OIDs with `Eku::new` instead.
pub fn configured_eku(oid: &str) -> Result<crate::x509::eku::Eku, crate::x509::eku::EkuError> {
    crate::x509::eku::Eku::from_config(oid)
}

/// Bind the SDK's legacy leaf and intermediates without applying strict parsing.
///
/// Native evaluation retains its legacy signature/CA-only issuer linkage rule.
/// No profile or signature guarantee is established by construction.
pub fn parse_chain<'a>(
    leaf: &'a [u8],
    intermediates: &'a [Vec<u8>],
) -> Result<crate::x509::chain::ParsedChain<'a>, crate::x509::chain::ChainFailure> {
    crate::x509::chain::ParsedChain::parse(leaf, intermediates, true)
}

/// Preserve SDK rejection precedence for Unix seconds outside OffsetDateTime's range.
///
/// This compatibility-only check returns no dated association proof. Normal
/// hosts use the public chain API with an explicit OffsetDateTime.
pub fn check_chain_at_legacy_time(
    context: &crate::x509::chain::ParsedChain<'_>,
    anchors: &crate::x509::chain::AnchorList<'_>,
    seconds: i64,
) -> Result<(), crate::x509::chain::ChainFailure> {
    crate::x509::chain::check_anchor_association(context, anchors, seconds)
}
