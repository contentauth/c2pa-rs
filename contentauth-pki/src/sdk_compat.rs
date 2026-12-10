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

//! Provisional compatibility bridges for deferred SDK policy consumers.
//!
//! Enabled only by `sdk-compat`. Parsing establishes no verification, profile
//! validity, or trust. Verification bridges establish only their documented
//! guarantees. These bridges are not a stable public API.

pub use crate::{
    asn1::{canonical_name_der, reconstruct_der_bytes, AlgorithmIdentifier, GeneralizedTime},
    timestamp::response::{
        EncapsulatedContentInfo, IssuerAndSerialNumber, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};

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

/// Authenticate an OCSP response with the SDK's lazy signing-chain handling.
///
/// Unused missing or malformed chain certificates do not prevent an embedded
/// responder from authenticating. Constructing a parsed chain first would change
/// that behavior and error precedence. This establishes no responder authority,
/// profile validity, freshness, or trust.
pub fn verify_ocsp_signature<'response_der>(
    response: crate::ocsp::ParsedOcspResponse<'response_der>,
    signing_chain: &[Vec<u8>],
) -> Result<crate::ocsp::SignatureVerifiedOcspResponse<'response_der>, crate::ocsp::VerificationError>
{
    response.verify_signature_legacy(signing_chain)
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
    context.check_anchor_association(anchors, seconds)
}
