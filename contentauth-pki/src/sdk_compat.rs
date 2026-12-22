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

//! Provisional bridges for deferred SDK policy and legacy COSE consumers.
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
    x509::certificate::legacy_certificate,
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

/// COSE mechanics needed to preserve legacy SDK orchestration.
///
/// This bridge carries parsed, **unverified** headers, including timestamp and
/// OCSP metadata. Signature verification does not authenticate unprotected
/// headers or establish profile/trust. Opaque entry points use `ParsedSign1`;
/// `VerificationInput` reuses an SDK-decoded Sign1 without reparsing it.
/// Deprecated legacy entry points remain available until SDK 0.94.0.
pub mod cose {
    use c2pa_raw_crypto::SigningAlg;
    use coset::CoseSign1;

    use crate::{
        cose::{CertificateHeaderPolicy, ParsedSign1, SignatureVerifiedPayload, VerificationError},
        x509::ParsedCertificate,
    };

    /// An SDK-decoded Sign1 whose successfully decoded certificate headers are reused.
    ///
    /// The immutable borrow binds all preparation to this envelope, including its
    /// original protected-header bytes. Construction performs no validation.
    /// Hosts may inspect the chain before preparation for role checks, or prepare
    /// first to report algorithm and encoding failures before chain failures.
    pub struct VerificationInput<'sign1> {
        sign1: &'sign1 CoseSign1,
        policy: CertificateHeaderPolicy,
        certificates: Option<Vec<&'sign1 [u8]>>,
    }

    impl<'sign1> VerificationInput<'sign1> {
        /// Borrow the existing decoded envelope under an explicit header policy.
        pub fn new(sign1: &'sign1 CoseSign1, policy: CertificateHeaderPolicy) -> Self {
            Self {
                sign1,
                policy,
                certificates: None,
            }
        }

        /// Decode and cache unverified leaf-first certificate bytes.
        ///
        /// This does not parse certificates or establish purpose, profile, or trust.
        pub fn certificate_chain(&mut self) -> Result<&[&'sign1 [u8]], VerificationError> {
            match self.certificates {
                Some(ref certificates) => Ok(certificates),
                None => Ok(self
                    .certificates
                    .insert(crate::cose::certificate_chain(self.sign1, self.policy)?)),
            }
        }

        /// Check algorithm, signature encoding, and then certificate headers.
        ///
        /// An already-decoded chain is reused. Certificate DER, the signature,
        /// and application policy remain unchecked.
        pub fn prepare(self) -> Result<PreparedVerification<'sign1>, VerificationError> {
            let algorithm = crate::cose::signing_algorithm(self.sign1)?;
            crate::cose::check_signature_encoding(self.sign1, algorithm)?;

            let certificates = match self.certificates {
                Some(certificates) => certificates,
                None => crate::cose::certificate_chain(self.sign1, self.policy)?,
            };

            Ok(PreparedVerification {
                sign1: self.sign1,
                algorithm,
                certificates,
            })
        }
    }

    /// Signature inputs bound to one envelope, after deterministic preflight.
    ///
    /// Neither preparation nor the exposed metadata establishes authenticity,
    /// certificate validity, purpose, profile, or trust.
    pub struct PreparedVerification<'sign1> {
        sign1: &'sign1 CoseSign1,
        algorithm: SigningAlg,
        certificates: Vec<&'sign1 [u8]>,
    }

    impl PreparedVerification<'_> {
        /// Protected signing algorithm selected during preparation.
        pub fn signing_algorithm(&self) -> SigningAlg {
            self.algorithm
        }

        /// Unverified certificate bytes selected from the same envelope.
        pub fn certificate_chain(&self) -> &[&[u8]] {
            &self.certificates
        }

        /// Verify the supplied payload, overriding any encoded payload.
        ///
        /// Reuses preparation without rechecking headers or signature encoding.
        /// Certificate parsing retains SDK compatibility, including trailing DER
        /// bytes, and is deferred until this call, after host policy reporting.
        pub fn verify_signature<'verified>(
            &'verified self,
            payload: &'verified [u8],
            external_aad: &[u8],
        ) -> Result<SignatureVerifiedPayload<'verified>, VerificationError> {
            let certificate = ParsedCertificate::parse(self.certificates[0], true)
                .map_err(|_| VerificationError::InvalidCertificate)?;

            crate::cose::verify_signature_with_certificate(
                self.sign1,
                payload,
                external_aad,
                self.algorithm,
                certificate,
            )
        }
    }

    /// Encode CounterSignature input without reparsing a mutable legacy header.
    ///
    /// Original protected bytes win over decoded fields, exactly as in coset.
    pub fn countersignature_input(header: &coset::ProtectedHeader, data: &[u8]) -> Vec<u8> {
        crate::cose::headers::countersignature_input_for_header(header, data)
    }

    /// Borrow the legacy first stapled response without reserializing the envelope.
    pub fn ocsp_response(sign1: &CoseSign1) -> Option<&[u8]> {
        crate::cose::headers::ocsp_response(sign1)
    }

    /// Construct the `rVals` value, preserving response order and duplicates.
    pub fn ocsp_header(responses: Vec<Vec<u8>>) -> coset::cbor::value::Value {
        crate::cose::headers::ocsp_header(responses)
    }

    /// Extract the first raw token using the legacy container decoder.
    ///
    /// This does not impose the SDK validation path's single-token restriction.
    pub fn timestamp_token(value: &coset::cbor::value::Value) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        c2pa_cbor::to_writer(&mut bytes, value).ok()?;
        let container = crate::cose::headers::TimestampContainer::from_cbor(&bytes).ok()?;
        let token = container.tokens().next()?.to_vec();
        Some(token)
    }

    /// Parse tagged Sign1 into the legacy SDK structural representation.
    #[deprecated(
        since = "0.93.0",
        note = "Use contentauth_pki::cose::ParsedSign1::from_tagged_slice instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
    )]
    pub fn parse_tagged(bytes: &[u8]) -> Result<CoseSign1, VerificationError> {
        ParsedSign1::from_tagged_slice(bytes).map(|parsed| parsed.sign1)
    }

    /// Decode the protected algorithm without authenticating it.
    #[deprecated(
        since = "0.93.0",
        note = "Use contentauth_pki::cose::ParsedSign1::signing_algorithm instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
    )]
    pub fn signing_algorithm(sign1: &CoseSign1) -> Result<SigningAlg, VerificationError> {
        crate::cose::signing_algorithm(sign1)
    }

    /// Borrow unverified certificate bytes under an explicit host-selected policy.
    #[deprecated(
        since = "0.93.0",
        note = "Use contentauth_pki::cose::ParsedSign1::certificate_chain instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
    )]
    pub fn certificate_chain(
        sign1: &CoseSign1,
        policy: CertificateHeaderPolicy,
    ) -> Result<Vec<&[u8]>, VerificationError> {
        crate::cose::certificate_chain(sign1, policy)
    }

    /// Check signature encoding before the SDK performs profile/trust reporting.
    #[deprecated(
        since = "0.93.0",
        note = "Use check_parsed_signature_encoding instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
    )]
    pub fn check_signature_encoding(
        sign1: &CoseSign1,
        algorithm: SigningAlg,
    ) -> Result<(), VerificationError> {
        crate::cose::check_signature_encoding(sign1, algorithm)
    }

    /// Check signature encoding without exposing the underlying codec's types.
    pub fn check_parsed_signature_encoding(
        sign1: &ParsedSign1,
        algorithm: SigningAlg,
    ) -> Result<(), VerificationError> {
        crate::cose::check_signature_encoding(&sign1.sign1, algorithm)
    }

    /// Verify the SDK's supplied payload, overriding any encoded payload.
    ///
    /// Retains the SDK's legacy certificate parsing, including trailing bytes.
    /// The independent COSE API uses strict certificate parsing instead.
    #[deprecated(
        since = "0.93.0",
        note = "Use verify_parsed_signature instead. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
    )]
    pub fn verify_signature<'verified>(
        sign1: &'verified CoseSign1,
        payload: &'verified [u8],
        external_aad: &[u8],
        policy: CertificateHeaderPolicy,
    ) -> Result<SignatureVerifiedPayload<'verified>, VerificationError> {
        crate::cose::verify_signature(sign1, payload, external_aad, policy, true)
    }

    /// Verify the supplied payload, overriding any encoded payload.
    ///
    /// Preserves legacy SDK certificate parsing, including trailing bytes.
    /// The independent COSE API uses strict certificate parsing instead.
    pub fn verify_parsed_signature<'verified>(
        sign1: &'verified ParsedSign1,
        payload: &'verified [u8],
        external_aad: &[u8],
        policy: CertificateHeaderPolicy,
    ) -> Result<SignatureVerifiedPayload<'verified>, VerificationError> {
        crate::cose::verify_signature(&sign1.sign1, payload, external_aad, policy, true)
    }
}
