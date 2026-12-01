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

use bcder::{decode::Constructed, encode::Values, Integer};
use der::{
    asn1::{Any, Int, SetOfVec},
    Decode, DerOrd, Encode, ValueOrd,
};

use crate::{
    asn1::{
        rfc3161::{PkiStatus, TimeStampResp, TstInfo},
        rfc5652::OID_ID_SIGNED_DATA,
    },
    timestamp::acquisition::AcquisitionError,
};

/// CMS signed data retaining opaque certificates, including pre-1970 dates.
#[derive(Clone, Debug, Eq, PartialEq, der::Sequence)]
pub struct SignedData {
    /// CMS syntax version.
    pub version: cms::content_info::CmsVersion,

    /// Digest algorithms declared by the envelope.
    pub digest_algorithms: cms::signed_data::DigestAlgorithmIdentifiers,

    /// Encapsulated content, without verification.
    pub encap_content_info: EncapsulatedContentInfo,

    /// Opaque certificate encodings.
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    pub certificates: Option<SetOfVec<Any>>,

    /// Opaque revocation encodings.
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    pub crls: Option<SetOfVec<Any>>,

    /// Unverified signer information.
    pub signer_infos: SignerInfos,
}

/// Issuer and signed serial without the RFC 5280 certificate-serial length limit.
#[derive(Clone, Debug, Eq, PartialEq, der::Sequence, der::ValueOrd)]
pub struct IssuerAndSerialNumber {
    /// Signer's issuer name.
    pub issuer: cms::x509_cert::name::Name,

    /// Signed CMS serial number.
    pub serial_number: Int,
}

/// CMS signer identifier, without certificate selection or trust evaluation.
#[derive(Clone, Debug, Eq, PartialEq, der::Choice)]
pub enum SignerIdentifier {
    /// Identify a certificate by issuer and serial.
    IssuerAndSerialNumber(IssuerAndSerialNumber),

    /// Identify a certificate by subject key identifier.
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
    SubjectKeyIdentifier(cms::x509_cert::ext::pkix::SubjectKeyIdentifier),
}

impl ValueOrd for SignerIdentifier {
    fn value_cmp(&self, other: &Self) -> der::Result<std::cmp::Ordering> {
        self.to_der()?.der_cmp(&other.to_der()?)
    }
}

/// CMS signer fields retaining the upstream decoder's representation.
#[derive(Clone, Debug, Eq, PartialEq, der::Sequence, der::ValueOrd)]
pub struct SignerInfo {
    /// CMS syntax version.
    pub version: cms::content_info::CmsVersion,

    /// Claimed signer identifier.
    pub sid: SignerIdentifier,

    /// Digest algorithm identifier.
    pub digest_alg: spki::AlgorithmIdentifierOwned,

    /// Unverified signed attributes.
    #[asn1(
        context_specific = "0",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub signed_attrs: Option<cms::signed_data::SignedAttributes>,

    /// Signature algorithm identifier.
    pub signature_algorithm: spki::AlgorithmIdentifierOwned,

    /// Signature bytes, without verification.
    pub signature: der::asn1::OctetString,

    /// Unverified unsigned attributes.
    #[asn1(
        context_specific = "1",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub unsigned_attrs: Option<cms::signed_data::UnsignedAttributes>,
}

/// Ordered CMS signer set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignerInfos(
    /// Unverified signers.
    pub SetOfVec<SignerInfo>,
);
cms::x509_cert::impl_newtype!(SignerInfos, SetOfVec<SignerInfo>);

/// CMS encapsulated content, without authenticity guarantees.
#[derive(Clone, Debug, Eq, PartialEq, der::Sequence)]
pub struct EncapsulatedContentInfo {
    /// Content type identifier.
    pub econtent_type: der::asn1::ObjectIdentifier,

    /// Optional content octets.
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub econtent: Option<der::asn1::OctetString>,
}

pub(crate) fn check_nonce(bytes: &[u8], nonce: Option<Integer>) -> Result<(), AcquisitionError> {
    let response = TimeStampResponse(
        Constructed::decode(bytes, bcder::Mode::Der, TimeStampResp::take_from)
            .map_err(|err| AcquisitionError::DecodeError(err.to_string()))?,
    );

    // Preserve the SDK's acquisition behavior: non-granted responses and absent
    // tokens are returned unverified for the verifier to reject.
    if response.is_success() {
        if let Some(info) = response.tst_info()? {
            if info.nonce != nonce {
                return Err(AcquisitionError::NonceMismatch);
            }
        }
    }

    Ok(())
}

/// Parsed response envelope, without cryptographic or policy validation.
pub struct TimeStampResponse(
    /// Parsed status and optional token.
    pub TimeStampResp,
);

impl std::ops::Deref for TimeStampResponse {
    type Target = TimeStampResp;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl TimeStampResponse {
    /// Whether the TSA reports granted or granted-with-modifications status.
    pub fn is_success(&self) -> bool {
        matches!(
            self.status.status,
            PkiStatus::Granted | PkiStatus::GrantedWithMods
        )
    }

    /// Decode CMS signed data if present, without verifying it.
    pub fn signed_data(&self) -> Result<Option<SignedData>, AcquisitionError> {
        let Some(token) = &self.time_stamp_token else {
            return Ok(None);
        };

        if token.content_type != OID_ID_SIGNED_DATA {
            return Err(AcquisitionError::DecodeError(
                "Invalid OID for signed data".to_string(),
            ));
        }

        let mut bytes = Vec::new();

        token
            .content
            .write_encoded(bcder::Mode::Der, &mut bytes)
            .map_err(|_| AcquisitionError::DecodeError("time stamp invalid".to_string()))?;

        SignedData::from_der(&bytes)
            .map(Some)
            .map_err(|_| AcquisitionError::DecodeError("time stamp invalid".to_string()))
    }

    /// Decode timestamp information, if present and of the expected type.
    ///
    /// This does not verify its message imprint, signature, or trustworthiness.
    pub fn tst_info(&self) -> Result<Option<TstInfo>, AcquisitionError> {
        if let Some(signed_data) = self.signed_data()? {
            if signed_data.encap_content_info.econtent_type
                == der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
            {
                if let Some(content) = signed_data.encap_content_info.econtent {
                    return Constructed::decode(
                        content.as_bytes(),
                        bcder::Mode::Der,
                        TstInfo::take_from,
                    )
                    .map(Some)
                    .map_err(|err| AcquisitionError::DecodeError(err.to_string()));
                }
            }
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use bcder::{
        encode::{self, PrimitiveContent},
        Captured, Mode, Tag,
    };

    use super::*;
    use crate::asn1::rfc5652::ContentInfo;

    fn response() -> TimeStampResponse {
        TimeStampResponse(
            Constructed::decode(
                [0x30, 5, 0x30, 3, 2, 1, 0].as_slice(),
                Mode::Der,
                TimeStampResp::take_from,
            )
            .unwrap(),
        )
    }

    fn with_content(content_type: &str, content: Option<&[u8]>) -> TimeStampResponse {
        let content_oid: bcder::Oid = content_type.parse().unwrap();

        let cms = Captured::from_values(
            Mode::Der,
            encode::sequence((
                3_u8.encode(),
                encode::set(None::<bcder::Captured>),
                encode::sequence((
                    content_oid.encode_ref(),
                    content
                        .map(|bytes| bcder::OctetString::encode_slice(bytes).explicit(Tag::CTX_0)),
                )),
                encode::set(None::<bcder::Captured>),
            )),
        );

        let mut response = response();
        response.0.time_stamp_token = Some(ContentInfo {
            content_type: "1.2.840.113549.1.7.2".parse().unwrap(),
            content: cms,
        });
        response
    }

    #[test]
    fn absent_tokens_and_timestamp_content_are_not_verified_evidence() {
        let response = response();
        assert!(response.signed_data().unwrap().is_none());
        assert!(response.tst_info().unwrap().is_none());

        let absent_info = with_content("1.2.840.113549.1.9.16.1.4", None);
        assert!(absent_info.signed_data().unwrap().is_some());
        assert!(absent_info.tst_info().unwrap().is_none());

        let wrong_content_type = with_content("1.2.840.113549.1.7.1", Some(&[0]));
        assert!(wrong_content_type.tst_info().unwrap().is_none());
    }

    #[test]
    fn wrong_token_type_and_malformed_cms_are_explicit_decode_errors() {
        let mut response = response();
        response.0.time_stamp_token = Some(ContentInfo {
            content_type: bcder::Oid(bytes::Bytes::from_static(&[0x2a, 3, 4])),
            content: Captured::from_values(Mode::Der, 0_u8.encode()),
        });

        assert!(matches!(
            response.signed_data(),
            Err(AcquisitionError::DecodeError(message)) if message == "Invalid OID for signed data"
        ));

        response.0.time_stamp_token.as_mut().unwrap().content_type =
            "1.2.840.113549.1.7.2".parse().unwrap();

        assert!(matches!(
            response.signed_data(),
            Err(AcquisitionError::DecodeError(message)) if message == "time stamp invalid"
        ));

        assert!(matches!(
            response.tst_info(),
            Err(AcquisitionError::DecodeError(_))
        ));
    }

    #[test]
    fn malformed_embedded_timestamp_information_is_a_decode_error() {
        let response = with_content("1.2.840.113549.1.9.16.1.4", Some(&[0]));

        assert!(matches!(
            response.tst_info(),
            Err(AcquisitionError::DecodeError(_))
        ));
    }
}
