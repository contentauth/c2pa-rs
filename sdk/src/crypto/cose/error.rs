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

use c2pa_raw_crypto::{RawSignatureValidationError, RawSignerError};
use thiserror::Error;

use crate::crypto::{
    cose::{CertificateProfileError, CertificateTrustError},
    time_stamp::TimeStampError,
};

/// Describes errors that can occur when processing or generating [COSE]
/// signatures.
///
/// [COSE]: https://datatracker.ietf.org/doc/rfc9052/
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
