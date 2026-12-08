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

//! Chain cryptography and association with explicitly supplied anchors.

use std::cell::OnceCell;

use thiserror::Error;
use time::OffsetDateTime;

use crate::x509::{
    certificate::{cert_signing_alg_with_compat, verify_data_with_certificate},
    ParsedCertificate,
};

#[cfg(feature = "rust_native_crypto")]
mod native;

#[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
mod openssl;

/// A cryptographically verified sequence of certificate signatures.
///
/// This does not establish CA authorization, validity periods, certificate
/// profiles, issuer/subject name linkage, revocation, anchor association, or
/// trust. The last certificate's own signature is not checked, because its
/// issuer is not in the sequence.
#[derive(Debug)]
pub struct SignatureVerifiedChain<'c, 'a> {
    context: &'c ParsedChain<'a>,
}

impl<'c, 'a> SignatureVerifiedChain<'c, 'a> {
    /// The exact parsed sequence checked, not an independently supplied leaf.
    pub fn context(&self) -> &'c ParsedChain<'a> {
        self.context
    }
}

/// A leaf and its supplied intermediates, parsed and bound once for evaluation.
///
/// Constructors accept either a leaf-first sequence or intermediates only:
/// an initial byte-identical leaf is not duplicated. No path, profile, signature,
/// or trust guarantee is established. Parser representations remain private.
pub struct ParsedChain<'a> {
    leaf: ParsedCertificate<'a>,
    intermediate_ders: &'a [Vec<u8>],
    intermediates: Vec<OnceCell<Result<ParsedCertificate<'a>, ChainFailure>>>,
    #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
    openssl_leaf: ::openssl::x509::X509,
    #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
    openssl_chain: Vec<::openssl::x509::X509>,
}

impl std::fmt::Debug for ParsedChain<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ParsedChain")
            .field("certificate_count", &self.certificates().count())
            .finish_non_exhaustive()
    }
}

impl<'a> ParsedChain<'a> {
    /// Parse the exact leaf and intermediate encodings, rejecting trailing DER.
    pub fn from_der(leaf: &'a [u8], chain: &'a [Vec<u8>]) -> Result<Self, ChainFailure> {
        Self::parse(leaf, chain, false)
    }

    pub(crate) fn parse(
        leaf: &'a [u8],
        chain: &'a [Vec<u8>],
        legacy: bool,
    ) -> Result<Self, ChainFailure> {
        #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
        let (openssl_leaf, openssl_chain) = {
            let _openssl = c2pa_raw_crypto::OpenSslMutex::acquire().map_err(ChainError::from)?;

            // Retain the SDK's original OpenSSL parser and untrusted-stack order.
            let certificates = chain
                .iter()
                .map(|der| ::openssl::x509::X509::from_der(der))
                .collect::<Result<Vec<_>, _>>()
                .map_err(ChainError::from)?;

            let leaf = ::openssl::x509::X509::from_der(leaf).map_err(ChainError::from)?;

            (leaf, certificates)
        };

        let chain = if chain.first().is_some_and(|first| first == leaf) {
            &chain[1..]
        } else {
            chain
        };

        let parse = |der| {
            ParsedCertificate::parse(der, legacy).map_err(|error| ChainFailure {
                kind: if legacy {
                    ChainError::NoAnchorAssociation
                } else {
                    ChainError::InvalidCertificate
                },
                diagnostic: error
                    .diagnostic
                    .unwrap_or("certificate could not be parsed"),
            })
        };

        let context = Self {
            leaf: parse(leaf)?,
            intermediate_ders: chain,
            intermediates: chain.iter().map(|_| OnceCell::new()).collect(),
            #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
            openssl_leaf,
            #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
            openssl_chain,
        };

        // Legacy evaluation retains backend parsing and rejection precedence.
        if !legacy {
            for depth in 1..context.certificates().count() {
                context.parsed_certificate(depth)?;
            }
        }

        Ok(context)
    }

    /// The bound leaf; purpose and profile checks may borrow this certificate.
    pub fn leaf(&self) -> &ParsedCertificate<'a> {
        &self.leaf
    }

    /// Bound certificates in supplied order, beginning with the leaf.
    pub fn certificates(&self) -> impl DoubleEndedIterator<Item = &'a [u8]> {
        std::iter::once(self.leaf.certificate_der())
            .chain(self.intermediate_ders.iter().map(Vec::as_slice))
    }

    fn parsed_certificate(&self, depth: usize) -> Result<&ParsedCertificate<'a>, ChainFailure> {
        if depth == 0 {
            return Ok(&self.leaf);
        }

        self.intermediates[depth - 1]
            .get_or_init(|| {
                ParsedCertificate::parse(&self.intermediate_ders[depth - 1], self.leaf.is_legacy())
                    .map_err(|error| ChainFailure {
                        kind: if self.leaf.is_legacy() {
                            ChainError::NoAnchorAssociation
                        } else {
                            ChainError::InvalidCertificate
                        },
                        diagnostic: error
                            .diagnostic
                            .unwrap_or("certificate could not be parsed"),
                    })
            })
            .as_ref()
            .map_err(Clone::clone)
    }
}

/// Check every certificate signature against the next certificate's public key.
///
/// At least two certificates are required to establish any signature relation.
/// This is not path building or a trust decision. Issuer/subject names and CA
/// authorization are checked by path evaluation, not by this cryptographic API.
pub fn verify_chain_signatures<'c, 'a>(
    context: &'c ParsedChain<'a>,
) -> Result<SignatureVerifiedChain<'c, 'a>, ChainFailure> {
    if context.intermediates.is_empty() {
        return Err(ChainFailure {
            kind: ChainError::InvalidCertificate,
            diagnostic: "signature verification requires at least two certificates",
        });
    }

    for depth in 0..context.intermediates.len() {
        let certificate = context.parsed_certificate(depth)?;
        let issuer = context.parsed_certificate(depth + 1)?;
        let parsed = certificate.parsed();

        if !verify_data_with_certificate(
            issuer.parsed(),
            cert_signing_alg_with_compat(parsed, certificate.is_legacy()),
            parsed.signature_value.as_ref(),
            parsed.tbs_certificate.as_ref(),
        )
        .map_err(ChainFailure::from)?
        {
            return Err(ChainError::SignatureMismatch.into());
        }
    }

    Ok(SignatureVerifiedChain { context })
}

/// Successful evaluation against the host-supplied anchor set at a supplied time.
///
/// No certificate profile, role, revocation, or private credential check is
/// implied. The host must decide whether this anchor set is trusted for the
/// application role; this result is not an application acceptance verdict.
#[derive(Debug)]
pub struct AnchorAssociation<'c, 'a, 'anchors> {
    context: &'c ParsedChain<'a>,
    anchors: &'anchors [Vec<u8>],
    validation_time: OffsetDateTime,
}

impl<'c, 'a> AnchorAssociation<'c, 'a, '_> {
    /// Original leaf certificate encoding.
    pub fn certificate_der(&self) -> &[u8] {
        self.context.leaf.certificate_der()
    }

    /// The exact leaf and supplied intermediates evaluated.
    pub fn context(&self) -> &'c ParsedChain<'a> {
        self.context
    }

    /// The specific anchor set supplied for this path evaluation.
    pub fn anchors(&self) -> &[Vec<u8>] {
        self.anchors
    }

    /// Host-selected evaluation time; not a verified timestamp.
    pub fn validation_time(&self) -> OffsetDateTime {
        self.validation_time
    }
}

/// Evaluate chain mechanics against one explicitly selected anchor set.
///
/// The host supplies a parsed sequence, DER anchors, and evaluation time. The
/// selected backend preserves its existing path-building and partial-chain
/// behavior. No default anchors, clock, EKU configuration, or I/O is used.
/// Validity is inclusive at Unix-second resolution. Association refers to the
/// evaluated inputs and anchor set, not a particular matched path or anchor:
/// both backends do not yet expose that information.
pub fn validate_chain_to_anchors<'c, 'a, 'anchors>(
    context: &'c ParsedChain<'a>,
    anchors: &'anchors [Vec<u8>],
    validation_time: OffsetDateTime,
) -> Result<AnchorAssociation<'c, 'a, 'anchors>, ChainFailure> {
    check_anchor_association(context, anchors, validation_time.unix_timestamp())?;
    Ok(AnchorAssociation {
        context,
        anchors,
        validation_time,
    })
}

pub(crate) fn check_anchor_association(
    context: &ParsedChain<'_>,
    anchors: &[Vec<u8>],
    validation_time: i64,
) -> Result<(), ChainFailure> {
    #[cfg(feature = "rust_native_crypto")]
    native::check_certificate_trust(anchors, context, validation_time)
        .map_err(ChainFailure::from)?;

    #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
    openssl::check_certificate_trust(anchors, context, validation_time)
        .map_err(ChainFailure::from)?;

    #[cfg(not(any(feature = "openssl", feature = "rust_native_crypto")))]
    {
        let _ = (context, anchors, validation_time);

        return Err(ChainError::InternalError(
            "no implementation for certificate evaluation available".into(),
        )
        .into());
    }

    #[cfg(any(feature = "openssl", feature = "rust_native_crypto"))]
    Ok(())
}

/// A chain rejection with a diagnostic for host reporting, without SDK statuses.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[error("{kind}")]
pub struct ChainFailure {
    /// Existing typed chain failure; its variants are unchanged.
    pub kind: ChainError,

    /// Explicit diagnostic, never an application status code.
    pub diagnostic: &'static str,
}

impl From<ChainError> for ChainFailure {
    fn from(kind: ChainError) -> Self {
        let diagnostic = match &kind {
            ChainError::NoAnchorAssociation => "no valid path to the supplied anchor set",
            ChainError::SignatureMismatch => "certificate signature mismatch",
            ChainError::CaCertificateOutsideValidity => {
                "issuing CA certificate outside validity period"
            }

            ChainError::InvalidCertificate => "certificate or signature inputs are invalid",
            ChainError::CryptoLibraryError(_) => "certificate cryptography backend failed",
            ChainError::InternalError(_) => "certificate evaluation backend unavailable",
        };

        Self { kind, diagnostic }
    }
}

/// Errors from certificate signature and chain mechanics, without SDK statuses.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum ChainError {
    /// No valid path was established to the supplied anchor set.
    #[error("no valid chain to the supplied anchor set")]
    NoAnchorAssociation,

    /// A certificate signature did not verify with the supplied issuer key.
    #[error("certificate signature mismatch")]
    SignatureMismatch,

    /// An issuing CA on an otherwise associated chain was outside its validity.
    #[error("a CA certificate in the chain is outside its validity period")]
    CaCertificateOutsideValidity,

    /// Certificate parsing, algorithm selection, or signature inputs were invalid.
    #[error("the certificate or certificate chain is invalid")]
    InvalidCertificate,

    /// The selected cryptography backend returned an error.
    #[error("an error was reported by the cryptography library: {0}")]
    CryptoLibraryError(String),

    /// The requested backend was unavailable or could not be initialized.
    #[error("internal error ({0})")]
    InternalError(String),
}

#[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
impl From<::openssl::error::ErrorStack> for ChainError {
    fn from(error: ::openssl::error::ErrorStack) -> Self {
        Self::CryptoLibraryError(error.to_string())
    }
}

#[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
impl From<c2pa_raw_crypto::OpenSslMutexUnavailable> for ChainError {
    fn from(error: c2pa_raw_crypto::OpenSslMutexUnavailable) -> Self {
        Self::InternalError(error.to_string())
    }
}
