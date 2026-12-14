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

use std::sync::OnceLock;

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

/// A nonempty, leaf-first sequence assembled by certificate name matching.
///
/// Created by [`ParsedCertificate::candidate_chain`]. These parsed candidates
/// establish no issuance, signature, CA authority, profile, validity, or trust.
/// Unlike [`ParsedChain`], this type records discovery order, not a context for
/// backend path evaluation.
#[derive(Debug)]
pub struct CertificateChain<'a> {
    pub(crate) leaf: ParsedCertificate<'a>,
    pub(crate) issuers: Vec<ParsedCertificate<'a>>,
}

impl<'a> CertificateChain<'a> {
    /// The leaf from which discovery started, without a trust guarantee.
    pub fn leaf(&self) -> &ParsedCertificate<'a> {
        &self.leaf
    }

    /// Parsed candidates in discovery order, preserving duplicate occurrences.
    pub fn certificates(&self) -> impl DoubleEndedIterator<Item = &ParsedCertificate<'a>> + Clone {
        std::iter::once(&self.leaf).chain(self.issuers.iter())
    }
}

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
///
/// The context is `Send + Sync` and retains only Rust/DER state. OpenSSL checks
/// the encodings at construction, then reparses for path evaluation so native
/// objects are created, used, and destroyed under one raw-crypto lock.
pub struct ParsedChain<'a> {
    leaf: ParsedCertificate<'a>,
    intermediate_ders: &'a [Vec<u8>],
    intermediates: Vec<OnceLock<Result<ParsedCertificate<'a>, ChainFailure>>>,
    #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
    supplied_chain: &'a [Vec<u8>],
}

impl std::fmt::Debug for ParsedChain<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ParsedChain")
            .field("certificate_count", &self.certificates().count())
            .finish_non_exhaustive()
    }
}

impl<'chain_der> ParsedChain<'chain_der> {
    /// Parse the exact leaf and intermediate encodings, rejecting trailing DER.
    pub fn from_der(
        leaf: &'chain_der [u8],
        chain: &'chain_der [Vec<u8>],
    ) -> Result<Self, ChainFailure> {
        Self::parse(leaf, chain, false)
    }

    pub(crate) fn parse(
        leaf: &'chain_der [u8],
        chain: &'chain_der [Vec<u8>],
        legacy: bool,
    ) -> Result<Self, ChainFailure> {
        // Keep the native preflight ahead of leaf parsing for legacy callers.
        #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
        openssl::check_chain_encoding(leaf, chain).map_err(ChainFailure::from)?;

        let leaf = ParsedCertificate::parse(leaf, legacy).map_err(|error| ChainFailure {
            kind: if legacy {
                ChainError::NoAnchorAssociation
            } else {
                ChainError::InvalidCertificate
            },
            diagnostic: error
                .diagnostic
                .unwrap_or("certificate could not be parsed"),
        })?;

        Self::from_leaf(leaf, chain)
    }

    /// Bind an already parsed leaf to the supplied intermediate encodings.
    ///
    /// The leaf's strict or SDK-compatible parsing mode is retained. Native
    /// encoding checks still run; construction establishes no profile or trust
    /// guarantee. Strict mode also parses every supplied intermediate.
    pub fn from_leaf(
        leaf: ParsedCertificate<'chain_der>,
        chain: &'chain_der [Vec<u8>],
    ) -> Result<Self, ChainFailure> {
        #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
        openssl::check_chain_encoding(leaf.certificate_der(), chain).map_err(ChainFailure::from)?;

        #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
        let supplied_chain = chain;

        let chain = if chain
            .first()
            .is_some_and(|first| first == leaf.certificate_der())
        {
            &chain[1..]
        } else {
            chain
        };

        let legacy = leaf.is_legacy();

        let context = Self {
            leaf,
            intermediate_ders: chain,
            intermediates: chain.iter().map(|_| OnceLock::new()).collect(),
            #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
            supplied_chain,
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
    pub fn leaf(&self) -> &ParsedCertificate<'chain_der> {
        &self.leaf
    }

    /// Bound certificates in supplied order, beginning with the leaf.
    pub fn certificates(&self) -> impl DoubleEndedIterator<Item = &'chain_der [u8]> + Clone {
        std::iter::once(self.leaf.certificate_der())
            .chain(self.intermediate_ders.iter().map(Vec::as_slice))
    }

    /// Check every certificate signature against the next certificate's public key.
    ///
    /// At least two certificates are required to establish any signature relation.
    /// This is not path building or a trust decision. Issuer/subject names and CA
    /// authorization are checked by path evaluation, not by this cryptographic API.
    pub fn verify_chain_signatures<'chain>(
        &'chain self,
    ) -> Result<SignatureVerifiedChain<'chain, 'chain_der>, ChainFailure> {
        if self.intermediates.is_empty() {
            return Err(ChainFailure {
                kind: ChainError::InvalidCertificate,
                diagnostic: "signature verification requires at least two certificates",
            });
        }

        for depth in 0..self.intermediates.len() {
            let certificate = self.parsed_certificate(depth)?;
            let issuer = self.parsed_certificate(depth + 1)?;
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

        Ok(SignatureVerifiedChain { context: self })
    }

    /// Evaluate chain mechanics against one explicitly selected anchor set.
    ///
    /// The host supplies an anchor list and evaluation time. The selected backend
    /// preserves its existing path-building and partial-chain behavior. No default
    /// anchors, clock, EKU configuration, or I/O is used. Validity is inclusive at
    /// Unix-second resolution. Association refers to the evaluated inputs and
    /// anchor set, not a particular matched path or anchor: both backends do not
    /// yet expose that information.
    pub fn validate_chain_to_anchors<'chain, 'anchors, 'anchor_der>(
        &'chain self,
        anchors: &'anchors AnchorList<'anchor_der>,
        validation_time: OffsetDateTime,
    ) -> Result<AnchorAssociation<'chain, 'chain_der, 'anchors, 'anchor_der>, ChainFailure> {
        self.check_anchor_association(anchors, validation_time.unix_timestamp())?;

        Ok(AnchorAssociation {
            context: self,
            anchors,
            validation_time,
        })
    }

    pub(crate) fn check_anchor_association(
        &self,
        anchors: &AnchorList<'_>,
        validation_time: i64,
    ) -> Result<(), ChainFailure> {
        #[cfg(any(feature = "openssl", feature = "rust_native_crypto"))]
        self.check_backend_anchor_association(anchors, validation_time)
            .map_err(ChainFailure::from)?;

        #[cfg(not(any(feature = "openssl", feature = "rust_native_crypto")))]
        {
            let _ = (anchors, validation_time);

            return Err(ChainError::InternalError(
                "no implementation for certificate evaluation available".into(),
            )
            .into());
        }

        #[cfg(any(feature = "openssl", feature = "rust_native_crypto"))]
        Ok(())
    }

    pub(crate) fn parsed_certificate(
        &self,
        depth: usize,
    ) -> Result<&ParsedCertificate<'chain_der>, ChainFailure> {
        if depth == 0 {
            return Ok(&self.leaf);
        }

        self.intermediates
            .get(depth - 1)
            .ok_or(ChainFailure {
                kind: ChainError::InvalidCertificate,
                diagnostic: "certificate index is outside the supplied chain",
            })?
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

/// An ordered, reusable list of host-selected anchor encodings.
///
/// Construction borrows the DER without parsing or selecting trust policy.
/// Rust-native evaluation lazily caches parseable anchors, skipping malformed
/// entries as before. OpenSSL parses anchors during each guarded evaluation;
/// it retains its existing rejection of malformed entries. Empty lists establish
/// no association. Ordering and duplicate entries are preserved.
///
/// This type is `Send + Sync`. It contains no OpenSSL objects or lock guards.
pub struct AnchorList<'a> {
    ders: &'a [Vec<u8>],
    #[cfg(feature = "rust_native_crypto")]
    certificates: OnceLock<Vec<x509_parser::certificate::X509Certificate<'a>>>,
}

impl<'a> AnchorList<'a> {
    /// Borrow an explicit list; parsing failures are evaluated in backend order.
    pub fn from_der(ders: &'a [Vec<u8>]) -> Self {
        // Do not parse and retain OpenSSL certificates here: destruction also
        // requires its lock, whose current API cannot safely handle acquisition
        // failure in Drop. Parse, use, and destroy them within each guarded
        // evaluation instead.
        Self {
            ders,
            #[cfg(feature = "rust_native_crypto")]
            certificates: OnceLock::new(),
        }
    }

    /// All configured encodings in supplied order, not a list of matched anchors.
    pub fn certificate_ders(&self) -> &'a [Vec<u8>] {
        self.ders
    }
}

impl std::fmt::Debug for AnchorList<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AnchorList")
            .field("certificate_count", &self.ders.len())
            .finish_non_exhaustive()
    }
}

/// Successful evaluation against the host-supplied anchor set at a supplied time.
///
/// No certificate profile, role, revocation, or private credential check is
/// implied. The host must decide whether this anchor set is trusted for the
/// application role; this result is not an application acceptance verdict.
#[derive(Debug)]
pub struct AnchorAssociation<'chain, 'chain_der, 'anchors, 'anchor_der> {
    context: &'chain ParsedChain<'chain_der>,
    anchors: &'anchors AnchorList<'anchor_der>,
    validation_time: OffsetDateTime,
}

impl<'chain, 'chain_der, 'anchors, 'anchor_der>
    AnchorAssociation<'chain, 'chain_der, 'anchors, 'anchor_der>
{
    /// Original leaf certificate encoding.
    pub fn certificate_der(&self) -> &[u8] {
        self.context.leaf.certificate_der()
    }

    /// The exact leaf and supplied intermediates evaluated.
    pub fn context(&self) -> &'chain ParsedChain<'chain_der> {
        self.context
    }

    /// The configured list supplied for evaluation, not the matched anchors.
    ///
    /// This does not identify a matched path or anchor. The selected backend
    /// does not report that information through this API.
    pub fn anchors(&self) -> &'anchors AnchorList<'anchor_der> {
        self.anchors
    }

    /// Host-selected evaluation time; not a verified timestamp.
    pub fn validation_time(&self) -> OffsetDateTime {
        self.validation_time
    }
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
        // Error formatting calls OpenSSL. Guard standalone conversions too;
        // already-guarded backend operations format errors before returning.
        match c2pa_raw_crypto::OpenSslMutex::acquire() {
            Ok(_openssl) => Self::CryptoLibraryError(error.to_string()),
            Err(error) => error.into(),
        }
    }
}

#[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
impl From<c2pa_raw_crypto::OpenSslMutexUnavailable> for ChainError {
    fn from(error: c2pa_raw_crypto::OpenSslMutexUnavailable) -> Self {
        Self::InternalError(error.to_string())
    }
}
