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

#![allow(clippy::doc_lazy_continuation)] // Clippy and rustfmt aren't agreeing at the moment. :-(

use std::{collections::HashSet, error::Error, fmt, io::BufRead, str::FromStr};

use asn1_rs::{oid, FromDer, Oid};
use async_generic::async_generic;
use thiserror::Error;
use x509_parser::{certificate::X509Certificate, extensions::ExtendedKeyUsage, pem::Pem};

use crate::{
    crypto::{base64, hash::sha256},
    settings::TrustListKind,
};

/// Enum to describe the type of trust anchor that validated the certificate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TrustAnchorType {
    /// Trust anchors provided by sanctioned authority to validate manifest signing certificates.
    #[default]
    Manifest,

    /// Time Stamping Authority (TSA) provided trust anchor.
    TSA,

    /// CAWG provided trust anchor.
    CAWG,

    /// End-entity certificate.
    EndEntity,

    /// No check performed
    NoCheck,
}

impl From<TrustListKind> for TrustAnchorType {
    fn from(kind: TrustListKind) -> Self {
        match kind {
            TrustListKind::Manifest => TrustAnchorType::Manifest,
            TrustListKind::TSA => TrustAnchorType::TSA,
            TrustListKind::CAWG => TrustAnchorType::CAWG,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustAnchor {
    /// Trust anchors (root X.509 certificates) in DER format.
    pub trust_anchor_ders: Vec<Vec<u8>>,
    /// URI of the trust list
    pub trust_anchor_uri: String,
    /// Kind of trust list
    pub trust_anchor_type: TrustAnchorType,
    /// Optional trust configuration data
    pub trust_config: Option<String>,
}

/// A `CertificateTrustPolicy` is configured with information about trust
/// anchors, privately-accepted end-entity certificates, and allowed EKUs. It
/// can be used to evaluate a signing certificate against those policies.
#[derive(Clone, Debug)]
pub struct CertificateTrustPolicy {
    /// Anchors Map
    trust_anchors: Vec<TrustAnchor>,

    /// Base-64 encoded SHA-256 hash of end-entity certificates (root X.509
    /// certificates) in DER format.
    end_entity_cert_set: HashSet<String>,

    /// Additional extended key usage (EKU) OIDs.
    additional_ekus: HashSet<String>,

    /// mandatory EKUs, if on this list they must be present in the certificate for it to be valid
    mandatory_ekus: HashSet<String>,

    /// passthrough mode
    passthrough: bool,
}

impl Default for CertificateTrustPolicy {
    fn default() -> Self {
        let mut this = CertificateTrustPolicy {
            trust_anchors: Vec::default(),
            end_entity_cert_set: HashSet::default(),
            additional_ekus: HashSet::default(),
            mandatory_ekus: HashSet::default(),
            passthrough: false,
        };

        this.add_valid_ekus(include_bytes!("./valid_eku_oids.cfg"));

        // In testing configs, also add debug/trust anchors.
        #[cfg(test)]
        {
            let _ = this.add_trust_anchors(
                include_bytes!(
                    "../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
                ),
                "https://c2pa-rs/unknown_tl",
                TrustAnchorType::Manifest,
                None,
            );
        }

        this
    }
}

impl CertificateTrustPolicy {
    /// Create a new certificate acceptance policy with no preconfigured trust
    /// roots.
    ///
    /// Use [`default()`] if you want a typical built-in configuration.
    ///
    /// [`default()`]: Self::default()
    pub fn new() -> Self {
        CertificateTrustPolicy {
            trust_anchors: Vec::default(),
            end_entity_cert_set: HashSet::default(),
            additional_ekus: HashSet::default(),
            mandatory_ekus: HashSet::default(),
            passthrough: false,
        }
    }

    /// Creates a passthrough policy checker for cases when trust checks should not be performed
    pub fn passthrough() -> Self {
        Self {
            trust_anchors: Vec::default(),
            end_entity_cert_set: HashSet::default(),
            additional_ekus: HashSet::default(),
            mandatory_ekus: HashSet::default(),
            passthrough: true,
        }
    }

    /// Returns trust anchors whose trust_anchor_type is `Signing`
    pub fn signing_trust_anchors(&self) -> Vec<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .filter(|a| a.trust_anchor_type == TrustAnchorType::Manifest)
            .collect::<Vec<_>>()
    }

    /// Returns trust anchors whose trust_anchor_type is `TSA'
    pub fn tsa_trust_anchors(&self) -> Vec<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .filter(|a| a.trust_anchor_type == TrustAnchorType::TSA)
            .collect::<Vec<_>>()
    }

    /// Returns trust anchors whose trust_anchor_type is `CAWG`
    pub fn cawg_trust_anchors(&self) -> Vec<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .filter(|a| a.trust_anchor_type == TrustAnchorType::CAWG)
            .collect::<Vec<_>>()
    }

    /// Evaluate a certificate against the trust policy described by this
    /// struct.
    ///
    /// Returns `Ok((TrustAnchorType, String))` if the certificate appears on the end-entity
    /// certificate list or has a valid chain to one of the trust anchors that
    /// was provided and that it has a valid extended key usage (EKU).  The return String contains
    /// the C2PA trustListUri of the trust anchor.
    ///
    /// If `signing_time_epoch` is provided, evaluates the signing time (which
    /// must be in Unix seconds since the epoch) against the certificate's
    /// period of validity.
    #[allow(unused)] // parameters may be unused in some cases
    #[async_generic]
    pub fn check_certificate_trust(
        &self,
        chain_der: &[Vec<u8>],
        end_entity_cert_der: &[u8],
        signing_time_epoch: Option<i64>,
    ) -> Result<(TrustAnchorType, String), CertificateTrustError> {
        if _sync {
            self.check_certificate_trust_for(
                None,
                chain_der,
                end_entity_cert_der,
                signing_time_epoch,
            )
        } else {
            self.check_certificate_trust_for_async(
                None,
                chain_der,
                end_entity_cert_der,
                signing_time_epoch,
            )
            .await
        }
    }

    /// Evaluate a certificate against the trust policy, as
    /// [`check_certificate_trust`](Self::check_certificate_trust) does, but
    /// when `anchor_type` is given, only accept a chain to trust anchors of
    /// that type.
    ///
    /// A claim signer must chain to a manifest trust anchor and a time-stamp
    /// signer to a TSA trust anchor; an anchor on the other list does not make
    /// the certificate trusted.
    #[allow(unused)] // parameters may be unused in some cases
    #[async_generic]
    pub fn check_certificate_trust_for(
        &self,
        anchor_type: Option<TrustAnchorType>,
        chain_der: &[Vec<u8>],
        end_entity_cert_der: &[u8],
        signing_time_epoch: Option<i64>,
    ) -> Result<(TrustAnchorType, String), CertificateTrustError> {
        if self.passthrough {
            return Ok((TrustAnchorType::NoCheck, String::new()));
        }

        // First check to see if the certificate appears in the allowed set of
        // end-entity certificates.
        let cert_hash = base64_sha256_cert_der(end_entity_cert_der);
        if self.end_entity_cert_set.contains(&cert_hash) {
            return Ok((TrustAnchorType::EndEntity, String::new()));
        }

        #[cfg(any(feature = "rust_native_crypto", target_arch = "wasm32"))]
        #[cfg(feature = "rust_native_crypto")]
        {
            return super::certificate_trust::rust_native::check_certificate_trust(
                self,
                anchor_type,
                chain_der,
                end_entity_cert_der,
                signing_time_epoch,
            );
        }

        #[cfg(all(
            feature = "openssl",
            not(all(feature = "rust_native_crypto", target_arch = "wasm32"))
        ))]
        {
            return super::certificate_trust::openssl::check_certificate_trust(
                self,
                anchor_type,
                chain_der,
                end_entity_cert_der,
                signing_time_epoch,
            );
        }

        Err(CertificateTrustError::InternalError(
            "no implementation for certificate evaluation available".to_string(),
        ))
    }

    /// Add trust anchors (root X.509 certificates) that shall be accepted when
    /// verifying COSE signatures.
    ///
    /// From [§14.4.1, C2PA Signers], of the C2PA Technical Specification:
    ///
    /// > A validator shall maintain the following lists for C2PA signers:
    /// >
    /// > * The list of X.509 certificate trust anchors provided by the C2PA
    /// > (i.e., the C2PA Trust List).
    /// > * A list of additional X.509 certificate trust anchors.
    /// > * ~~A list of accepted Extended Key Usage (EKU) values.~~ _(not
    /// > relevant for this API)_
    /// >
    /// > NOTE: Some of these lists can be empty.
    /// >
    /// > In addition to the list of trust anchors provided in the C2PA Trust
    /// > List, a validator should allow a user to configure additional trust
    /// > anchor stores, and should provide default options or offer lists
    /// > maintained by external parties that the user may opt into to populate
    /// > the validator’s trust anchor store for C2PA signers.
    ///
    /// This function reads zero or more X.509 root certificates in PEM format
    /// and configures the trust handler to accept certificates that chain up to
    /// these trust anchors.
    ///
    ///  The function can be called multiple times to add multiple trust anchors. For example,
    ///  the C2PA trust anchors and timestamping trust anchors can be added separately.
    /// [§14.4.1, C2PA Signers]: <https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_c2pa_signers>
    pub fn add_trust_anchors(
        &mut self,
        trust_anchor_pems: &[u8],
        trust_list_uri: &str,
        trust_anchor_type: TrustAnchorType,
        trust_config: Option<String>,
    ) -> Result<(), InvalidCertificateError> {
        // allow for JSON-encoded PEMs with \n
        let mut trust_anchor_ders = Vec::new();
        let trust_anchor_pems = String::from_utf8_lossy(trust_anchor_pems)
            .replace("\\n", "\n")
            .into_bytes();

        for maybe_pem in Pem::iter_from_buffer(&trust_anchor_pems) {
            // NOTE: The `x509_parser::pem::Pem` struct's `contents` field contains the
            // decoded PEM content, which is expected to be in DER format.
            match maybe_pem {
                Ok(pem) => trust_anchor_ders.push(pem.contents),
                Err(e) => {
                    return Err(InvalidCertificateError(e.to_string()));
                }
            }
        }

        self.trust_anchors.push(TrustAnchor {
            trust_anchor_ders,
            trust_anchor_uri: trust_list_uri.to_string(),
            trust_anchor_type,
            trust_config,
        });

        Ok(())
    }

    /// Add individual end-entity credentials that shall be accepted when
    /// verifying COSE signatures.
    ///
    /// From [§14.4.3, Private Credential Storage], of the C2PA Technical
    /// Specification:
    ///
    /// > A validator may also allow the user to create and maintain a private
    /// > credential store of signing credentials. This store is intended as an
    /// > "address book" of credentials they have chosen to trust based on an
    /// > out-of-band relationship. If present, the private credential store
    /// > shall only apply to validating signed C2PA manifests, and shall not
    /// > apply to validating time-stamps. If present, the private credential
    /// > store shall only allow trust in signer certificates directly; entries
    /// > in the private credential store cannot issue credentials and shall not
    /// > be included as trust anchors during validation.
    ///
    /// This function reads zero or more X.509 end-entity certificates in PEM
    /// format and configures the trust handler to accept those specific
    /// certificates, regardless of how they may or may not chain up to other
    /// trust anchors.
    ///
    /// As an optimization, this function also accepts standalone lines (outside
    /// of the X.509 PEM blocks). Each such line must contain a Base-64 encoded
    /// SHA_256 hash value over the value of a PEM certificate.
    ///
    /// Lines that match neither format (PEM or hash) are ignored.
    ///
    /// [§14.4.3, Private Credential Storage]: https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_private_credential_storage
    pub fn add_end_entity_credentials(
        &mut self,
        end_entity_cert_pems: &[u8],
    ) -> Result<(), InvalidCertificateError> {
        let mut inside_pem_block = false;

        for line in end_entity_cert_pems.lines().map_while(Result::ok) {
            if line.contains("-----BEGIN") {
                inside_pem_block = true;
            }
            if line.contains("-----END") {
                inside_pem_block = false;
            }
            if !inside_pem_block && line.len() == 44 && base64::decode(&line).is_ok() {
                self.end_entity_cert_set.insert(line);
            }
        }

        for maybe_pem in Pem::iter_from_buffer(end_entity_cert_pems) {
            // NOTE: The `x509_parser::pem::Pem` struct's `contents` field contains the
            // decoded PEM content, which is expected to be in DER format.
            match maybe_pem {
                Ok(pem) => {
                    self.end_entity_cert_set
                        .insert(base64_sha256_cert_der(&pem.contents));
                }
                Err(e) => {
                    return Err(InvalidCertificateError(e.to_string()));
                }
            }
        }

        Ok(())
    }

    /// Add default extended key usage (EKU) values.
    pub fn add_default_valid_ekus(&mut self) {
        self.add_valid_ekus(include_bytes!("./valid_eku_oids.cfg"));
    }

    /// Add extended key usage (EKU) values that shall be accepted when
    /// verifying COSE signatures.
    ///
    /// From [§14.4.1, C2PA Signers], of the C2PA Technical Specification:
    ///
    /// > A validator shall maintain the following lists for C2PA signers:
    /// >
    /// > * ~~The list of X.509 certificate trust anchors provided by the C2PA
    /// > (i.e., the C2PA Trust List).~~ _(not relevant for this API)_
    /// > * ~~A list of additional X.509 certificate trust anchors.~~ _(not
    /// > relevant for this API)_
    /// > * A list of accepted Extended Key Usage (EKU) values.
    /// >
    /// > NOTE: Some of these lists can be empty.
    ///
    /// This function reads zero or more EKU object identifiers (OIDs) in
    /// dotted-decimal notation (one per line) and configures the trust handler
    /// to accept certificates that are issued with one of those EKUs.
    ///
    /// OIDs are added to the current set. Use [`Self::clear_ekus`] to remove
    /// configured and built-in EKUs before adding a replacement set.
    ///
    /// This function will quietly ignore any invalid input, such as a non-UTF8
    /// input or lines within the input such as comments or blank lines that can
    /// not be parsed as OIDs.
    ///
    /// [§14.4.1, C2PA Signers]: https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_c2pa_signers
    pub fn add_valid_ekus(&mut self, eku_oids: &[u8]) {
        let Ok(eku_oids) = std::str::from_utf8(eku_oids) else {
            return;
        };

        for line in eku_oids.lines() {
            if let Ok(_oid) = Oid::from_str(line) {
                self.additional_ekus.insert(line.to_string());
            }
        }
    }

    // All configured mandatory EKUs must be present in an end-entity certificate.
    pub(crate) fn has_mandatory_ekus(&self) -> bool {
        !self.mandatory_ekus.is_empty()
    }

    /// Add mandatory extended key usage (EKU) values that shall be required when
    /// verifying certificates.  If the EKU is not present in the certificate,
    /// the certificate will be rejected.
    pub fn add_mandatory_ekus(&mut self, eku_oids: &[u8]) {
        let Ok(eku_oids) = std::str::from_utf8(eku_oids) else {
            return;
        };

        for line in eku_oids.lines() {
            if let Ok(_oid) = Oid::from_str(line) {
                self.mandatory_ekus.insert(line.to_string());
            }
        }
    }

    /// Remove the current EKUs
    pub fn clear_ekus(&mut self) {
        self.additional_ekus.clear();
        self.mandatory_ekus.clear();
    }

    /// Remove the private credential store (privately-accepted end-entity
    /// certificates), leaving trust anchors and EKUs intact.
    ///
    /// Per [§14.4.3, Private Credential Storage], the private credential store
    /// "shall only apply to validating signed C2PA manifests, and shall not
    /// apply to validating time-stamps". Callers validating time-stamps use
    /// this to drop it before the trust check.
    ///
    /// [§14.4.3, Private Credential Storage]: https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#_private_credential_storage
    pub fn clear_end_entity_credentials(&mut self) {
        self.end_entity_cert_set.clear();
    }

    /// Remove every trust anchor whose type is not `kind`, leaving private
    /// credentials and EKUs intact.
    ///
    /// C2PA maintains separate trust lists for manifest signers and
    /// time-stamping authorities; callers validating time-stamps use this to
    /// keep only [`TrustAnchorType::TSA`] anchors so a signer anchor cannot
    /// vouch for a time-stamp.
    pub fn retain_trust_anchors(&mut self, kind: TrustAnchorType) {
        self.trust_anchors.retain(|a| a.trust_anchor_type == kind);
    }

    /// Remove all trust anchors, private credentials, and EKUs previously
    /// configured.
    pub fn clear(&mut self) {
        self.trust_anchors.clear();
        self.end_entity_cert_set.clear();
        self.additional_ekus.clear();
        self.mandatory_ekus.clear();
    }

    /// Return an iterator over the trust anchor sets.
    ///
    /// Each TrustAnchor will be returned.
    pub(crate) fn anchor_sets(&self) -> impl Iterator<Item = &'_ TrustAnchor> {
        self.trust_anchors.iter()
    }

    /// Returns the anchor sets of type `anchor_type`, or every anchor set when
    /// it is `None`.
    pub(crate) fn anchor_sets_of_type(
        &self,
        anchor_type: Option<TrustAnchorType>,
    ) -> impl Iterator<Item = &'_ TrustAnchor> {
        self.anchor_sets()
            .filter(move |a| anchor_type.is_none_or(|t| a.trust_anchor_type == t))
    }

    /// Select only anchor sets whose effective EKU policy accepts this leaf.
    pub(crate) fn anchor_sets_for_certificate(
        &self,
        anchor_type: Option<TrustAnchorType>,
        certificate_der: &[u8],
    ) -> Result<Vec<&TrustAnchor>, CertificateTrustError> {
        let anchors: Vec<_> = self.anchor_sets_of_type(anchor_type).collect();

        if anchors.is_empty() {
            return Err(CertificateTrustError::CertificateNotTrusted);
        }

        let certificate = X509Certificate::from_der(certificate_der)
            .map_err(|_| CertificateTrustError::InvalidCertificate)?
            .1;

        let eku = certificate
            .extended_key_usage()
            .map_err(|_| CertificateTrustError::InvalidEku)?
            .ok_or(CertificateTrustError::InvalidEku)?;

        let anchors: Vec<_> = anchors
            .into_iter()
            .filter(|anchor| {
                if let Some(config) = &anchor.trust_config {
                    let mut policy = Self::new();
                    policy.additional_ekus.clone_from(&self.additional_ekus);
                    policy.add_valid_ekus(config.as_bytes());

                    policy.has_allowed_eku(eku.value).is_some()
                } else {
                    self.has_allowed_eku(eku.value).is_some()
                }
            })
            .collect();

        if anchors.is_empty() {
            return Err(CertificateTrustError::InvalidEku);
        }

        Ok(anchors)
    }

    /// Returns the anchors set by name and type
    pub(crate) fn get_anchor_set(&self, kind: TrustAnchorType, uri: &str) -> Option<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .find(|a| a.trust_anchor_type == kind && a.trust_anchor_uri == uri)
    }

    // Returns true if all mandatory EKUs are present, false if any are missing.
    pub(crate) fn verify_mandatory_ekus(&self, eku: &ExtendedKeyUsage) -> bool {
        for mandatory_oid in self.mandatory_ekus.iter() {
            let Ok(mandatory_oid) = Oid::from_str(mandatory_oid) else {
                return false;
            };
            let mandatory_oid_str = mandatory_oid.to_string();

            if mandatory_oid == EMAIL_PROTECTION_OID {
                if !eku.email_protection {
                    return false;
                }
                // was found, so continue to check any other mandatory EKUs
                continue;
            }

            if mandatory_oid == TIMESTAMPING_OID {
                if !eku.time_stamping {
                    return false;
                }
                // was found, so continue to check any other mandatory EKUs
                continue;
            }

            if mandatory_oid == OCSP_SIGNING_OID {
                if !eku.ocsp_signing {
                    return false;
                }
                // was found, so continue to check any other mandatory EKUs
                continue;
            }

            // check any other EKUs that may be present in the certificate
            let found = eku.other.iter().find(|extra_oid| {
                let extra_oid_str = extra_oid.to_string();
                extra_oid_str == mandatory_oid_str
            });

            if found.is_none() {
                return false;
            }
        }
        true
    }

    /// Return the first allowed EKU OID, if any.
    ///
    /// Claim-signing EKUs follow the configured set, including any built-in
    /// defaults that were loaded. For legacy compatibility, emailProtection is
    /// also allowed when that set is empty. This shared profile matcher accepts
    /// timeStamping and OCSPSigning for their own roles; claim-signing boundaries
    /// reject both independently, even if explicitly configured. TSA and
    /// delegated OCSP profiles additionally require their mandatory EKUs.
    pub(crate) fn has_allowed_eku<'a>(&self, eku: &'a ExtendedKeyUsage) -> Option<Oid<'a>> {
        if eku.email_protection
            && (self.additional_ekus.is_empty()
                || self
                    .additional_ekus
                    .contains(&EMAIL_PROTECTION_OID.to_id_string()))
        {
            return Some(EMAIL_PROTECTION_OID.clone());
        }

        if eku.time_stamping {
            return Some(TIMESTAMPING_OID.clone());
        }

        if eku.ocsp_signing {
            return Some(OCSP_SIGNING_OID.clone());
        }

        for extra_oid in eku.other.iter().as_ref() {
            let extra_oid_str = extra_oid.to_string();
            if self.additional_ekus.contains(&extra_oid_str) {
                return Some(extra_oid.clone());
            }
        }

        None
    }
}

fn base64_sha256_cert_der(cert_der: &[u8]) -> String {
    let cert_sha256 = sha256(cert_der);
    base64::encode(&cert_sha256)
}

/// Describes errors that can be identified when evaluating a certificate's
/// trust.
#[derive(Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum CertificateTrustError {
    /// The certificate does not appear on any trust list that has been
    /// configured.
    ///
    /// A certificate can be approved either by adding one or more trust anchors
    /// via a call to [`CertificateTrustPolicy::add_trust_anchors`] or
    /// [`CertificateTrustPolicy::add_trust_anchors`] or by
    /// adding one or more end-entity certificates via
    /// [`CertificateTrustPolicy::add_end_entity_credentials`].
    ///
    /// If the certificate that was presented doesn't match either of these
    /// conditions, this error will be returned.
    #[error("the certificate is not trusted")]
    CertificateNotTrusted,

    /// A CA certificate in the chain was outside its validity period at the
    /// time the chain was evaluated.
    #[error("a CA certificate in the chain is outside its validity period")]
    CaCertificateOutsideValidity,

    /// The certificate contains an invalid extended key usage (EKU) value.
    #[error("the certificate contains an invalid extended key usage (EKU) value")]
    InvalidEku,

    /// An error was reported by the underlying cryptography implementation.
    #[error("an error was reported by the cryptography library: {0}")]
    CryptoLibraryError(String),

    /// The certificate (or certificate chain) that was presented is invalid.
    #[error("the certificate or certificate chain is invalid")]
    InvalidCertificate,

    /// An unexpected internal error occured while requesting the time stamp
    /// response.
    #[error("internal error ({0})")]
    InternalError(String),
}

#[cfg(all(
    feature = "openssl",
    not(all(feature = "rust_native_crypto", target_arch = "wasm32"))
))]
impl From<openssl::error::ErrorStack> for CertificateTrustError {
    fn from(err: openssl::error::ErrorStack) -> Self {
        Self::CryptoLibraryError(err.to_string())
    }
}

#[cfg(all(
    feature = "openssl",
    not(all(feature = "rust_native_crypto", target_arch = "wasm32"))
))]
impl From<c2pa_raw_crypto::OpenSslMutexUnavailable> for CertificateTrustError {
    fn from(err: c2pa_raw_crypto::OpenSslMutexUnavailable) -> Self {
        Self::InternalError(err.to_string())
    }
}

/// This error can occur when adding certificates to a
/// [`CertificateTrustPolicy`].
#[derive(Debug, Eq, PartialEq)]
pub struct InvalidCertificateError(pub(crate) String);

impl fmt::Display for InvalidCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unable to parse certificate list: {}", self.0)
    }
}

impl Error for InvalidCertificateError {}

static EMAIL_PROTECTION_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .4);
#[cfg(test)]
static C2PA_CLAIM_SIGNING_OID: Oid<'static> = oid!(1.3.6 .1 .4 .1 .62558 .2 .1);
static TIMESTAMPING_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .8);
static OCSP_SIGNING_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .9);

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]
    use asn1_rs::{oid, Oid};
    use c2pa_macros::c2pa_test_async;
    use c2pa_raw_crypto::SigningAlg;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;
    use x509_parser::{extensions::ExtendedKeyUsage, pem::Pem};

    use crate::{
        crypto::cose::{
            CertificateTrustError, CertificateTrustPolicy, InvalidCertificateError, TrustAnchorType,
        },
        Settings,
    };

    /// Returns the DER certificate chain from the bundled test credentials for
    /// `alg`.
    fn test_cert_chain(alg: SigningAlg) -> Vec<Vec<u8>> {
        let cert_chain: &[u8] = match alg {
            SigningAlg::Ed25519 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/ed25519.pub")
            }
            SigningAlg::Es256 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/es256.pub")
            }
            SigningAlg::Es384 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/es384.pub")
            }
            SigningAlg::Es512 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/es512.pub")
            }
            SigningAlg::Ps256 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/ps256.pub")
            }
            SigningAlg::Ps384 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/ps384.pub")
            }
            SigningAlg::Ps512 => {
                include_bytes!("../../../tests/fixtures/crypto/raw_signature/ps512.pub")
            }
            _ => panic!("unsupported test signing algorithm: {alg}"),
        };

        #[allow(clippy::unwrap_used)]
        crate::crypto::cert_chain_pem_to_der(cert_chain).unwrap()
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn impl_debug() {
        let ctp = CertificateTrustPolicy::new();
        let _ = format!("{ctp:#?}");
    }

    #[test]
    fn trust_list_kinds_and_named_anchor_sets_preserve_configuration() {
        use crate::settings::TrustListKind;
        for (kind, expected) in [
            (TrustListKind::Manifest, TrustAnchorType::Manifest),
            (TrustListKind::TSA, TrustAnchorType::TSA),
            (TrustListKind::CAWG, TrustAnchorType::CAWG),
        ] {
            assert_eq!(TrustAnchorType::from(kind), expected);
        }

        let cert_pem = include_bytes!("../../../tests/fixtures/certs/ed25519.pub");
        let certs = crate::crypto::cert_chain_pem_to_der(cert_pem).unwrap();
        let escaped = String::from_utf8_lossy(cert_pem).replace('\n', "\\n");
        let mut policy = CertificateTrustPolicy::new();
        for kind in [
            TrustAnchorType::Manifest,
            TrustAnchorType::TSA,
            TrustAnchorType::CAWG,
        ] {
            policy
                .add_trust_anchors(
                    escaped.as_bytes(),
                    "urn:test:anchors",
                    kind,
                    Some("1.2.3".into()),
                )
                .unwrap();
            let anchor = policy.get_anchor_set(kind, "urn:test:anchors").unwrap();
            assert_eq!(anchor.trust_anchor_ders, certs);
            assert_eq!(anchor.trust_config.as_deref(), Some("1.2.3"));
            assert_eq!(anchor.trust_anchor_type, kind);
        }

        assert_eq!(policy.signing_trust_anchors().len(), 1);
        assert_eq!(policy.tsa_trust_anchors().len(), 1);
        assert_eq!(policy.cawg_trust_anchors().len(), 1);
        assert!(policy
            .get_anchor_set(TrustAnchorType::TSA, "urn:missing")
            .is_none());
        assert!(policy
            .get_anchor_set(TrustAnchorType::EndEntity, "urn:test:anchors")
            .is_none());
        policy.add_mandatory_ekus(&[0xff]);
        assert!(!policy.has_mandatory_ekus());
        policy.add_mandatory_ekus(b"# comment\nnot an OID\n\n1.3.6.1.5.5.7.3.4\n");
        assert!(policy.verify_mandatory_ekus(&email_eku()));
        assert!(!policy.verify_mandatory_ekus(&time_stamping_eku()));
    }

    #[c2pa_test_async]
    async fn passthrough_is_explicit_and_empty_policy_does_not_grant_trust() {
        let chain = test_cert_chain(SigningAlg::Ed25519);
        let policy = CertificateTrustPolicy::passthrough();
        assert_eq!(
            policy
                .check_certificate_trust(&chain[1..], &chain[0], Some(0))
                .unwrap(),
            (TrustAnchorType::NoCheck, String::new())
        );
        assert_eq!(
            policy
                .check_certificate_trust_async(&chain[1..], &chain[0], Some(0))
                .await
                .unwrap(),
            (TrustAnchorType::NoCheck, String::new())
        );
        let policy = CertificateTrustPolicy::new();
        assert_eq!(
            policy.check_certificate_trust(&chain[1..], &chain[0], None),
            Err(CertificateTrustError::CertificateNotTrusted)
        );
        assert_eq!(
            policy
                .check_certificate_trust_async(&chain[1..], &chain[0], None)
                .await,
            Err(CertificateTrustError::CertificateNotTrusted)
        );
    }

    #[c2pa_test_async]
    async fn malformed_chain_and_leaf_fail_before_trust_can_be_granted() {
        let policy = CertificateTrustPolicy::default();
        let chain = test_cert_chain(SigningAlg::Ed25519);
        for (intermediates, leaf) in [
            (chain[1..].to_vec(), vec![0]),
            (vec![vec![0]], chain[0].clone()),
        ] {
            assert!(policy
                .check_certificate_trust(&intermediates, &leaf, None)
                .is_err());
            assert!(policy
                .check_certificate_trust_async(&intermediates, &leaf, None)
                .await
                .is_err());
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn new() {
        let ctp = CertificateTrustPolicy::new();

        assert_eq!(
            ctp.has_allowed_eku(&email_eku()).unwrap(),
            EMAIL_PROTECTION_OID
        );

        assert!(ctp.has_allowed_eku(&document_signing_eku()).is_none());

        assert_eq!(
            ctp.has_allowed_eku(&time_stamping_eku()).unwrap(),
            TIME_STAMPING_OID
        );

        assert_eq!(
            ctp.has_allowed_eku(&ocsp_signing_eku()).unwrap(),
            OCSP_SIGNING_OID
        );
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn default() {
        let ctp = CertificateTrustPolicy::default();

        assert_eq!(
            ctp.has_allowed_eku(&email_eku()).unwrap(),
            EMAIL_PROTECTION_OID
        );

        assert_eq!(
            ctp.has_allowed_eku(&document_signing_eku()).unwrap(),
            DOCUMENT_SIGNING_OID
        );

        assert_eq!(
            ctp.has_allowed_eku(&time_stamping_eku()).unwrap(),
            TIME_STAMPING_OID
        );

        assert_eq!(
            ctp.has_allowed_eku(&ocsp_signing_eku()).unwrap(),
            OCSP_SIGNING_OID
        );
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn clear() {
        let mut ctp = CertificateTrustPolicy::default();
        ctp.clear();

        assert_eq!(
            ctp.has_allowed_eku(&email_eku()).unwrap(),
            EMAIL_PROTECTION_OID
        );

        assert!(ctp.has_allowed_eku(&document_signing_eku()).is_none());

        assert_eq!(
            ctp.has_allowed_eku(&time_stamping_eku()).unwrap(),
            TIME_STAMPING_OID
        );

        assert_eq!(
            ctp.has_allowed_eku(&ocsp_signing_eku()).unwrap(),
            OCSP_SIGNING_OID
        );
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn c2pa_claim_signing_eku_follows_defaults_and_configuration() {
        let ctp = CertificateTrustPolicy::default();
        assert_eq!(
            ctp.has_allowed_eku(&c2pa_claim_signing_eku()).unwrap(),
            super::C2PA_CLAIM_SIGNING_OID
        );

        let mut ctp = CertificateTrustPolicy::new();
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_valid_ekus(b"");
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_valid_ekus(b"1.3.6.1.4.1.62558.2.1");
        assert_eq!(
            ctp.has_allowed_eku(&c2pa_claim_signing_eku()).unwrap(),
            super::C2PA_CLAIM_SIGNING_OID
        );

        ctp.clear_ekus();
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_default_valid_ekus();
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_some());
        ctp.clear();
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
    }

    #[test]
    fn configured_ekus_accept_any_matching_claim_signer_purpose() {
        let mut eku = email_eku();
        eku.other = c2pa_claim_signing_eku().other;
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
        assert!(ctp.has_allowed_eku(&eku).is_none());
        ctp.add_valid_ekus(b"1.3.6.1.4.1.62558.2.1");
        assert_eq!(
            ctp.has_allowed_eku(&eku).unwrap(),
            super::C2PA_CLAIM_SIGNING_OID
        );

        eku.other.extend(document_signing_eku().other);
        ctp.clear_ekus();
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
        assert_eq!(ctp.has_allowed_eku(&eku).unwrap(), DOCUMENT_SIGNING_OID);
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn configured_eku_list_controls_email_protection() {
        // A configured list without id-kp-emailProtection excludes it.
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_valid_ekus(b"1.3.6.1.4.1.62558.2.1");
        assert!(ctp.has_allowed_eku(&email_eku()).is_none());

        // A configured list that includes it allows it.
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.4");
        assert_eq!(
            ctp.has_allowed_eku(&email_eku()).unwrap(),
            EMAIL_PROTECTION_OID
        );
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn add_valid_ekus_err_bad_utf8() {
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_valid_ekus(&[128, 0]);

        assert_eq!(
            ctp.has_allowed_eku(&email_eku()).unwrap(),
            EMAIL_PROTECTION_OID
        );

        assert!(ctp.has_allowed_eku(&document_signing_eku()).is_none());

        assert_eq!(
            ctp.has_allowed_eku(&time_stamping_eku()).unwrap(),
            TIME_STAMPING_OID
        );

        assert_eq!(
            ctp.has_allowed_eku(&ocsp_signing_eku()).unwrap(),
            OCSP_SIGNING_OID
        );
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn add_trust_anchors_err_bad_pem() {
        let mut ctp = CertificateTrustPolicy::new();
        assert!(ctp
            .add_trust_anchors(BAD_PEM.as_bytes(), "", TrustAnchorType::Manifest, None)
            .is_err());
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn add_end_entity_credentials_err_bad_pem() {
        let mut ctp = CertificateTrustPolicy::new();
        assert!(ctp.add_end_entity_credentials(BAD_PEM.as_bytes()).is_err());
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn err_to_string() {
        let ice = InvalidCertificateError("foo".to_string());
        assert_eq!(ice.to_string(), "Unable to parse certificate list: foo");
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn err_debug() {
        let ice = InvalidCertificateError("foo".to_string());
        assert_eq!(
            format!("{ice:#?}"),
            "InvalidCertificateError(\n    \"foo\",\n)"
        );
    }

    fn email_eku() -> ExtendedKeyUsage<'static> {
        ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: true,
            time_stamping: false,
            ocsp_signing: false,
            other: vec![],
        }
    }

    fn document_signing_eku() -> ExtendedKeyUsage<'static> {
        ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: false,
            time_stamping: false,
            ocsp_signing: false,
            other: vec![DOCUMENT_SIGNING_OID.clone()],
        }
    }

    fn c2pa_claim_signing_eku() -> ExtendedKeyUsage<'static> {
        ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: false,
            time_stamping: false,
            ocsp_signing: false,
            other: vec![super::C2PA_CLAIM_SIGNING_OID.clone()],
        }
    }

    fn time_stamping_eku() -> ExtendedKeyUsage<'static> {
        ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: false,
            time_stamping: true,
            ocsp_signing: false,
            other: vec![],
        }
    }

    fn ocsp_signing_eku() -> ExtendedKeyUsage<'static> {
        ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: false,
            time_stamping: false,
            ocsp_signing: true,
            other: vec![],
        }
    }

    static EMAIL_PROTECTION_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .4);
    static DOCUMENT_SIGNING_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .36);
    static TIME_STAMPING_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .8);
    static OCSP_SIGNING_OID: Oid<'static> = oid!(1.3.6 .1 .5 .5 .7 .3 .9);

    static BAD_PEM: &str = r#"
-----BEGIN CERTIFICATE-----
µIICEzCCAcWgAwIBAgIUW4fUnS38162x10PCnB8qFsrQuZgwBQYDK2VwMHcxCzAJ
BgNVBAYTAlVTMQswCQYDVQQIDAJDQTESMBAGA1UEBwwJU29tZXdoZXJlMRowGAYD
VQQKDBFDMlBBIFRlc3QgUm9vdCBDQTEZMBcGA1UECwwQRk9SIFRFU1RJTkdfT05M
WTEQMA4GA1UEAwwHUm9vdCBDQTAeFw0yMjA2MTAxODQ2NDFaFw0zMjA2MDcxODQ2
NDFaMHcxCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDQTESMBAGA1UEBwwJU29tZXdo
ZXJlMRowGAYDVQQKDBFDMlBBIFRlc3QgUm9vdCBDQTEZMBcGA1UECwwQRk9SIFRF
U1RJTkdfT05MWTEQMA4GA1UEAwwHUm9vdCBDQTAqMAUGAytlcAMhAGPUgK9q1H3D
eKMGqLGjTXJSpsrLpe0kpxkaFMe7KUAuo2MwYTAdBgNVHQ4EFgQUXuZWArP1jiRM
fgye6ZqRyGupTowwHwYDVR0jBBgwFoAUXuZWArP1jiRMfgye6ZqRyGupTowwDwYD
VR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAYYwBQYDK2VwA0EA8E79g54u2fUy
dfVLPyqKmtjenOUMvVQD7waNbetLY7kvUJZCd5eaDghk30/Q1RaNjiP/2RfA/it8
zGxQnM2hCA==
-----END CERTIFICATE-----
"#;

    #[test]
    fn test_system_trust_store() {
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!(
                "../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
            ),
            "",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let ps256 = test_cert_chain(SigningAlg::Ps256);
        let ps384 = test_cert_chain(SigningAlg::Ps384);
        let ps512 = test_cert_chain(SigningAlg::Ps512);
        let es256 = test_cert_chain(SigningAlg::Es256);
        let es384 = test_cert_chain(SigningAlg::Es384);
        let es512 = test_cert_chain(SigningAlg::Es512);
        let ed25519 = test_cert_chain(SigningAlg::Ed25519);

        let ps256_certs = ps256.clone();
        let ps384_certs = ps384.clone();
        let ps512_certs = ps512.clone();
        let es256_certs = es256.clone();
        let es384_certs = es384.clone();
        let es512_certs = es512.clone();
        let ed25519_certs = ed25519.clone();

        assert!(
            ctp.check_certificate_trust(&ps256_certs[1..], &ps256_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&ps384_certs[1..], &ps384_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&ps512_certs[1..], &ps512_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&es256_certs[1..], &es256_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&es384_certs[1..], &es384_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&es512_certs[1..], &es512_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&ed25519_certs[1..], &ed25519_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
    }

    /// An intermediate CA certificate must be held to the same validity-period
    /// requirement as the leaf. Without a trusted timestamp, a manifest whose
    /// intermediate has expired must not be reported as trusted just because
    /// the leaf itself looks fine - `check_certificate_profile` only ever
    /// examines the leaf, so this check has to happen in
    /// `check_certificate_trust` (both backends) instead.
    #[test]
    fn test_intermediate_validity_is_checked() {
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_root.pub"),
            "http://some_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        // Positive case: a currently-valid, properly-signed intermediate
        // must still verify (don't over-block legitimate chains).
        let valid_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/chain_trust_valid.pub"
        ));
        ctp.check_certificate_trust(&valid_certs[1..], &valid_certs[0], None)
            .expect("a currently-valid, properly-signed intermediate should be trusted");

        // An expired intermediate must be rejected even though the leaf
        // itself is still within its own validity window.
        let expired_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/chain_trust_expired_intermediate.pub"
        ));
        assert_eq!(
            ctp.check_certificate_trust(&expired_certs[1..], &expired_certs[0], None),
            Err(CertificateTrustError::CaCertificateOutsideValidity),
            "an expired intermediate CA certificate must not be trusted"
        );

        // With no anchor the chain reaches, it's simply untrusted, on either
        // backend: the expired intermediate is only reported for a chain that
        // would otherwise be trusted.
        let mut unrelated = CertificateTrustPolicy::new();
        unrelated
            .add_trust_anchors(
                include_bytes!("../../../tests/fixtures/crypto/cose/ca_authorization_root.pub"),
                "http://some_trust_list",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        assert_eq!(
            unrelated.check_certificate_trust(&expired_certs[1..], &expired_certs[0], None),
            Err(CertificateTrustError::CertificateNotTrusted)
        );
    }

    /// C2PA 2.5 section 14.8.2 also rejects a CA certificate before its notBefore.
    #[c2pa_macros::c2pa_test_async]
    async fn test_not_yet_valid_intermediate_is_checked() {
        use x509_parser::prelude::{FromDer, X509Certificate};

        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_future_root.pub"),
            "http://some_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();
        let certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/chain_trust_future_intermediate.pub"
        ));
        let (_, leaf) = X509Certificate::from_der(&certs[0]).unwrap();
        let (_, intermediate) = X509Certificate::from_der(&certs[1]).unwrap();

        // Only the intermediate is not yet valid on 2026-09-01; it becomes valid in 2027.
        let before = 1_788_220_800;
        let check_time = x509_parser::time::ASN1Time::from_timestamp(before).unwrap();
        assert!(leaf.validity().is_valid_at(check_time));
        assert!(check_time < intermediate.validity().not_before);
        assert_eq!(
            ctp.check_certificate_trust(&certs[1..], &certs[0], Some(before)),
            Err(CertificateTrustError::CaCertificateOutsideValidity)
        );
        assert_eq!(
            ctp.check_certificate_trust_async(&certs[1..], &certs[0], Some(before))
                .await,
            Err(CertificateTrustError::CaCertificateOutsideValidity)
        );

        // The same chain must be trusted on 2028-09-01, inside every validity window.
        let after = 1_851_379_200;
        assert_eq!(
            ctp.check_certificate_trust(&certs[1..], &certs[0], Some(after))
                .unwrap(),
            (TrustAnchorType::Manifest, "http://some_trust_list".into())
        );
        assert_eq!(
            ctp.check_certificate_trust_async(&certs[1..], &certs[0], Some(after))
                .await
                .unwrap(),
            (TrustAnchorType::Manifest, "http://some_trust_list".into())
        );
    }

    /// A trust anchor only counts for the kind of trust list it was added to:
    /// a certificate that chains to a TSA trust anchor is not a trusted claim
    /// signer.
    #[test]
    fn test_anchor_type_is_respected() {
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/crypto/cose/chain_trust_root.pub"),
            "http://some_tsa_trust_list",
            TrustAnchorType::TSA,
            None,
        )
        .unwrap();

        let certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/chain_trust_valid.pub"
        ));

        ctp.check_certificate_trust_for(
            Some(TrustAnchorType::Manifest),
            &certs[1..],
            &certs[0],
            None,
        )
        .expect_err("a TSA trust anchor must not make a claim signer trusted");

        let (anchor_type, _) = ctp
            .check_certificate_trust_for(Some(TrustAnchorType::TSA), &certs[1..], &certs[0], None)
            .expect("the certificate chains to a TSA trust anchor");
        assert_eq!(anchor_type, TrustAnchorType::TSA);

        // Without an anchor type, any anchor is accepted.
        ctp.check_certificate_trust(&certs[1..], &certs[0], None)
            .expect("check_certificate_trust accepts any anchor type");
    }

    /// Regression: an ordinary end-entity certificate (`basicConstraints
    /// CA:FALSE`) must not be usable as an issuer, even when it cryptographically
    /// signed the certificate below it. Before the fix, `check_chain_order`
    /// only verified the signature chained correctly - it never checked
    /// whether the issuer was actually authorized to issue. An attacker who
    /// legitimately holds the private key for *any* ordinary, validly-issued
    /// certificate could use it to self-issue an arbitrary forged certificate
    /// that would then "chain" up to a real trust anchor.
    #[test]
    fn test_non_ca_intermediate_is_rejected() {
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/crypto/cose/ca_authorization_root.pub"),
            "http://some_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/ca_authorization_non_ca_intermediate.pub"
        ));
        ctp.check_certificate_trust(&certs[1..], &certs[0], None)
            .expect_err(
                "a certificate without basicConstraints CA:TRUE must not be usable as an issuer",
            );
    }

    /// Regression: a `pathLenConstraint` on an intermediate CA must actually
    /// be enforced against the number of CA certificates below it.
    #[test]
    fn test_path_len_constraint_is_enforced() {
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/crypto/cose/ca_authorization_root.pub"),
            "http://some_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        // Positive case: an intermediate declaring pathlen:1 with exactly one
        // CA certificate below it must still verify.
        let ok_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/ca_authorization_pathlen_ok.pub"
        ));
        ctp.check_certificate_trust(&ok_certs[1..], &ok_certs[0], None)
            .expect("a chain respecting its pathLenConstraint should be trusted");

        // Negative case: an intermediate declaring pathlen:0 with a further
        // CA certificate below it must be rejected.
        let violation_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/ca_authorization_pathlen_violation.pub"
        ));
        ctp.check_certificate_trust(&violation_certs[1..], &violation_certs[0], None)
            .expect_err("a chain violating its pathLenConstraint must not be trusted");
    }

    #[test]
    fn test_user_trust_store() {
        let ctp = CertificateTrustPolicy::default();

        let ps256 = test_cert_chain(SigningAlg::Ps256);
        let ps384 = test_cert_chain(SigningAlg::Ps384);
        let ps512 = test_cert_chain(SigningAlg::Ps512);
        let es256 = test_cert_chain(SigningAlg::Es256);
        let es384 = test_cert_chain(SigningAlg::Es384);
        let es512 = test_cert_chain(SigningAlg::Es512);
        let ed25519 = test_cert_chain(SigningAlg::Ed25519);

        let ps256_certs = ps256.clone();
        let ps384_certs = ps384.clone();
        let ps512_certs = ps512.clone();
        let es256_certs = es256.clone();
        let es384_certs = es384.clone();
        let es512_certs = es512.clone();
        let ed25519_certs = ed25519.clone();

        assert!(
            ctp.check_certificate_trust(&ps256_certs[1..], &ps256_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&ps384_certs[1..], &ps384_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&ps512_certs[1..], &ps512_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&es256_certs[1..], &es256_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&es384_certs[1..], &es384_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&es512_certs[1..], &es512_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
        assert!(
            ctp.check_certificate_trust(&ed25519_certs[1..], &ed25519_certs[0], None)
                .unwrap()
                .0
                == TrustAnchorType::Manifest
        );
    }

    #[c2pa_test_async]
    async fn test_trust_store_async() {
        let ctp = CertificateTrustPolicy::default();

        let ps256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ));
        let ps384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ));
        let ps512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ));
        let es256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ));
        let es384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ));
        let es512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ));
        let ed25519_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ));

        ctp.check_certificate_trust_async(&ps256_certs[1..], &ps256_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&ps384_certs[1..], &ps384_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&ps512_certs[1..], &ps512_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&es256_certs[1..], &es256_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&es384_certs[1..], &es384_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&es512_certs[1..], &es512_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&ed25519_certs[1..], &ed25519_certs[0], None)
            .await
            .unwrap();
    }

    #[test]
    fn test_broken_trust_chain() {
        let ctp = CertificateTrustPolicy::default();

        let ps256 = test_cert_chain(SigningAlg::Ps256);
        let ps384 = test_cert_chain(SigningAlg::Ps384);
        let ps512 = test_cert_chain(SigningAlg::Ps512);
        let es256 = test_cert_chain(SigningAlg::Es256);
        let es384 = test_cert_chain(SigningAlg::Es384);
        let es512 = test_cert_chain(SigningAlg::Es512);
        let ed25519 = test_cert_chain(SigningAlg::Ed25519);

        let ps256_certs = ps256.clone();
        let ps384_certs = ps384.clone();
        let ps512_certs = ps512.clone();
        let es256_certs = es256.clone();
        let es384_certs = es384.clone();
        let es512_certs = es512.clone();
        let ed25519_certs = ed25519.clone();

        // Break the trust chain by skipping the first intermediate CA.
        assert_eq!(
            ctp.check_certificate_trust(&ps256_certs[2..], &ps256_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&ps384_certs[2..], &ps384_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&ps384_certs[2..], &ps384_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&ps512_certs[2..], &ps512_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&es256_certs[2..], &es256_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&es384_certs[2..], &es384_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&es512_certs[2..], &es512_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust(&ed25519_certs[2..], &ed25519_certs[0], None)
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );
    }

    #[c2pa_test_async]
    async fn test_broken_trust_chain_async() {
        let ctp = CertificateTrustPolicy::default();

        let ps256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ));
        let ps384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ));
        let ps512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ));
        let es256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ));
        let es384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ));
        let es512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ));
        let ed25519_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ));

        // Break the trust chain by skipping the first intermediate CA.
        assert_eq!(
            ctp.check_certificate_trust_async(&ps256_certs[2..], &ps256_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&ps384_certs[2..], &ps384_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&ps384_certs[2..], &ps384_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&ps512_certs[2..], &ps512_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&es256_certs[2..], &es256_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&es384_certs[2..], &es384_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&es512_certs[2..], &es512_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );

        assert_eq!(
            ctp.check_certificate_trust_async(&ed25519_certs[2..], &ed25519_certs[0], None)
                .await
                .unwrap_err(),
            CertificateTrustError::CertificateNotTrusted
        );
    }

    #[test]
    fn test_allowed_list() {
        let mut ctp = CertificateTrustPolicy::new();

        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ))
        .unwrap();

        let ps256 = test_cert_chain(SigningAlg::Ps256);
        let ps384 = test_cert_chain(SigningAlg::Ps384);
        let ps512 = test_cert_chain(SigningAlg::Ps512);
        let es256 = test_cert_chain(SigningAlg::Es256);
        let es384 = test_cert_chain(SigningAlg::Es384);
        let es512 = test_cert_chain(SigningAlg::Es512);
        let ed25519 = test_cert_chain(SigningAlg::Ed25519);

        let ps256_certs = ps256.clone();
        let ps384_certs = ps384.clone();
        let ps512_certs = ps512.clone();
        let es256_certs = es256.clone();
        let es384_certs = es384.clone();
        let es512_certs = es512.clone();
        let ed25519_certs = ed25519.clone();

        ctp.check_certificate_trust(&ps256_certs[1..], &ps256_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ps384_certs[1..], &ps384_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ps512_certs[1..], &ps512_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es256_certs[1..], &es256_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es384_certs[1..], &es384_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es512_certs[1..], &es512_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ed25519_certs[1..], &ed25519_certs[0], None)
            .unwrap();
    }

    #[c2pa_test_async]
    async fn test_allowed_list_async() {
        let mut ctp = CertificateTrustPolicy::new();

        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ))
        .unwrap();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ))
        .unwrap();

        let ps256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ));
        let ps384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ));
        let ps512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ));
        let es256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ));
        let es384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ));
        let es512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ));
        let ed25519_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ));

        ctp.check_certificate_trust_async(&ps256_certs[1..], &ps256_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&ps384_certs[1..], &ps384_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&ps512_certs[1..], &ps512_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&es256_certs[1..], &es256_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&es384_certs[1..], &es384_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&es512_certs[1..], &es512_certs[0], None)
            .await
            .unwrap();
        ctp.check_certificate_trust_async(&ed25519_certs[1..], &ed25519_certs[0], None)
            .await
            .unwrap();
    }

    #[test]
    fn test_allowed_list_hashes() {
        let mut ctp = CertificateTrustPolicy::new();

        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/allowed_list.hash"
        ))
        .unwrap();

        let ps256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ));
        let ps384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ));
        let ps512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ));
        let es256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ));
        let es384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ));
        let es512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ));
        let ed25519_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ));

        ctp.check_certificate_trust(&ps256_certs[1..], &ps256_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ps384_certs[1..], &ps384_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ps512_certs[1..], &ps512_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es256_certs[1..], &es256_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es384_certs[1..], &es384_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es512_certs[1..], &es512_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ed25519_certs[1..], &ed25519_certs[0], None)
            .unwrap();
    }

    #[c2pa_test_async]
    async fn test_allowed_list_hashes_async() {
        let mut ctp = CertificateTrustPolicy::new();

        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/allowed_list.hash"
        ))
        .unwrap();

        let ps256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ));
        let ps384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps384.pub"
        ));
        let ps512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps512.pub"
        ));
        let es256_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ));
        let es384_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ));
        let es512_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ));
        let ed25519_certs = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ed25519.pub"
        ));

        ctp.check_certificate_trust(&ps256_certs[1..], &ps256_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ps384_certs[1..], &ps384_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ps512_certs[1..], &ps512_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es256_certs[1..], &es256_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es384_certs[1..], &es384_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&es512_certs[1..], &es512_certs[0], None)
            .unwrap();
        ctp.check_certificate_trust(&ed25519_certs[1..], &ed25519_certs[0], None)
            .unwrap();
    }

    fn cert_ders_from_pem(cert_chain: &[u8]) -> Vec<Vec<u8>> {
        Pem::iter_from_buffer(cert_chain)
            .map(|r| r.unwrap().contents)
            .collect()
    }

    #[test]
    fn test_multiple_trust_list_fetch() {
        let settings = Settings::default();
        let ta = settings.trust.anchors.unwrap().first().unwrap().clone();

        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            ta.trust_anchors.as_bytes(),
            "https://example.com/tsa",
            TrustAnchorType::TSA,
            None,
        )
        .unwrap();
        ctp.add_trust_anchors(
            ta.trust_anchors.as_bytes(),
            "https://example.com/cawg",
            TrustAnchorType::CAWG,
            None,
        )
        .unwrap();

        assert!(!ctp.tsa_trust_anchors().is_empty());
        assert!(!ctp.cawg_trust_anchors().is_empty());
        // we did not add any signing trust anchors
        assert!(ctp.signing_trust_anchors().is_empty());
    }

    #[test]
    fn test_ctp_has_mandatory_eku() {
        // load default EKUs
        let mut ctp = CertificateTrustPolicy::default();

        // no mandatory EKUs set, so all should return true
        assert!(ctp.verify_mandatory_ekus(&email_eku()));
        assert!(ctp.verify_mandatory_ekus(&document_signing_eku()));
        assert!(ctp.verify_mandatory_ekus(&time_stamping_eku()));
        assert!(ctp.verify_mandatory_ekus(&ocsp_signing_eku()));

        ctp.clear_ekus();

        ctp.add_mandatory_ekus(EMAIL_PROTECTION_OID.to_string().as_bytes());
        assert!(ctp.verify_mandatory_ekus(&email_eku()));
        assert!(!ctp.verify_mandatory_ekus(&document_signing_eku()));
        assert!(!ctp.verify_mandatory_ekus(&time_stamping_eku()));
        assert!(!ctp.verify_mandatory_ekus(&ocsp_signing_eku()));

        // Verify permiatations making sure that all mandatory EKUs are present in the certificate EKU
        let mandatory_ekus = format!("{}\n{}\n", DOCUMENT_SIGNING_OID, EMAIL_PROTECTION_OID);
        let eku = ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: true,
            time_stamping: false,
            ocsp_signing: false,
            other: vec![DOCUMENT_SIGNING_OID.clone()],
        };
        ctp.add_mandatory_ekus(mandatory_ekus.as_bytes());
        assert!(!ctp.verify_mandatory_ekus(&email_eku()));
        assert!(!ctp.verify_mandatory_ekus(&document_signing_eku()));
        assert!(!ctp.verify_mandatory_ekus(&time_stamping_eku()));
        assert!(!ctp.verify_mandatory_ekus(&ocsp_signing_eku()));
        assert!(ctp.verify_mandatory_ekus(&eku));

        let mandatory_ekus = format!(
            "{}\n{}\n{}\n",
            DOCUMENT_SIGNING_OID, EMAIL_PROTECTION_OID, TIME_STAMPING_OID
        );
        let eku = ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: true,
            time_stamping: true,
            ocsp_signing: false,
            other: vec![DOCUMENT_SIGNING_OID.clone()],
        };
        ctp.add_mandatory_ekus(mandatory_ekus.as_bytes());
        assert!(!ctp.verify_mandatory_ekus(&email_eku()));
        assert!(!ctp.verify_mandatory_ekus(&document_signing_eku()));
        assert!(!ctp.verify_mandatory_ekus(&time_stamping_eku()));
        assert!(!ctp.verify_mandatory_ekus(&ocsp_signing_eku()));
        assert!(ctp.verify_mandatory_ekus(&eku));

        let mandatory_ekus = format!(
            "{}\n{}\n{}\n{}\n",
            DOCUMENT_SIGNING_OID, EMAIL_PROTECTION_OID, TIME_STAMPING_OID, OCSP_SIGNING_OID
        );
        let eku = ExtendedKeyUsage {
            any: false,
            server_auth: false,
            client_auth: false,
            code_signing: false,
            email_protection: true,
            time_stamping: true,
            ocsp_signing: true,
            other: vec![DOCUMENT_SIGNING_OID.clone()],
        };
        ctp.add_mandatory_ekus(mandatory_ekus.as_bytes());
        assert!(!ctp.verify_mandatory_ekus(&email_eku()));
        assert!(!ctp.verify_mandatory_ekus(&document_signing_eku()));
        assert!(!ctp.verify_mandatory_ekus(&time_stamping_eku()));
        assert!(!ctp.verify_mandatory_ekus(&ocsp_signing_eku()));
        assert!(ctp.verify_mandatory_ekus(&eku));

        // test with extra EKUs in the certificate EKU, should still pass
        let eku = ExtendedKeyUsage {
            any: false,
            server_auth: true,
            client_auth: true,
            code_signing: true,
            email_protection: true,
            time_stamping: true,
            ocsp_signing: true,
            other: vec![DOCUMENT_SIGNING_OID.clone()],
        };
        assert!(ctp.verify_mandatory_ekus(&eku));
    }

    #[test]
    fn test_cross_signed_root_partial_chain_short_circuit() {
        let root_v02 =
            include_bytes!("../../../tests/fixtures/crypto/cose/cross_signed_root_v02.pub");
        let root_v03 =
            include_bytes!("../../../tests/fixtures/crypto/cose/cross_signed_root_v03.pub");
        let chain = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/cross_signed_chain.pub"
        ));
        let leaf = &chain[0];
        let intermediates = &chain[1..]; // [ICA, v0.3 root cross-signed by v0.2 (expires 2027-01-01)]

        let during_overlap = Some(1_790_812_800); // 2026-10-01T00:00:00Z (all certs valid)
        let after_cross_expiry = Some(1_803_859_200); // 2027-03-01T00:00:00Z (cross-cert expired)
        let after_leaf_expiry = Some(1_822_348_800); // 2027-10-01T00:00:00Z (leaf expired)

        let policy_with = |anchors: &[(&[u8], &str)]| {
            let mut ctp = CertificateTrustPolicy::new();
            ctp.add_valid_ekus(b"1.3.6.1.4.1.62558.2.1");
            for (pem, uri) in anchors {
                ctp.add_trust_anchors(pem, *uri, TrustAnchorType::Manifest, None)
                    .unwrap();
            }
            ctp
        };

        let old_only = policy_with(&[(root_v02, "urn:test:v02")]);
        let new_only = policy_with(&[(root_v03, "urn:test:v03")]);
        let old_then_new = policy_with(&[(root_v02, "urn:test:v02"), (root_v03, "urn:test:v03")]);

        // During overlap: both old and new anchors succeed.
        assert_eq!(
            old_only.check_certificate_trust(intermediates, leaf, during_overlap),
            Ok((TrustAnchorType::Manifest, "urn:test:v02".to_string()))
        );
        assert_eq!(
            new_only.check_certificate_trust(intermediates, leaf, during_overlap),
            Ok((TrustAnchorType::Manifest, "urn:test:v03".to_string()))
        );

        // After cross-cert expiry: old anchor fails; new anchor short-circuits past it.
        assert_eq!(
            old_only.check_certificate_trust(intermediates, leaf, after_cross_expiry),
            Err(CertificateTrustError::CaCertificateOutsideValidity)
        );
        assert_eq!(
            new_only.check_certificate_trust(intermediates, leaf, after_cross_expiry),
            Ok((TrustAnchorType::Manifest, "urn:test:v03".to_string()))
        );
        // Earlier anchor set failing on expired cross-cert must not shadow a valid later anchor set.
        assert_eq!(
            old_then_new.check_certificate_trust(intermediates, leaf, after_cross_expiry),
            Ok((TrustAnchorType::Manifest, "urn:test:v03".to_string()))
        );

        // After leaf expiry: fails even when new root is trusted.
        assert_eq!(
            new_only.check_certificate_trust(intermediates, leaf, after_leaf_expiry),
            Err(CertificateTrustError::CertificateNotTrusted)
        );

        // Malformed DER in an unused tail entry must still be rejected.
        let mut with_malformed_tail = intermediates.to_vec();
        with_malformed_tail.push(vec![0x00]);
        assert!(new_only
            .check_certificate_trust(&with_malformed_tail, leaf, after_cross_expiry)
            .is_err());

        // Configured partial-chain anchors must still satisfy CA authorization constraints.
        let non_ca_chain = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/ca_authorization_non_ca_intermediate.pub"
        ));
        let mut non_ca_anchor_pem = Vec::new();
        non_ca_anchor_pem.extend_from_slice(
            pem::encode(&pem::Pem::new("CERTIFICATE", non_ca_chain[1].clone())).as_bytes(),
        );
        let mut non_ca_policy = CertificateTrustPolicy::new();
        non_ca_policy
            .add_trust_anchors(
                &non_ca_anchor_pem,
                "urn:test:non-ca",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        assert!(non_ca_policy
            .check_certificate_trust(&non_ca_chain[1..], &non_ca_chain[0], None)
            .is_err());

        let pathlen_chain = cert_ders_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/ca_authorization_pathlen_violation.pub"
        ));
        let mut pathlen_anchor_pem = Vec::new();
        pathlen_anchor_pem.extend_from_slice(
            pem::encode(&pem::Pem::new("CERTIFICATE", pathlen_chain[2].clone())).as_bytes(),
        );
        let mut pathlen_policy = CertificateTrustPolicy::new();
        pathlen_policy
            .add_trust_anchors(
                &pathlen_anchor_pem,
                "urn:test:pathlen0",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        assert!(pathlen_policy
            .check_certificate_trust(&pathlen_chain[1..], &pathlen_chain[0], None)
            .is_err());
    }
}
