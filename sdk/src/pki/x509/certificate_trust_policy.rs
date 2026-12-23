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

use std::{collections::HashSet, error::Error, fmt, io::BufRead};

use async_generic::async_generic;
use contentauth_pki::x509::{
    chain::{AnchorList, ChainError, ParsedChain},
    eku::Eku,
    pem::certificate_ders,
    ParsedCertificate,
};
use thiserror::Error;
use web_time::{SystemTime, UNIX_EPOCH};

use crate::{
    settings::TrustListKind,
    utils::{base64, hash::sha256},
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

/// Retained for SDK 0.93 compatibility, not an intended public configuration API.
///
/// Configure trust through [`crate::Settings`] and [`crate::Context`] instead.
/// This conversion is planned to leave the public SDK contract in 0.94.0
/// (scheduled for mid-March 2027). Rust cannot effectively deprecate `From`/`Into`
/// implementations or make an individual trait implementation crate-private;
/// this notice does not produce a compiler warning.
impl From<TrustListKind> for TrustAnchorType {
    fn from(kind: TrustListKind) -> Self {
        match kind {
            TrustListKind::Manifest => TrustAnchorType::Manifest,
            TrustListKind::TSA => TrustAnchorType::TSA,
            TrustListKind::CAWG => TrustAnchorType::CAWG,
        }
    }
}

/// A configured X.509 trust-anchor list and its SDK policy metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustAnchor {
    /// Trust anchors (root X.509 certificates) in DER format.
    pub trust_anchor_ders: Vec<Vec<u8>>,
    /// URI of the trust list
    pub trust_anchor_uri: String,
    /// Kind of trust list
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    pub trust_anchor_type: TrustAnchorType,
    /// Optional trust configuration data
    pub trust_config: Option<String>,
}

/// A `CertificateTrustPolicy` is configured with information about trust
/// anchors, privately-accepted end-entity certificates, and allowed EKUs. It
/// can be used to evaluate a signing certificate against those policies.
///
/// Low-level trust-policy evaluation, anchor configuration and getters are
/// retained for 0.93 compatibility, not an intended public SDK use case.
/// Configure SDK trust through [`crate::Settings`] and [`crate::Context`] and
/// use high-level manifest validation instead. The deprecated methods are
/// planned to become crate-private in 0.94.0 (scheduled for mid-March 2027).
#[derive(Clone, Debug)]
pub struct CertificateTrustPolicy {
    /// Anchors Map
    trust_anchors: Vec<TrustAnchor>,

    /// Base-64 encoded SHA-256 hash of end-entity certificates (root X.509
    /// certificates) in DER format.
    end_entity_cert_set: HashSet<String>,

    /// Additional extended key usage (EKU) OIDs.
    additional_ekus: HashSet<Eku>,

    /// mandatory EKUs, if on this list they must be present in the certificate for it to be valid
    mandatory_ekus: HashSet<Eku>,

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
            #[allow(
                deprecated,
                reason = "Load internal test trust anchors during SDK 0.93."
            )]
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
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    #[allow(
        deprecated,
        reason = "Retain internal access to the trust-list kind during SDK 0.93."
    )]
    pub fn signing_trust_anchors(&self) -> Vec<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .filter(|a| a.trust_anchor_type == TrustAnchorType::Manifest)
            .collect::<Vec<_>>()
    }

    /// Returns trust anchors whose trust_anchor_type is `TSA'
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    #[allow(
        deprecated,
        reason = "Retain internal access to the trust-list kind during SDK 0.93."
    )]
    pub fn tsa_trust_anchors(&self) -> Vec<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .filter(|a| a.trust_anchor_type == TrustAnchorType::TSA)
            .collect::<Vec<_>>()
    }

    /// Returns trust anchors whose trust_anchor_type is `CAWG`
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    #[allow(
        deprecated,
        reason = "Retain internal access to the trust-list kind during SDK 0.93."
    )]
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
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context and use high-level validation instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    #[async_generic]
    #[allow(
        deprecated,
        reason = "Delegate to the retained SDK trust-policy implementation."
    )]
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
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context and use high-level validation instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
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

        self.check_chain_trust(
            anchor_type,
            chain_der,
            end_entity_cert_der,
            signing_time_epoch,
        )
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
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    #[allow(
        deprecated,
        reason = "Retain internal trust-list metadata during SDK 0.93."
    )]
    pub fn add_trust_anchors(
        &mut self,
        trust_anchor_pems: &[u8],
        trust_list_uri: &str,
        trust_anchor_type: TrustAnchorType,
        trust_config: Option<String>,
    ) -> Result<(), InvalidCertificateError> {
        // allow for JSON-encoded PEMs with \n
        let trust_anchor_pems = String::from_utf8_lossy(trust_anchor_pems)
            .replace("\\n", "\n")
            .into_bytes();

        let trust_anchor_ders = certificate_ders(&trust_anchor_pems)
            .map(|der| der.map(|der| der.into_bytes()))
            .collect::<Result<_, _>>()
            .map_err(|error| InvalidCertificateError(error.to_string()))?;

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

        for der in certificate_ders(end_entity_cert_pems) {
            let der = der.map_err(|error| InvalidCertificateError(error.to_string()))?;

            self.end_entity_cert_set
                .insert(base64_sha256_cert_der(der.as_ref()));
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
            if let Ok(purpose) = contentauth_pki::sdk_compat::configured_eku(line) {
                self.additional_ekus.insert(purpose);
            }
        }
    }

    pub(crate) fn allowed_ekus(&self) -> &HashSet<Eku> {
        &self.additional_ekus
    }

    pub(crate) fn mandatory_ekus(&self) -> &HashSet<Eku> {
        &self.mandatory_ekus
    }

    /// Add mandatory extended key usage (EKU) values that shall be required when
    /// verifying certificates.  If the EKU is not present in the certificate,
    /// the certificate will be rejected.
    pub fn add_mandatory_ekus(&mut self, eku_oids: &[u8]) {
        let Ok(eku_oids) = std::str::from_utf8(eku_oids) else {
            return;
        };

        for line in eku_oids.lines() {
            if let Ok(purpose) = contentauth_pki::sdk_compat::configured_eku(line) {
                self.mandatory_ekus.insert(purpose);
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
    #[deprecated(
        since = "0.93.0",
        note = "Configure SDK trust through Settings/Context instead of low-level trust policy. Planned to become crate-private in 0.94.0 (scheduled for mid-March 2027)."
    )]
    #[allow(
        deprecated,
        reason = "Retain internal access to the trust-list kind during SDK 0.93."
    )]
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
    #[allow(
        deprecated,
        reason = "Select SDK trust lists using retained internal metadata."
    )]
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
        certificate: &ParsedCertificate<'_>,
    ) -> Result<Vec<&TrustAnchor>, CertificateTrustError> {
        let anchors: Vec<_> = self.anchor_sets_of_type(anchor_type).collect();

        if anchors.is_empty() {
            return Err(CertificateTrustError::CertificateNotTrusted);
        }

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

                    policy.has_allowed_eku(&eku).is_some()
                } else {
                    self.has_allowed_eku(&eku).is_some()
                }
            })
            .collect();

        if anchors.is_empty() {
            return Err(CertificateTrustError::InvalidEku);
        }

        Ok(anchors)
    }

    /// Returns the anchors set by name and type
    #[allow(
        deprecated,
        reason = "Select SDK trust lists using retained internal metadata."
    )]
    pub(crate) fn get_anchor_set(&self, kind: TrustAnchorType, uri: &str) -> Option<&TrustAnchor> {
        self.trust_anchors
            .iter()
            .find(|a| a.trust_anchor_type == kind && a.trust_anchor_uri == uri)
    }

    /// Return the first allowed EKU OID, if any.
    ///
    /// Claim-signing EKUs follow the configured set, including any built-in
    /// defaults that were loaded. For legacy compatibility, emailProtection is
    /// also allowed when that set is empty. This shared profile matcher accepts
    /// timeStamping and OCSPSigning for their own roles; claim-signing boundaries
    /// reject both independently, even if explicitly configured. TSA and
    /// delegated OCSP profiles additionally require their mandatory EKUs.
    pub(crate) fn has_allowed_eku(&self, eku: &[Eku]) -> Option<Eku> {
        if eku.contains(&Eku::EMAIL_PROTECTION)
            && (self.additional_ekus.is_empty()
                || self.additional_ekus.contains(&Eku::EMAIL_PROTECTION))
        {
            return Some(Eku::EMAIL_PROTECTION);
        }

        for specialty in [Eku::TIME_STAMPING, Eku::OCSP_SIGNING] {
            if let Some(purpose) = eku.iter().find(|purpose| **purpose == specialty) {
                return Some(purpose.clone());
            }
        }

        eku.iter()
            .find(|purpose| {
                ![
                    Eku::ANY,
                    Eku::SERVER_AUTH,
                    Eku::CLIENT_AUTH,
                    Eku::CODE_SIGNING,
                ]
                .contains(*purpose)
                    && **purpose != Eku::EMAIL_PROTECTION
                    && self.additional_ekus.contains(*purpose)
            })
            .cloned()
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
        // Formatting an OpenSSL error also calls into the native library.
        match c2pa_raw_crypto::OpenSslMutex::acquire() {
            Ok(_openssl) => Self::CryptoLibraryError(err.to_string()),
            Err(error) => error.into(),
        }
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

impl CertificateTrustPolicy {
    #[allow(deprecated, reason = "Report the SDK-selected trust-list association.")]
    pub(super) fn check_chain_trust(
        &self,
        anchor_type: Option<TrustAnchorType>,
        chain_der: &[Vec<u8>],
        cert_der: &[u8],
        signing_time_epoch: Option<i64>,
    ) -> Result<(TrustAnchorType, String), CertificateTrustError> {
        if self.anchor_sets_of_type(anchor_type).next().is_none() {
            return Err(CertificateTrustError::CertificateNotTrusted);
        }

        let certificate = contentauth_pki::sdk_compat::parse_certificate(cert_der)
            .map_err(|_| CertificateTrustError::InvalidCertificate)?;

        let anchors = self.anchor_sets_for_certificate(anchor_type, &certificate)?;

        let time = match signing_time_epoch {
            Some(time) => time,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| CertificateTrustError::InternalError("system time invalid".into()))?
                .as_secs() as i64,
        };

        let mut ca_outside_validity = false;
        let mut context = None;

        for anchor in anchors {
            let context = match &context {
                Some(context) => context,
                None => context.insert(
                    ParsedChain::from_leaf(certificate.clone(), chain_der)
                        .map_err(|error| CertificateTrustError::from(error.kind))?,
                ),
            };

            let anchor_list = AnchorList::from_der(&anchor.trust_anchor_ders);

            let result = match time::OffsetDateTime::from_unix_timestamp(time) {
                Ok(time) => context
                    .validate_chain_to_anchors(&anchor_list, time)
                    .map(|_| ()),
                Err(_) => contentauth_pki::sdk_compat::check_chain_at_legacy_time(
                    context,
                    &anchor_list,
                    time,
                ),
            };

            match result {
                Ok(_) => return Ok((anchor.trust_anchor_type, anchor.trust_anchor_uri.clone())),
                Err(error) => match error.kind {
                    ChainError::NoAnchorAssociation => {}
                    ChainError::CaCertificateOutsideValidity => ca_outside_validity = true,
                    error => return Err(error.into()),
                },
            }
        }

        if ca_outside_validity {
            return Err(CertificateTrustError::CaCertificateOutsideValidity);
        }

        Err(CertificateTrustError::CertificateNotTrusted)
    }
}

impl From<ChainError> for CertificateTrustError {
    fn from(error: ChainError) -> Self {
        match error {
            ChainError::NoAnchorAssociation | ChainError::SignatureMismatch => {
                Self::CertificateNotTrusted
            }

            ChainError::CaCertificateOutsideValidity => Self::CaCertificateOutsideValidity,
            ChainError::InvalidCertificate => Self::InvalidCertificate,
            ChainError::CryptoLibraryError(error) => Self::CryptoLibraryError(error),
            ChainError::InternalError(error) => Self::InternalError(error),
            error => Self::InternalError(format!("unrecognized X.509 chain error: {error}")),
        }
    }
}

#[cfg(test)]
#[allow(
    deprecated,
    reason = "Verify retained low-level trust-policy compatibility during SDK 0.93."
)]
mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]
    use c2pa_macros::c2pa_test_async;
    use c2pa_raw_crypto::SigningAlg;
    use contentauth_pki::x509::eku::Eku;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;
    use x509_parser::pem::Pem;

    use crate::{
        pki::x509::{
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
        assert!(policy.mandatory_ekus().is_empty());
        policy.add_mandatory_ekus(b"# comment\nnot an OID\n\n1.3.6.1.5.5.7.3.4\n");
        assert_eq!(
            policy.mandatory_ekus(),
            &std::collections::HashSet::from([Eku::EMAIL_PROTECTION])
        );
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
            ctp.has_allowed_eku(&document_signing_eku())
                .unwrap()
                .as_str(),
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
            ctp.has_allowed_eku(&c2pa_claim_signing_eku())
                .unwrap()
                .as_str(),
            C2PA_CLAIM_SIGNING_OID
        );

        let mut ctp = CertificateTrustPolicy::new();
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_valid_ekus(b"");
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
        assert!(ctp.has_allowed_eku(&c2pa_claim_signing_eku()).is_none());
        ctp.add_valid_ekus(b"1.3.6.1.4.1.62558.2.1");
        assert_eq!(
            ctp.has_allowed_eku(&c2pa_claim_signing_eku())
                .unwrap()
                .as_str(),
            C2PA_CLAIM_SIGNING_OID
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
        eku.extend(c2pa_claim_signing_eku());
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
        assert!(ctp.has_allowed_eku(&eku).is_none());
        ctp.add_valid_ekus(b"1.3.6.1.4.1.62558.2.1");
        assert_eq!(
            ctp.has_allowed_eku(&eku).unwrap().as_str(),
            C2PA_CLAIM_SIGNING_OID
        );

        eku.extend(document_signing_eku());
        ctp.clear_ekus();
        ctp.add_valid_ekus(b"1.3.6.1.5.5.7.3.36");
        assert_eq!(
            ctp.has_allowed_eku(&eku).unwrap().as_str(),
            DOCUMENT_SIGNING_OID
        );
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
    fn typed_purpose_matching_preserves_priority_and_config_spelling() {
        let document = Eku::new(DOCUMENT_SIGNING_OID).unwrap();
        let claim = Eku::new(C2PA_CLAIM_SIGNING_OID).unwrap();
        let mut policy = CertificateTrustPolicy::new();
        policy
            .add_valid_ekus(format!("{DOCUMENT_SIGNING_OID}\n{C2PA_CLAIM_SIGNING_OID}").as_bytes());

        assert_eq!(
            policy.has_allowed_eku(&[claim.clone(), document.clone()]),
            Some(claim.clone())
        );
        assert_eq!(
            policy.has_allowed_eku(&[document.clone(), claim]),
            Some(document.clone())
        );

        let mut purposes = vec![document, Eku::OCSP_SIGNING, Eku::TIME_STAMPING];
        assert_eq!(policy.has_allowed_eku(&purposes), Some(Eku::TIME_STAMPING));
        purposes.push(Eku::EMAIL_PROTECTION);
        assert_eq!(policy.has_allowed_eku(&purposes), Some(Eku::TIME_STAMPING));
        policy.add_valid_ekus(Eku::EMAIL_PROTECTION.as_str().as_bytes());
        assert_eq!(
            policy.has_allowed_eku(&purposes),
            Some(Eku::EMAIL_PROTECTION)
        );

        policy.clear_ekus();
        policy.add_valid_ekus(b"1.3.6.1.5.5.7.3.04\n3.1.1\n1.2\n");
        assert!(!policy.allowed_ekus().is_empty());
        assert!(policy.has_allowed_eku(&email_eku()).is_none());
        assert!(policy
            .allowed_ekus()
            .iter()
            .any(|purpose| purpose.as_str() == "1.3.6.1.5.5.7.3.04"));

        for purpose in [
            Eku::ANY,
            Eku::SERVER_AUTH,
            Eku::CLIENT_AUTH,
            Eku::CODE_SIGNING,
        ] {
            policy.add_valid_ekus(purpose.as_str().as_bytes());
            assert!(policy.has_allowed_eku(&[purpose]).is_none());
        }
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
    fn pem_policy_preserves_normalization_metadata_and_partial_credentials() {
        let pem = "-----BEGIN OTHER-----\neA==\n-----END OTHER-----\n";
        let escaped = pem.replace('\n', "\\n");
        let mut policy = CertificateTrustPolicy::new();

        policy
            .add_trust_anchors(
                escaped.as_bytes(),
                "test-list",
                TrustAnchorType::TSA,
                Some("eku".into()),
            )
            .unwrap();

        let anchor = policy.anchor_sets().next().unwrap();

        assert_eq!(anchor.trust_anchor_ders, [b"x".to_vec()]);
        assert_eq!(anchor.trust_anchor_uri, "test-list");
        assert_eq!(anchor.trust_anchor_type, TrustAnchorType::TSA);
        assert_eq!(anchor.trust_config.as_deref(), Some("eku"));
        assert_eq!(
            crate::crypto::cert_chain_pem_to_der(escaped.as_bytes()).unwrap(),
            [b"x".to_vec()]
        );

        let hash = super::base64_sha256_cert_der(b"y");
        let malformed = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n";
        let mixed = format!("ignored\n{hash}\n{pem}{malformed}");

        assert!(policy.add_end_entity_credentials(mixed.as_bytes()).is_err());
        assert!(policy.end_entity_cert_set.contains(&hash));
        assert!(policy
            .end_entity_cert_set
            .contains(&super::base64_sha256_cert_der(b"x")));
        assert!(policy
            .add_trust_anchors(
                mixed.as_bytes(),
                "bad-list",
                TrustAnchorType::Manifest,
                None
            )
            .is_err());
        assert_eq!(policy.anchor_sets().count(), 1);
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

    fn email_eku() -> Vec<Eku> {
        vec![Eku::EMAIL_PROTECTION]
    }

    fn document_signing_eku() -> Vec<Eku> {
        vec![Eku::new(DOCUMENT_SIGNING_OID).unwrap()]
    }

    fn c2pa_claim_signing_eku() -> Vec<Eku> {
        vec![Eku::new(C2PA_CLAIM_SIGNING_OID).unwrap()]
    }

    fn time_stamping_eku() -> Vec<Eku> {
        vec![Eku::TIME_STAMPING]
    }

    fn ocsp_signing_eku() -> Vec<Eku> {
        vec![Eku::OCSP_SIGNING]
    }

    const EMAIL_PROTECTION_OID: Eku = Eku::EMAIL_PROTECTION;
    const DOCUMENT_SIGNING_OID: &str = "1.3.6.1.5.5.7.3.36";
    const C2PA_CLAIM_SIGNING_OID: &str = "1.3.6.1.4.1.62558.2.1";
    const TIME_STAMPING_OID: Eku = Eku::TIME_STAMPING;
    const OCSP_SIGNING_OID: Eku = Eku::OCSP_SIGNING;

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
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(
    deprecated,
    reason = "Verify retained low-level trust-policy compatibility during SDK 0.93."
)]
mod trust_tests {
    use c2pa_raw_crypto::SigningAlg;
    use x509_cert::{
        der::{
            asn1::{ObjectIdentifier, OctetString},
            Decode as DerDecode, Encode as DerEncode,
        },
        Certificate,
    };

    use super::*;
    use crate::{
        crypto::cert_chain_pem_to_der, utils::test_signer::cert_chain_and_private_key_for_alg,
    };

    fn oid(value: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(
            &value
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join("."),
        )
        .unwrap()
    }

    fn certificate() -> Certificate {
        let (pem, _) = cert_chain_and_private_key_for_alg(SigningAlg::Ed25519);

        DerDecode::from_der(&cert_chain_pem_to_der(pem).unwrap()[0]).unwrap()
    }

    #[test]
    fn leaf_eku_failures_are_distinct_from_untrusted_chain() {
        let mut policy = CertificateTrustPolicy::new();
        policy
            .add_trust_anchors(
                include_bytes!(
                    "../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
                ),
                "urn:test:roots",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();

        for mode in ["unconfigured", "missing", "empty", "malformed", "duplicate"] {
            let mut cert = certificate();
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();

            if mode == "missing" {
                extensions.retain(|ext| ext.extn_id != oid(&[2, 5, 29, 37]));
            } else {
                let index = extensions
                    .iter()
                    .position(|ext| ext.extn_id == oid(&[2, 5, 29, 37]))
                    .unwrap();

                match mode {
                    "empty" => extensions[index].extn_value = OctetString::new([0x30, 0]).unwrap(),
                    "malformed" => {
                        extensions[index].extn_value = OctetString::new([0x05, 0]).unwrap()
                    }
                    "duplicate" => extensions.push(extensions[index].clone()),
                    _ => {
                        extensions[index].extn_value =
                            OctetString::new(DerEncode::to_der(&vec![oid(&[1, 2, 3, 4])]).unwrap())
                                .unwrap()
                    }
                }
            }

            assert_eq!(
                policy.check_chain_trust(None, &[], &DerEncode::to_der(&cert).unwrap(), None),
                Err(CertificateTrustError::InvalidEku),
                "{mode}"
            );
        }

        assert_eq!(
            policy.check_chain_trust(None, &[], &[0], None),
            Err(CertificateTrustError::InvalidCertificate)
        );

        assert_eq!(
            CertificateTrustPolicy::new().check_chain_trust(None, &[], &[0], None),
            Err(CertificateTrustError::CertificateNotTrusted)
        );
    }

    #[test]
    fn anchor_configuration_remains_additive_and_list_specific() {
        let mut policy = CertificateTrustPolicy::new();
        let root = include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
        );

        for (uri, config) in [
            ("urn:fallback", None),
            ("urn:custom", Some("1.2.3.4".into())),
            ("urn:spelling", Some("1.3.6.1.5.5.7.3.04".into())),
        ] {
            policy
                .add_trust_anchors(root, uri, TrustAnchorType::Manifest, config)
                .unwrap();
        }

        let cert = DerEncode::to_der(&certificate()).unwrap();
        let parsed = contentauth_pki::sdk_compat::parse_certificate(&cert).unwrap();
        let selected = policy.anchor_sets_for_certificate(None, &parsed).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].trust_anchor_uri, "urn:fallback");

        policy.add_valid_ekus(b"1.3.6.1.5.5.7.3.4");
        assert_eq!(
            policy
                .anchor_sets_for_certificate(None, &parsed)
                .unwrap()
                .len(),
            3
        );
    }
}
