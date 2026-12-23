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

//! SDK certificate policy, signing certificate and validation information.
//!
//! Configure SDK trust through [`crate::Settings`] and [`crate::Context`] and
//! use high-level manifest validation. Low-level policy evaluation, anchor
//! configuration and getters are deprecated in 0.93.0 for planned crate-private
//! visibility in 0.94.0 (scheduled for mid-March 2027). Relocation here does not
//! establish a supported public low-level trust-policy use case.
//!
//! These diagnostic examples ensure every retained low-level entry point warns,
//! independently of the deprecated `crypto::cose` namespace aliases.
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().check_certificate_trust(&[], &[], None);
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().check_certificate_trust_async(&[], &[], None);
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().check_certificate_trust_for(None, &[], &[], None);
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().check_certificate_trust_for_async(None, &[], &[], None);
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::{CertificateTrustPolicy, TrustAnchorType};
//! let _ = CertificateTrustPolicy::new().add_trust_anchors(&[], "", TrustAnchorType::Manifest, None);
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::{CertificateTrustPolicy, TrustAnchorType};
//! CertificateTrustPolicy::new().retain_trust_anchors(TrustAnchorType::TSA);
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().signing_trust_anchors();
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().tsa_trust_anchors();
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::CertificateTrustPolicy;
//! let _ = CertificateTrustPolicy::new().cawg_trust_anchors();
//! ```
//!
//! ```compile_fail
//! #![deny(deprecated)]
//! use c2pa::pki::x509::TrustAnchor;
//! let _ = TrustAnchor::default().trust_anchor_type;
//! ```
//!
//! Rust cannot effectively deprecate `From` implementations; the
//! [`crate::settings::TrustListKind`] conversion remains available for 0.93
//! compatibility, with its planned public-contract transition documented only:
//!
//! ```
//! #![deny(deprecated)]
//! use c2pa::{pki::x509::TrustAnchorType, settings::TrustListKind};
//! let _: TrustAnchorType = TrustListKind::Manifest.into();
//! ```

mod certificate_profile;
pub(crate) use certificate_profile::{CertificateInput, CertificateRole};
pub use contentauth_pki::x509::profile::CertificateProfileError;

mod certificate_trust_policy;
pub use certificate_trust_policy::{
    CertificateTrustError, CertificateTrustPolicy, InvalidCertificateError, TrustAnchor,
    TrustAnchorType,
};
use time::OffsetDateTime;
use x509_parser::num_bigint::BigUint;

use crate::SigningAlg;

/// Summary information about an X.509 signing certificate and the validation
/// performed on it.
#[derive(Debug, Default)]
pub struct CertificateInfo {
    /// Algorithm used to validate the signature
    pub alg: Option<SigningAlg>,

    /// Date the signature was created
    pub date: Option<OffsetDateTime>,

    /// Certificate serial number
    pub cert_serial_number: Option<BigUint>,

    /// Certificate issuer organization
    pub issuer_org: Option<String>,

    /// Certificate common name
    pub common_name: Option<String>,

    /// Signature validity
    ///
    /// TO REVIEW: What does this `bool` mean?
    pub validated: bool,

    /// Certificate chain used to validate the signature
    pub cert_chain: Vec<u8>,

    /// Signature revocation status
    ///
    /// TO REVIEW: What does this `bool` mean?
    pub revocation_status: Option<bool>,

    /// User attested time (iat) if present
    pub iat: Option<String>,
}
