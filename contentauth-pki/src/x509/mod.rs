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

//! Deterministic X.509 mechanics, with host-selected time and policy.
//!
//! A profile-valid certificate is not signature-verified or trusted. An anchor
//! association establishes a path to the supplied anchors, not permission to
//! trust that anchor for a particular application role. The host selects roles,
//! composes EKU settings per anchor, handles private credentials, and reports
//! application-specific acceptance. No clock, network, or settings are consulted.
//!
//! ```rust
//! use std::collections::HashSet;
//!
//! use contentauth_pki::x509::{chain, eku::Eku, profile};
//! use time::OffsetDateTime;
//!
//! fn check_host_selected_tsa(
//!     certificate: &[u8],
//!     ordered_chain: &[Vec<u8>],
//!     tsa_anchors: &[Vec<u8>],
//!     validation_time: OffsetDateTime,
//! ) -> Result<(), Box<dyn std::error::Error>> {
//!     let allowed = HashSet::from([Eku::TIME_STAMPING]);
//!     let required = HashSet::from([Eku::TIME_STAMPING]);
//!
//!     let policy = profile::ProfilePolicy::new(&allowed, &required);
//!
//!     let context = chain::ParsedChain::from_der(certificate, ordered_chain)?;
//!
//!     let anchors = chain::AnchorList::from_der(tsa_anchors);
//!
//!     let profile_valid = policy.check_certificate(context.leaf(), validation_time)?;
//!
//!     let associated = context.validate_chain_to_anchors(&anchors, validation_time)?;
//!
//!     // The host must still establish timestamp cryptography/message binding,
//!     // revocation and its own trust/acceptance policy.
//!     let _ = (profile_valid, associated);
//!
//!     Ok(())
//! }
//! ```

pub mod chain;
pub mod eku;
pub mod pem;
pub mod profile;

pub(crate) mod certificate;

pub use certificate::ParsedCertificate;
pub use chain::CertificateChain;
