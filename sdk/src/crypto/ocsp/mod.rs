// Copyright 2022 Adobe. All rights reserved.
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

//! Legacy OCSP response compatibility.
//!
//! SDK evaluation and acquisition live in [`crate::pki::ocsp`].

/// OcspResponse - struct to contain the OCSPResponse DER and the time
/// for the next OCSP check
///
/// Use [`crate::Reader`] for high-level C2PA manifest validation. For independent
/// OCSP mechanics, use [`contentauth_pki::ocsp::ParsedOcspResponse`] with explicit
/// host freshness, responder authorization, trust, and reporting policy. There
/// is no drop-in replacement for this SDK policy-bearing result; its public
/// fields and behavior remain unchanged during the transition.
#[deprecated(
    since = "0.93.0",
    note = "Use high-level SDK validation or contentauth_pki::ocsp with explicit host policy/reporting; there is no drop-in replacement. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub struct OcspResponse {
    /// Original OCSP DER response.
    pub ocsp_der: Vec<u8>,

    /// Time when OCSP response should be re-checked.
    pub next_update: time::OffsetDateTime,

    /// Time when certificate was revoked, if applicable.
    pub revoked_at: Option<time::OffsetDateTime>,

    /// Authenticated responder certificate chain, including an issuing CA
    /// resolved from the signing chain when it signs the response directly.
    pub ocsp_certs: Option<Vec<Vec<u8>>>,

    /// Associated certificate serial number
    pub certificate_serial_num: String,
}

#[allow(deprecated, reason = "Preserve the legacy OCSP response defaults.")]
impl Default for OcspResponse {
    fn default() -> Self {
        Self {
            ocsp_der: Vec::new(),
            next_update: crate::utils::time::utc_now(),
            revoked_at: None,
            ocsp_certs: None,
            certificate_serial_num: String::new(),
        }
    }
}
