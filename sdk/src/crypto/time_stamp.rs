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

//! Deprecated timestamp paths retained for compatibility.
//!
//! Use [`crate::pki::time_stamp`] instead. These reexports preserve the original
//! types, traits, functions, and conversions without an additional adapter.
//! The independently deprecated request-message and certificate-lookup helpers
//! remain here until removal; their replacements are documented on each function.
//!
//! Rust warns when importing this deprecated module, but currently does not
//! propagate deprecation annotations on reexports to direct item imports.
//! The aliases remain deprecated even where the compiler emits no warning.

#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::default_rfc3161_request instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::default_rfc3161_request;
#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::default_rfc3161_request_async instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::default_rfc3161_request_async;
#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::verify_time_stamp instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::verify_time_stamp;
#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::verify_time_stamp_async instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::verify_time_stamp_async;
#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::AsyncTimeStampProvider instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::AsyncTimeStampProvider;
#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::TimeStampError instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::TimeStampError;
#[deprecated(
    since = "0.93.0",
    note = "Timestamp APIs have moved to c2pa::pki::time_stamp. Use c2pa::pki::time_stamp::TimeStampProvider instead. Scheduled for removal in 0.94.0 (mid-March 2027)."
)]
pub use crate::pki::time_stamp::TimeStampProvider;

/// Create an [RFC 3161] time stamp request message for a given piece of data.
///
/// [RFC 3161]: https://datatracker.ietf.org/doc/html/rfc3161
#[deprecated(
    since = "0.93.0",
    note = "Use contentauth_pki::timestamp::acquisition::request_body with a fresh host-supplied nonce instead. Scheduled for removal in 0.94.0 (mid-March)."
)]
pub fn default_rfc3161_message(data: &[u8]) -> Result<Vec<u8>, TimeStampError> {
    crate::pki::time_stamp::default_timestamp_request_body(data)
}

/// Extract the first TSA signer's certificate without verifying or trusting it.
/// Supports issuer/serial and strictly decoded subject-key-identifier signer IDs.
#[deprecated(
    since = "0.93.0",
    note = "Use contentauth_pki::timestamp::verification::signer_certificate_from_token instead. Scheduled for removal in 0.94.0 (mid-March)."
)]
pub fn tsa_signer_cert_der_from_token(ts: &[u8]) -> Result<Option<Vec<u8>>, TimeStampError> {
    crate::pki::time_stamp::tsa_signer_certificate_from_token(ts)
}
