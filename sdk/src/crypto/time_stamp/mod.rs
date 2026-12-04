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

//! Functions for working with [RFC 3161] time stamp service providers.
//!
//! [RFC 3161]: https://www.ietf.org/rfc/rfc3161.txt

mod error;
pub use error::TimeStampError;

mod http_request;
pub use http_request::{default_rfc3161_request, default_rfc3161_request_async};

mod provider;
pub(crate) use provider::default_timestamp_request_body;
#[allow(deprecated)]
pub use provider::{default_rfc3161_message, AsyncTimeStampProvider, TimeStampProvider};

mod response;
#[cfg(test)]
pub(crate) use response::tests::response_der;

pub(crate) mod verify;
pub(crate) use verify::tsa_signer_certificate_from_token;
#[allow(deprecated)]
pub use verify::{tsa_signer_cert_der_from_token, verify_time_stamp, verify_time_stamp_async};
