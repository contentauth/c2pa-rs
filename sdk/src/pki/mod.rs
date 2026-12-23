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

//! Public-key infrastructure integration for the C2PA SDK.

#![deny(missing_docs)]

mod async_cose_signer;
pub use async_cose_signer::AsyncCoseSigner;

mod certificate_info;
pub use certificate_info::CertificateInfo;

pub mod ocsp;
pub mod time_stamp;
