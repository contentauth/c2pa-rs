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

//! Signing abstractions for SDK-owned COSE construction.
//!
//! Unlike [`RawSigner`](crate::RawSigner), which produces only a raw signature,
//! these providers supply the time stamp and OCSP information the COSE `Sign1`
//! builder needs. Raw cryptography remains in `c2pa-raw-crypto`; time stamping
//! and OCSP are SDK concerns layered on here.

mod raw_signer_cose_signer;
#[cfg(test)]
pub(crate) use raw_signer_cose_signer::tests::TestSigner;
pub(crate) use raw_signer_cose_signer::RawSignerCoseSigner;

mod signer;
pub use signer::AsyncCoseSigner;
pub(crate) use signer::CoseSigner;
