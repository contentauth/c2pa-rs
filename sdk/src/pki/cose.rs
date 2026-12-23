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

use async_trait::async_trait;
use c2pa_raw_crypto::{RawSignerError, SigningAlg};

use crate::{
    maybe_send_sync::{MaybeSend, MaybeSync},
    pki::time_stamp::{AsyncTimeStampProvider, TimeStampProvider},
};

/// A `CoseSigner` produces a raw signature and supplies the time stamp and OCSP
/// information needed to assemble a COSE `Sign1` structure.
///
/// If an implementation _can_ be asynchronous, prefer [`AsyncCoseSigner`].
pub(crate) trait CoseSigner: TimeStampProvider {
    /// Return a raw signature over `data`.
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError>;

    /// Return the algorithm implemented by this signer.
    fn alg(&self) -> SigningAlg;

    /// Return the signing certificate chain, end-entity first, each in DER form.
    fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError>;

    /// Return pre-queried OCSP responses for the signing certificate chain, if any.
    fn ocsp_responses(&self) -> Vec<Vec<u8>> {
        Vec::new()
    }
}

/// An asynchronous signature provider with certificates, timestamps, and OCSP
/// responses for SDK-owned COSE construction.
///
/// Use with
/// [`AsyncX509CredentialHolder::from_async_cose_signer`](crate::identity::x509::AsyncX509CredentialHolder::from_async_cose_signer)
/// for remote CAWG X.509 signing. Unlike [`RawSigner`](crate::RawSigner), this
/// interface can await network I/O without adding asynchronous behavior to the
/// raw-cryptography crate. Implementations must not perform blocking network
/// I/O in these methods.
///
/// Implement this trait and [`AsyncTimeStampProvider`] with `async_trait`,
/// using `async_trait(?Send)` on `wasm32` and `async_trait` elsewhere.
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait AsyncCoseSigner: AsyncTimeStampProvider + MaybeSync + MaybeSend {
    /// Return a raw signature over the supplied COSE `Sig_structure` bytes.
    ///
    /// Sign `data` using [`Self::alg`], including the hashing required by that
    /// algorithm. Do not construct COSE or encode the payload here. ECDSA
    /// signatures may be ASN.1 DER or IEEE P1363 encoded; the SDK converts DER
    /// signatures to the fixed-width COSE representation.
    async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>, RawSignerError>;

    /// Return the algorithm implemented by this signer.
    fn alg(&self) -> SigningAlg;

    /// Return the signing certificate chain, end-entity first, each in DER form.
    ///
    /// This is synchronous metadata access and must not perform network I/O.
    fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError>;

    /// Return an upper bound for the complete encoded COSE signature in bytes.
    ///
    /// Include the raw signature, certificate chain, COSE framing, and the
    /// maximum configured timestamp and all OCSP responses, including their
    /// encoding overhead. This is not just the raw cryptographic signature
    /// size. Custom timestamp providers must reserve space even when
    /// [`AsyncTimeStampProvider::time_stamp_service_url`] returns `None`.
    ///
    /// This method must not perform network I/O. The credential holder rejects
    /// a signature larger than this bound with
    /// [`IdentityBuilderError::BoxSizeTooSmall`](crate::identity::builder::IdentityBuilderError::BoxSizeTooSmall).
    fn reserve_size(&self) -> usize;

    /// Return DER-encoded OCSP responses to staple, signing certificate first.
    ///
    /// Responses may be cached or acquired asynchronously. Return an empty
    /// vector only when stapling is disabled or no response is required.
    /// Acquisition failures can be returned as errors rather than silently
    /// dropping required revocation information.
    async fn ocsp_responses(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
        Ok(Vec::new())
    }
}
