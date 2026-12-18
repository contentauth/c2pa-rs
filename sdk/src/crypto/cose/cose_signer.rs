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

//! Signing abstractions used by the COSE layer.
//!
//! Unlike [`RawSigner`](crate::RawSigner), which produces only a raw signature,
//! a [`CoseSigner`] bundles the raw signature with the time stamp and OCSP
//! information the COSE `Sign1` builder needs. The raw-signature primitive lives
//! in `c2pa-raw-crypto`; time stamping and OCSP are concerns of this crate, so
//! they are layered on here.

use async_trait::async_trait;
use c2pa_raw_crypto::{RawSigner, RawSignerError, SigningAlg};

use crate::{
    crypto::time_stamp::{AsyncTimeStampProvider, TimeStampProvider},
    maybe_send_sync::{MaybeSend, MaybeSync},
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

/// Adapts a bare [`RawSigner`] plus its signing certificate chain into a
/// [`CoseSigner`].
///
/// The raw signer carries no certificate chain, time stamp service, or OCSP
/// information, so the chain is supplied here and the resulting COSE signature
/// has no time stamp or OCSP. (Those are configured at higher layers when
/// needed.)
pub(crate) struct RawSignerCoseSigner<'a> {
    signer: &'a dyn RawSigner,
    cert_chain: &'a [Vec<u8>],
}

impl<'a> RawSignerCoseSigner<'a> {
    pub(crate) fn new(signer: &'a dyn RawSigner, cert_chain: &'a [Vec<u8>]) -> Self {
        Self { signer, cert_chain }
    }
}

impl CoseSigner for RawSignerCoseSigner<'_> {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        self.signer.sign(data)
    }

    fn alg(&self) -> SigningAlg {
        self.signer.alg()
    }

    fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
        Ok(self.cert_chain.to_vec())
    }
}

impl TimeStampProvider for RawSignerCoseSigner<'_> {}

#[cfg(test)]
pub(super) mod tests {
    #![allow(clippy::unwrap_used)]

    use c2pa_raw_crypto::signer_from_private_key;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::{
        crypto::{cert_chain_pem_to_der, time_stamp::TimeStampError},
        utils::test_signer::cert_chain_and_private_key_for_alg,
    };

    pub(crate) struct TestSigner {
        pub alg: SigningAlg,
        pub certs: Vec<Vec<u8>>,
        pub signature: Option<Vec<u8>>,
        pub timestamp: Option<Vec<u8>>,
        pub ocsp: Option<Vec<u8>>,
        pub fail_sign: bool,
        pub fail_certs: bool,
    }

    impl TestSigner {
        pub fn new(alg: SigningAlg) -> Self {
            let (certs, _) = cert_chain_and_private_key_for_alg(alg);
            Self {
                alg,
                certs: cert_chain_pem_to_der(certs).unwrap(),
                signature: None,
                timestamp: None,
                ocsp: None,
                fail_sign: false,
                fail_certs: false,
            }
        }
    }

    impl CoseSigner for TestSigner {
        fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
            if self.fail_sign {
                return Err(RawSignerError::InternalError("test signing failure".into()));
            }

            if let Some(signature) = &self.signature {
                return Ok(signature.clone());
            }

            let (_, key) = cert_chain_and_private_key_for_alg(self.alg);
            signer_from_private_key(key, self.alg)?.sign(data)
        }

        fn alg(&self) -> SigningAlg {
            self.alg
        }

        fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
            if self.fail_certs {
                return Err(RawSignerError::InternalError(
                    "test certificate failure".into(),
                ));
            }
            Ok(self.certs.clone())
        }

        fn ocsp_responses(&self) -> Vec<Vec<u8>> {
            self.ocsp.clone().into_iter().collect()
        }
    }

    impl TimeStampProvider for TestSigner {
        fn send_time_stamp_request(
            &self,
            _message: &[u8],
            _context: &crate::Context,
        ) -> Option<Result<Vec<u8>, TimeStampError>> {
            self.timestamp.clone().map(Ok)
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl AsyncCoseSigner for TestSigner {
        async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>, RawSignerError> {
            CoseSigner::sign(self, &data)
        }

        fn alg(&self) -> SigningAlg {
            self.alg
        }

        fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
            CoseSigner::cert_chain(self)
        }

        fn reserve_size(&self) -> usize {
            crate::crypto::cose::cose_reserve_size(
                512,
                &self.certs,
                self.timestamp.is_some(),
                self.ocsp.as_deref(),
            )
        }

        async fn ocsp_responses(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
            Ok(self.ocsp.clone().into_iter().collect())
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl AsyncTimeStampProvider for TestSigner {
        async fn send_time_stamp_request(
            &self,
            _message: &[u8],
            _context: &crate::Context,
        ) -> Option<Result<Vec<u8>, TimeStampError>> {
            self.timestamp.clone().map(Ok)
        }
    }

    #[test]
    fn raw_signer_adapter_preserves_signature_and_chain_without_services() {
        let (pem, key) = cert_chain_and_private_key_for_alg(SigningAlg::Ed25519);
        let raw = signer_from_private_key(key, SigningAlg::Ed25519).unwrap();
        let certs = cert_chain_pem_to_der(pem).unwrap();
        let adapter = RawSignerCoseSigner::new(raw.as_ref(), &certs);
        assert_eq!(adapter.alg(), SigningAlg::Ed25519);
        assert_eq!(adapter.cert_chain().unwrap(), certs);
        assert_eq!(
            adapter.sign(b"payload").unwrap(),
            raw.sign(b"payload").unwrap()
        );
        assert!(adapter.ocsp_responses().is_empty());
        assert!(adapter
            .send_time_stamp_request(b"payload", &crate::Context::new())
            .is_none());
    }

    #[c2pa_macros::c2pa_test_async]
    async fn async_signer_defaults_have_no_ocsp_responses() {
        struct DefaultOcsp;
        #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
        impl AsyncTimeStampProvider for DefaultOcsp {}
        #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
        impl AsyncCoseSigner for DefaultOcsp {
            async fn sign(&self, _data: Vec<u8>) -> Result<Vec<u8>, RawSignerError> {
                Ok(Vec::new())
            }

            fn alg(&self) -> SigningAlg {
                SigningAlg::Ed25519
            }

            fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
                Ok(Vec::new())
            }

            fn reserve_size(&self) -> usize {
                1024
            }
        }

        assert!(DefaultOcsp.ocsp_responses().await.unwrap().is_empty());
    }
}
