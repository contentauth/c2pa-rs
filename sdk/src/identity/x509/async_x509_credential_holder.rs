// Copyright 2025 Adobe. All rights reserved.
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

use std::sync::Arc;

use async_trait::async_trait;
use c2pa_raw_crypto::RawSigner;

#[allow(
    deprecated,
    reason = "Retain the internal COSE timestamp configuration."
)]
use crate::crypto::cose::TimeStampStorage;
use crate::{
    crypto::cose::{cose_reserve_size, sign, sign_async, RawSignerCoseSigner},
    identity::{
        builder::{AsyncCredentialHolder, IdentityBuilderError},
        SignerPayload,
    },
    pki::cose::AsyncCoseSigner,
    Context,
};

/// An implementation of [`AsyncCredentialHolder`] that generates COSE
/// signatures using X.509 credentials as specified in [§8.2, X.509 certificates
/// and COSE signatures].
///
/// Use [`Self::from_async_cose_signer`] for asynchronous remote signing with
/// optional timestamps and OCSP. [`Self::from_async_raw_signer`] retains the
/// local, synchronous raw-signing path without timestamp or OCSP acquisition.
///
/// [§8.2, X.509 certificates and COSE signatures]: https://cawg.io/identity/1.1-draft/#_x_509_certificates_and_cose_signatures
pub struct AsyncX509CredentialHolder {
    signer: X509Signer,
}

enum X509Signer {
    Raw {
        #[cfg(not(target_arch = "wasm32"))]
        signer: Box<dyn RawSigner + Send + Sync + 'static>,
        #[cfg(target_arch = "wasm32")]
        signer: Box<dyn RawSigner + 'static>,
        cert_chain: Vec<Vec<u8>>,
    },
    Cose {
        signer: Box<dyn AsyncCoseSigner>,
        reserve_size: usize,
        context: Arc<Context>,
    },
}

impl AsyncX509CredentialHolder {
    /// Wrap an asynchronous COSE signature provider for CAWG X.509 signing.
    ///
    /// The SDK serializes the signer payload, constructs detached COSE, converts
    /// ECDSA DER signatures when needed, and awaits signing, timestamping, and
    /// OCSP acquisition. Timestamps use assertion-local `sigTst2` (v2).
    ///
    /// `context` supplies the default timestamp client's HTTP resolver, network
    /// policy, and timeouts and is also passed to custom timestamp providers.
    /// Providers may use their own shared asynchronous clients.
    ///
    /// [`AsyncCoseSigner::reserve_size`] is captured at construction and must
    /// cover the complete signature, including every configured optional item.
    /// An oversized result returns [`IdentityBuilderError::BoxSizeTooSmall`].
    ///
    /// A timestamp provider returns `None` when disabled and `Some(Err(_))` on
    /// failure; errors propagate without an untimestamped retry. Omitting a
    /// timestamp or OCSP response does not imply that the credential will be
    /// trusted. In particular, standalone verification has no enclosing
    /// manifest timestamp to fall back on.
    pub fn from_async_cose_signer(signer: Box<dyn AsyncCoseSigner>, context: Arc<Context>) -> Self {
        let reserve_size = signer.reserve_size();

        Self {
            signer: X509Signer::Cose {
                signer,
                reserve_size,
                context,
            },
        }
    }

    /// Create an `AsyncX509CredentialHolder` instance by wrapping a
    /// [`RawSigner`] together with its signing certificate chain (each
    /// certificate in DER form, end-entity first).
    ///
    /// Like [`X509CredentialHolder`](crate::identity::x509::X509CredentialHolder),
    /// this constructor does not acquire
    /// timestamps. The enclosing manifest generator must arrange the valid
    /// timestamp required by the interim emailProtection trust model.
    ///
    /// [`RawSigner`]: crate::RawSigner
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_async_raw_signer(
        signer: Box<dyn RawSigner + Send + Sync + 'static>,
        cert_chain: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            signer: X509Signer::Raw { signer, cert_chain },
        }
    }

    /// Create an `AsyncX509CredentialHolder` instance by wrapping a
    /// [`RawSigner`] together with its signing certificate chain (each
    /// certificate in DER form, end-entity first).
    ///
    /// [`RawSigner`]: crate::RawSigner
    #[cfg(target_arch = "wasm32")]
    pub fn from_async_raw_signer(
        signer: Box<dyn RawSigner + 'static>,
        cert_chain: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            signer: X509Signer::Raw { signer, cert_chain },
        }
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl AsyncCredentialHolder for AsyncX509CredentialHolder {
    fn sig_type(&self) -> &'static str {
        crate::identity::x509::CAWG_X509_SIG_TYPE
    }

    fn reserve_size(&self) -> usize {
        match &self.signer {
            X509Signer::Raw { signer, cert_chain } => {
                cose_reserve_size(signer.max_signature_size(), cert_chain, false, None)
            }

            X509Signer::Cose { reserve_size, .. } => *reserve_size,
        }
    }

    #[allow(deprecated, reason = "Keep the existing CAWG timestamp format.")]
    async fn sign(&self, signer_payload: &SignerPayload) -> Result<Vec<u8>, IdentityBuilderError> {
        // TO DO: Check signing cert (see signing_cert_valid in c2pa-rs's cose_sign).

        let mut sp_cbor: Vec<u8> = vec![];
        c2pa_cbor::to_writer(&mut sp_cbor, signer_payload)
            .map_err(|e| IdentityBuilderError::CborGenerationError(e.to_string()))?;

        match &self.signer {
            X509Signer::Raw { signer, cert_chain } => sign(
                &RawSignerCoseSigner::new(signer.as_ref(), cert_chain),
                &sp_cbor,
                None,
                TimeStampStorage::V2_sigTst2_CTT,
                &Context::new(), // This adapter has no network services.
            )
            .map_err(|e| IdentityBuilderError::SignerError(e.to_string())),

            X509Signer::Cose {
                signer,
                reserve_size,
                context,
            } => {
                let signature = sign_async(
                    signer.as_ref(),
                    &sp_cbor,
                    None,
                    TimeStampStorage::V2_sigTst2_CTT,
                    context,
                )
                .await
                .map_err(|e| IdentityBuilderError::SignerError(e.to_string()))?;

                if signature.len() > *reserve_size {
                    return Err(IdentityBuilderError::BoxSizeTooSmall);
                }

                Ok(signature)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]
    #![allow(deprecated, reason = "Exercise the retained CAWG X.509 verifier.")]

    use std::io::{Cursor, Seek};

    use c2pa_macros::c2pa_test_async;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use crate::{
        crypto::cose::Verifier,
        identity::{
            builder::{AsyncIdentityAssertionBuilder, AsyncIdentityAssertionSigner},
            tests::fixtures::{cert_chain_and_private_key_for_alg, manifest_json, parent_json},
            x509::{AsyncX509CredentialHolder, X509SignatureVerifier},
            IdentityAssertion,
        },
        status_tracker::StatusTracker,
        Builder, Reader, SigningAlg,
    };

    const TEST_IMAGE: &[u8] = include_bytes!("../../../tests/fixtures/CA.jpg");
    const TEST_THUMBNAIL: &[u8] = include_bytes!("../../../tests/fixtures/thumbnail.jpg");

    #[c2pa_test_async]
    async fn simple_case_async() {
        // Create a context with decode_identity_assertions disabled
        let settings = crate::settings::Settings::default()
            .with_value("core.decode_identity_assertions", false)
            .unwrap();
        let context = crate::Context::new()
            .with_settings(settings)
            .unwrap()
            .into_shared();

        let format = "image/jpeg";
        let mut source = Cursor::new(TEST_IMAGE);
        let mut dest = Cursor::new(Vec::new());

        // Use the context when creating the Builder
        let mut builder = Builder::from_shared_context(&context)
            .with_definition(manifest_json())
            .unwrap();
        builder
            .add_ingredient_from_stream(parent_json(), format, &mut source)
            .unwrap();

        builder
            .add_resource("thumbnail.jpg", Cursor::new(TEST_THUMBNAIL))
            .unwrap();

        let mut c2pa_signer =
            AsyncIdentityAssertionSigner::from_test_credentials(SigningAlg::Ps256);

        let (cawg_cert_chain, cawg_private_key) =
            cert_chain_and_private_key_for_alg(SigningAlg::Ed25519);

        let cawg_raw_signer =
            c2pa_raw_crypto::signer_from_private_key(&cawg_private_key, SigningAlg::Ed25519)
                .unwrap();

        let x509_holder = AsyncX509CredentialHolder::from_async_raw_signer(
            cawg_raw_signer,
            crate::crypto::cert_chain_pem_to_der(&cawg_cert_chain).unwrap(),
        );
        let iab = AsyncIdentityAssertionBuilder::for_credential_holder(x509_holder);
        c2pa_signer.add_identity_assertion(iab);

        builder
            .sign_async(&c2pa_signer, format, &mut source, &mut dest)
            .await
            .unwrap();

        // Read back the Manifest that was generated using the same context
        dest.rewind().unwrap();

        let manifest_store = Reader::from_shared_context(&context)
            .with_stream_async(format, &mut dest)
            .await
            .unwrap();
        assert_eq!(manifest_store.validation_status(), None);

        let manifest = manifest_store.active_manifest().unwrap();
        let mut st = StatusTracker::default();
        let mut ia_iter = IdentityAssertion::from_manifest(manifest, &mut st);

        // Should find exactly one identity assertion.
        let ia = ia_iter.next().unwrap().unwrap();
        assert!(ia_iter.next().is_none());
        drop(ia_iter);

        // And that identity assertion should be valid for this manifest.
        let x509_verifier = X509SignatureVerifier {
            cose_verifier: Verifier::IgnoreProfileAndTrustPolicy,
        };

        let sig_info = ia
            .validate(manifest, &mut st, &x509_verifier)
            .await
            .unwrap();

        let cert_info = &sig_info.cert_info;
        assert_eq!(cert_info.alg.unwrap(), SigningAlg::Ed25519);
        assert_eq!(
            cert_info.issuer_org.as_ref().unwrap(),
            "C2PA Test Signing Cert"
        );
        assert_eq!(cert_info.common_name.as_ref().unwrap(), "C2PA Signer");

        // No need to restore settings - we never modified global state!
    }

    #[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
    mod remote_timestamps {
        use std::{
            borrow::Cow,
            sync::{Arc, Mutex},
        };

        use async_trait::async_trait;

        use super::*;
        use crate::{
            crypto::{
                cose::{
                    sign, CertificateTrustPolicy, RawSignerCoseSigner, TimeStampStorage,
                    TrustAnchorType,
                },
                tests::time_stamp::response_der,
            },
            identity::{
                builder::{AsyncCredentialHolder, IdentityBuilderError},
                SignatureVerifier, SignerPayload,
            },
            pki::{
                cose::AsyncCoseSigner,
                time_stamp::{
                    message_imprint_regression::build_token_at, tsa_signer_certificate_from_token,
                    AsyncTimeStampProvider, TimeStampError,
                },
            },
            Context, RawSigner, RawSignerError,
        };

        struct TimestampedSigner {
            signer: Box<dyn RawSigner + Send + Sync>,
            cert_chain: Vec<Vec<u8>>,
            context: Arc<Context>,
            tsa_cert: Arc<Mutex<Vec<u8>>>,
            reserve: usize,
        }

        impl TimestampedSigner {
            fn new(context: Arc<Context>) -> Self {
                let (pem, key) = cert_chain_and_private_key_for_alg(SigningAlg::Es256);

                Self {
                    signer: c2pa_raw_crypto::signer_from_private_key(&key, SigningAlg::Es256)
                        .unwrap(),
                    cert_chain: crate::crypto::cert_chain_pem_to_der(&pem).unwrap(),
                    context,
                    tsa_cert: Arc::default(),
                    reserve: 32_768,
                }
            }
        }

        #[async_trait]
        impl AsyncTimeStampProvider for TimestampedSigner {
            async fn send_time_stamp_request(
                &self,
                message: &[u8],
                context: &Context,
            ) -> Option<Result<Vec<u8>, TimeStampError>> {
                assert!(std::ptr::eq(context, self.context.as_ref()));
                tokio::task::yield_now().await;

                let token = build_token_at(message, b"20260101000000Z");
                *self.tsa_cert.lock().unwrap() =
                    tsa_signer_certificate_from_token(&token).unwrap().unwrap();

                Some(Ok(response_der(0, Some(&token))))
            }
        }

        #[async_trait]
        impl AsyncCoseSigner for TimestampedSigner {
            async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>, RawSignerError> {
                self.signer.sign(&data)
            }

            fn alg(&self) -> SigningAlg {
                self.signer.alg()
            }

            fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
                Ok(self.cert_chain.clone())
            }

            fn reserve_size(&self) -> usize {
                self.reserve
            }
        }

        fn payload() -> SignerPayload {
            SignerPayload {
                sig_type: "cawg.x509.cose".into(),
                referenced_assertions: Vec::new(),
                roles: Vec::new(),
            }
        }

        #[tokio::test]
        async fn custom_timestamp_without_url_is_trusted_and_bound_to_the_signature() {
            let context = Context::new().into_shared();
            let signer = TimestampedSigner::new(context.clone());
            let tsa_cert = signer.tsa_cert.clone();
            let holder =
                AsyncX509CredentialHolder::from_async_cose_signer(Box::new(signer), context);
            let signature = holder.sign(&payload()).await.unwrap();

            assert!(signature.len() <= holder.reserve_size());

            let tsa_pem = pem::encode(&pem::Pem::new(
                "CERTIFICATE",
                tsa_cert.lock().unwrap().clone(),
            ));
            let mut policy = CertificateTrustPolicy::default();
            policy
                .add_trust_anchors(tsa_pem.as_bytes(), "test:tsa", TrustAnchorType::TSA, None)
                .unwrap();

            let verifier = X509SignatureVerifier {
                cose_verifier: Verifier::VerifyTrustPolicyFor(
                    Cow::Owned(policy),
                    TrustAnchorType::CAWG,
                ),
            };
            let mut log = StatusTracker::default();
            verifier
                .check_signature_async(&payload(), &signature, &mut log)
                .await
                .unwrap();

            assert!(log.has_status("cawg.x509.time_stamp.trusted"), "{log:?}");
            assert!(log.has_status("cawg.x509.signature.validated"), "{log:?}");
            // A trusted TSA does not make the identity signing certificate trusted.
            assert!(!log.has_status("signingCredential.trusted"), "{log:?}");

            let mut sign1 = crate::crypto::cose::parse_cose_sign1_for_sdk(
                &signature,
                &[],
                &mut StatusTracker::default(),
            )
            .unwrap();
            assert_eq!(
                crate::crypto::cose::get_cose_tst_info(&sign1).unwrap().1,
                TimeStampStorage::V2_sigTst2_CTT
            );

            sign1.signature[0] ^= 1;
            assert!(crate::crypto::cose::trusted_cawg_timestamp(
                &sign1,
                &[],
                match &verifier.cose_verifier {
                    Verifier::VerifyTrustPolicyFor(policy, _) => policy,
                    _ => unreachable!(),
                },
                &mut StatusTracker::default(),
            )
            .is_none());
        }

        #[tokio::test]
        async fn timestamp_overflow_is_an_error_even_when_provider_has_no_url() {
            let context = Context::new().into_shared();
            let mut signer = TimestampedSigner::new(context.clone());
            let mut serialized = Vec::new();
            c2pa_cbor::to_writer(&mut serialized, &payload()).unwrap();

            let baseline = sign(
                &RawSignerCoseSigner::new(signer.signer.as_ref(), &signer.cert_chain),
                &serialized,
                None,
                TimeStampStorage::V2_sigTst2_CTT,
                &context,
            )
            .unwrap()
            .len();

            signer.reserve = baseline;
            let holder =
                AsyncX509CredentialHolder::from_async_cose_signer(Box::new(signer), context);

            assert!(matches!(
                holder.sign(&payload()).await,
                Err(IdentityBuilderError::BoxSizeTooSmall)
            ));
        }
    }
}
