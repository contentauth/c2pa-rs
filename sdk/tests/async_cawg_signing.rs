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

//! Public-API regression coverage for asynchronous remote CAWG signing.

#![cfg(not(target_arch = "wasm32"))]
#![allow(clippy::unwrap_used, clippy::panic)]
#![allow(
    deprecated,
    reason = "Exercise retained public CAWG verifier compatibility."
)]

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use async_trait::async_trait;
use c2pa::{
    crypto::cose::Verifier,
    identity::{
        builder::{AsyncCredentialHolder, IdentityBuilderError},
        x509::{AsyncX509CredentialHolder, X509SignatureVerifier},
        SignatureVerifier, SignerPayload,
    },
    pki::{
        cose::AsyncCoseSigner,
        time_stamp::{AsyncTimeStampProvider, TimeStampError},
        x509::CertificateInfo,
    },
    status_tracker::StatusTracker,
    Context, RawSigner, RawSignerError, SigningAlg,
};
use contentauth_pki::cose::{CertificateHeaderPolicy, ParsedSign1};
use coset::{cbor::value::Value, CoseSign1, Label, TaggedCborSerializable};
use tokio::sync::Barrier;

#[derive(Clone, Copy)]
enum Failure {
    None,
    Sign,
    Timestamp,
    MalformedTimestamp,
    Ocsp,
}

struct RemoteSigner {
    raw: Box<dyn RawSigner + Send + Sync>,
    certs: Vec<Vec<u8>>,
    alg: SigningAlg,
    reserve: usize,
    ocsp: Vec<Vec<u8>>,
    failure: Failure,
    calls: Arc<AtomicUsize>,
    barrier: Option<Arc<Barrier>>,
    context: Arc<Context>,
    #[cfg(feature = "openssl")]
    der_ecdsa: bool,
}

impl RemoteSigner {
    fn new(alg: SigningAlg, context: Arc<Context>) -> Self {
        let (certs, key): (&[u8], &[u8]) = match alg {
            SigningAlg::Es256 => (
                include_bytes!("fixtures/certs/es256.pub"),
                include_bytes!("fixtures/certs/es256.pem"),
            ),
            SigningAlg::Ps256 => (
                include_bytes!("fixtures/certs/ps256.pub"),
                include_bytes!("fixtures/certs/ps256.pem"),
            ),
            _ => panic!("unsupported test algorithm"),
        };

        Self {
            raw: c2pa_raw_crypto::signer_from_private_key(key, alg).unwrap(),
            certs: pem::parse_many(certs)
                .unwrap()
                .into_iter()
                .map(pem::Pem::into_contents)
                .collect(),
            alg,
            reserve: 32_768,
            ocsp: Vec::new(),
            failure: Failure::None,
            calls: Arc::default(),
            barrier: None,
            context,
            #[cfg(feature = "openssl")]
            der_ecdsa: false,
        }
    }

    fn into_holder(self) -> AsyncX509CredentialHolder {
        let context = self.context.clone();
        AsyncX509CredentialHolder::from_async_cose_signer(Box::new(self), context)
    }
}

#[async_trait]
impl AsyncTimeStampProvider for RemoteSigner {
    async fn send_time_stamp_request(
        &self,
        _message: &[u8],
        context: &Context,
    ) -> Option<Result<Vec<u8>, TimeStampError>> {
        assert!(std::ptr::eq(context, self.context.as_ref()));
        tokio::task::yield_now().await;

        match self.failure {
            Failure::Timestamp => Some(Err(TimeStampError::HttpConnectionError(
                "test timestamp failure".into(),
            ))),
            Failure::MalformedTimestamp => Some(Ok(b"not a timestamp response".to_vec())),
            _ => None,
        }
    }
}

#[deny(deprecated)]
#[async_trait]
impl AsyncCoseSigner for RemoteSigner {
    async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>, RawSignerError> {
        self.calls.fetch_add(1, Ordering::SeqCst);

        if let Some(barrier) = &self.barrier {
            barrier.wait().await;
        }

        tokio::task::yield_now().await;

        if matches!(self.failure, Failure::Sign) {
            return Err(RawSignerError::InternalError("test KMS failure".into()));
        }

        let signature = self.raw.sign(&data)?;

        #[cfg(feature = "openssl")]
        if self.der_ecdsa {
            let r = openssl::bn::BigNum::from_slice(&signature[..32]).unwrap();
            let s = openssl::bn::BigNum::from_slice(&signature[32..]).unwrap();
            return Ok(openssl::ecdsa::EcdsaSig::from_private_components(r, s)
                .unwrap()
                .to_der()
                .unwrap());
        }

        Ok(signature)
    }

    fn alg(&self) -> SigningAlg {
        self.alg
    }

    fn cert_chain(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
        Ok(self.certs.clone())
    }

    fn reserve_size(&self) -> usize {
        self.reserve
    }

    async fn ocsp_responses(&self) -> Result<Vec<Vec<u8>>, RawSignerError> {
        tokio::task::yield_now().await;

        if matches!(self.failure, Failure::Ocsp) {
            return Err(RawSignerError::InternalError("test OCSP failure".into()));
        }

        Ok(self.ocsp.clone())
    }
}

fn payload() -> SignerPayload {
    SignerPayload {
        sig_type: "cawg.x509.cose".into(),
        referenced_assertions: Vec::new(),
        roles: vec!["creator".into()],
    }
}

async fn verify(holder: &AsyncX509CredentialHolder, expected: &[Vec<u8>]) -> CoseSign1 {
    let payload = payload();
    let signature = holder.sign(&payload).await.unwrap();
    assert!(signature.len() <= holder.reserve_size());

    let sign1 = CoseSign1::from_tagged_slice(&signature).unwrap();
    assert!(sign1.payload.is_none());
    assert_eq!(
        ParsedSign1::from_tagged_slice(&signature)
            .unwrap()
            .certificate_chain(CertificateHeaderPolicy::C2pa)
            .unwrap(),
        expected.iter().map(Vec::as_slice).collect::<Vec<_>>()
    );
    assert!(!sign1
        .unprotected
        .rest
        .iter()
        .any(|(label, _)| *label == Label::Text("sigTst2".into())));

    let verifier = X509SignatureVerifier {
        cose_verifier: Verifier::IgnoreProfileAndTrustPolicy,
    };
    let mut log = StatusTracker::default();
    let info = verifier
        .check_signature_async(&payload, &signature, &mut log)
        .await
        .unwrap();
    assert!(info.cert_info.validated);
    assert!(log.has_status("cawg.x509.signature.validated"));

    let mut tampered = payload.clone();
    tampered.roles.push("tampered".into());
    assert!(verifier
        .check_signature_async(&tampered, &signature, &mut StatusTracker::default())
        .await
        .is_err());

    sign1
}

#[test]
#[deny(deprecated)]
fn certificate_info_paths_preserve_identity_and_public_fields() {
    #[allow(deprecated)]
    fn legacy_round_trip(info: CertificateInfo) -> CertificateInfo {
        let legacy: c2pa::crypto::cose::CertificateInfo = info;
        legacy
    }

    let info = legacy_round_trip(CertificateInfo {
        alg: Some(SigningAlg::Es256),
        date: Some(time::OffsetDateTime::UNIX_EPOCH),
        cert_serial_number: Some(42u32.into()),
        issuer_org: Some("issuer".into()),
        common_name: Some("signer".into()),
        validated: true,
        cert_chain: vec![1, 2, 3],
        revocation_status: Some(false),
        iat: Some("2026-12-23T00:00:00Z".into()),
    });

    assert_eq!(info.alg, Some(SigningAlg::Es256));
    assert_eq!(info.date, Some(time::OffsetDateTime::UNIX_EPOCH));
    assert_eq!(info.cert_serial_number, Some(42u32.into()));
    assert_eq!(info.issuer_org.as_deref(), Some("issuer"));
    assert_eq!(info.common_name.as_deref(), Some("signer"));
    assert!(info.validated);
    assert_eq!(info.cert_chain, vec![1, 2, 3]);
    assert_eq!(info.revocation_status, Some(false));
    assert_eq!(info.iat.as_deref(), Some("2026-12-23T00:00:00Z"));
    assert!(!format!("{:?}", CertificateInfo::default()).is_empty());
}

#[tokio::test]
#[deny(deprecated)]
async fn async_cose_signer_paths_preserve_trait_objects_and_send_futures() {
    #[allow(deprecated)]
    fn into_legacy(
        signer: Box<dyn AsyncCoseSigner>,
    ) -> Box<dyn c2pa::crypto::cose::AsyncCoseSigner> {
        signer
    }

    #[allow(deprecated)]
    fn into_canonical(
        signer: Box<dyn c2pa::crypto::cose::AsyncCoseSigner>,
    ) -> Box<dyn AsyncCoseSigner> {
        signer
    }

    fn require_send<T: Send>(value: T) -> T {
        value
    }

    fn require_send_sync<T: Send + Sync + ?Sized>(_: &T) {}

    let context = Arc::new(Context::new());
    let remote = RemoteSigner::new(SigningAlg::Es256, context.clone());
    let certs = remote.certs.clone();
    let reserve = remote.reserve;
    let calls = remote.calls.clone();
    let signer = into_canonical(into_legacy(Box::new(remote)));

    require_send_sync(signer.as_ref());
    assert_eq!(signer.alg(), SigningAlg::Es256);
    assert_eq!(signer.cert_chain().unwrap(), certs);
    assert_eq!(signer.reserve_size(), reserve);
    assert!(!require_send(signer.sign(b"payload".to_vec()))
        .await
        .unwrap()
        .is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(require_send(signer.ocsp_responses())
        .await
        .unwrap()
        .is_empty());
    assert!(
        require_send(signer.send_time_stamp_request(b"payload", &context))
            .await
            .is_none()
    );

    let holder = AsyncX509CredentialHolder::from_async_cose_signer(signer, context);
    verify(&holder, &certs).await;
}

#[tokio::test]
async fn public_adapter_signs_detached_es256_and_ps256_with_optional_ocsp() {
    for alg in [SigningAlg::Es256, SigningAlg::Ps256] {
        for ocsp in [
            Vec::new(),
            vec![
                include_bytes!("fixtures/crypto/ocsp/response_good.der").to_vec(),
                include_bytes!("fixtures/crypto/ocsp/response_revoked.der").to_vec(),
            ],
        ] {
            let mut signer = RemoteSigner::new(alg, Context::new().into_shared());
            signer.ocsp = ocsp.clone();
            let certs = signer.certs.clone();
            let sign1 = verify(&signer.into_holder(), &certs).await;
            let rvals = sign1
                .unprotected
                .rest
                .iter()
                .find(|(label, _)| *label == Label::Text("rVals".into()));

            if ocsp.is_empty() {
                assert!(rvals.is_none());
            } else {
                assert_eq!(
                    rvals.unwrap().1,
                    Value::Map(vec![(
                        Value::Text("ocspVals".into()),
                        Value::Array(ocsp.into_iter().map(Value::Bytes).collect()),
                    )])
                );
            }
        }
    }
}

#[cfg(feature = "openssl")]
#[tokio::test]
async fn public_adapter_converts_es256_der_signatures() {
    let mut signer = RemoteSigner::new(SigningAlg::Es256, Context::new().into_shared());
    signer.der_ecdsa = true;
    let certs = signer.certs.clone();
    let sign1 = verify(&signer.into_holder(), &certs).await;
    assert_eq!(sign1.signature.len(), 64);
}

#[tokio::test]
async fn remote_calls_can_progress_concurrently_on_one_executor_thread() {
    let mut signer = RemoteSigner::new(SigningAlg::Ps256, Context::new().into_shared());
    signer.barrier = Some(Arc::new(Barrier::new(2)));
    let calls = signer.calls.clone();
    let certs = signer.certs.clone();
    let holder = signer.into_holder();

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(verify(&holder, &certs), verify(&holder, &certs));
    })
    .await
    .expect("both remote signatures must reach the barrier without blocking");

    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn remote_signing_timestamp_and_ocsp_failures_are_not_retried_or_omitted() {
    for (failure, message) in [
        (Failure::Sign, "test KMS failure"),
        (Failure::Timestamp, "test timestamp failure"),
        (
            Failure::MalformedTimestamp,
            "unable to parse time stamp token",
        ),
        (Failure::Ocsp, "test OCSP failure"),
    ] {
        let mut signer = RemoteSigner::new(SigningAlg::Es256, Context::new().into_shared());
        signer.failure = failure;
        let calls = signer.calls.clone();
        let error = signer.into_holder().sign(&payload()).await.unwrap_err();

        assert!(matches!(error, IdentityBuilderError::SignerError(_)));
        assert!(error.to_string().contains(message), "{error}");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn complete_signature_bound_is_enforced_including_ocsp_overhead() {
    let mut signer = RemoteSigner::new(SigningAlg::Es256, Context::new().into_shared());
    let baseline = signer.into_holder().sign(&payload()).await.unwrap().len();

    signer = RemoteSigner::new(SigningAlg::Es256, Context::new().into_shared());
    signer.reserve = baseline;
    let holder = signer.into_holder();
    assert_eq!(holder.sign(&payload()).await.unwrap().len(), baseline);

    let mut signer = RemoteSigner::new(SigningAlg::Es256, Context::new().into_shared());
    signer.reserve = baseline;
    signer.ocsp = vec![vec![0; baseline]];

    assert!(matches!(
        signer.into_holder().sign(&payload()).await,
        Err(IdentityBuilderError::BoxSizeTooSmall)
    ));
}
