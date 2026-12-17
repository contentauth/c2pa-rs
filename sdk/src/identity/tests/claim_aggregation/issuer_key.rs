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

//! Tests for how the identity claims aggregation verifier finds the issuer's
//! public key and checks the credential signature with it.
//!
//! Rather than adding a fixture image per case, each test reissues the
//! credential from the `success.jpg` fixture: it sets a new `issuer`, signs
//! the credential with a test key and checks the resulting `COSE_Sign1`
//! against that fixture's signer payload.

use std::io::{Cursor, Read};

use async_trait::async_trait;
use base64::{
    prelude::{BASE64_URL_SAFE, BASE64_URL_SAFE_NO_PAD},
    Engine,
};
use c2pa_macros::c2pa_test_async;
use c2pa_raw_crypto::{RawSigner, SigningAlg};
use coset::{iana, CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable};
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
use wasm_bindgen_test::wasm_bindgen_test;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    http::{AsyncHttpResolver, HttpResolverError, SyncHttpResolver},
    identity::{
        claim_aggregation::{
            w3c_vc::did_web::TEST_MOCK_DOMAIN, IcaCredential, IcaSignatureVerifier,
            IcaValidationError,
        },
        tests::{add_cawg_ica_issuers, fixtures::cert_chain_and_private_key_for_alg},
        IdentityAssertion, SignatureVerifier, SignerPayload, ValidationError,
    },
    status_tracker::{LogKind, StatusTracker},
    Context,
};

/// The unsecured credential and signer payload from the `success.jpg` ICA
/// fixture, ready to be reissued and signed by a test key.
struct ReissuableCredential {
    signer_payload: SignerPayload,
    credential: serde_json::Value,
}

impl ReissuableCredential {
    async fn from_success_fixture() -> Self {
        let test_image = include_bytes!("../fixtures/claim_aggregation/ica_validation/success.jpg");
        let mut test_image = Cursor::new(test_image);

        let reader = crate::identity::tests::read_manifest("image/jpeg", &mut test_image).await;
        let manifest = reader.active_manifest().unwrap();

        let mut st = StatusTracker::default();
        let ia: IdentityAssertion = IdentityAssertion::from_manifest(manifest, &mut st)
            .next()
            .unwrap()
            .unwrap();

        let sign1 = CoseSign1::from_tagged_slice(&ia.signature).unwrap();
        let credential = serde_json::from_slice(&sign1.payload.unwrap()).unwrap();

        Self {
            signer_payload: ia.signer_payload,
            credential,
        }
    }

    /// Returns a tagged `COSE_Sign1` that secures this credential as issued by
    /// `issuer`, with `alg` in its protected header. `sign` computes the
    /// signature over the `Sig_structure` bytes.
    fn sign(
        &self,
        issuer: &str,
        alg: iana::Algorithm,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let mut credential = self.credential.clone();
        credential["issuer"] = issuer.into();

        let protected = HeaderBuilder::new()
            .algorithm(alg)
            .content_type("application/vc".to_string())
            .build();

        CoseSign1Builder::new()
            .protected(protected)
            .payload(serde_json::to_vec(&credential).unwrap())
            .create_signature(b"", sign)
            .build()
            .to_tagged_vec()
            .unwrap()
    }

    /// Checks `signature` with both the synchronous and asynchronous verifier,
    /// asserts that the two agree, and returns the result with the validation
    /// statuses that were logged.
    async fn check(
        &self,
        context: &Context,
        signature: &[u8],
    ) -> (
        Result<IcaCredential, ValidationError<IcaValidationError>>,
        Vec<(LogKind, String)>,
    ) {
        let isv = IcaSignatureVerifier::new(context);

        let mut sync_st = StatusTracker::default();
        let sync_result = isv.check_signature(&self.signer_payload, signature, &mut sync_st);

        let mut async_st = StatusTracker::default();
        let async_result = isv
            .check_signature_async(&self.signer_payload, signature, &mut async_st)
            .await;

        assert_eq!(
            sync_result.as_ref().err(),
            async_result.as_ref().err(),
            "sync and async verifiers disagree"
        );
        assert_eq!(statuses(&sync_st), statuses(&async_st));

        (async_result, statuses(&async_st))
    }
}

/// The kind and validation status of each item in `st`.
fn statuses(st: &StatusTracker) -> Vec<(LogKind, String)> {
    st.logged_items()
        .iter()
        .map(|li| {
            (
                li.kind.clone(),
                li.validation_status
                    .clone()
                    .unwrap_or_default()
                    .into_owned(),
            )
        })
        .collect()
}

/// A context that trusts exactly `issuer`.
fn context_trusting(issuer: &str) -> Context {
    let mut settings = crate::settings::Settings::default();
    add_cawg_ica_issuers(&mut settings, &[issuer]);
    Context::new().with_settings(settings).unwrap()
}

fn credential_valid() -> Vec<(LogKind, String)> {
    vec![(LogKind::Success, "cawg.ica.credential_valid".to_owned())]
}

/// The P-256 test signing key, and its public key as the `x` and `y` JWK
/// members.
struct P256Key {
    signer: Box<dyn RawSigner + Send + Sync>,
    public_key_der: Vec<u8>,
    x: String,
    y: String,
}

impl P256Key {
    fn new() -> Self {
        let (cert_chain, private_key) = cert_chain_and_private_key_for_alg(SigningAlg::Es256);

        let certs = crate::crypto::cert_chain_pem_to_der(&cert_chain).unwrap();
        let (_, cert) = X509Certificate::from_der(&certs[0]).unwrap();

        // An uncompressed point: 0x04 || x || y.
        let point = &cert.public_key().subject_public_key.data;
        assert_eq!(point.len(), 65);
        assert_eq!(point[0], 0x04);

        Self {
            signer: c2pa_raw_crypto::signer_from_private_key(&private_key, SigningAlg::Es256)
                .unwrap(),
            public_key_der: cert.public_key().raw.to_vec(),
            x: BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]),
            y: BASE64_URL_SAFE_NO_PAD.encode(&point[33..65]),
        }
    }

    /// The public key as a JWK with only the required members.
    fn jwk(&self) -> String {
        format!(
            r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}"#,
            self.x, self.y
        )
    }

    /// Signs with ES256, giving the `r || s` signature that COSE uses.
    fn sign(&self) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
        move |data| {
            let signature = self.signer.sign(data).unwrap();
            assert_eq!(signature.len(), 64);
            signature
        }
    }
}

/// A deterministic Ed25519 test key and its public key as a JWK.
fn ed25519_key() -> (ed25519_dalek::SigningKey, String) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);

    let jwk = format!(
        r#"{{"kty":"OKP","crv":"Ed25519","x":"{}"}}"#,
        BASE64_URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
    );

    (key, jwk)
}

fn ed25519_sign(key: &ed25519_dalek::SigningKey) -> impl FnOnce(&[u8]) -> Vec<u8> + '_ {
    move |data| {
        use ed25519_dalek::Signer;
        key.sign(data).to_bytes().to_vec()
    }
}

/// The `did:jwk` DID for `jwk`.
fn did_jwk(jwk: &str) -> String {
    format!("did:jwk:{}", BASE64_URL_SAFE_NO_PAD.encode(jwk))
}

/// The `did:web` DID that [`DidWebResolver`] serves a document for.
fn did_web() -> String {
    format!("did:web:{TEST_MOCK_DOMAIN}")
}

/// Serves, in process, a `did:web` DID document whose only assertion method
/// is `jwk`. This keeps the tests hermetic on every target, including WASM.
struct DidWebResolver {
    did_doc: String,
}

impl DidWebResolver {
    fn new(jwk: &str) -> Self {
        let did = did_web();

        Self {
            did_doc: format!(
                r##"{{
                    "@context": "https://www.w3.org/ns/did/v1",
                    "id": "{did}",
                    "assertionMethod": [{{
                        "id": "{did}#key-0",
                        "type": "JsonWebKey",
                        "controller": "{did}",
                        "publicKeyJwk": {jwk}
                    }}]
                }}"##
            ),
        }
    }

    fn response(
        &self,
        request: &http::Request<Vec<u8>>,
    ) -> Result<http::Response<Box<dyn Read>>, HttpResolverError> {
        assert_eq!(
            request.uri().path(),
            "/.well-known/did.json",
            "unexpected did:web request"
        );

        Ok(http::Response::builder()
            .status(200)
            .header("content-type", "application/did+json")
            .body(Box::new(Cursor::new(self.did_doc.clone().into_bytes())) as Box<dyn Read>)
            .unwrap())
    }
}

impl SyncHttpResolver for DidWebResolver {
    fn http_resolve(
        &self,
        request: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Box<dyn Read>>, HttpResolverError> {
        self.response(&request)
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
impl AsyncHttpResolver for DidWebResolver {
    async fn http_resolve_async(
        &self,
        request: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Box<dyn Read>>, HttpResolverError> {
        self.response(&request)
    }
}

/// A context that trusts `did:web` issuer [`did_web`] and resolves it to a
/// DID document holding `jwk`.
fn context_for_did_web(jwk: &str) -> Context {
    context_trusting(&did_web())
        .with_resolver(DidWebResolver::new(jwk))
        .with_resolver_async(DidWebResolver::new(jwk))
}

fn signature_mismatch() -> Vec<(LogKind, String)> {
    vec![(LogKind::Failure, "cawg.ica.signature_mismatch".to_owned())]
}

#[c2pa_test_async]
async fn es256_did_jwk() {
    let key = P256Key::new();
    let issuer = did_jwk(&key.jwk());

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::ES256, key.sign());

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert_eq!(result.unwrap().issuer.as_str(), issuer);
    assert_eq!(statuses, credential_valid());
}

#[c2pa_test_async]
async fn es256_did_web() {
    let key = P256Key::new();
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}","alg":"ES256"}}"#,
        key.x, key.y
    );

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&did_web(), iana::Algorithm::ES256, key.sign());

    let (result, statuses) = fixture.check(&context_for_did_web(&jwk), &signature).await;

    assert_eq!(result.unwrap().issuer.as_str(), did_web());
    assert_eq!(statuses, credential_valid());
}

#[c2pa_test_async]
async fn eddsa_still_verifies() {
    let (key, jwk) = ed25519_key();

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&did_web(), iana::Algorithm::EdDSA, ed25519_sign(&key));

    let (result, statuses) = fixture.check(&context_for_did_web(&jwk), &signature).await;

    assert!(result.is_ok());
    assert_eq!(statuses, credential_valid());
}

#[c2pa_test_async]
async fn es256_tampered_signature() {
    let key = P256Key::new();
    let issuer = did_jwk(&key.jwk());

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::ES256, |data| {
        let mut signature = key.sign()(data);
        signature[10] ^= 0x01;
        signature
    });

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert!(result.is_ok());
    assert_eq!(statuses, signature_mismatch());
}

#[c2pa_test_async]
async fn es256_tampered_credential() {
    let key = P256Key::new();
    let issuer = did_jwk(&key.jwk());

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::ES256, key.sign());

    // Change the payload after signing.
    let mut sign1 = CoseSign1::from_tagged_slice(&signature).unwrap();
    let mut credential: serde_json::Value =
        serde_json::from_slice(sign1.payload.as_ref().unwrap()).unwrap();
    let tampered_valid_from = "2021-02-03T04:05:06Z";
    assert_ne!(credential["validFrom"], tampered_valid_from);
    credential["validFrom"] = tampered_valid_from.into();
    sign1.payload = Some(serde_json::to_vec(&credential).unwrap());
    let signature = sign1.to_tagged_vec().unwrap();

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert!(result.is_ok());
    assert_eq!(statuses, signature_mismatch());
}

#[c2pa_test_async]
async fn es256_der_signature() {
    // COSE carries an ECDSA signature as `r || s` (RFC 9053 §2.1). The same
    // signature in DER must be rejected, even though the underlying validator
    // accepts that form.
    let key = P256Key::new();
    let issuer = did_jwk(&key.jwk());

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::ES256, |data| {
        p1363_to_der(&key.sign()(data))
    });

    let sign1 = CoseSign1::from_tagged_slice(&signature).unwrap();
    assert!(c2pa_raw_crypto::ec_utils::parse_ec_der_sig(&sign1.signature).is_some());

    c2pa_raw_crypto::validator_for_signing_alg(SigningAlg::Es256)
        .unwrap()
        .validate(&sign1.signature, &sign1.tbs_data(b""), &key.public_key_der)
        .unwrap();

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert!(result.is_ok());
    assert_eq!(statuses, signature_mismatch());
}

/// Re-encodes a P-256 `r || s` signature as a DER `ECDSA-Sig-Value`.
fn p1363_to_der(signature: &[u8]) -> Vec<u8> {
    fn der_integer(value: &[u8]) -> Vec<u8> {
        let leading_zeros = value.iter().take_while(|b| **b == 0).count();
        let value = &value[leading_zeros.min(value.len() - 1)..];

        let mut integer = vec![0x02];
        if value[0] & 0x80 != 0 {
            integer.push(u8::try_from(value.len() + 1).unwrap());
            integer.push(0x00);
        } else {
            integer.push(u8::try_from(value.len()).unwrap());
        }
        integer.extend_from_slice(value);
        integer
    }

    let (r, s) = signature.split_at(32);
    let sequence = [der_integer(r), der_integer(s)].concat();

    [vec![0x30, u8::try_from(sequence.len()).unwrap()], sequence].concat()
}

#[c2pa_test_async]
async fn es256_signature_with_ed25519_key() {
    // The protected header says ES256 but the issuer's key is Ed25519.
    let (ed25519_key, jwk) = ed25519_key();
    let p256_key = P256Key::new();

    let fixture = ReissuableCredential::from_success_fixture().await;

    for sign in [
        Box::new(p256_key.sign()) as Box<dyn FnOnce(&[u8]) -> Vec<u8> + '_>,
        Box::new(ed25519_sign(&ed25519_key)),
    ] {
        let signature = fixture.sign(&did_web(), iana::Algorithm::ES256, sign);

        let (result, statuses) = fixture.check(&context_for_did_web(&jwk), &signature).await;

        assert!(result.is_ok());
        assert_eq!(statuses, signature_mismatch());
    }
}

#[c2pa_test_async]
async fn eddsa_signature_with_p256_key() {
    // The protected header says EdDSA but the issuer's key is P-256.
    let key = P256Key::new();
    let issuer = did_jwk(&key.jwk());
    let (ed25519_key, _) = ed25519_key();

    let fixture = ReissuableCredential::from_success_fixture().await;

    for sign in [
        Box::new(key.sign()) as Box<dyn FnOnce(&[u8]) -> Vec<u8> + '_>,
        Box::new(ed25519_sign(&ed25519_key)),
    ] {
        let signature = fixture.sign(&issuer, iana::Algorithm::EdDSA, sign);

        let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

        assert!(result.is_ok());
        assert_eq!(statuses, signature_mismatch());
    }
}

#[c2pa_test_async]
async fn es256_with_key_for_another_alg() {
    // The P-256 key in the DID document names EdDSA as its algorithm, so an
    // otherwise valid ES256 signature made with it is not accepted.
    let key = P256Key::new();
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}","alg":"EdDSA"}}"#,
        key.x, key.y
    );

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&did_web(), iana::Algorithm::ES256, key.sign());

    let (result, statuses) = fixture.check(&context_for_did_web(&jwk), &signature).await;

    assert!(result.is_ok());
    assert_eq!(statuses, signature_mismatch());
}

#[c2pa_test_async]
async fn es256_with_unsupported_curve() {
    let key = P256Key::new();
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-384","x":"{}","y":"{}"}}"#,
        key.x, key.y
    );
    let issuer = did_jwk(&jwk);

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::ES256, key.sign());

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert!(result.is_ok());
    assert_eq!(
        statuses,
        vec![(LogKind::Failure, "cawg.ica.invalid_did_document".to_owned())]
    );
}

#[c2pa_test_async]
async fn es256_with_malformed_coordinates() {
    let key = P256Key::new();

    // `x` is one byte short.
    let short_x = BASE64_URL_SAFE_NO_PAD.encode([0x01; 31]);
    let short_x_jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","x":"{short_x}","y":"{}"}}"#,
        key.y
    );

    // `x` and `y` have the right length but are not a point on the curve.
    let not_on_curve = BASE64_URL_SAFE_NO_PAD.encode([0x01; 32]);
    let off_curve_jwk =
        format!(r#"{{"kty":"EC","crv":"P-256","x":"{not_on_curve}","y":"{not_on_curve}"}}"#);

    let fixture = ReissuableCredential::from_success_fixture().await;

    for (jwk, expected) in [
        (short_x_jwk, "cawg.ica.invalid_did_document"),
        (off_curve_jwk, "cawg.ica.signature_mismatch"),
    ] {
        let issuer = did_jwk(&jwk);
        let signature = fixture.sign(&issuer, iana::Algorithm::ES256, key.sign());

        let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

        assert!(result.is_ok());
        assert_eq!(statuses, vec![(LogKind::Failure, expected.to_owned())]);
    }
}

#[c2pa_test_async]
async fn unsupported_algorithms() {
    // CAWG identity allows these algorithms, but this verifier doesn't support
    // them yet.
    let key = P256Key::new();
    let issuer = did_jwk(&key.jwk());

    let fixture = ReissuableCredential::from_success_fixture().await;

    for alg in [
        iana::Algorithm::ES384,
        iana::Algorithm::ES512,
        iana::Algorithm::PS256,
    ] {
        let signature = fixture.sign(&issuer, alg, key.sign());

        let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

        assert_eq!(
            result.unwrap_err(),
            ValidationError::SignatureError(IcaValidationError::UnsupportedSignatureType(format!(
                "Assigned({alg:?})"
            )))
        );
        assert_eq!(
            statuses,
            vec![(LogKind::Failure, "cawg.ica.invalid_alg".to_owned())]
        );
    }
}

#[c2pa_test_async]
async fn unpadded_did_jwk() {
    // A did:jwk identifier is the JWK in base64url without padding; DID syntax
    // doesn't allow `=`. This JWK is 79 bytes long, so standard base64url
    // would pad it.
    let (key, jwk) = ed25519_key();
    assert_ne!(jwk.len() % 3, 0);

    let issuer = did_jwk(&jwk);
    assert!(!issuer.ends_with('='));

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::EdDSA, ed25519_sign(&key));

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert_eq!(result.unwrap().issuer.as_str(), issuer);
    assert_eq!(statuses, credential_valid());
}

#[c2pa_test_async]
async fn padded_did_jwk() {
    // Padded identifiers, which this verifier has always accepted, still
    // verify.
    let (key, jwk) = ed25519_key();
    let issuer = format!("did:jwk:{}", BASE64_URL_SAFE.encode(&jwk));
    assert!(issuer.ends_with('='));

    let fixture = ReissuableCredential::from_success_fixture().await;
    let signature = fixture.sign(&issuer, iana::Algorithm::EdDSA, ed25519_sign(&key));

    let (result, statuses) = fixture.check(&context_trusting(&issuer), &signature).await;

    assert_eq!(result.unwrap().issuer.as_str(), issuer);
    assert_eq!(statuses, credential_valid());
}
