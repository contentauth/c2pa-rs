// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

#![deny(deprecated)]
#![allow(clippy::unwrap_used)]

use c2pa::pki::x509::{
    CertificateProfileError, CertificateTrustError, CertificateTrustPolicy,
    InvalidCertificateError, TrustAnchor, TrustAnchorType,
};
use c2pa_macros::c2pa_test_async;
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
use wasm_bindgen_test::wasm_bindgen_test;

#[test]
#[allow(
    deprecated,
    reason = "Verify low-level policy compatibility during SDK 0.93."
)]
fn canonical_policy_getters_expose_the_existing_anchor_type() {
    let mut policy = CertificateTrustPolicy::new();
    let root = include_bytes!("fixtures/crypto/raw_signature/test_cert_root_bundle.pem");

    for (kind, uri) in [
        (TrustAnchorType::Manifest, "urn:manifest"),
        (TrustAnchorType::TSA, "urn:tsa"),
        (TrustAnchorType::CAWG, "urn:cawg"),
    ] {
        policy
            .add_trust_anchors(root, uri, kind, Some("1.2.3.4".into()))
            .unwrap();
    }

    for (anchors, kind, uri) in [
        (
            policy.signing_trust_anchors(),
            TrustAnchorType::Manifest,
            "urn:manifest",
        ),
        (policy.tsa_trust_anchors(), TrustAnchorType::TSA, "urn:tsa"),
        (
            policy.cawg_trust_anchors(),
            TrustAnchorType::CAWG,
            "urn:cawg",
        ),
    ] {
        let anchor: &TrustAnchor = anchors[0];
        assert_eq!(anchors.len(), 1);
        assert!(!anchor.trust_anchor_ders.is_empty());
        assert_eq!(anchor.trust_anchor_uri, uri);
        assert_eq!(anchor.trust_anchor_type, kind);
        assert_eq!(anchor.trust_config.as_deref(), Some("1.2.3.4"));
        assert_eq!(*anchor, anchor.clone());
    }
}

#[c2pa_test_async]
#[allow(
    deprecated,
    reason = "Verify low-level policy compatibility during SDK 0.93."
)]
async fn canonical_passthrough_preserves_sync_and_async_contracts() {
    let policy = CertificateTrustPolicy::passthrough();
    let expected = Ok((TrustAnchorType::NoCheck, String::new()));

    assert_eq!(policy.check_certificate_trust(&[], &[0], None), expected);
    assert_eq!(
        policy.check_certificate_trust_async(&[], &[0], None).await,
        expected
    );
    assert_eq!(
        policy.check_certificate_trust_for(Some(TrustAnchorType::TSA), &[], &[0], None),
        expected
    );
    assert_eq!(
        policy
            .check_certificate_trust_for_async(Some(TrustAnchorType::CAWG), &[], &[0], None)
            .await,
        expected
    );
}

#[test]
#[allow(
    deprecated,
    reason = "Verify retained public aliases and getter return identity."
)]
fn legacy_paths_are_bidirectionally_identical_to_canonical_types() {
    use c2pa::crypto::cose as legacy;

    let old: legacy::CertificateTrustPolicy = CertificateTrustPolicy::new();
    let mut canonical: CertificateTrustPolicy = old;
    canonical
        .add_trust_anchors(
            include_bytes!("fixtures/crypto/raw_signature/test_cert_root_bundle.pem"),
            "urn:legacy",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();
    let old: legacy::CertificateTrustPolicy = canonical;
    let anchors: Vec<&TrustAnchor> = old.signing_trust_anchors();
    assert_eq!(anchors[0].trust_anchor_uri, "urn:legacy");

    let old_kind: legacy::TrustAnchorType = TrustAnchorType::TSA;
    let kind: TrustAnchorType = old_kind;
    let _: legacy::TrustAnchorType = kind;

    let old_error: legacy::CertificateTrustError = CertificateTrustError::InvalidEku;
    let error: CertificateTrustError = old_error;
    let roundtrip: legacy::CertificateTrustError = error;
    assert_eq!(
        roundtrip.to_string(),
        "the certificate contains an invalid extended key usage (EKU) value"
    );

    let old_error: legacy::InvalidCertificateError = CertificateTrustPolicy::new()
        .add_trust_anchors(
            b"-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----",
            "urn:bad",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap_err();
    let error: InvalidCertificateError = old_error;
    let roundtrip: legacy::InvalidCertificateError = error;
    assert!(roundtrip
        .to_string()
        .starts_with("Unable to parse certificate list: "));

    let old_error: legacy::CertificateProfileError = CertificateProfileError::InvalidEku;
    let error: CertificateProfileError = old_error;
    let _: legacy::CertificateProfileError = error;
}

#[test]
fn profile_error_retains_its_contentauth_pki_identity_and_sdk_conversion() {
    let error: CertificateProfileError =
        contentauth_pki::x509::profile::CertificateProfileError::InvalidEku;
    let same: contentauth_pki::x509::profile::CertificateProfileError = error;
    let sdk_error: c2pa::Error = same.into();
    assert!(matches!(
        sdk_error,
        c2pa::Error::CertificateProfileError(CertificateProfileError::InvalidEku)
    ));
}
