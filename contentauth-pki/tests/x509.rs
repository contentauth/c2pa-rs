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

use std::collections::HashSet;

use ::time::OffsetDateTime;
use contentauth_pki::x509::{
    chain::{AnchorList, ChainError, ParsedChain},
    eku::Eku,
    profile::{CertificateProfileError, ProfilePolicy},
    ParsedCertificate,
};
use x509_cert::{
    der::{
        asn1::{ObjectIdentifier, OctetString},
        Decode as DerDecode, Encode as DerEncode,
    },
    Certificate,
};
use x509_parser::prelude::*;

fn certificates() -> Vec<Vec<u8>> {
    ::pem::parse_many(include_bytes!("fixtures/certs/ed25519.pub"))
        .unwrap()
        .into_iter()
        .map(|pem| pem.into_contents())
        .collect()
}

#[test]
fn candidate_ordering_preserves_names_duplicates_cycles_and_untrusted_inputs() {
    let template = Certificate::from_der(&certificates()[0]).unwrap();
    let cert = |subject: &str, issuer: &str| {
        let mut certificate = template.clone();
        certificate.tbs_certificate.subject = subject.parse().unwrap();
        certificate.tbs_certificate.issuer = issuer.parse().unwrap();

        certificate.to_der().unwrap()
    };

    // Names are deliberately changed without resigning: ordering is not issuance.
    let leaf = cert("CN=leaf", "CN=intermediate");
    let intermediate = cert("CN=intermediate", "CN=root");
    let root = cert("CN=root", "CN=root");
    let unrelated = cert("CN=unrelated", "CN=unrelated");
    let supplied = [&root, &unrelated, &intermediate, &root];
    let ordered = ParsedCertificate::from_der(&leaf)
        .unwrap()
        .candidate_chain(supplied.map(|der| ParsedCertificate::from_der(der).unwrap()));

    assert_eq!(
        ordered
            .certificates()
            .map(ParsedCertificate::certificate_der)
            .collect::<Vec<_>>(),
        [&leaf, &intermediate, &root, &root].map(Vec::as_slice)
    );
    assert!(!ordered
        .leaf()
        .is_issued_by(ordered.certificates().nth(1).unwrap()));
    assert_eq!(
        ParsedCertificate::from_der(&leaf)
            .unwrap()
            .candidate_chain([])
            .certificates()
            .count(),
        1
    );

    let a = cert("CN=a", "CN=b");
    let b = cert("CN=b", "CN=a");
    let ordered = ParsedCertificate::from_der(&a)
        .unwrap()
        .candidate_chain([ParsedCertificate::from_der(&b).unwrap()]);

    assert_eq!(ordered.certificates().count(), 2);
}

#[test]
fn issuer_discovery_is_ordered_lazy_and_does_not_authenticate_candidates() {
    let chain = certificates();
    let leaf = ParsedCertificate::from_der(&chain[0]).unwrap();
    let mut wrong_key = Certificate::from_der(&chain[1]).unwrap();
    wrong_key.tbs_certificate.subject_public_key_info = Certificate::from_der(&chain[0])
        .unwrap()
        .tbs_certificate
        .subject_public_key_info;

    let wrong_key = wrong_key.to_der().unwrap();
    let candidates = [&[0xde, 0xad][..], chain[0].as_slice(), &wrong_key]
        .into_iter()
        .chain(std::iter::once_with(|| {
            panic!("must stop at the first name match")
        }));

    let candidate = leaf.issuer_candidate(candidates).unwrap();
    assert_eq!(candidate.certificate_der(), wrong_key);
    assert!(!leaf.is_issued_by(&candidate));
    assert!(leaf
        .issuer_candidate([chain[1].as_slice()])
        .is_some_and(|issuer| leaf.is_issued_by(&issuer)));

    assert!(leaf.issuer_candidate([]).is_none());
    assert!(leaf.issuer_candidate([chain[0].as_slice()]).is_none());
}

#[test]
fn issuer_discovery_keeps_strict_and_legacy_trailing_der_separate() {
    let chain = certificates();
    let leaf = ParsedCertificate::from_der(&chain[0]).unwrap();
    let mut trailing_issuer = chain[1].clone();
    trailing_issuer.extend_from_slice(&[0xde, 0xad]);
    let candidates = [trailing_issuer.as_slice(), chain[1].as_slice()];

    assert_eq!(
        leaf.issuer_candidate(candidates).unwrap().certificate_der(),
        chain[1]
    );

    #[cfg(feature = "sdk-compat")]
    {
        let legacy = contentauth_pki::sdk_compat::parse_certificate(&chain[0]).unwrap();
        assert_eq!(
            legacy
                .issuer_candidate(candidates)
                .unwrap()
                .certificate_der(),
            trailing_issuer
        );
    }
}

fn policy<'a>(allowed: &'a HashSet<Eku>, required: &'a HashSet<Eku>) -> ProfilePolicy<'a> {
    ProfilePolicy {
        allowed_ekus: allowed,
        mandatory_ekus: required,
        allow_email_protection_when_empty: true,
        allow_specialty_purposes: true,
        end_entity: true,
    }
}

fn signing_time(der: &[u8]) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(
        X509Certificate::from_der(der)
            .unwrap()
            .1
            .validity()
            .not_before
            .timestamp(),
    )
    .unwrap()
}

fn with_ekus(der: &[u8], purposes: &[&[u32]]) -> Vec<u8> {
    let mut certificate: Certificate = DerDecode::from_der(der).unwrap();
    let eku_oid = ObjectIdentifier::new("2.5.29.37").unwrap();

    let purposes: Vec<_> = purposes
        .iter()
        .map(|oid| {
            ObjectIdentifier::new(&oid.iter().map(u32::to_string).collect::<Vec<_>>().join("."))
                .unwrap()
        })
        .collect();

    certificate
        .tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|extension| extension.extn_id == eku_oid)
        .unwrap()
        .extn_value = OctetString::new(DerEncode::to_der(&purposes).unwrap()).unwrap();

    DerEncode::to_der(&certificate).unwrap()
}

#[test]
fn certificate_signatures_cover_existing_key_families() {
    for pem in [
        include_bytes!("fixtures/certs/ed25519.pub").as_slice(),
        include_bytes!("fixtures/certs/es256.pub").as_slice(),
        include_bytes!("fixtures/certs/es384.pub").as_slice(),
        include_bytes!("fixtures/certs/es512.pub").as_slice(),
        include_bytes!("fixtures/certs/ps256.pub").as_slice(),
        include_bytes!("fixtures/certs/rs256.pub").as_slice(),
    ] {
        let chain: Vec<_> = ::pem::parse_many(pem)
            .unwrap()
            .into_iter()
            .map(|pem| pem.into_contents())
            .collect();

        let context = ParsedChain::from_der(&chain[0], &chain).unwrap();

        assert!(context.verify_chain_signatures().is_ok());
    }
}

#[test]
fn signature_profile_and_anchor_association_are_independent() {
    let mut chain = certificates();

    let empty = HashSet::new();
    let policy = policy(&empty, &empty);
    let time = signing_time(&chain[0]);
    let anchors = vec![chain.last().unwrap().clone()];
    let anchors = AnchorList::from_der(&anchors);

    let context = ParsedChain::from_der(&chain[0], &chain).unwrap();
    assert!(context.verify_chain_signatures().is_ok());

    let profile_valid = {
        let local_ekus = HashSet::new();

        let local_policy = ProfilePolicy {
            allowed_ekus: &local_ekus,
            mandatory_ekus: &local_ekus,
            ..policy
        };

        local_policy
            .check_certificate(context.leaf(), time)
            .unwrap()
    };

    assert_eq!(profile_valid.certificate_der(), chain[0]);

    let association = context.validate_chain_to_anchors(&anchors, time).unwrap();

    assert!(std::ptr::eq(association.anchors(), &anchors));

    // The same valid signatures establish no association with an unrelated set.
    let other = ::pem::parse(include_bytes!("fixtures/certs/ca_authorization_root.pub"))
        .unwrap()
        .into_contents();

    assert_eq!(
        context
            .validate_chain_to_anchors(&AnchorList::from_der(&[other]), time)
            .unwrap_err()
            .kind,
        ChainError::NoAnchorAssociation,
    );

    let expired = OffsetDateTime::from_unix_timestamp(
        X509Certificate::from_der(&chain[0])
            .unwrap()
            .1
            .validity()
            .not_after
            .timestamp()
            + 1,
    )
    .unwrap();

    let certificate = ParsedCertificate::from_der(&chain[0]).unwrap();

    assert_eq!(
        policy
            .check_certificate(&certificate, expired)
            .unwrap_err()
            .kind,
        CertificateProfileError::CertificateNotValidAtTime,
    );

    assert!(context.verify_chain_signatures().is_ok());

    *chain[0].last_mut().unwrap() ^= 1;
    let context = ParsedChain::from_der(&chain[0], &chain).unwrap();
    let certificate = ParsedCertificate::from_der(&chain[0]).unwrap();

    assert!(policy.check_certificate(&certificate, time).is_ok());

    assert_eq!(
        context.verify_chain_signatures().unwrap_err().kind,
        ChainError::SignatureMismatch,
    );

    assert!(context.validate_chain_to_anchors(&anchors, time).is_err());
}

#[test]
#[cfg(not(target_arch = "wasm32"))]
fn shared_chain_and_anchor_list_support_concurrent_evaluation() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<ParsedCertificate<'_>>();
    assert_send_sync::<ParsedChain<'_>>();
    assert_send_sync::<AnchorList<'_>>();
    assert_send_sync::<contentauth_pki::x509::chain::SignatureVerifiedChain<'_, '_>>();
    assert_send_sync::<contentauth_pki::x509::chain::AnchorAssociation<'_, '_, '_, '_>>();
    assert_send_sync::<contentauth_pki::x509::profile::ProfileValidCertificate<'_, '_>>();
    assert_send_sync::<contentauth_pki::timestamp::verification::ParsedTimestamp>();
    assert_send_sync::<contentauth_pki::timestamp::verification::SignatureVerifiedTimestamp<'_>>();
    assert_send_sync::<contentauth_pki::timestamp::verification::VerifiedTimestamp<'_>>();

    let chain = certificates();
    let context = ParsedChain::from_der(&chain[0], &chain).unwrap();
    let anchor_ders = vec![chain.last().unwrap().clone()];
    let anchors = AnchorList::from_der(&anchor_ders);
    let time = signing_time(&chain[0]);
    let original_ders = anchor_ders.as_slice();

    std::thread::scope(|scope| {
        for _ in 0..4 {
            let context = &context;
            let anchors = &anchors;

            scope.spawn(move || {
                for _ in 0..8 {
                    let signatures = context.verify_chain_signatures().unwrap();
                    let association = context.validate_chain_to_anchors(anchors, time).unwrap();

                    assert!(std::ptr::eq(signatures.context(), association.context()));
                    assert!(std::ptr::eq(association.anchors(), anchors));
                    assert!(std::ptr::eq(anchors.certificate_ders(), original_ders));
                }
            });
        }
    });
}

#[test]
fn anchor_lists_preserve_empty_malformed_and_ordered_input_behavior() {
    let chain = certificates();
    let context = ParsedChain::from_der(&chain[0], &chain).unwrap();
    let time = signing_time(&chain[0]);
    let valid_ders = vec![chain.last().unwrap().clone()];
    let valid = AnchorList::from_der(&valid_ders);

    assert_eq!(
        context
            .validate_chain_to_anchors(&AnchorList::from_der(&[]), time)
            .unwrap_err()
            .kind,
        ChainError::NoAnchorAssociation
    );

    for ders in [
        vec![vec![0]],
        vec![vec![0], valid_ders[0].clone()],
        vec![valid_ders[0].clone(), vec![0]],
    ] {
        let anchors = AnchorList::from_der(&ders);
        let result = context.validate_chain_to_anchors(&anchors, time);

        #[cfg(feature = "rust_native_crypto")]
        if ders.len() == 1 {
            assert_eq!(result.unwrap_err().kind, ChainError::NoAnchorAssociation);
        } else {
            assert!(result.is_ok());
        }

        #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
        assert!(matches!(
            result.unwrap_err().kind,
            ChainError::CryptoLibraryError(_)
        ));

        // A failed parse/evaluation must leave the shared lock usable, and
        // must not contaminate the separately reusable valid anchor list.
        assert!(context.verify_chain_signatures().is_ok());
        assert!(context.validate_chain_to_anchors(&valid, time).is_ok());
    }
}

#[test]
fn constructor_failures_release_backend_resources_before_later_checks() {
    let chain = certificates();

    for (leaf, intermediates) in [
        (&[0][..], chain.clone()),
        (chain[0].as_slice(), vec![vec![0]]),
    ] {
        let error = ParsedChain::from_der(leaf, &intermediates).unwrap_err();

        #[cfg(feature = "rust_native_crypto")]
        assert_eq!(error.kind, ChainError::InvalidCertificate);

        #[cfg(all(feature = "openssl", not(feature = "rust_native_crypto")))]
        assert!(matches!(error.kind, ChainError::CryptoLibraryError(_)));

        let context = ParsedChain::from_der(&chain[0], &chain).unwrap();
        let anchor_ders = vec![chain.last().unwrap().clone()];
        let anchors = AnchorList::from_der(&anchor_ders);

        assert!(context.verify_chain_signatures().is_ok());
        assert!(context
            .validate_chain_to_anchors(&anchors, signing_time(&chain[0]))
            .is_ok());
    }
}

#[test]
fn explicit_role_constraints_do_not_redefine_identity_compatibility() {
    let chain = certificates();
    let time = signing_time(&chain[0]);
    let empty = HashSet::new();
    let timestamp = Eku::TIME_STAMPING;
    let ocsp = Eku::OCSP_SIGNING;
    let email = Eku::EMAIL_PROTECTION;

    for (oid, purpose) in [
        (&[1, 3, 6, 1, 5, 5, 7, 3, 8][..], timestamp.clone()),
        (&[1, 3, 6, 1, 5, 5, 7, 3, 9][..], ocsp.clone()),
    ] {
        let certificate = with_ekus(&chain[0], &[oid]);
        let certificate = ParsedCertificate::from_der(&certificate).unwrap();
        let required = HashSet::from([purpose]);
        let specialty = policy(&empty, &required);

        assert!(specialty.check_certificate(&certificate, time).is_ok());

        let other_required = HashSet::from([email.clone()]);

        assert_eq!(
            policy(&empty, &other_required)
                .check_certificate(&certificate, time)
                .unwrap_err()
                .kind,
            CertificateProfileError::InvalidEku,
        );

        assert_eq!(
            certificate.check_disallowed_ekus(&[timestamp.clone(), ocsp.clone()]),
            Err(CertificateProfileError::InvalidEku),
        );

        // The host's identity role deliberately does not add claim exclusions.
        assert!(policy(&empty, &empty)
            .check_certificate(&certificate, time)
            .is_ok());
    }
}

#[test]
fn host_eku_inputs_preserve_empty_explicit_alternate_and_mixed_rules() {
    let chain = certificates();
    let time = signing_time(&chain[0]);
    let empty = HashSet::new();
    let email = with_ekus(&chain[0], &[&[1, 3, 6, 1, 5, 5, 7, 3, 4]]);
    let email = ParsedCertificate::from_der(&email).unwrap();

    assert!(policy(&empty, &empty)
        .check_certificate(&email, time)
        .is_ok());

    let alternate_oid = Eku::new("1.3.6.1.4.1.62558.2.1").unwrap();
    let explicit = HashSet::from([alternate_oid]);

    assert!(policy(&explicit, &empty)
        .check_certificate(&email, time)
        .is_err());

    let alternate = with_ekus(&chain[0], &[&[1, 3, 6, 1, 4, 1, 62558, 2, 1]]);
    let alternate = ParsedCertificate::from_der(&alternate).unwrap();

    assert!(policy(&explicit, &empty)
        .check_certificate(&alternate, time)
        .is_ok());

    let additive = HashSet::from([
        Eku::EMAIL_PROTECTION,
        Eku::new("1.3.6.1.4.1.62558.2.1").unwrap(),
    ]);

    assert!(policy(&additive, &empty)
        .check_certificate(&email, time)
        .is_ok());

    assert!(policy(&additive, &empty)
        .check_certificate(&alternate, time)
        .is_ok());

    let all_required = additive.clone();

    assert_eq!(
        policy(&additive, &all_required)
            .check_certificate(&alternate, time)
            .unwrap_err()
            .kind,
        CertificateProfileError::InvalidEku,
    );

    let both = with_ekus(
        &chain[0],
        &[
            &[1, 3, 6, 1, 5, 5, 7, 3, 4],
            &[1, 3, 6, 1, 4, 1, 62558, 2, 1],
        ],
    );

    let both = ParsedCertificate::from_der(&both).unwrap();

    assert!(policy(&additive, &all_required)
        .check_certificate(&both, time)
        .is_ok());

    for purposes in [
        vec![&[2, 5, 29, 37, 0][..]],
        vec![
            &[1, 3, 6, 1, 5, 5, 7, 3, 8][..],
            &[1, 3, 6, 1, 5, 5, 7, 3, 4],
        ],
        vec![
            &[1, 3, 6, 1, 5, 5, 7, 3, 8][..],
            &[1, 3, 6, 1, 5, 5, 7, 3, 9],
        ],
    ] {
        let certificate = with_ekus(&chain[0], &purposes);
        let certificate = ParsedCertificate::from_der(&certificate).unwrap();

        assert!(policy(&additive, &empty)
            .check_certificate(&certificate, time)
            .is_err());
    }
}

#[test]
fn parsed_certificate_rejects_trailing_der_and_preserves_parse_diagnostics() {
    let error = ParsedCertificate::from_der(&[0x30, 0x00]).err().unwrap();

    assert_eq!(error.kind, CertificateProfileError::InvalidCertificate);
    assert_eq!(error.diagnostic, Some("certificate could not be parsed"));

    let chain = certificates();
    let mut der = chain[0].clone();
    der.extend_from_slice(&[0xff, 0x00]);

    let error = ParsedCertificate::from_der(&der).unwrap_err();
    assert_eq!(error.kind, CertificateProfileError::InvalidCertificate);
    assert_eq!(error.diagnostic, Some("certificate contains trailing DER"));
    assert!(ParsedChain::from_der(&chain[0], &[der.clone()]).is_err());
    assert!(
        ParsedChain::from_leaf(ParsedCertificate::from_der(&chain[0]).unwrap(), &[der],).is_err()
    );
}

#[test]
#[cfg(feature = "sdk-compat")]
fn sdk_compat_retains_trailing_der_and_original_signed_bytes() {
    let chain = certificates();
    let mut der = chain[0].clone();
    der.extend_from_slice(&[0xff, 0x00]);
    let certificate = contentauth_pki::sdk_compat::parse_certificate(&der).unwrap();
    let empty = HashSet::new();
    let policy = policy(&empty, &empty);

    assert_eq!(certificate.certificate_der(), der);
    assert!(certificate
        .check_disallowed_ekus(&[Eku::TIME_STAMPING, Eku::OCSP_SIGNING])
        .is_ok());

    let valid = policy
        .check_certificate(&certificate, signing_time(&der))
        .unwrap();

    assert_eq!(valid.certificate_der(), der);

    let context = ParsedChain::from_leaf(certificate, &chain[1..]).unwrap();
    assert_eq!(context.leaf().certificate_der(), der);
    assert!(context.verify_chain_signatures().is_ok());
}

#[test]
fn decoded_purposes_distinguish_absent_empty_and_invalid_extensions() {
    let chain = certificates();
    let first_custom = Eku::new("1.2.3.98765.4321").unwrap();
    let second_custom = Eku::new("1.2.3.4").unwrap();
    let der = with_ekus(
        &chain[0],
        &[
            &[1, 2, 3, 98765, 4321],
            &[1, 3, 6, 1, 5, 5, 7, 3, 9],
            &[2, 5, 29, 37, 0],
            &[1, 3, 6, 1, 5, 5, 7, 3, 4],
            &[1, 3, 6, 1, 5, 5, 7, 3, 1],
            &[1, 3, 6, 1, 5, 5, 7, 3, 2],
            &[1, 3, 6, 1, 5, 5, 7, 3, 3],
            &[1, 2, 3, 4],
            &[1, 3, 6, 1, 5, 5, 7, 3, 8],
        ],
    );
    let certificate = ParsedCertificate::from_der(&der).unwrap();
    assert_eq!(
        certificate.extended_key_usage().unwrap(),
        Some(vec![
            Eku::ANY,
            Eku::SERVER_AUTH,
            Eku::CLIENT_AUTH,
            Eku::CODE_SIGNING,
            Eku::EMAIL_PROTECTION,
            Eku::TIME_STAMPING,
            Eku::OCSP_SIGNING,
            first_custom,
            second_custom,
        ])
    );
    assert!(certificate.check_disallowed_ekus(&[Eku::ANY]).is_err());

    for mode in ["absent", "empty", "malformed", "duplicate"] {
        let mut certificate: Certificate = DerDecode::from_der(&chain[0]).unwrap();
        let extensions = certificate.tbs_certificate.extensions.as_mut().unwrap();
        let index = extensions
            .iter()
            .position(|extension| extension.extn_id.to_string() == "2.5.29.37")
            .unwrap();

        match mode {
            "absent" => {
                extensions.remove(index);
            }
            "empty" => extensions[index].extn_value = OctetString::new([0x30, 0x00]).unwrap(),
            "malformed" => extensions[index].extn_value = OctetString::new([0x05, 0x00]).unwrap(),
            "duplicate" => extensions.push(extensions[index].clone()),
            _ => unreachable!(),
        }

        let der = DerEncode::to_der(&certificate).unwrap();
        let parsed = ParsedCertificate::from_der(&der).unwrap();
        let expected = match mode {
            "absent" => Ok(None),
            "empty" => Ok(Some(Vec::new())),
            _ => Err(CertificateProfileError::InvalidCertificate),
        };
        assert_eq!(parsed.extended_key_usage(), expected, "{mode}");
    }
}

#[test]
fn explicit_typed_purposes_work_for_allowed_mandatory_forbidden_and_inspection() {
    let chain = certificates();
    let time = signing_time(&chain[0]);
    let empty = HashSet::new();

    for (purpose, oid) in [
        (Eku::SERVER_AUTH, &[1, 3, 6, 1, 5, 5, 7, 3, 1][..]),
        (Eku::CLIENT_AUTH, &[1, 3, 6, 1, 5, 5, 7, 3, 2][..]),
        (Eku::CODE_SIGNING, &[1, 3, 6, 1, 5, 5, 7, 3, 3][..]),
        (Eku::TIME_STAMPING, &[1, 3, 6, 1, 5, 5, 7, 3, 8][..]),
        (
            Eku::new("1.2.3.98765.4321").unwrap(),
            &[1, 2, 3, 98765, 4321][..],
        ),
    ] {
        let der = with_ekus(&chain[0], &[oid]);
        let certificate = ParsedCertificate::from_der(&der).unwrap();
        let selected = HashSet::from([purpose.clone()]);
        assert!(ProfilePolicy::new(&empty, &empty)
            .check_certificate(&certificate, time)
            .is_err());
        assert!(ProfilePolicy::new(&selected, &selected)
            .check_certificate(&certificate, time)
            .is_ok());
        assert!(certificate.has_eku(&purpose).unwrap());
        assert!(!certificate.has_eku(&Eku::EMAIL_PROTECTION).unwrap());
        assert_eq!(
            certificate.check_disallowed_ekus(&[purpose]),
            Err(CertificateProfileError::InvalidEku)
        );

        #[cfg(feature = "sdk-compat")]
        if oid.last().is_some_and(|arc| *arc <= 3) {
            let legacy = contentauth_pki::sdk_compat::parse_certificate(&der).unwrap();
            assert!(policy(&selected, &empty)
                .check_certificate(&legacy, time)
                .is_err());
            assert!(policy(&selected, &selected)
                .check_certificate(&legacy, time)
                .is_err());
        }
    }

    for malformed in ["", "not-an-oid", "1.2.x", "3.1.1"] {
        assert!(Eku::new(malformed).is_err());
    }
}

#[test]
fn validity_is_inclusive_at_second_resolution_and_results_bind_inputs() {
    let chain = certificates();
    let context = ParsedChain::from_der(&chain[0], &chain[1..]).unwrap();
    let anchors = vec![chain.last().unwrap().clone()];
    let anchors = AnchorList::from_der(&anchors);
    let selected = HashSet::from([Eku::EMAIL_PROTECTION]);
    let empty = HashSet::new();
    let policy = ProfilePolicy::new(&selected, &empty);
    let parsed = X509Certificate::from_der(&chain[0]).unwrap().1;

    for seconds in [
        parsed.validity().not_before.timestamp(),
        parsed.validity().not_after.timestamp(),
    ] {
        let time = OffsetDateTime::from_unix_timestamp(seconds).unwrap()
            + ::time::Duration::nanoseconds(999_999_999);

        let valid = policy.check_certificate(context.leaf(), time).unwrap();
        assert!(context.leaf().is_valid_at(time));

        assert_eq!(valid.validation_time(), time);
        assert_eq!(
            valid.certificate_der().as_ptr(),
            context.leaf().certificate_der().as_ptr()
        );
    }

    for seconds in [
        parsed.validity().not_before.timestamp() - 1,
        parsed.validity().not_after.timestamp() + 1,
    ] {
        assert!(!context
            .leaf()
            .is_valid_at(OffsetDateTime::from_unix_timestamp(seconds).unwrap()));

        let error = policy
            .check_certificate(
                context.leaf(),
                OffsetDateTime::from_unix_timestamp(seconds).unwrap(),
            )
            .unwrap_err();

        assert_eq!(
            error.kind,
            CertificateProfileError::CertificateNotValidAtTime
        );

        assert_eq!(error.diagnostic, Some("certificate expired"));
    }

    let time = signing_time(&chain[0]);
    let signatures = context.verify_chain_signatures().unwrap();
    let association = context.validate_chain_to_anchors(&anchors, time).unwrap();
    assert!(std::ptr::eq(signatures.context(), &context));
    assert!(std::ptr::eq(association.context(), &context));
    assert_eq!(association.validation_time(), time);
    assert_eq!(context.certificates().count(), chain.len());
}

#[test]
fn malformed_profile_inputs_have_explicit_diagnostics_in_existing_order() {
    let chain = ::pem::parse_many(include_bytes!("fixtures/certs/es256.pub"))
        .unwrap()
        .into_iter()
        .map(|pem| pem.into_contents())
        .collect::<Vec<_>>();

    let time = signing_time(&chain[0]);

    let selected = HashSet::from([Eku::EMAIL_PROTECTION]);
    let empty = HashSet::new();

    for (parameters, diagnostic) in [
        (None, "certificate missing EC curve parameters"),
        (
            Some(x509_cert::der::asn1::Any::from_der(&[0x05, 0x00]).unwrap()),
            "certificate unsupported EC curve",
        ),
    ] {
        let mut cert: Certificate = DerDecode::from_der(&chain[0]).unwrap();
        cert.tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters = parameters;
        let der = DerEncode::to_der(&cert).unwrap();
        let parsed = ParsedCertificate::from_der(&der).unwrap();

        let error = ProfilePolicy::new(&selected, &empty)
            .check_certificate(&parsed, time)
            .unwrap_err();

        assert_eq!(error.kind, CertificateProfileError::InvalidCertificate);

        assert_eq!(error.diagnostic, Some(diagnostic));
    }

    let mut cert: Certificate = DerDecode::from_der(&chain[0]).unwrap();
    let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();

    let eku = extensions
        .iter()
        .find(|extension| extension.extn_id.to_string() == "2.5.29.37")
        .unwrap()
        .clone();

    extensions.push(eku);

    let der = DerEncode::to_der(&cert).unwrap();
    let parsed = ParsedCertificate::from_der(&der).unwrap();

    let error = ProfilePolicy::new(&selected, &empty)
        .check_certificate(&parsed, time)
        .unwrap_err();

    assert_eq!(error.kind, CertificateProfileError::InvalidCertificate);

    assert_eq!(
        error.diagnostic,
        Some("certificate extended key usage is invalid or duplicated")
    );
}

#[test]
#[cfg(feature = "rust_native_crypto")]
fn path_linkage_is_distinct_from_cryptographic_signature_verification() {
    let chain = certificates();
    let mut issuer: Certificate = DerDecode::from_der(&chain[1]).unwrap();
    issuer.tbs_certificate.subject = "CN=Different issuer".parse().unwrap();
    let supplied = vec![chain[0].clone(), DerEncode::to_der(&issuer).unwrap()];
    let context = ParsedChain::from_der(&supplied[0], &supplied).unwrap();
    let anchors = vec![chain[1].clone()];
    let anchors = AnchorList::from_der(&anchors);
    assert!(context.verify_chain_signatures().is_ok());
    let error = context
        .validate_chain_to_anchors(&anchors, signing_time(&chain[0]))
        .unwrap_err();
    assert_eq!(error.kind, ChainError::NoAnchorAssociation);
    assert!(!error.diagnostic.is_empty());
    #[cfg(feature = "sdk-compat")]
    {
        let context = contentauth_pki::sdk_compat::parse_chain(&supplied[0], &supplied).unwrap();
        assert!(context
            .validate_chain_to_anchors(&anchors, signing_time(&chain[0]))
            .is_ok());
    }
}

#[test]
#[cfg(feature = "sdk-compat")]
fn strict_and_legacy_profile_pss_parameter_acceptance_are_separate() {
    let chain = ::pem::parse_many(include_bytes!("fixtures/certs/ps256.pub"))
        .unwrap()
        .into_iter()
        .map(|pem| pem.into_contents())
        .collect::<Vec<_>>();

    let mut cert: Certificate = DerDecode::from_der(&chain[0]).unwrap();

    let mut parameters =
        DerEncode::to_der(cert.signature_algorithm.parameters.as_ref().unwrap()).unwrap();

    // Fixtures use a short-form DER length; append an unsupported trailer.
    assert!(parameters[1] < 128);

    parameters[1] += 5;
    parameters.extend_from_slice(&[0xa3, 3, 2, 1, 2]);
    let parameters = x509_cert::der::asn1::Any::from_der(&parameters).unwrap();
    cert.signature_algorithm.parameters = Some(parameters.clone());
    cert.tbs_certificate.signature.parameters = Some(parameters);
    let der = DerEncode::to_der(&cert).unwrap();
    let strict = ParsedCertificate::from_der(&der).unwrap();
    let legacy = contentauth_pki::sdk_compat::parse_certificate(&der).unwrap();
    let empty = HashSet::new();
    let policy = policy(&empty, &empty);

    let error = policy
        .check_certificate(&strict, signing_time(&der))
        .unwrap_err();

    assert_eq!(error.kind, CertificateProfileError::InvalidCertificate);

    assert_eq!(
        error.diagnostic,
        Some("certificate RSA-PSS parameters are invalid")
    );
    assert!(policy
        .check_certificate(&legacy, signing_time(&der))
        .is_ok());

    let reused = contentauth_pki::sdk_compat::legacy_certificate(strict);

    assert_eq!(reused.certificate_der().as_ptr(), der.as_ptr());
    assert!(policy
        .check_certificate(&reused, signing_time(&der))
        .is_ok());
}

#[test]
#[cfg(all(feature = "sdk-compat", feature = "rust_native_crypto"))]
fn legacy_native_chain_rejections_keep_parsing_and_time_precedence() {
    let chain = certificates();
    let mut certificate: Certificate = DerDecode::from_der(&chain[0]).unwrap();
    certificate.signature_algorithm.oid = ObjectIdentifier::new("1.2.3.4").unwrap();

    let supplied = vec![
        DerEncode::to_der(&certificate).unwrap(),
        chain[1].clone(),
        vec![0],
    ];

    let context = contentauth_pki::sdk_compat::parse_chain(&supplied[0], &supplied).unwrap();
    let anchors = vec![chain.last().unwrap().clone()];
    let anchors = AnchorList::from_der(&anchors);
    assert_eq!(
        context
            .validate_chain_to_anchors(&anchors, signing_time(&supplied[0]))
            .unwrap_err()
            .kind,
        ChainError::InvalidCertificate
    );
    assert_eq!(
        contentauth_pki::sdk_compat::check_chain_at_legacy_time(&context, &anchors, i64::MAX)
            .unwrap_err()
            .kind,
        ChainError::InvalidCertificate
    );
    let context = contentauth_pki::sdk_compat::parse_chain(&chain[0], &chain).unwrap();
    assert_eq!(
        contentauth_pki::sdk_compat::check_chain_at_legacy_time(&context, &anchors, i64::MAX)
            .unwrap_err()
            .kind,
        ChainError::NoAnchorAssociation
    );
}
