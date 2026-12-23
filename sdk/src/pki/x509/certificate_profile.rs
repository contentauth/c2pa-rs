// Copyright 2022 Adobe. All rights reserved.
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

use std::borrow::Cow;

use contentauth_pki::x509::{
    eku::Eku,
    profile::{CertificateProfileError, ProfilePolicy},
    ParsedCertificate,
};
use web_time::SystemTime;

use crate::{
    crypto::asn1::rfc3161::TstInfo, log_item, pki::x509::CertificateTrustPolicy,
    status_tracker::StatusTracker, validation_results::validation_codes::*,
};

/// One authoritative certificate input; DER decoding remains lazy.
#[derive(Clone, Copy)]
pub(crate) enum CertificateInput<'a> {
    Der(&'a [u8]),
    Parsed(&'a ParsedCertificate<'a>),
}

/// The use of a certificate, independent of its trust-anchor association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CertificateRole {
    ClaimSigner,
    CawgIdentity,
    TimestampSigner,
    DelegatedOcspResponder,
}

impl CertificateRole {
    pub(crate) fn check_profile(
        self,
        input: CertificateInput<'_>,
        policy: &CertificateTrustPolicy,
        validation_log: &mut StatusTracker,
        timestamp: Option<&TstInfo>,
    ) -> Result<(), CertificateProfileError> {
        let mut policy = Cow::Borrowed(policy);
        let mut certificate = None;

        match self {
            Self::ClaimSigner => {
                certificate = Some(check_claim_signing_eku(input, validation_log)?);
            }

            // Preserve CAWG's existing profile and configured purposes. Its
            // long-term identity-purpose policy is tracked in #3077.
            Self::CawgIdentity => {}
            Self::TimestampSigner | Self::DelegatedOcspResponder => {
                let policy = policy.to_mut();

                policy.clear_ekus();

                policy.add_mandatory_ekus(match self {
                    Self::TimestampSigner => Eku::TIME_STAMPING.as_str().as_bytes(),
                    _ => Eku::OCSP_SIGNING.as_str().as_bytes(),
                });
            }
        }

        policy.check_profile(
            certificate
                .as_deref()
                .map(CertificateInput::Parsed)
                .unwrap_or(input),
            validation_log,
            timestamp,
            true,
        )
    }

    pub(crate) fn check_purpose(
        self,
        certificate_der: &[u8],
        validation_log: &mut StatusTracker,
    ) -> Result<(), CertificateProfileError> {
        match self {
            Self::ClaimSigner => {
                check_claim_signing_eku(CertificateInput::Der(certificate_der), validation_log)
                    .map(|_| ())
            }

            Self::CawgIdentity => Ok(()),
            Self::TimestampSigner | Self::DelegatedOcspResponder => self.check_profile(
                CertificateInput::Der(certificate_der),
                &CertificateTrustPolicy::new(),
                validation_log,
                None,
            ),
        }
    }
}

fn check_claim_signing_eku<'a>(
    input: CertificateInput<'a>,
    validation_log: &mut StatusTracker,
) -> Result<Cow<'a, ParsedCertificate<'a>>, CertificateProfileError> {
    let result = match input {
        CertificateInput::Parsed(certificate) => Ok(Cow::Borrowed(certificate)),
        CertificateInput::Der(der) => contentauth_pki::sdk_compat::parse_certificate(der)
            .map(Cow::Owned)
            .map_err(|error| error.kind),
    }
    .and_then(|certificate| {
        certificate.check_disallowed_ekus(&[Eku::TIME_STAMPING, Eku::OCSP_SIGNING])?;

        Ok(certificate)
    });

    if let Err(error) = &result {
        log_item!(
            "",
            "certificate cannot authorize claim signing",
            "check_claim_signing_eku"
        )
        .validation_status(SIGNING_CREDENTIAL_INVALID)
        .failure_no_throw(validation_log, error);
    }

    result
}

impl CertificateTrustPolicy {
    pub(crate) fn check_profile(
        &self,
        input: CertificateInput<'_>,
        validation_log: &mut StatusTracker,
        timestamp: Option<&TstInfo>,
        end_entity: bool,
    ) -> Result<(), CertificateProfileError> {
        let seconds = if let Some(timestamp) = timestamp {
            let time: time::OffsetDateTime = timestamp.gen_time.clone().into();

            time.unix_timestamp()
        } else {
            SystemTime::now()
                .duration_since(web_time::UNIX_EPOCH)
                .map_err(|_| CertificateProfileError::InternalError("system time invalid".into()))?
                .as_secs() as i64
        };

        let time = time::OffsetDateTime::from_unix_timestamp(seconds)
            .map_err(|_| CertificateProfileError::InvalidCertificate)?;

        let mut policy = ProfilePolicy::new(self.allowed_ekus(), self.mandatory_ekus());
        policy.allow_email_protection_when_empty = true;
        policy.allow_specialty_purposes = true;
        policy.end_entity = end_entity;

        let result = match input {
            CertificateInput::Parsed(certificate) => {
                policy.check_certificate(certificate, time).map(|_| ())
            }
            CertificateInput::Der(der) => contentauth_pki::sdk_compat::parse_certificate(der)
                .and_then(|certificate| policy.check_certificate(&certificate, time).map(|_| ())),
        };

        result.map(|_| ()).map_err(|error| {
            if let Some(description) = error.diagnostic {
                let status = if error.kind == CertificateProfileError::CertificateNotValidAtTime {
                    SIGNING_CREDENTIAL_EXPIRED
                } else {
                    SIGNING_CREDENTIAL_INVALID
                };

                log_item!("", description, "check_certificate_profile")
                    .validation_status(status)
                    .failure_no_throw(validation_log, &error.kind);
            }

            error.kind
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    use bcder::decode::Constructed;
    use contentauth_pki::x509::eku::Eku;
    use der::{Decode, Encode};
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;
    use x509_cert::{
        der::{
            asn1::{Any, BitString, ObjectIdentifier, OctetString},
            Decode as DerDecode, Encode as DerEncode,
        },
        Certificate,
    };
    use x509_parser::{extensions::ParsedExtension, pem::Pem, prelude::FromDer};

    use super::CertificateInput;
    use crate::{
        pki::x509::CertificateTrustPolicy,
        status_tracker::StatusTracker,
        utils::ephemeral_cert::generate_ephemeral_chain,
        validation_results::validation_codes::{
            SIGNING_CREDENTIAL_EXPIRED, SIGNING_CREDENTIAL_INVALID,
        },
    };

    const TIMESTAMP_SIGNING_EKU: &str = "1.3.6.1.5.5.7.3.8";
    const OCSP_SIGNING_EKU: &str = "1.3.6.1.5.5.7.3.9";
    const DOCUMENT_SIGNING_EKU: &str = "1.3.6.1.5.5.7.3.36";

    #[test]
    fn claim_purpose_checks_borrow_the_supplied_certificate() {
        let der = DerEncode::to_der(&profile_cert()).unwrap();
        let parsed = contentauth_pki::sdk_compat::parse_certificate(&der).unwrap();
        let mut log = StatusTracker::default();
        let checked =
            super::check_claim_signing_eku(CertificateInput::Parsed(&parsed), &mut log).unwrap();
        assert!(
            matches!(checked, std::borrow::Cow::Borrowed(certificate) if std::ptr::eq(certificate, &parsed))
        );

        assert_eq!(
            super::CertificateRole::ClaimSigner.check_profile(
                CertificateInput::Parsed(&parsed),
                &CertificateTrustPolicy::default(),
                &mut log,
                None,
            ),
            Ok(())
        );
    }

    #[test]
    fn configured_spelling_is_preserved_in_actual_profile_checks() {
        let der = DerEncode::to_der(&profile_cert()).unwrap();

        for spelling in ["1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.04", "3.1.1", "1.2"] {
            let mut policy = CertificateTrustPolicy::new();
            policy.add_valid_ekus(spelling.as_bytes());
            let mut log = StatusTracker::default();
            let expected = spelling == Eku::EMAIL_PROTECTION.as_str();
            assert_eq!(
                policy
                    .check_profile(CertificateInput::Der(&der), &mut log, None, true)
                    .is_ok(),
                expected,
                "allowed purpose {spelling}"
            );

            policy.clear_ekus();
            policy.add_mandatory_ekus(spelling.as_bytes());
            assert_eq!(
                policy
                    .check_profile(CertificateInput::Der(&der), &mut log, None, true)
                    .is_ok(),
                expected,
                "mandatory purpose {spelling}"
            );
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn parsed_certificate_failures_preserve_sdk_reporting() {
        let policy = CertificateTrustPolicy::default();
        let der = [0x30, 0x00];

        for (claim_role, expected_description) in [
            (true, "certificate cannot authorize claim signing"),
            (false, "certificate could not be parsed"),
        ] {
            let mut log = StatusTracker::default();

            let result = if claim_role {
                crate::pki::x509::CertificateRole::ClaimSigner.check_profile(
                    CertificateInput::Der(&der),
                    &policy,
                    &mut log,
                    None,
                )
            } else {
                policy.check_profile(CertificateInput::Der(&der), &mut log, None, true)
            };

            assert_eq!(
                result,
                Err(crate::pki::x509::CertificateProfileError::InvalidCertificate)
            );

            assert_eq!(log.logged_items().len(), 1);
            assert_eq!(log.logged_items()[0].description, expected_description);
            assert_eq!(
                log.logged_items()[0].validation_status,
                Some(SIGNING_CREDENTIAL_INVALID.into())
            );
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn profile_input_variants_preserve_role_time_and_failure_reporting() {
        use super::CertificateRole;

        let policy = CertificateTrustPolicy::default();

        for invalid_key_usage in [false, true] {
            let mut cert = profile_cert();

            if invalid_key_usage {
                extension(&mut cert, &[2, 5, 29, 15], vec![3, 2, 0, 0]);
            }

            let mut der = DerEncode::to_der(&cert).unwrap();
            der.extend_from_slice(&[0xff, 0x00]);

            let parsed = contentauth_pki::sdk_compat::parse_certificate(&der).unwrap();
            let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
            let validity = certificate.validity();

            for seconds in [
                validity.not_before.timestamp(),
                validity.not_after.timestamp() + 1,
            ] {
                let timestamp = timestamp_at(seconds);

                for role in [
                    CertificateRole::ClaimSigner,
                    CertificateRole::CawgIdentity,
                    CertificateRole::TimestampSigner,
                    CertificateRole::DelegatedOcspResponder,
                ] {
                    let mut der_log = StatusTracker::default();
                    let mut parsed_log = StatusTracker::default();
                    let der_result = role.check_profile(
                        CertificateInput::Der(&der),
                        &policy,
                        &mut der_log,
                        Some(&timestamp),
                    );
                    let parsed_result = role.check_profile(
                        CertificateInput::Parsed(&parsed),
                        &policy,
                        &mut parsed_log,
                        Some(&timestamp),
                    );

                    assert_eq!(der_result, parsed_result);
                    assert_eq!(
                        der_result.is_ok(),
                        !invalid_key_usage
                            && seconds <= validity.not_after.timestamp()
                            && matches!(
                                role,
                                CertificateRole::ClaimSigner | CertificateRole::CawgIdentity
                            )
                    );
                    assert_eq!(
                        der_log
                            .logged_items()
                            .iter()
                            .map(|item| (&item.kind, &item.description, &item.validation_status))
                            .collect::<Vec<_>>(),
                        parsed_log
                            .logged_items()
                            .iter()
                            .map(|item| (&item.kind, &item.description, &item.validation_status))
                            .collect::<Vec<_>>(),
                    );
                }
            }
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn legacy_configuration_strings_do_not_broaden_or_block_supported_purposes() {
        let certificate = profile_cert();
        let der = DerEncode::to_der(&certificate).unwrap();

        for inert in ["", "3.1.1", "1.40.1", "01.3.6.1.5.5.7.3.4"] {
            let mut policy = CertificateTrustPolicy::new();
            policy.add_valid_ekus(format!("{inert}\n1.3.6.1.5.5.7.3.4").as_bytes());
            let mut log = StatusTracker::default();
            assert!(
                policy
                    .check_profile(CertificateInput::Der(&der), &mut log, None, true)
                    .is_ok(),
                "{inert:?}"
            );
        }

        for purpose in [
            "1.3.6.1.5.5.7.3.1",
            "1.3.6.1.5.5.7.3.2",
            "1.3.6.1.5.5.7.3.3",
        ] {
            let mut certificate = profile_cert();
            extension(
                &mut certificate,
                &[2, 5, 29, 37],
                DerEncode::to_der(&vec![ObjectIdentifier::new(purpose).unwrap()]).unwrap(),
            );
            let mut policy = CertificateTrustPolicy::new();
            policy.add_valid_ekus(purpose.as_bytes());
            let mut log = StatusTracker::default();
            assert!(policy
                .check_profile(
                    CertificateInput::Der(&DerEncode::to_der(&certificate).unwrap()),
                    &mut log,
                    None,
                    true
                )
                .is_err());
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn expired_cert() {
        let ctp = CertificateTrustPolicy::default();
        let mut validation_log = StatusTracker::default();

        let cert_der = x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/cose/rsa-pss256_key-expired.pub"
        ));

        assert!(ctp
            .check_profile(
                CertificateInput::Der(&cert_der),
                &mut validation_log,
                None,
                true
            )
            .is_err());

        assert!(!validation_log.logged_items().is_empty());

        assert_eq!(
            validation_log.logged_items()[0].validation_status,
            Some(SIGNING_CREDENTIAL_EXPIRED.into())
        );
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn cert_algorithms() {
        let ctp = CertificateTrustPolicy::default();

        let mut validation_log = StatusTracker::default();

        let es256_cert = x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es256.pub"
        ));

        let es384_cert = x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es384.pub"
        ));

        let es512_cert = x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/es512.pub"
        ));

        let ps256_cert = x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/crypto/raw_signature/ps256.pub"
        ));

        ctp.check_profile(
            CertificateInput::Der(&es256_cert),
            &mut validation_log,
            None,
            true,
        )
        .unwrap();

        ctp.check_profile(
            CertificateInput::Der(&es384_cert),
            &mut validation_log,
            None,
            true,
        )
        .unwrap();

        ctp.check_profile(
            CertificateInput::Der(&es512_cert),
            &mut validation_log,
            None,
            true,
        )
        .unwrap();

        ctp.check_profile(
            CertificateInput::Der(&ps256_cert),
            &mut validation_log,
            None,
            true,
        )
        .unwrap();
    }

    // https://datatracker.ietf.org/doc/html/rfc8410#section-3
    // Ed25519 spec: "For all of the OIDs, the parameters MUST be absent."
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn ed25519_algorithm_parameters_must_be_absent() {
        let der_null = any(vec![0x05, 0x00]);
        let ctp = CertificateTrustPolicy::default();

        let chain = generate_ephemeral_chain("ed25519-profile.local").unwrap();

        let mut validation_log = StatusTracker::default();

        ctp.check_profile(
            CertificateInput::Der(&chain.ee_der),
            &mut validation_log,
            None,
            true,
        )
        .unwrap();

        let assert_rejected = |cert: &Certificate, expected_description: &str| {
            let der = DerEncode::to_der(cert).unwrap();
            let mut validation_log = StatusTracker::default();

            assert!(ctp
                .check_profile(CertificateInput::Der(&der), &mut validation_log, None, true)
                .is_err());

            let item = &validation_log.logged_items()[0];

            assert_eq!(
                item.validation_status,
                Some(SIGNING_CREDENTIAL_INVALID.into())
            );

            assert_eq!(item.description, expected_description);
        };

        // Parameters in the subject public key info algorithm.
        let mut cert: Certificate = DerDecode::from_der(&chain.ee_der).unwrap();

        cert.tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters = Some(der_null.clone());

        assert_rejected(
            &cert,
            "certificate Ed25519 public key parameters must be absent",
        );

        // Parameters in both the outer and the signed (tbsCertificate) signature algorithm.
        let mut cert: Certificate = DerDecode::from_der(&chain.ee_der).unwrap();
        cert.signature_algorithm.parameters = Some(der_null.clone());
        cert.tbs_certificate.signature.parameters = Some(der_null.clone());

        assert_rejected(
            &cert,
            "certificate Ed25519 signature algorithm parameters must be absent",
        );
    }

    // https://datatracker.ietf.org/doc/html/rfc5280#section-4.1.2.3
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn signature_algorithm_must_match_tbs_signature() {
        let der_null = any(vec![0x05, 0x00]);
        let ctp = CertificateTrustPolicy::default();

        let chain = generate_ephemeral_chain("ed25519-profile.local").unwrap();

        let expected =
            "certificate signature algorithm does not match tbsCertificate signature algorithm";

        // Parameters only in the outer signature algorithm.
        let mut cert: Certificate = DerDecode::from_der(&chain.ee_der).unwrap();
        cert.signature_algorithm.parameters = Some(der_null.clone());

        // Parameters only in the signed (tbsCertificate) signature algorithm.
        let mut cert_inner: Certificate = DerDecode::from_der(&chain.ee_der).unwrap();
        cert_inner.tbs_certificate.signature.parameters = Some(der_null);

        for cert in [cert, cert_inner] {
            let der = DerEncode::to_der(&cert).unwrap();
            let mut validation_log = StatusTracker::default();

            assert!(ctp
                .check_profile(CertificateInput::Der(&der), &mut validation_log, None, true)
                .is_err());

            let item = &validation_log.logged_items()[0];

            assert_eq!(
                item.validation_status,
                Some(SIGNING_CREDENTIAL_INVALID.into())
            );

            assert_eq!(item.description, expected);
        }
    }

    // C2PA Trust Model, Certificate Profiles: "Certificates used to sign C2PA
    // manifests shall assert the digitalSignature bit. The keyCertSign bit shall
    // only be asserted if the cA boolean is asserted."
    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn end_entity_key_usage() {
        let ctp = CertificateTrustPolicy::default();

        for (cert_pem, expected_description) in [
            (
                include_bytes!("../../../tests/fixtures/crypto/cose/ku_keycertsign_not_ca.pub")
                    .as_slice(),
                "certificate asserts keyCertSign key usage but is not a CA",
            ),
            (
                include_bytes!("../../../tests/fixtures/crypto/cose/ku_nonrepudiation_only.pub")
                    .as_slice(),
                "certificate missing digitalSignature key usage",
            ),
        ] {
            let mut validation_log = StatusTracker::default();

            assert!(ctp
                .check_profile(
                    CertificateInput::Der(&x509_der_from_pem(cert_pem)),
                    &mut validation_log,
                    None,
                    true
                )
                .is_err());

            let item = &validation_log.logged_items()[0];

            assert_eq!(
                item.validation_status,
                Some(SIGNING_CREDENTIAL_INVALID.into())
            );

            assert_eq!(item.description, expected_description);
        }

        // A time-stamping certificate may assert nonRepudiation without
        // digitalSignature (RFC 3161, section 2.3).
        let mut validation_log = StatusTracker::default();

        ctp.check_profile(
            CertificateInput::Der(&x509_der_from_pem(include_bytes!(
                "../../../tests/fixtures/crypto/cose/ku_nonrepudiation_tsa.pub"
            ))),
            &mut validation_log,
            None,
            true,
        )
        .unwrap();
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn ocsp_signing_allows_nonrepudiation_without_digital_signature() {
        let chain = generate_ephemeral_chain("ocsp-key-usage.local").unwrap();
        let mut cert: Certificate = DerDecode::from_der(&chain.ee_der).unwrap();

        // KeyUsage BIT STRING with only nonRepudiation asserted.
        extension(&mut cert, &[2, 5, 29, 15], vec![0x03, 0x02, 0x06, 0x40]);

        extension(
            &mut cert,
            &[2, 5, 29, 37],
            DerEncode::to_der(&vec![oid(&[1, 3, 6, 1, 5, 5, 7, 3, 9])]).unwrap(),
        );

        let ctp = CertificateTrustPolicy::default();
        let mut validation_log = StatusTracker::default();

        assert_eq!(
            ctp.check_profile(
                CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                &mut validation_log,
                None,
                true
            ),
            Ok(())
        );

        assert!(validation_log.logged_items().is_empty());

        // The same key usage must still be rejected for manifest signing.
        extension(
            &mut cert,
            &[2, 5, 29, 37],
            DerEncode::to_der(&vec![oid(&[1, 3, 6, 1, 5, 5, 7, 3, 4])]).unwrap(),
        );

        let mut validation_log = StatusTracker::default();

        assert_eq!(
            ctp.check_profile(
                CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                &mut validation_log,
                None,
                true
            ),
            Err(crate::pki::x509::CertificateProfileError::InvalidCertificate)
        );

        let item = &validation_log.logged_items()[0];

        assert_eq!(
            item.validation_status,
            Some(SIGNING_CREDENTIAL_INVALID.into())
        );

        assert_eq!(
            item.description,
            "certificate missing digitalSignature key usage"
        );
    }

    fn x509_der_from_pem(cert_pem: &[u8]) -> Vec<u8> {
        let mut pems = Pem::iter_from_buffer(cert_pem);
        let pem = pems.next().unwrap().unwrap();

        pem.contents
    }

    fn profile_cert() -> Certificate {
        DerDecode::from_der(&x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/certs/ed25519.pub"
        )))
        .unwrap()
    }

    fn oid(value: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(
            &value
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join("."),
        )
        .unwrap()
    }

    fn any(value: Vec<u8>) -> Any {
        Any::from_der(&value).unwrap()
    }

    fn extension(cert: &mut Certificate, id: &[u32], value: Vec<u8>) {
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();

        let existing = extensions
            .iter_mut()
            .find(|e| e.extn_id == oid(id))
            .unwrap();

        existing.extn_value = OctetString::new(value).unwrap();
    }

    fn assert_profile_error(
        cert: &Certificate,
        expected: crate::pki::x509::CertificateProfileError,
    ) {
        // These mutations test profile validation, not certificate signature verification.
        let der = DerEncode::to_der(cert).unwrap();
        let mut log = StatusTracker::default();

        let result = CertificateTrustPolicy::default().check_profile(
            CertificateInput::Der(&der),
            &mut log,
            None,
            false,
        );

        assert_eq!(result, Err(expected));
    }

    #[test]
    fn malformed_version_algorithm_curve_and_unique_ids_are_rejected() {
        let mut log = StatusTracker::default();

        assert_eq!(
            CertificateTrustPolicy::default().check_profile(
                CertificateInput::Der(b"invalid DER"),
                &mut log,
                None,
                true
            ),
            Err(crate::pki::x509::CertificateProfileError::InvalidCertificate)
        );

        assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));

        let mut cert = profile_cert();
        cert.tbs_certificate.version = x509_cert::Version::V2;

        assert_profile_error(
            &cert,
            crate::pki::x509::CertificateProfileError::InvalidCertificateVersion,
        );

        let mut cert = profile_cert();
        cert.signature_algorithm.oid = oid(&[1, 2, 3, 4]);
        cert.tbs_certificate.signature = cert.signature_algorithm.clone();

        assert_profile_error(
            &cert,
            crate::pki::x509::CertificateProfileError::UnsupportedAlgorithm,
        );

        for issuer in [false, true] {
            let mut cert = profile_cert();

            if issuer {
                cert.tbs_certificate.issuer_unique_id = Some(BitString::from_bytes(&[1]).unwrap());
            } else {
                cert.tbs_certificate.subject_unique_id = Some(BitString::from_bytes(&[1]).unwrap());
            }

            assert_profile_error(
                &cert,
                crate::pki::x509::CertificateProfileError::InvalidCertificate,
            );
        }

        for parameters in [
            None,
            Some(any(vec![5, 0])),
            Some(any(DerEncode::to_der(&oid(&[1, 2, 3, 4])).unwrap())),
        ] {
            let mut cert = profile_cert();

            cert.tbs_certificate.subject_public_key_info.algorithm =
                x509_cert::spki::AlgorithmIdentifierOwned {
                    oid: oid(&[1, 2, 840, 10045, 2, 1]),
                    parameters,
                };

            assert_profile_error(
                &cert,
                crate::pki::x509::CertificateProfileError::InvalidCertificate,
            );
        }
    }

    #[test]
    fn eku_combinations_and_required_extensions_are_enforced() {
        for ekus in [
            vec![oid(&[2, 5, 29, 37, 0])],
            vec![oid(&[1, 2, 3, 4])],
            vec![
                oid(&[1, 3, 6, 1, 5, 5, 7, 3, 8]),
                oid(&[1, 3, 6, 1, 5, 5, 7, 3, 9]),
            ],
            vec![
                oid(&[1, 3, 6, 1, 5, 5, 7, 3, 8]),
                oid(&[1, 3, 6, 1, 5, 5, 7, 3, 4]),
            ],
        ] {
            let mut cert = profile_cert();

            extension(
                &mut cert,
                &[2, 5, 29, 37],
                DerEncode::to_der(&ekus).unwrap(),
            );

            assert_profile_error(
                &cert,
                crate::pki::x509::CertificateProfileError::InvalidCertificate,
            );
        }

        for removed in [&[2, 5, 29, 35][..], &[2, 5, 29, 15], &[2, 5, 29, 37]] {
            let mut cert = profile_cert();

            cert.tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .retain(|e| e.extn_id != oid(removed));

            assert_profile_error(
                &cert,
                crate::pki::x509::CertificateProfileError::InvalidCertificate,
            );
        }

        for usage in [vec![3, 2, 2, 0x84], vec![3, 2, 0, 0]] {
            let mut cert = profile_cert();
            extension(&mut cert, &[2, 5, 29, 15], usage);

            assert_profile_error(
                &cert,
                crate::pki::x509::CertificateProfileError::InvalidCertificate,
            );
        }

        for critical in [false, true] {
            let mut cert = profile_cert();

            cert.tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .push(x509_cert::ext::Extension {
                    extn_id: oid(&[1, 2, 3, 4]),
                    critical,
                    extn_value: OctetString::new([5, 0]).unwrap(),
                });

            let mut log = StatusTracker::default();

            let result = CertificateTrustPolicy::default().check_profile(
                CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                &mut log,
                None,
                false,
            );

            assert_eq!(result.is_err(), critical);
            assert_eq!(log.has_status(SIGNING_CREDENTIAL_INVALID), critical);
        }
    }

    #[test]
    fn mandatory_ekus_are_reported_and_ca_is_not_an_end_entity() {
        let mut ctp = CertificateTrustPolicy::default();
        ctp.add_mandatory_ekus(TIMESTAMP_SIGNING_EKU.as_bytes());

        let cert = profile_cert();
        let mut log = StatusTracker::default();

        assert_eq!(
            ctp.check_profile(
                CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                &mut log,
                None,
                true
            ),
            Err(crate::pki::x509::CertificateProfileError::InvalidEku)
        );

        assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));

        assert!(log
            .logged_items()
            .iter()
            .any(|item| item.description == "certificate missing mandatory EKU"));

        let mut cert = profile_cert();
        extension(&mut cert, &[2, 5, 29, 19], vec![0x30, 3, 1, 1, 0xff]);
        extension(&mut cert, &[2, 5, 29, 15], vec![3, 2, 1, 6]);

        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id != oid(&[2, 5, 29, 37]));

        let der = DerEncode::to_der(&cert).unwrap();
        let mut log = StatusTracker::default();

        assert_eq!(
            ctp.check_profile(CertificateInput::Der(&der), &mut log, None, true),
            Err(crate::pki::x509::CertificateProfileError::InvalidEku)
        );

        assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));

        assert!(log
            .logged_items()
            .iter()
            .any(|item| item.description == "certificate missing mandatory EKU"));

        ctp.clear_ekus();
        let mut log = StatusTracker::default();

        assert_eq!(
            ctp.check_profile(CertificateInput::Der(&der), &mut log, None, true),
            Err(crate::pki::x509::CertificateProfileError::InvalidCertificate)
        );

        assert!(log
            .logged_items()
            .iter()
            .any(|item| item.description == "expected end-entity certificate"));

        cert.tbs_certificate.issuer = cert.tbs_certificate.subject.clone();

        assert_profile_error(
            &cert,
            crate::pki::x509::CertificateProfileError::SelfSignedCertificate,
        );
    }

    #[test]
    fn mandatory_ekus_reject_other_allowed_purposes() {
        let claim_signing = oid(&[1, 3, 6, 1, 4, 1, 62558, 2, 1]);
        let email = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 4]);
        let timestamp = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 8]);
        let ocsp = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 9]);

        for required in [&timestamp, &ocsp] {
            for purposes in [
                vec![claim_signing],
                vec![email],
                vec![email, claim_signing],
                vec![timestamp],
                vec![ocsp],
            ] {
                let mut cert = profile_cert();

                extension(
                    &mut cert,
                    &[2, 5, 29, 37],
                    DerEncode::to_der(&purposes).unwrap(),
                );

                let mut ctp = CertificateTrustPolicy::default();
                ctp.add_mandatory_ekus(required.to_string().as_bytes());

                let mut log = StatusTracker::default();

                let result = ctp.check_profile(
                    CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                    &mut log,
                    None,
                    true,
                );

                if purposes.contains(required) {
                    assert_eq!(result, Ok(()));
                    assert!(!log.has_status(SIGNING_CREDENTIAL_INVALID));
                } else {
                    assert_eq!(
                        result,
                        Err(crate::pki::x509::CertificateProfileError::InvalidEku)
                    );
                    assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));

                    assert!(log
                        .logged_items()
                        .iter()
                        .any(|item| { item.description == "certificate missing mandatory EKU" }));
                }
            }
        }
    }

    #[test]
    fn role_eku_matrix() {
        let specialty_ekus = format!("{TIMESTAMP_SIGNING_EKU}\n{OCSP_SIGNING_EKU}");
        let email = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 4]);
        let document = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 36]);
        let microsoft = oid(&[1, 3, 6, 1, 4, 1, 311, 76, 59, 1, 9]);
        let claim = oid(&[1, 3, 6, 1, 4, 1, 62558, 2, 1]);
        let timestamp = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 8]);
        let ocsp = oid(&[1, 3, 6, 1, 5, 5, 7, 3, 9]);
        let any = oid(&[2, 5, 29, 37, 0]);

        for purposes in [
            vec![email],
            vec![document],
            vec![microsoft],
            vec![claim],
            vec![email, claim],
            vec![timestamp],
            vec![ocsp],
            vec![timestamp, email],
            vec![timestamp, ocsp],
            vec![any],
            vec![],
        ] {
            let mut cert = profile_cert();
            extension(
                &mut cert,
                &[2, 5, 29, 37],
                DerEncode::to_der(&purposes).unwrap(),
            );

            let der = DerEncode::to_der(&cert).unwrap();

            for use_defaults in [false, true] {
                for configured in [
                    None,
                    Some(""),
                    Some(DOCUMENT_SIGNING_EKU),
                    Some(specialty_ekus.as_str()),
                ] {
                    let mut policy = CertificateTrustPolicy::new();

                    if use_defaults {
                        policy.add_default_valid_ekus();
                    }

                    if let Some(configured) = configured {
                        policy.add_valid_ekus(configured.as_bytes());
                    }

                    let mut log = StatusTracker::default();

                    let result = crate::pki::x509::CertificateRole::ClaimSigner.check_profile(
                        CertificateInput::Der(&der),
                        &policy,
                        &mut log,
                        None,
                    );

                    let specialty = purposes.contains(&timestamp) || purposes.contains(&ocsp);

                    let allowed = !specialty
                        && !purposes.is_empty()
                        && purposes[0] != oid(&[2, 5, 29, 37, 0])
                        && (use_defaults
                            || (configured.unwrap_or_default().is_empty()
                                && purposes.contains(&email))
                            || (configured == Some(DOCUMENT_SIGNING_EKU)
                                && purposes.contains(&document)));

                    assert_eq!(
                        result.is_ok(),
                        allowed,
                        "{purposes:?}, {use_defaults}, {configured:?}"
                    );

                    assert_eq!(log.has_status(SIGNING_CREDENTIAL_INVALID), !allowed);

                    if specialty {
                        assert_eq!(
                            result,
                            Err(crate::pki::x509::CertificateProfileError::InvalidEku)
                        );
                    }

                    let mut identity_log = StatusTracker::default();

                    let identity_result = crate::pki::x509::CertificateRole::CawgIdentity
                        .check_profile(
                            CertificateInput::Der(&der),
                            &policy,
                            &mut identity_log,
                            None,
                        );

                    let mut generic_log = StatusTracker::default();

                    let generic_result = policy.check_profile(
                        CertificateInput::Der(&der),
                        &mut generic_log,
                        None,
                        true,
                    );

                    assert_eq!(identity_result, generic_result);

                    assert_eq!(
                        identity_log.has_status(SIGNING_CREDENTIAL_INVALID),
                        generic_log.has_status(SIGNING_CREDENTIAL_INVALID)
                    );

                    for (role, required) in [
                        (
                            crate::pki::x509::CertificateRole::TimestampSigner,
                            &timestamp,
                        ),
                        (
                            crate::pki::x509::CertificateRole::DelegatedOcspResponder,
                            &ocsp,
                        ),
                    ] {
                        let mut log = StatusTracker::default();

                        let result = role.check_profile(
                            CertificateInput::Der(&der),
                            &policy,
                            &mut log,
                            None,
                        );

                        let allowed = purposes.len() == 1 && purposes[0] == *required;

                        assert_eq!(result.is_ok(), allowed);
                        assert_eq!(log.has_status(SIGNING_CREDENTIAL_INVALID), !allowed);

                        if purposes.len() == 1 && purposes[0] == email {
                            assert_eq!(
                                result,
                                Err(crate::pki::x509::CertificateProfileError::InvalidEku)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn rsa_public_key_shape_size_and_exponent_are_checked() {
        for key in [
            vec![0x30, 0],
            vec![0x30, 3, 2, 1, 3],
            vec![0x30, 6, 2, 1, 3, 2, 1, 3],
        ] {
            let mut cert = profile_cert();

            cert.tbs_certificate.subject_public_key_info.algorithm =
                x509_cert::spki::AlgorithmIdentifierOwned {
                    oid: oid(&[1, 2, 840, 113549, 1, 1, 1]),
                    parameters: Some(any(vec![5, 0])),
                };

            cert.tbs_certificate
                .subject_public_key_info
                .subject_public_key = BitString::from_bytes(&key).unwrap();

            let der = DerEncode::to_der(&cert).unwrap();

            assert_eq!(
                CertificateTrustPolicy::default().check_profile(
                    CertificateInput::Der(&der),
                    &mut StatusTracker::default(),
                    None,
                    false
                ),
                Err(crate::pki::x509::CertificateProfileError::InvalidCertificate)
            );
        }

        #[derive(der::Sequence)]
        struct RsaKey {
            modulus: der::asn1::Int,
            exponent: der::asn1::Int,
        }

        let mut cert: Certificate = DerDecode::from_der(&x509_der_from_pem(include_bytes!(
            "../../../tests/fixtures/certs/ps256.pub"
        )))
        .unwrap();

        let key: RsaKey = Decode::from_der(
            cert.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .unwrap(),
        )
        .unwrap();

        let invalid = RsaKey {
            modulus: key.modulus,
            exponent: der::asn1::Int::new(&[2]).unwrap(),
        };

        cert.tbs_certificate
            .subject_public_key_info
            .subject_public_key = BitString::from_bytes(&invalid.to_der().unwrap()).unwrap();

        assert_profile_error(
            &cert,
            crate::pki::x509::CertificateProfileError::InvalidCertificate,
        );
    }

    #[test]
    fn pss_parameters_require_matching_supported_hashes() {
        #[derive(der::Sequence)]
        struct PssParameters {
            #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
            hash: der::Any,
            #[asn1(context_specific = "1", tag_mode = "EXPLICIT")]
            mask: der::Any,
        }

        for (hash, mask_hash, valid) in [
            (
                vec![2, 16, 840, 1, 101, 3, 4, 2, 1],
                vec![2, 16, 840, 1, 101, 3, 4, 2, 1],
                true,
            ),
            (
                vec![2, 16, 840, 1, 101, 3, 4, 2, 2],
                vec![2, 16, 840, 1, 101, 3, 4, 2, 2],
                true,
            ),
            (
                vec![2, 16, 840, 1, 101, 3, 4, 2, 3],
                vec![2, 16, 840, 1, 101, 3, 4, 2, 3],
                true,
            ),
            (vec![1, 3, 14, 3, 2, 26], vec![1, 3, 14, 3, 2, 26], false),
            (
                vec![2, 16, 840, 1, 101, 3, 4, 2, 1],
                vec![2, 16, 840, 1, 101, 3, 4, 2, 2],
                false,
            ),
        ] {
            let hash_alg = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: oid(&hash),
                parameters: None,
            };

            let mask_alg = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: oid(&mask_hash),
                parameters: None,
            };

            let params = Encode::to_der(&PssParameters {
                hash: der::Any::from_der(&hash_alg.to_der().unwrap()).unwrap(),
                mask: der::Any::from_der(
                    &x509_cert::spki::AlgorithmIdentifierOwned {
                        oid: oid(&[1, 2, 840, 113549, 1, 1, 8]),
                        parameters: Some(any(DerEncode::to_der(&mask_alg).unwrap())),
                    }
                    .to_der()
                    .unwrap(),
                )
                .unwrap(),
            })
            .unwrap();

            let mut cert = profile_cert();

            cert.signature_algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: oid(&[1, 2, 840, 113549, 1, 1, 10]),
                parameters: Some(any(params)),
            };

            cert.tbs_certificate.signature = cert.signature_algorithm.clone();

            let mut log = StatusTracker::default();

            let result = CertificateTrustPolicy::default().check_profile(
                CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                &mut log,
                None,
                false,
            );

            assert_eq!(
                result.is_ok(),
                valid,
                "{hash:?} / {mask_hash:?}: {result:?}"
            );

            assert_eq!(log.has_status(SIGNING_CREDENTIAL_INVALID), !valid);

            if valid {
                let parameters = cert.signature_algorithm.parameters.as_ref().unwrap();
                let original = DerEncode::to_der(parameters).unwrap();

                for suffix in [&[0xa3, 3, 2, 1, 2][..], &[0x05, 0][..]] {
                    let mut legacy = original.clone();
                    legacy[1] += suffix.len() as u8;
                    legacy.extend_from_slice(suffix);
                    cert.signature_algorithm.parameters = Some(any(legacy));
                    cert.tbs_certificate.signature = cert.signature_algorithm.clone();
                    let mut der = DerEncode::to_der(&cert).unwrap();
                    der.extend_from_slice(&[0xff, 0x00]);

                    let parsed = contentauth_pki::sdk_compat::parse_certificate(&der).unwrap();

                    for role in [
                        super::CertificateRole::ClaimSigner,
                        super::CertificateRole::CawgIdentity,
                    ] {
                        for input in [
                            CertificateInput::Der(&der),
                            CertificateInput::Parsed(&parsed),
                        ] {
                            let mut log = StatusTracker::default();

                            assert!(role
                                .check_profile(
                                    input,
                                    &CertificateTrustPolicy::default(),
                                    &mut log,
                                    None
                                )
                                .is_ok());
                            assert!(log.logged_items().is_empty());
                        }
                    }
                }
            }
        }

        let mut cert = profile_cert();

        cert.signature_algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: oid(&[1, 2, 840, 113549, 1, 1, 10]),
            parameters: None,
        };

        cert.tbs_certificate.signature = cert.signature_algorithm.clone();

        assert_profile_error(
            &cert,
            crate::pki::x509::CertificateProfileError::InvalidCertificate,
        );
    }

    fn timestamp_at(seconds: i64) -> crate::crypto::asn1::rfc3161::TstInfo {
        #[derive(der::Sequence)]
        struct Imprint {
            algorithm: spki::AlgorithmIdentifierOwned,
            digest: der::asn1::OctetString,
        }

        #[derive(der::Sequence)]
        struct Timestamp {
            version: der::asn1::Uint,
            policy: der::asn1::ObjectIdentifier,
            imprint: Imprint,
            serial: der::asn1::Uint,
            time: der::asn1::GeneralizedTime,
        }

        let bytes = Encode::to_der(&Timestamp {
            version: der::asn1::Uint::new(&[1]).unwrap(),
            policy: der::asn1::ObjectIdentifier::new_unwrap("1.2.3"),
            imprint: Imprint {
                algorithm: spki::AlgorithmIdentifierOwned {
                    oid: der::asn1::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
                    parameters: None,
                },
                digest: der::asn1::OctetString::new([0; 32]).unwrap(),
            },
            serial: der::asn1::Uint::new(&[1]).unwrap(),
            time: der::asn1::GeneralizedTime::from_system_time(
                time::OffsetDateTime::from_unix_timestamp(seconds)
                    .unwrap()
                    .into(),
            )
            .unwrap(),
        })
        .unwrap();

        Constructed::decode(
            bytes.as_slice(),
            bcder::Mode::Der,
            crate::crypto::asn1::rfc3161::TstInfo::take_from,
        )
        .unwrap()
    }

    #[test]
    fn supplied_timestamp_checks_both_validity_boundaries_inclusively() {
        let cert = profile_cert();
        let der = DerEncode::to_der(&cert).unwrap();
        let (_, parsed) = x509_parser::prelude::X509Certificate::from_der(&der).unwrap();
        let start = parsed.validity().not_before.timestamp();
        let end = parsed.validity().not_after.timestamp();
        let ctp = CertificateTrustPolicy::default();

        for (time, valid) in [
            (start - 1, false),
            (start, true),
            (end, true),
            (end + 1, false),
        ] {
            let timestamp = timestamp_at(time);
            let mut log = StatusTracker::default();

            let result = ctp.check_profile(
                CertificateInput::Der(&der),
                &mut log,
                Some(&timestamp),
                true,
            );

            if valid {
                assert_eq!(result, Ok(()));
                assert!(!log.has_any_error());
            } else {
                assert_eq!(
                    result,
                    Err(crate::pki::x509::CertificateProfileError::CertificateNotValidAtTime)
                );

                assert!(log.has_status(SIGNING_CREDENTIAL_EXPIRED));
                assert_eq!(log.logged_items()[0].description, "certificate expired");
            }
        }
    }

    #[test]
    fn malformed_pss_parameter_structures_fail_closed() {
        let sha256 = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1]),
            parameters: None,
        };

        let hash = DerEncode::to_der(&sha256).unwrap();
        let mut malformed = vec![
            vec![5, 0],
            vec![0x30, 0],
            vec![0x30, 2, 0xa1, 0],
            vec![0x30, 2, 0xa0, 0],
        ];

        for tag in [0xa0, 0x81, 0xa1] {
            let second = if tag == 0xa1 {
                vec![tag, 0]
            } else {
                vec![tag, 2, 5, 0]
            };

            let mut body = vec![0xa0, hash.len() as u8];
            body.extend_from_slice(&hash);
            body.extend_from_slice(&second);

            let mut sequence = vec![0x30, body.len() as u8];
            sequence.extend_from_slice(&body);

            malformed.push(sequence);
        }

        for params in malformed {
            let mut cert = profile_cert();

            cert.signature_algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: oid(&[1, 2, 840, 113549, 1, 1, 10]),
                parameters: Some(any(params)),
            };

            cert.tbs_certificate.signature = cert.signature_algorithm.clone();

            let result = CertificateTrustPolicy::default().check_profile(
                CertificateInput::Der(&DerEncode::to_der(&cert).unwrap()),
                &mut StatusTracker::default(),
                None,
                false,
            );

            assert_eq!(
                result,
                Err(crate::pki::x509::CertificateProfileError::InvalidCertificate)
            );
        }
    }

    #[test]
    fn recognized_critical_extensions_do_not_look_like_unknown_extensions() {
        let fixtures = [
            (
                vec![2, 5, 29, 33],
                vec![0x30, 10, 0x30, 8, 6, 2, 42, 3, 6, 2, 42, 4],
                "PolicyMappings",
            ),
            (
                vec![2, 5, 29, 30],
                [
                    &[0x30, 17, 0xa0, 15, 0x30, 13, 0x82, 11][..],
                    b"example.com",
                ]
                .concat(),
                "NameConstraints",
            ),
            (
                vec![2, 5, 29, 36],
                vec![0x30, 3, 0x80, 1, 0],
                "PolicyConstraints",
            ),
            (vec![2, 5, 29, 54], vec![2, 1, 0], "InhibitAnyPolicy"),
            (
                vec![2, 16, 840, 1, 113730, 1, 1],
                vec![3, 2, 0, 0x80],
                "NSCertType",
            ),
            (vec![2, 5, 29, 20], vec![2, 1, 1], "CRLNumber"),
            (vec![2, 5, 29, 21], vec![10, 1, 0], "ReasonCode"),
            (
                vec![2, 5, 29, 24],
                [&[0x18, 15][..], b"20200101000000Z"].concat(),
                "InvalidityDate",
            ),
        ];

        for (id, value, expected) in fixtures {
            let mut cert = profile_cert();
            let id = oid(&id);

            cert.tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .push(x509_cert::ext::Extension {
                    extn_id: id,
                    critical: true,
                    extn_value: OctetString::new(value).unwrap(),
                });

            let der = DerEncode::to_der(&cert).unwrap();
            let (_, parsed) = x509_parser::prelude::X509Certificate::from_der(&der).unwrap();

            let parsed_extension = parsed
                .extensions()
                .iter()
                .find(|extension| extension.oid.to_id_string() == id.to_string())
                .unwrap();

            let actual = match parsed_extension.parsed_extension() {
                ParsedExtension::PolicyMappings(_) => "PolicyMappings",
                ParsedExtension::NameConstraints(_) => "NameConstraints",
                ParsedExtension::PolicyConstraints(_) => "PolicyConstraints",
                ParsedExtension::InhibitAnyPolicy(_) => "InhibitAnyPolicy",
                ParsedExtension::NSCertType(_) => "NSCertType",
                ParsedExtension::CRLNumber(_) => "CRLNumber",
                ParsedExtension::ReasonCode(_) => "ReasonCode",
                ParsedExtension::InvalidityDate(_) => "InvalidityDate",
                other => panic!("unexpected extension: {other:?}"),
            };

            assert_eq!(actual, expected);

            let mut log = StatusTracker::default();

            CertificateTrustPolicy::default()
                .check_profile(CertificateInput::Der(&der), &mut log, None, true)
                .unwrap();

            assert!(!log.has_any_error(), "{expected}");
        }
    }
}
