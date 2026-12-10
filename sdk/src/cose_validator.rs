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

use std::{borrow::Cow, io::Write};

use async_generic::async_generic;
use c2pa_raw_crypto::SigningAlg;
use coset::CoseSign1;
use x509_parser::{num_bigint::BigUint, prelude::*};

use crate::{
    context::Context,
    crypto::{
        asn1::rfc3161::TstInfo,
        base64,
        cose::{
            certificate_chain_from_sign1_for_sdk, parse_cose_sign1_for_sdk as parse_cose_sign1,
            signing_algorithm_from_sign1_for_sdk,
            signing_time_from_sign1_for_sdk as signing_time_from_sign1,
            signing_time_from_sign1_for_sdk_async as signing_time_from_sign1_async,
            validate_cose_tst_info, validate_cose_tst_info_async, CertificateInfo,
            CertificateTrustPolicy, OcspFetchPolicy, Verifier,
        },
        ocsp::OcspResponse,
    },
    error::{Error, Result},
    settings::Settings,
    status_tracker::StatusTracker,
};

#[allow(dead_code, clippy::too_many_arguments)]
#[async_generic]
pub(crate) fn check_ocsp_status(
    sign1: &coset::CoseSign1,
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    ocsp_responses: Option<&Vec<Vec<u8>>>,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &Context,
) -> Result<OcspResponse> {
    let fetch_policy = if context.settings().verify.ocsp_fetch
        || context.settings().verify.ocsp_fetch_should_override
    {
        OcspFetchPolicy::FetchAllowed
    } else {
        OcspFetchPolicy::DoNotFetch
    };

    if _sync {
        Ok(crate::crypto::cose::check_ocsp_status_for_sdk(
            sign1,
            data,
            fetch_policy,
            ctp,
            ocsp_responses,
            tst_info,
            validation_log,
            context,
        )?)
    } else {
        Ok(crate::crypto::cose::check_ocsp_status_for_sdk_async(
            sign1,
            data,
            fetch_policy,
            ctp,
            ocsp_responses,
            tst_info,
            validation_log,
            context,
        )
        .await?)
    }
}

fn get_sign_cert(sign1: &coset::CoseSign1) -> Result<Vec<u8>> {
    // element 0 is the signing cert
    let certs = certificate_chain_from_sign1_for_sdk(sign1)?;
    Ok(certs[0].clone())
}

/// Validate a COSE_SIGN1 byte vector and verify against expected data
/// cose_bytes - byte array containing the raw COSE_SIGN1 data
/// data:  data that was used to create the cose_bytes, these must match
/// addition_data: additional optional data that may have been used during signing
/// tst_info allows for overriding the timestamp, this is used by the timestamp assertion
/// returns - Ok on success
#[async_generic]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_cose(
    cose_bytes: &[u8],
    data: &[u8],
    additional_data: &[u8],
    cert_check: bool,
    ctp: &CertificateTrustPolicy,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    settings: &Settings,
) -> Result<CertificateInfo> {
    let verifier = if cert_check {
        if settings.verify.verify_trust {
            Verifier::VerifyTrustPolicy(Cow::Borrowed(ctp))
        } else {
            Verifier::VerifyCertificateProfileOnly(Cow::Borrowed(ctp))
        }
    } else {
        Verifier::IgnoreProfileAndTrustPolicy
    };

    let sign1 = parse_cose_sign1(cose_bytes, data, validation_log)?;

    // Timestamps failures are not fatal according to C2PA spec, we just need to log the state and use
    // the returned value unless an alternate timestamp is provided.  Timestamp certs are subject to the same
    // trust list checks as the signing certificate.
    let tst_info = match tst_info {
        Some(tst_info) => Some(tst_info.clone()),
        None => {
            if _sync {
                validate_cose_tst_info(
                    &sign1,
                    data,
                    ctp,
                    validation_log,
                    settings.verify.verify_timestamp_trust,
                )
                .ok()
            } else {
                validate_cose_tst_info_async(
                    &sign1,
                    data,
                    ctp,
                    validation_log,
                    settings.verify.verify_timestamp_trust,
                )
                .await
                .ok()
            }
        }
    };

    if _sync {
        Ok(verifier.verify_claim_signature(
            cose_bytes,
            data,
            additional_data,
            tst_info.as_ref(),
            validation_log,
        )?)
    } else {
        Ok(verifier
            .verify_claim_signature_async(
                cose_bytes,
                data,
                additional_data,
                tst_info.as_ref(),
                validation_log,
            )
            .await?)
    }
}

// internal util function to dump the cert chain in PEM format
fn dump_cert_chain(certs: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut writer = Vec::new();

    let line_len = 64;
    let cert_begin = "-----BEGIN CERTIFICATE-----";
    let cert_end = "-----END CERTIFICATE-----";

    for der_bytes in certs {
        let cert_base_str = base64::encode(der_bytes);

        // break line into fixed len lines
        let cert_lines = cert_base_str
            .chars()
            .collect::<Vec<char>>()
            .chunks(line_len)
            .map(|chunk| chunk.iter().collect::<String>())
            .collect::<Vec<_>>();

        // write lines
        writer
            .write_fmt(format_args!("{cert_begin}\n"))
            .map_err(|_e| Error::UnsupportedType)?;
        for l in cert_lines {
            writer
                .write_fmt(format_args!("{l}\n"))
                .map_err(|_e| Error::UnsupportedType)?;
        }
        writer
            .write_fmt(format_args!("{cert_end}\n"))
            .map_err(|_e| Error::UnsupportedType)?;
    }

    Ok(writer)
}

fn extract_subject_from_cert(cert: &X509Certificate) -> Option<String> {
    cert.subject()
        .iter_organization()
        .map(|attr| attr.as_str())
        .last()
        .map(|attr| match attr {
            Ok(attr) => Some(attr.to_string()),
            Err(_) => None,
        })?
}

fn extract_common_name_from_cert(cert: &X509Certificate) -> Option<String> {
    cert.subject()
        .iter_common_name()
        .map(|attr| attr.as_str())
        .last()
        .map(|attr| match attr {
            Ok(attr) => Some(attr.to_string()),
            Err(_) => None,
        })?
}

/// Returns the unique serial number from the provided cert.
fn extract_serial_from_cert(cert: &X509Certificate) -> BigUint {
    cert.serial.clone()
}

/// Returns the unique serial number from the provided CoseSign1
pub(crate) fn get_signing_cert_serial_num(sign1: &CoseSign1) -> Result<BigUint> {
    let der_bytes = get_sign_cert(sign1)?;
    let (_rem, signcert) =
        X509Certificate::from_der(&der_bytes).map_err(|_| Error::CoseInvalidCert)?;
    Ok(extract_serial_from_cert(&signcert))
}

#[allow(unused_variables)]
#[async_generic]
pub(crate) fn get_signing_info(
    cose_bytes: &[u8],
    data: &[u8],
    validation_log: &mut StatusTracker,
    verify_trust: bool,
) -> CertificateInfo {
    let mut date = None;
    let mut issuer_org = None;
    let mut common_name = None;
    let mut alg: Option<SigningAlg> = None;
    let mut cert_serial_number = None;

    let sign1 = match parse_cose_sign1(cose_bytes, data, validation_log) {
        Ok(sign1) => {
            // get the public key der
            match get_sign_cert(&sign1) {
                Ok(der_bytes) => {
                    if let Ok((_rem, signcert)) = X509Certificate::from_der(&der_bytes) {
                        date = if _sync {
                            signing_time_from_sign1(&sign1, data, verify_trust)
                        } else {
                            signing_time_from_sign1_async(&sign1, data, verify_trust).await
                        };
                        issuer_org = extract_subject_from_cert(&signcert);
                        cert_serial_number = Some(extract_serial_from_cert(&signcert));
                        common_name = extract_common_name_from_cert(&signcert);
                        if let Ok(a) = signing_algorithm_from_sign1_for_sdk(&sign1) {
                            alg = Some(a);
                        }
                    };

                    Ok(sign1)
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e.into()),
    };

    let certs = match sign1 {
        Ok(s) => match certificate_chain_from_sign1_for_sdk(&s) {
            Ok(c) => dump_cert_chain(&c).unwrap_or_default(),
            Err(_) => Vec::new(),
        },
        Err(_e) => Vec::new(),
    };

    CertificateInfo {
        issuer_org,
        date,
        alg,
        validated: false,
        cert_chain: certs,
        cert_serial_number,
        revocation_status: None,
        iat: None,
        common_name,
    }
}

#[allow(unused_imports)]
#[allow(clippy::unwrap_used)]
#[cfg(test)]
pub mod tests {
    use c2pa_raw_crypto::{signer_from_private_key, RawSigner};
    use coset::{cbor::value::Value, Label};
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;
    use x509_cert::{
        der::{
            asn1::{ObjectIdentifier, OctetString},
            Decode as DerDecode, Encode as DerEncode,
        },
        Certificate,
    };
    use x509_parser::{certificate::X509Certificate, pem::Pem};

    use super::*;
    use crate::{
        crypto::{
            cert_chain_pem_to_der,
            cose::{
                cose_reserve_size, sign, CertificateProfileError, RawSignerCoseSigner,
                TimeStampStorage,
            },
        },
        settings::Settings,
        status_tracker::StatusTracker,
        utils::test_signer::test_signer,
        validation_status::{SIGNING_CREDENTIAL_INVALID, SIGNING_CREDENTIAL_TRUSTED},
        Signer, SigningAlg,
    };

    #[c2pa_macros::c2pa_test_async]
    async fn claim_role_rejects_specialty_ekus_even_when_configured_or_privately_trusted() {
        for purpose in [8, 9] {
            let mut certificates =
                cert_chain_pem_to_der(include_bytes!("../tests/fixtures/certs/ed25519.pub"))
                    .unwrap();

            // Only EKU profile/role checks are under test; the public key is unchanged.
            let mut certificate = Certificate::from_der(&certificates[0]).unwrap();

            let eku_oid = ObjectIdentifier::new_unwrap("2.5.29.37");

            certificate
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|extension| extension.extn_id == eku_oid)
                .unwrap()
                .extn_value = OctetString::new(
                vec![ObjectIdentifier::new(&format!("1.3.6.1.5.5.7.3.{purpose}")).unwrap()]
                    .to_der()
                    .unwrap(),
            )
            .unwrap();

            certificates[0] = certificate.to_der().unwrap();

            let raw_signer = c2pa_raw_crypto::signer_from_private_key(
                include_bytes!("../tests/fixtures/certs/ed25519.pem"),
                SigningAlg::Ed25519,
            )
            .unwrap();

            let signer = RawSignerCoseSigner::new(raw_signer.as_ref(), &certificates);

            let signature = sign(
                &signer,
                b"claim",
                None,
                TimeStampStorage::V2_sigTst2_CTT,
                &crate::Context::new(),
            )
            .unwrap();

            for use_defaults in [false, true] {
                for configured in [None, Some(""), Some("1.3.6.1.5.5.7.3.8\n1.3.6.1.5.5.7.3.9")] {
                    for verify_trust in [false, true] {
                        let mut policy = CertificateTrustPolicy::new();

                        if use_defaults {
                            policy.add_default_valid_ekus();
                        }

                        if let Some(config) = configured {
                            policy.add_valid_ekus(config.as_bytes());
                        }

                        let certificate_pem = format!(
                            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                            crate::crypto::base64::encode(&certificates[0])
                        );

                        policy
                            .add_end_entity_credentials(certificate_pem.as_bytes())
                            .unwrap();

                        let mut settings = Settings::default();
                        settings.verify.verify_trust = verify_trust;
                        settings.trust.use_default_ekus = use_defaults;
                        settings.trust.trust_config = configured.map(str::to_owned);

                        let context = crate::Context::new()
                            .with_settings(settings.clone())
                            .unwrap();

                        let sdk_signer = crate::signer::RawSignerWrapper::new(
                            c2pa_raw_crypto::signer_from_private_key(
                                include_bytes!("../tests/fixtures/certs/ed25519.pem"),
                                SigningAlg::Ed25519,
                            )
                            .unwrap(),
                            certificates.clone(),
                            None,
                        );

                        let error = crate::cose_sign::cose_sign(
                            &sdk_signer,
                            b"claim",
                            10000,
                            TimeStampStorage::V2_sigTst2_CTT,
                            &context,
                        )
                        .unwrap_err();

                        assert!(matches!(
                            error,
                            Error::CertificateProfileError(CertificateProfileError::InvalidEku)
                        ));

                        let sign1 =
                            parse_cose_sign1(&signature, b"claim", &mut StatusTracker::default())
                                .unwrap();

                        let verifier = Verifier::VerifyTrustPolicy(Cow::Borrowed(&policy));

                        // CAWG still uses the shared identity profile, not the claim-role gate.
                        let identity = Verifier::VerifyTrustPolicyFor(
                            Cow::Borrowed(&policy),
                            crate::crypto::cose::TrustAnchorType::CAWG,
                        );

                        let mut log = StatusTracker::default();

                        assert!(identity
                            .verify_profile(&sign1, None, None, &mut log)
                            .is_ok());

                        assert!(!log.has_status(SIGNING_CREDENTIAL_INVALID));

                        for use_async in [false, true] {
                            let mut identity_log = StatusTracker::default();

                            let identity_info = if use_async {
                                identity
                                    .verify_cawg_signature_async(
                                        &signature,
                                        b"claim",
                                        None,
                                        &mut identity_log,
                                    )
                                    .await
                            } else {
                                identity.verify_cawg_signature(
                                    &signature,
                                    b"claim",
                                    None,
                                    &mut identity_log,
                                )
                            }
                            .unwrap();

                            assert!(identity_info.validated);
                            assert!(!identity_log.has_status(SIGNING_CREDENTIAL_INVALID));
                            assert!(identity_log.has_status(SIGNING_CREDENTIAL_TRUSTED));

                            let mut log = StatusTracker::default();

                            let result = if use_async {
                                verifier
                                    .verify_claim_signature_async(
                                        &signature, b"claim", b"", None, &mut log,
                                    )
                                    .await
                            } else {
                                verifier.verify_claim_signature(
                                    &signature, b"claim", b"", None, &mut log,
                                )
                            };

                            assert!(matches!(
                                result,
                                Err(crate::crypto::cose::CoseError::CertificateProfileError(
                                    CertificateProfileError::InvalidEku
                                ))
                            ));

                            assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));
                            assert!(!log.has_status(SIGNING_CREDENTIAL_TRUSTED));

                            let mut log = StatusTracker::default();

                            let result = if use_async {
                                verify_cose_async(
                                    &signature, b"claim", b"", true, &policy, None, &mut log,
                                    &settings,
                                )
                                .await
                            } else {
                                verify_cose(
                                    &signature, b"claim", b"", true, &policy, None, &mut log,
                                    &settings,
                                )
                            };

                            assert!(matches!(
                                result,
                                Err(Error::CertificateProfileError(
                                    CertificateProfileError::InvalidEku
                                ))
                            ));

                            assert!(log.has_status(SIGNING_CREDENTIAL_INVALID));
                            assert!(!log.has_status(SIGNING_CREDENTIAL_TRUSTED));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_no_timestamp() {
        let mut settings = Settings::default();
        settings.verify.verify_trust = false;

        let mut validation_log = StatusTracker::default();

        let mut claim = crate::claim::Claim::new("extern_sign_test", Some("contentauth"), 1);
        claim.build().unwrap();

        let claim_bytes = claim.data().unwrap();

        let box_size = 10000;

        let signer = test_signer(SigningAlg::Ps256);

        let cose_bytes = crate::cose_sign::sign_claim(
            &claim_bytes,
            signer.as_ref(),
            box_size,
            &crate::Context::new()
                .with_settings(settings.clone())
                .unwrap(),
        )
        .unwrap();

        let cose_sign1 = parse_cose_sign1(&cose_bytes, &claim_bytes, &mut validation_log).unwrap();

        let signing_time = signing_time_from_sign1(
            &cose_sign1,
            &claim_bytes,
            settings.verify.verify_timestamp_trust,
        );

        assert_eq!(signing_time, None);
    }
    #[test]
    fn test_stapled_ocsp() {
        let mut settings = Settings::default();
        settings.verify.verify_trust = false;

        let mut validation_log = StatusTracker::default();

        let mut claim = crate::claim::Claim::new("ocsp_sign_test", Some("contentauth"), 1);
        claim.build().unwrap();

        let claim_bytes = claim.data().unwrap();

        let sign_cert = include_bytes!("../tests/fixtures/certs/ps256.pub").to_vec();
        let pem_key = include_bytes!("../tests/fixtures/certs/ps256.pem").to_vec();
        let ocsp_rsp_data = include_bytes!("../tests/fixtures/ocsp_good.data");

        let raw_signer = signer_from_private_key(&pem_key, SigningAlg::Ps256).unwrap();
        let cert_chain = cert_chain_pem_to_der(&sign_cert).unwrap();

        // create a test signer that supports stapling
        struct OcspSigner {
            pub raw_signer: Box<dyn RawSigner>,
            pub cert_chain: Vec<Vec<u8>>,
            pub ocsp_rsp: Vec<u8>,
        }

        impl crate::Signer for OcspSigner {
            fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
                Ok(self.raw_signer.sign(data)?)
            }

            fn alg(&self) -> SigningAlg {
                SigningAlg::Ps256
            }

            fn certs(&self) -> Result<Vec<Vec<u8>>> {
                Ok(self.cert_chain.clone())
            }

            fn reserve_size(&self) -> usize {
                cose_reserve_size(
                    self.raw_signer.max_signature_size(),
                    &self.cert_chain,
                    false,
                    Some(&self.ocsp_rsp),
                )
            }

            fn ocsp_val(&self) -> Option<Vec<u8>> {
                Some(self.ocsp_rsp.clone())
            }
        }

        let ocsp_signer = OcspSigner {
            raw_signer,
            cert_chain,
            ocsp_rsp: ocsp_rsp_data.to_vec(),
        };

        // sign and staple
        let cose_bytes = crate::cose_sign::sign_claim(
            &claim_bytes,
            &ocsp_signer,
            ocsp_signer.reserve_size(),
            &crate::Context::new()
                .with_settings(settings.clone())
                .unwrap(),
        )
        .unwrap();

        let cose_sign1 = parse_cose_sign1(&cose_bytes, &claim_bytes, &mut validation_log).unwrap();
        let ocsp_stapled = get_ocsp_der(&cose_sign1).unwrap();

        assert_eq!(ocsp_rsp_data, ocsp_stapled.as_slice());
    }

    // get OCSP der
    fn get_ocsp_der(sign1: &coset::CoseSign1) -> Option<Vec<u8>> {
        if let Some(der) = sign1
            .unprotected
            .rest
            .iter()
            .find_map(|x: &(Label, Value)| {
                if x.0 == Label::Text("rVals".to_string()) {
                    Some(x.1.clone())
                } else {
                    None
                }
            })
        {
            match der {
                Value::Map(rvals_map) => {
                    // find OCSP value if available
                    rvals_map.iter().find_map(|x: &(Value, Value)| {
                        if x.0 == Value::Text("ocspVals".to_string()) {
                            x.1.as_array()
                                .and_then(|ocsp_rsp_val| ocsp_rsp_val.first())
                                .and_then(Value::as_bytes)
                                .map(|b| b.to_vec())
                        } else {
                            None
                        }
                    })
                }
                _ => None,
            }
        } else {
            None
        }
    }
}
