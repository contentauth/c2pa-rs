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

//! Legacy OCSP response compatibility.
//!
//! SDK evidence evaluation and selection live in [`crate::pki::ocsp`].

use contentauth_pki::ocsp::{ClaimedStatus, ParsedOcspResponse, VerificationError};
use thiserror::Error;

use crate::{log_item, status_tracker::StatusTracker, utils, validation_results::validation_codes};

/// RFC 5280 CRL reason code for removing a certificate from the CRL.
const REMOVE_FROM_CRL_REASON: u8 = cms::x509_cert::ext::pkix::crl::CrlReason::RemoveFromCRL as u8;

const DEFAULT_RESPONSE_VALIDITY_SECONDS: i64 = 24 * 60 * 60;

/// OcspResponse - struct to contain the OCSPResponse DER and the time
/// for the next OCSP check
///
/// Use [`crate::Reader`] for high-level C2PA manifest validation. For independent
/// OCSP mechanics, use [`contentauth_pki::ocsp::ParsedOcspResponse`] with explicit
/// host freshness, responder authorization, trust, and reporting policy. There
/// is no drop-in replacement for this SDK policy-bearing result; its public
/// fields and behavior remain unchanged during the transition.
#[deprecated(
    since = "0.93.0",
    note = "Use high-level SDK validation or contentauth_pki::ocsp with explicit host policy/reporting; there is no drop-in replacement. Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
pub struct OcspResponse {
    /// Original OCSP DER response.
    pub ocsp_der: Vec<u8>,

    /// Time when OCSP response should be re-checked.
    pub next_update: time::OffsetDateTime,

    /// Time when certificate was revoked, if applicable.
    pub revoked_at: Option<time::OffsetDateTime>,

    /// Authenticated responder certificate chain, including an issuing CA
    /// resolved from the signing chain when it signs the response directly.
    pub ocsp_certs: Option<Vec<Vec<u8>>>,

    /// Associated certificate serial number
    pub certificate_serial_num: String,
}

#[allow(deprecated, reason = "Preserve the legacy OCSP response defaults.")]
impl Default for OcspResponse {
    fn default() -> Self {
        Self {
            ocsp_der: Vec::new(),
            next_update: utils::time::utc_now(),
            revoked_at: None,
            ocsp_certs: None,
            certificate_serial_num: String::new(),
        }
    }
}

#[allow(
    deprecated,
    reason = "Retain SDK OCSP evaluation through the legacy response type."
)]
impl OcspResponse {
    /// Adapt typed SDK evaluation metadata to the retained public response layout.
    pub(crate) fn from_evaluation_fields(
        der: &[u8],
        next_update: Option<time::OffsetDateTime>,
        revoked_at: Option<time::OffsetDateTime>,
        responder_certificates: Vec<Vec<u8>>,
        certificate_serial_number: String,
    ) -> Self {
        Self {
            ocsp_der: der.to_vec(),
            next_update: next_update.unwrap_or_else(utils::time::utc_now),
            revoked_at,
            ocsp_certs: Some(responder_certificates),
            certificate_serial_num: certificate_serial_number,
        }
    }

    /// Convert an OCSP response in DER format to `OcspResponse`.
    /// The correct usage when there is no attested signing time
    /// to pass a signing_time of None. The OCSP responses the
    /// follow the current time rules as outlined in the C2PA spec.
    ///
    /// `signing_cert_chain` is the certificate chain of the credential whose
    /// revocation status is being checked (`chain[0]` is the end-entity
    /// certificate, `chain[1]` its issuer). Per RFC 6960 §4.1.1/§4.2.1 every
    /// single response in the OCSP response whose `certId` does not identify
    /// that certificate is ignored, so a validly-signed response issued for an
    /// unrelated certificate cannot produce a status for the signer.
    ///
    /// The responder is selected by `ResponderID` and its response signature.
    /// The issuing CA may sign without embedding its certificate (RFC 6960
    /// section 4.2.2.2). Callers must still validate responder authorization and
    /// certificate validity before accepting the response's status log.
    pub(crate) fn from_der_checked(
        der: &[u8],
        signing_cert_chain: &[Vec<u8>],
        signing_time: Option<time::OffsetDateTime>,
        validation_log: &mut StatusTracker,
    ) -> Result<Self, OcspError> {
        Self::from_der_checked_at(
            der,
            signing_cert_chain,
            signing_time,
            utils::time::utc_now(),
            validation_log,
        )
    }

    /// As [`from_der_checked`](Self::from_der_checked), evaluated at the
    /// current time `now`.
    fn from_der_checked_at(
        der: &[u8],
        signing_cert_chain: &[Vec<u8>],
        signing_time: Option<time::OffsetDateTime>,
        now: time::OffsetDateTime,
        validation_log: &mut StatusTracker,
    ) -> Result<Self, OcspError> {
        let now = now.unix_timestamp();
        let mut output = OcspResponse {
            ocsp_der: der.to_vec(),
            ..Default::default()
        };

        // Per spec if we cannot interpret the OCSP data, we must treat it as if it did
        // not exist.
        let Ok(parsed) = ParsedOcspResponse::from_der(der) else {
            return Ok(output);
        };

        let verified =
            match contentauth_pki::sdk_compat::verify_ocsp_signature(parsed, signing_cert_chain) {
                Ok(verified) => verified,
                Err(VerificationError::MissingIssuer) => {
                    return Ok(output);
                }
                Err(VerificationError::InvalidCertificate) => {
                    return Err(OcspError::InvalidCertificate);
                }

                Err(VerificationError::InvalidEmbeddedCertificate) => {
                    log_item!(
                        "",
                        "OCSP response ignored: invalid embedded certificate",
                        "check_ocsp_response"
                    )
                    .informational(validation_log);

                    return Ok(output);
                }

                Err(VerificationError::UnauthenticatedResponse) => {
                    return Ok(OcspResponse::default());
                }

                Err(err) => return Err(OcspError::Verification(err)),
            };

        let mut internal_validation_log = StatusTracker::default();
        output.ocsp_certs = Some(verified.responder_certificates().to_vec());

        for single_response in verified.responses_for_certificate(signing_cert_chain) {
            let single_response = single_response.claims();

            // RFC 6960 §4.1.1/§4.2.1: only a single response whose `certId`
            // identifies the signing certificate tells us anything about that
            // certificate. Skip any response for a different certificate;
            // otherwise an attacker could staple a validly-signed "good"
            // response issued for an unrelated certificate and obtain a false
            // "not revoked" attestation for a revoked signing certificate.
            // C2PA only accepts a response whose thisUpdate is not in the future
            // ("The current time is no earlier than thisUpdate"). Such a response
            // says nothing about the certificate, whatever its status.
            let this_update = single_response
                .this_update()
                .map_err(|_| OcspError::InvalidCertificate)?
                .unix_timestamp();

            if now < this_update {
                continue;
            }

            let cert_status = single_response
                .status()
                .map_err(|_| OcspError::InvalidCertificate)?;

            // Extract certificate serial number from cert_id
            if output.certificate_serial_num.is_empty() {
                output.certificate_serial_num = single_response.certificate_serial_number();
            }

            match cert_status {
                ClaimedStatus::Good => {
                    // check cert range against signing time
                    let claimed_next_update = single_response
                        .next_update()
                        .map_err(|_| OcspError::InvalidCertificate)?;

                    let next_update = if let Some(nu) = claimed_next_update {
                        nu.unix_timestamp()
                    } else {
                        // Use producedAt + 24hr when there is no nextUpdate.
                        verified.produced_at().unix_timestamp() + DEFAULT_RESPONSE_VALIDITY_SECONDS
                    };

                    // Was signing time within the acceptable range?
                    let in_range = if let Some(st) = signing_time {
                        st.unix_timestamp() < this_update
                            || (st.unix_timestamp() >= this_update
                                && st.unix_timestamp() <= next_update)
                    } else {
                        // If no signing time was provided, use current system time.
                        now >= this_update && now <= next_update
                    };

                    if let Some(nu) = claimed_next_update {
                        output.next_update = nu;
                    }

                    // A good response outside its validity window cannot be
                    // used, but is not evidence that the certificate was revoked.
                    if in_range {
                        // As soon as we find one successful match, nothing else matters.
                        log_item!("", "certificate not revoked", "check_ocsp_response")
                            .validation_status(validation_codes::SIGNING_CREDENTIAL_NOT_REVOKED)
                            .success(validation_log);

                        return Ok(output);
                    }
                }

                ClaimedStatus::Revoked {
                    revocation_time,
                    reason,
                } => {
                    let revoked_at = revocation_time.unix_timestamp();
                    let revoked_at_native = revocation_time;

                    if let Some(reason) = reason {
                        if reason == REMOVE_FROM_CRL_REASON {
                            // Was signing time prior to revocation?
                            let in_range = if let Some(st) = signing_time {
                                revoked_at > st.unix_timestamp()
                            } else {
                                // No signing time was provided; use current system time.
                                revoked_at > now
                            };

                            if !in_range {
                                let utc_with_offset = revoked_at_native;

                                let msg = format!("certificate revoked at: {utc_with_offset}");

                                log_item!("", msg, "check_ocsp_response")
                                    .validation_status(validation_codes::SIGNING_CREDENTIAL_REVOKED)
                                    .failure_no_throw(
                                        &mut internal_validation_log,
                                        OcspError::CertificateRevoked,
                                    );

                                output.revoked_at = Some(revoked_at_native);
                            }
                        } else {
                            let utc_with_offset = revoked_at_native;

                            // Was the cert signed before revocation?
                            let in_range = if let Some(st) = signing_time {
                                st.unix_timestamp() < utc_with_offset.unix_timestamp()
                            } else {
                                false
                            };

                            if !in_range {
                                log_item!(
                                    "",
                                    format!("certificate revoked at: {}", utc_with_offset),
                                    "check_ocsp_response"
                                )
                                .validation_status(validation_codes::SIGNING_CREDENTIAL_REVOKED)
                                .failure_no_throw(
                                    &mut internal_validation_log,
                                    OcspError::CertificateRevoked,
                                );

                                output.revoked_at = Some(revoked_at_native);
                            } else {
                                // As soon as we find one successful match, we're done.
                                output.revoked_at = None;
                                return Ok(output);
                            }
                        }
                    } else {
                        log_item!("", "certificate revoked", "check_ocsp_response")
                            .validation_status(validation_codes::SIGNING_CREDENTIAL_REVOKED)
                            .failure_no_throw(
                                &mut internal_validation_log,
                                OcspError::CertificateRevoked,
                            );
                        output.revoked_at = Some(revoked_at_native);
                    }
                }

                ClaimedStatus::Unknown => {
                    log_item!("", "unknown certStatus", "check_ocsp_response")
                        .validation_status(validation_codes::SIGNING_CREDENTIAL_OCSP_UNKNOWN)
                        .informational(&mut internal_validation_log);
                }
            }
        }

        // We did not find a viable match; return all the diagnostic log information.
        validation_log.append(&internal_validation_log);

        Ok(output)
    }
}

/// Describes errors that can be identified when parsing an OCSP response.
#[derive(Debug, Eq, Error, PartialEq)]
#[allow(unused)] // InvalidSystemTime may not exist on all platforms.
pub(crate) enum OcspError {
    /// An unrecognized verification failure, retaining the underlying diagnostic.
    #[error("OCSP verification failed: {0}")]
    Verification(#[source] VerificationError),

    /// An invalid certificate was detected.
    #[error("Invalid certificate detected")]
    InvalidCertificate,

    /// The system time was invalid (making validation impossible).
    #[error("Invalid system time")]
    InvalidSystemTime,

    /// The certificate has been revoked.
    #[error("Certificate revoked")]
    CertificateRevoked,

    /// The certificate's status can not be determined.
    #[error("Unknown certificate status")]
    CertificateStatusUnknown,
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        deprecated,
        reason = "Test the retained legacy OCSP response behavior."
    )]
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    use contentauth_pki::sdk_compat::parse_certificate;
    use der::{
        asn1::{Any, BitString, Int, ObjectIdentifier, OctetString},
        Decode, Encode,
    };
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;
    use x509_cert::{
        der::{Decode as DerDecode, Encode as DerEncode},
        Certificate,
    };
    use x509_parser::prelude::{FromDer, X509Certificate};

    #[cfg(feature = "openssl")]
    use crate::crypto::tests::ocsp::asn1::{CrlReason, RevokedInfo};
    use crate::{
        crypto::{
            ocsp::OcspResponse,
            tests::ocsp::{
                asn1::{BasicOcspResponse, CertStatus, ResponderId, Response},
                test_responder::{
                    encode_response, good_basic_response as basic_response, ocsp_time,
                    IssuerResponder,
                },
            },
        },
        status_tracker::{LogKind, StatusTracker},
        utils,
        validation_status::{
            SIGNING_CREDENTIAL_NOT_REVOKED, SIGNING_CREDENTIAL_OCSP_UNKNOWN,
            SIGNING_CREDENTIAL_REVOKED,
        },
    };

    /// The signing certificate chain (end-entity + issuer) that the
    /// `response_*.der` fixtures were issued for. Used to satisfy the RFC 6960
    /// certId binding check.
    fn signing_cert_chain() -> Vec<Vec<u8>> {
        let pem = include_bytes!("../../tests/fixtures/crypto/ocsp/ocsp_chain.pem");
        pem::parse_many(pem)
            .unwrap()
            .into_iter()
            .map(|p| p.into_contents())
            .collect()
    }

    /// Pre-workflow request construction retained as a compatibility test oracle.
    pub(crate) struct OcspRequestData {
        pub request_str: String,
        pub url: url::Url,
    }

    pub(crate) fn legacy_ocsp_responders(
        certs: &[Vec<u8>],
        subject_index: usize,
    ) -> Option<Vec<OcspRequestData>> {
        let subject_der = certs.get(subject_index)?;
        let issuer_der = certs.get(subject_index + 1)?;
        let cert = parse_certificate(subject_der).ok()?;
        let responders = cert.ocsp_responder_uris().ok()?;

        let request_str = crate::utils::base64::encode(
            &contentauth_pki::ocsp::request_der(subject_der, issuer_der).ok()?,
        );

        let requests: Vec<_> = responders
            .into_iter()
            .filter_map(|responder| {
                Some(OcspRequestData {
                    request_str: request_str.clone(),
                    url: url::Url::parse(&responder).ok()?,
                })
            })
            .collect();

        if requests.is_empty() {
            None
        } else {
            Some(requests)
        }
    }

    #[test]
    fn deprecated_checker_adapts_consistent_core_evidence_without_changing_legacy_parser() {
        use std::io::{Cursor, Read};

        use coset::{cbor::value::Value, CoseSign1, Header, Label, ProtectedHeader};

        use crate::{
            http::{HttpResolverError, SyncHttpResolver},
            pki::{
                ocsp::OcspFetchPolicy,
                x509::{CertificateTrustPolicy, TrustAnchorType},
            },
            Context,
        };

        struct Resolver(Vec<u8>);

        impl SyncHttpResolver for Resolver {
            fn http_resolve(
                &self,
                _: http::Request<Vec<u8>>,
            ) -> Result<http::Response<Box<dyn Read>>, HttpResolverError> {
                Ok(http::Response::builder()
                    .status(200)
                    .body(Box::new(Cursor::new(self.0.clone())) as Box<dyn Read>)
                    .unwrap())
            }
        }

        let responder = IssuerResponder::new();
        let now =
            time::OffsetDateTime::from_unix_timestamp(utils::time::utc_now().unix_timestamp())
                .unwrap();

        let mut basic = responder.basic_response(false);
        basic.tbs_response_data.produced_at = ocsp_time(now - time::Duration::hours(1));
        let good = &mut basic.tbs_response_data.responses[0];
        good.this_update = ocsp_time(now - time::Duration::hours(1));
        good.next_update = Some(ocsp_time(now + time::Duration::hours(1)));

        let mut revoked = good.clone();
        let at = now - time::Duration::hours(2);
        revoked.cert_status = CertStatus::Revoked(crate::crypto::tests::ocsp::asn1::RevokedInfo {
            revocation_time: ocsp_time(at),
            revocation_reason: None,
        });
        basic.tbs_response_data.responses.insert(0, revoked);

        let der = responder.sign(basic);
        let mut log = StatusTracker::default();
        let parsed =
            OcspResponse::from_der_checked_at(&der, &responder.chain, None, now, &mut log).unwrap();

        assert_eq!(parsed.revoked_at, Some(at));
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));

        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            pem::encode(&pem::Pem::new("CERTIFICATE", responder.chain[1].clone())).as_bytes(),
            "https://c2pa-rs/test",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let sign1 = CoseSign1 {
            protected: ProtectedHeader::default(),
            unprotected: Header {
                rest: vec![(
                    Label::Text("x5chain".into()),
                    Value::Array(responder.chain.iter().cloned().map(Value::Bytes).collect()),
                )],
                ..Default::default()
            },
            payload: None,
            signature: Vec::new(),
        };

        let context = Context::new().with_resolver(Resolver(der.clone()));
        let policy: crate::pki::ocsp::OcspFetchPolicy = OcspFetchPolicy::FetchAllowed;
        let mut legacy_log = StatusTracker::default();
        let legacy = crate::crypto::cose::check_ocsp_status(
            &sign1,
            b"payload",
            policy.clone(),
            &ctp,
            None,
            None,
            &mut legacy_log,
            &context,
        )
        .unwrap();

        let mut core_log = StatusTracker::default();
        let core = crate::pki::ocsp::check_ocsp_status(
            &sign1,
            b"payload",
            policy,
            &ctp,
            None,
            None,
            &mut core_log,
            &context,
        )
        .unwrap();

        assert_eq!(legacy.ocsp_der, der);
        assert_eq!(legacy.revoked_at, None);
        assert_eq!(core.ocsp_der, legacy.ocsp_der);
        assert_eq!(core.next_update, legacy.next_update);
        assert_eq!(core.certificate_serial_num, legacy.certificate_serial_num);
        assert_eq!(core_log.logged_items(), legacy_log.logged_items());
        assert!(core_log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!core_log.has_status(SIGNING_CREDENTIAL_REVOKED));
    }

    #[test]
    fn invalid_embedded_certificate_ignores_response_with_diagnostic() {
        let mut basic = basic_response();
        basic.certs.as_mut().unwrap().push(Any::null());

        let mut log = StatusTracker::default();
        let response = OcspResponse::from_der_checked(
            &encode_response(&basic),
            &signing_cert_chain(),
            Some(time::macros::datetime!(2023-02-01 08:00:00 UTC)),
            &mut log,
        )
        .unwrap();

        assert!(response.ocsp_certs.is_none());
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_any_error());
        assert!(log.logged_items().iter().any(|item| {
            item.kind == LogKind::Informational
                && item.description == "OCSP response ignored: invalid embedded certificate"
        }));
    }

    #[test]
    fn trailing_bytes_after_response_preserve_legacy_status() {
        let original = include_bytes!("../../tests/fixtures/crypto/ocsp/response_good.der");
        let signing_time = Some(time::macros::datetime!(2023-02-01 08:00:00 UTC));

        for suffix in [b"\0".as_slice(), b"\x30\x00".as_slice()] {
            let mut encoded = original.to_vec();
            encoded.extend_from_slice(suffix);
            let mut log = StatusTracker::default();
            let response = OcspResponse::from_der_checked(
                &encoded,
                &signing_cert_chain(),
                signing_time,
                &mut log,
            )
            .unwrap();

            assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
            assert!(response.ocsp_certs.is_some());
            assert_eq!(response.ocsp_der, encoded);
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn good() {
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_good.der");

        let mut validation_log = StatusTracker::default();

        let test_time = time::macros::datetime!(2023-02-01 08:00:00 UTC);

        let ocsp_data = OcspResponse::from_der_checked(
            rsp_data,
            &signing_cert_chain(),
            Some(test_time),
            &mut validation_log,
        )
        .unwrap();

        assert_eq!(ocsp_data.revoked_at, None);
        assert!(ocsp_data.ocsp_certs.is_some());
        assert!(validation_log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn revoked() {
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_revoked.der");

        let mut validation_log = StatusTracker::default();

        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);

        let ocsp_data = OcspResponse::from_der_checked(
            rsp_data,
            &signing_cert_chain(),
            Some(test_time),
            &mut validation_log,
        )
        .unwrap();

        assert!(ocsp_data.revoked_at.is_some());
        assert!(validation_log.has_status(SIGNING_CREDENTIAL_REVOKED));
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn revoked_status_uses_current_uri() {
        // OCSP status codes must identify the claim signature box (the
        // tracker's current URI), not a placeholder label.
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_revoked.der");
        let signature_uri = "self#jumbf=/c2pa/urn:c2pa:test/c2pa.signature";

        let mut validation_log = StatusTracker::default();
        validation_log.push_current_uri(signature_uri);

        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);

        OcspResponse::from_der_checked(
            rsp_data,
            &signing_cert_chain(),
            Some(test_time),
            &mut validation_log,
        )
        .unwrap();

        let item = validation_log
            .logged_items()
            .iter()
            .find(|item| item.validation_status.as_deref() == Some(SIGNING_CREDENTIAL_REVOKED))
            .expect("SIGNING_CREDENTIAL_REVOKED log item");
        assert_eq!(item.label, signature_uri);
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn unknown() {
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_unknown.der");

        let mut validation_log = StatusTracker::default();

        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);

        let ocsp_data = OcspResponse::from_der_checked(
            rsp_data,
            &signing_cert_chain(),
            Some(test_time),
            &mut validation_log,
        )
        .unwrap();

        assert!(ocsp_data.revoked_at.is_none());
        assert!(validation_log.has_status(SIGNING_CREDENTIAL_OCSP_UNKNOWN));

        let item = validation_log
            .logged_items()
            .iter()
            .find(|item| item.validation_status.as_deref() == Some(SIGNING_CREDENTIAL_OCSP_UNKNOWN))
            .expect("SIGNING_CREDENTIAL_OCSP_UNKNOWN log item");
        assert_eq!(item.kind, LogKind::Informational);
    }

    /// Crafted OcspResponse DER with `certs = Some([])` (present but empty).
    ///
    /// Structure:
    ///   OcspResponse { status=successful, responseBytes = BasicOcspResponse {
    ///     tbs_response_data = ResponseData { responderID=byKey(zeros),
    ///                                        producedAt="20230101000000Z",
    ///                                        responses=[] },
    ///     signature_algorithm = sha256WithRSA,
    ///     signature = dummy bytes,
    ///     certs = [0] EXPLICIT SEQUENCE OF Certificate {}  ← empty
    ///   }}
    ///
    /// This is syntactically valid DER. The old code panicked at `ocsp_certs[0]`
    /// when `basic_response.certs = Some([])` and all earlier guards passed.
    /// The fix uses `.first()` and returns early when the vec is empty.
    const OCSP_EMPTY_CERTS_DER: &[u8] = &[
        0x30, 0x5d, // OcspResponse SEQUENCE (93 bytes)
        0x0a, 0x01, 0x00, // status ENUMERATED 0 (successful)
        0xa0, 0x58, // [0] EXPLICIT responseBytes (88 bytes)
        0x30, 0x56, // ResponseBytes SEQUENCE (86 bytes)
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01,
        0x01, // id-pkix-ocsp-basic
        0x04, 0x49, // OCTET STRING — BasicOcspResponse DER (73 bytes)
        0x30, 0x47, // BasicOcspResponse SEQUENCE (71 bytes)
        0x30, 0x2b, // ResponseData SEQUENCE (43 bytes)
        0xa2, 0x16, // responderID [2] EXPLICIT byKey (22 bytes)
        0x04, 0x14, // KeyHash OCTET STRING (20 bytes)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 20-byte placeholder
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
        0x0f, // producedAt GeneralizedTime (15 bytes)
        0x32, 0x30, 0x32, 0x33, 0x30, 0x31, 0x30, 0x31, // "20230101"
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, // "000000Z"
        0x30, 0x00, // responses SEQUENCE OF SingleResponse (empty)
        0x30, 0x0d, // AlgorithmIdentifier sha256WithRSA (15 bytes)
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, // OID
        0x05, 0x00, // NULL params
        0x03, 0x05, // BIT STRING signature (5 bytes content)
        0x00, 0xde, 0xad, 0xbe, 0xef, // 0 unused bits + 4 dummy bytes
        0xa0, 0x02, // certs [0] EXPLICIT (2 bytes content)
        0x30, 0x00, // SEQUENCE OF Certificate — empty
    ];

    #[test]
    fn from_der_checked_empty_certs_returns_default_not_panic() {
        // Regression: old code panicked at `ocsp_certs[0]` when
        // `basic_response.certs = Some([])`. The fix uses `.first()` and
        // returns Ok(output) (with ocsp_certs = None) instead of panicking.
        let mut log = StatusTracker::default();
        let result = OcspResponse::from_der_checked(OCSP_EMPTY_CERTS_DER, &[], None, &mut log);
        assert!(result.is_ok());
        // certs were empty so no cert data flows through
        assert!(result.unwrap().ocsp_certs.is_none());
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn response_from_the_future_is_ignored() {
        // response_good.der has thisUpdate 2025-03-07T14:53:24Z.
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_good.der");
        let signing_time = time::macros::datetime!(2023-02-01 08:00:00 UTC);

        let this_update = time::macros::datetime!(2025-03-07 14:53:24 UTC);
        for signing_time in [None, Some(signing_time)] {
            for (now, accepted) in [
                (this_update - time::Duration::seconds(1), false),
                (this_update, true),
                (this_update + time::Duration::seconds(1), true),
            ] {
                let mut validation_log = StatusTracker::default();
                let parsed = OcspResponse::from_der_checked_at(
                    rsp_data,
                    &signing_cert_chain(),
                    signing_time,
                    now,
                    &mut validation_log,
                )
                .unwrap();
                assert_eq!(
                    validation_log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED),
                    accepted
                );
                assert!(!validation_log.has_status(SIGNING_CREDENTIAL_REVOKED));
                assert_eq!(parsed.certificate_serial_num.is_empty(), !accepted);
                assert!(parsed.revoked_at.is_none());
            }
        }
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn validity() {
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_good.der");

        let mut validation_log = StatusTracker::default();

        let test_time = time::macros::datetime!(2026-02-01 08:00:00 UTC);

        let ocsp_data = OcspResponse::from_der_checked(
            rsp_data,
            &signing_cert_chain(),
            Some(test_time),
            &mut validation_log,
        )
        .unwrap();

        // A good response that is outside its validity window at the signing
        // time cannot be used, but does not mean the certificate was revoked.
        assert!(ocsp_data.revoked_at.is_none());
        assert!(!validation_log.has_any_error());
        assert!(!validation_log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!validation_log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn good_response_for_wrong_cert_is_ignored() {
        // Regression test for VULN-34623: a validly-signed "good" OCSP response
        // whose certId does not identify the signing certificate must not
        // produce a SIGNING_CREDENTIAL_NOT_REVOKED attestation.
        let rsp_data = include_bytes!("../../tests/fixtures/crypto/ocsp/response_good.der");

        let mut validation_log = StatusTracker::default();

        let test_time = time::macros::datetime!(2023-02-01 08:00:00 UTC);

        // Reverse the chain so chain[0] is the root, whose serial number does
        // not match the response's certId serial number.
        let mut wrong_chain = signing_cert_chain();
        wrong_chain.reverse();

        let ocsp_data = OcspResponse::from_der_checked(
            rsp_data,
            &wrong_chain,
            Some(test_time),
            &mut validation_log,
        )
        .unwrap();

        // No single response bound to the signer, so no status was learned.
        assert!(ocsp_data.certificate_serial_num.is_empty());
        assert!(!validation_log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn stale_good_response_without_signing_time() {
        let basic = basic_response();
        let next_update = basic.tbs_response_data.responses[0]
            .next_update
            .as_ref()
            .map(|next_update| next_update.datetime)
            .unwrap_or_else(|| {
                basic.tbs_response_data.produced_at.datetime + time::Duration::hours(24)
            });
        assert!(utils::time::utc_now() > next_update);

        let mut log = StatusTracker::default();
        OcspResponse::from_der_checked(
            include_bytes!("../../tests/fixtures/crypto/ocsp/response_good.der"),
            &signing_cert_chain(),
            None,
            &mut log,
        )
        .unwrap();

        // A stale response is unusable evidence: neither "not revoked" nor "revoked".
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log.has_any_error());
    }

    #[test]
    fn uninterpretable_responses_preserve_der_without_asserting_status() {
        let mut responses = vec![Vec::new(), vec![0xde, 0xad]];
        let mut response = Response::from_der(include_bytes!(
            "../../tests/fixtures/crypto/ocsp/response_good.der"
        ))
        .unwrap();
        response.response_status =
            crate::crypto::tests::ocsp::asn1::OcspResponseStatus::Unauthorized;
        responses.push(response.to_der().unwrap());
        response.response_status = crate::crypto::tests::ocsp::asn1::OcspResponseStatus::Successful;
        response.response_bytes.as_mut().unwrap().response =
            OctetString::new(vec![0xde, 0xad]).unwrap();
        responses.push(response.to_der().unwrap());
        response.response_bytes = None;
        responses.push(response.to_der().unwrap());

        let mut basic = basic_response();
        basic.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
        responses.push(encode_response(&basic));
        for der in responses {
            let mut log = StatusTracker::default();
            let parsed =
                OcspResponse::from_der_checked(&der, &signing_cert_chain(), None, &mut log)
                    .unwrap();
            assert_eq!(parsed.ocsp_der, der);
            assert!(parsed.ocsp_certs.is_none());
            assert!(parsed.revoked_at.is_none());
            assert!(parsed.certificate_serial_num.is_empty());
            assert!(log.logged_items().is_empty());
        }
    }

    #[test]
    fn unverifiable_signatures_discard_response_including_original_der() {
        let mut no_certs = basic_response();
        no_certs.certs = None;
        let mut bad_signature = basic_response();
        bad_signature.signature = BitString::from_bytes(&[0; 64]).unwrap();
        for basic in [no_certs, bad_signature] {
            let mut log = StatusTracker::default();
            let parsed = OcspResponse::from_der_checked(
                &encode_response(&basic),
                &signing_cert_chain(),
                None,
                &mut log,
            )
            .unwrap();
            assert!(parsed.ocsp_der.is_empty());
            assert!(parsed.ocsp_certs.is_none());
            assert!(log.logged_items().is_empty());
        }
    }

    #[test]
    fn invalid_issuer_is_a_typed_error_without_status_diagnostics() {
        let responder = crate::crypto::tests::ocsp::test_responder::IssuerResponder::new();
        let der = responder.sign(responder.basic_response(false));
        let mut log = StatusTracker::default();

        let result = OcspResponse::from_der_checked(
            &der,
            &[responder.chain[0].clone(), vec![0xde, 0xad]],
            None,
            &mut log,
        );

        assert!(matches!(result, Err(super::OcspError::InvalidCertificate)));
        assert!(log.logged_items().is_empty());
    }

    #[test]
    fn embedded_issuer_signature_does_not_authenticate_an_unissued_leaf() {
        let responder = crate::crypto::tests::ocsp::test_responder::IssuerResponder::new();
        let mut basic = responder.basic_response(false);
        basic.certs = Some(vec![Any::from_der(&responder.chain[1]).unwrap()]);
        let der = responder.sign(basic);
        let mut leaf = Certificate::from_der(&responder.chain[0]).unwrap();
        leaf.signature = x509_cert::der::asn1::BitString::from_bytes(&[0; 64]).unwrap();
        let chain = vec![leaf.to_der().unwrap(), responder.chain[1].clone()];
        let context =
            contentauth_pki::x509::chain::ParsedChain::from_der(&chain[0], &chain[1..]).unwrap();

        assert!(matches!(
            contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der)
                .unwrap()
                .verify_signature(&context),
            Err(contentauth_pki::ocsp::VerificationError::UnauthenticatedResponse)
        ));

        assert!(matches!(
            contentauth_pki::sdk_compat::verify_ocsp_signature(
                contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der).unwrap(),
                &chain,
            ),
            Err(contentauth_pki::ocsp::VerificationError::UnauthenticatedResponse)
        ));

        let mut log = StatusTracker::default();
        let output = OcspResponse::from_der_checked(&der, &chain, None, &mut log).unwrap();
        assert!(output.ocsp_der.is_empty());
        assert!(output.ocsp_certs.is_none());
        assert!(log.logged_items().is_empty());
    }

    #[test]
    fn issuer_signed_response_without_certs_authenticates_both_responder_ids() {
        let responder = IssuerResponder::new();
        let now = time::macros::datetime!(2025-03-08 00:00:00 UTC);
        let signing_chain = contentauth_pki::x509::chain::ParsedChain::from_der(
            &responder.chain[0],
            &responder.chain[1..],
        )
        .unwrap();

        for by_name in [false, true] {
            for certs in [
                None,
                Some(vec![]),
                Some(basic_response().certs.unwrap()),
                Some(vec![Any::from_der(&responder.chain[1]).unwrap()]),
            ] {
                let mut basic = responder.basic_response(by_name);
                basic.certs = certs;
                let der = responder.sign(basic);
                let verified = contentauth_pki::sdk_compat::verify_ocsp_signature(
                    contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der).unwrap(),
                    &responder.chain,
                )
                .unwrap();

                let typed = contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der)
                    .unwrap()
                    .verify_signature(&signing_chain)
                    .unwrap();

                assert_eq!(
                    typed.responder_certificates(),
                    verified.responder_certificates()
                );
                assert_eq!(
                    typed
                        .responses_for_chain(&signing_chain)
                        .next()
                        .unwrap()
                        .claims()
                        .status()
                        .unwrap(),
                    contentauth_pki::ocsp::ClaimedStatus::Good
                );

                assert_eq!(verified.responder_certificates()[0], responder.chain[1]);
                assert_eq!(
                    verified
                        .responses_for_certificate(&responder.chain)
                        .next()
                        .unwrap()
                        .claims()
                        .status()
                        .unwrap(),
                    contentauth_pki::ocsp::ClaimedStatus::Good
                );

                let mut log = StatusTracker::default();
                let parsed =
                    OcspResponse::from_der_checked_at(&der, &responder.chain, None, now, &mut log)
                        .unwrap();

                assert_eq!(parsed.ocsp_der, der);
                assert_eq!(parsed.ocsp_certs.as_ref().unwrap()[0], responder.chain[1]);
                assert!(!parsed.certificate_serial_num.is_empty());
                assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
            }
        }

        let der = responder.sign(responder.basic_response(false));

        for (index, expected) in [
            (
                0,
                contentauth_pki::ocsp::VerificationError::UnauthenticatedResponse,
            ),
            (
                1,
                contentauth_pki::ocsp::VerificationError::InvalidCertificate,
            ),
        ] {
            let mut trailing = responder.chain.clone();
            trailing[index].extend_from_slice(&[0xde, 0xad]);
            let context =
                contentauth_pki::sdk_compat::parse_chain(&trailing[0], &trailing[1..]).unwrap();
            let typed = contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der)
                .unwrap()
                .verify_signature(&context);
            let raw = contentauth_pki::sdk_compat::verify_ocsp_signature(
                contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der).unwrap(),
                &trailing,
            );

            let typed_error = typed.err();

            assert_eq!(typed_error, raw.err());
            assert_eq!(typed_error, Some(expected));
        }
    }

    #[test]
    fn issuer_response_rejects_signed_wrong_ids_and_cert_ids_and_bad_signature() {
        let responder = IssuerResponder::new();
        let original = responder.basic_response(false);
        let now = time::macros::datetime!(2025-03-08 00:00:00 UTC);
        let mut wrong_key_id = original.clone();
        wrong_key_id.tbs_response_data.responder_id =
            ResponderId::ByKey(OctetString::new(vec![0; 20]).unwrap());

        let mut wrong_name_id = original.clone();
        let leaf = Certificate::from_der(&responder.chain[0]).unwrap();
        wrong_name_id.tbs_response_data.responder_id = ResponderId::ByName(
            cms::x509_cert::name::Name::from_der(&leaf.tbs_certificate.subject.to_der().unwrap())
                .unwrap(),
        );

        let mut variants = vec![wrong_key_id, wrong_name_id];

        for field in 0..3 {
            let mut basic = original.clone();
            let id = &mut basic.tbs_response_data.responses[0].cert_id;
            match field {
                0 => id.serial_number = Int::new(&[0]).unwrap(),
                1 => id.issuer_name_hash = OctetString::new(vec![0; 20]).unwrap(),
                _ => id.issuer_key_hash = OctetString::new(vec![0; 20]).unwrap(),
            }

            variants.push(basic);
        }

        let mut ders: Vec<_> = variants.into_iter().map(|b| responder.sign(b)).collect();
        let mut bad_signature = original;
        bad_signature.signature = BitString::from_bytes(&[0; 64]).unwrap();
        ders.push(encode_response(&bad_signature));

        for der in ders {
            let mut log = StatusTracker::default();
            let parsed =
                OcspResponse::from_der_checked_at(&der, &responder.chain, None, now, &mut log)
                    .unwrap();

            assert!(parsed.certificate_serial_num.is_empty());
            assert!(parsed.revoked_at.is_none());
            assert!(log.logged_items().is_empty());
        }
    }

    #[test]
    fn issuer_candidate_must_actually_issue_leaf_and_be_a_ca() {
        let responder = IssuerResponder::new();
        let der = responder.sign(responder.basic_response(false));
        let now = time::macros::datetime!(2025-03-08 00:00:00 UTC);

        for variant in 0..6 {
            let mut chain = responder.chain.clone();
            match variant {
                0 => chain.truncate(1),
                1 => {
                    let mut leaf = Certificate::from_der(&chain[0]).unwrap();
                    leaf.signature = x509_cert::der::asn1::BitString::from_bytes(&[0; 64]).unwrap();
                    chain[0] = leaf.to_der().unwrap();
                }
                2 => {
                    let mut issuer = Certificate::from_der(&chain[1]).unwrap();
                    issuer.tbs_certificate.extensions = None;
                    chain[1] = issuer.to_der().unwrap();
                }
                3 => chain[1] = signing_cert_chain()[1].clone(),
                4 => {
                    let mut issuer = Certificate::from_der(&chain[1]).unwrap();
                    issuer
                        .tbs_certificate
                        .extensions
                        .as_mut()
                        .unwrap()
                        .iter_mut()
                        .find(|ext| ext.extn_id.to_string() == "2.5.29.15")
                        .unwrap()
                        .extn_value =
                        x509_cert::der::asn1::OctetString::new(vec![0x03, 0x02, 0x07, 0x80])
                            .unwrap();

                    chain[1] = issuer.to_der().unwrap();
                }
                _ => {
                    let leaf = Certificate::from_der(&chain[0]).unwrap();
                    let mut issuer = Certificate::from_der(&chain[1]).unwrap();
                    issuer.tbs_certificate.subject = leaf.tbs_certificate.subject;
                    chain[1] = issuer.to_der().unwrap();
                }
            }

            let mut log = StatusTracker::default();
            let parsed =
                OcspResponse::from_der_checked_at(&der, &chain, None, now, &mut log).unwrap();

            assert!(parsed.ocsp_certs.is_none());
            assert!(parsed.certificate_serial_num.is_empty());
            assert!(log.logged_items().is_empty());
        }
    }

    #[test]
    fn issuance_authentication_preserves_rsa_pss_certificate_support() {
        let chain = signing_cert_chain();
        let mut leaf = Certificate::from_der(&chain[0]).unwrap();
        let mut issuer = Certificate::from_der(&chain[1]).unwrap();
        let rsa_cert = pem::parse_many(include_bytes!("../../tests/fixtures/certs/ps256.pub"))
            .unwrap()
            .remove(0);

        let rsa_cert = Certificate::from_der(rsa_cert.contents()).unwrap();
        issuer.tbs_certificate.subject_public_key_info =
            rsa_cert.tbs_certificate.subject_public_key_info;

        // SHA-256, MGF1(SHA-256), 32-byte salt, default trailer field.
        let params = [
            0x30, 0x34, 0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, 0x01, 0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48,
            0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20,
        ];

        let issuer = issuer.to_der().unwrap();

        for (alg, hash_suffix, salt_len) in [
            (c2pa_raw_crypto::SigningAlg::Ps256, 1, 32),
            (c2pa_raw_crypto::SigningAlg::Ps384, 2, 48),
            (c2pa_raw_crypto::SigningAlg::Ps512, 3, 64),
        ] {
            let mut params = params;
            params[16] = hash_suffix;
            params[46] = hash_suffix;
            params[53] = salt_len;
            leaf.signature_algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
                oid: x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
                parameters: Some(x509_cert::der::asn1::Any::from_der(&params).unwrap()),
            };

            leaf.tbs_certificate.signature = leaf.signature_algorithm.clone();
            let signer = c2pa_raw_crypto::signer_from_private_key(
                include_bytes!("../../tests/fixtures/certs/ps256.pem"),
                alg,
            )
            .unwrap();

            leaf.signature = x509_cert::der::asn1::BitString::from_bytes(
                &signer
                    .sign(&leaf.tbs_certificate.to_der().unwrap())
                    .unwrap(),
            )
            .unwrap();

            assert!(parse_certificate(&leaf.to_der().unwrap())
                .unwrap()
                .is_issued_by(&parse_certificate(&issuer).unwrap()));

            let mut wrong_salt = params;
            wrong_salt[53] -= 1;
            let mut wrong_mgf_hash = params;
            wrong_mgf_hash[46] = if hash_suffix == 1 { 2 } else { 1 };
            let mut unsupported_hash = params;
            unsupported_hash[16] = 4;
            let mut malformed_mgf = params.to_vec();
            // Replace MGF1's nested digest AlgorithmIdentifier with NULL.
            malformed_mgf.splice(34..49, [0x05, 0x00]);
            malformed_mgf[1] -= 13;
            malformed_mgf[20] -= 13;
            malformed_mgf[22] -= 13;
            let mut wrong_mgf = params;
            wrong_mgf[33] = 9;
            let mut wrong_trailer = params.to_vec();
            wrong_trailer[1] += 5;
            wrong_trailer.extend_from_slice(&[0xa3, 0x03, 0x02, 0x01, 0x02]);

            for invalid_params in [
                Some(x509_cert::der::asn1::Any::from_der(&wrong_salt).unwrap()),
                Some(x509_cert::der::asn1::Any::from_der(&wrong_mgf_hash).unwrap()),
                Some(x509_cert::der::asn1::Any::from_der(&unsupported_hash).unwrap()),
                Some(x509_cert::der::asn1::Any::from_der(&malformed_mgf).unwrap()),
                Some(x509_cert::der::asn1::Any::from_der(&wrong_mgf).unwrap()),
                Some(x509_cert::der::asn1::Any::from_der(&wrong_trailer).unwrap()),
                Some(x509_cert::der::asn1::Any::from_der(&[0x05, 0x00]).unwrap()),
                None,
            ] {
                leaf.signature_algorithm.parameters = invalid_params;
                leaf.tbs_certificate.signature = leaf.signature_algorithm.clone();
                // A fresh signature isolates parameter validation from signature failure.
                leaf.signature = x509_cert::der::asn1::BitString::from_bytes(
                    &signer
                        .sign(&leaf.tbs_certificate.to_der().unwrap())
                        .unwrap(),
                )
                .unwrap();

                assert!(!parse_certificate(&leaf.to_der().unwrap())
                    .unwrap()
                    .is_issued_by(&parse_certificate(&issuer).unwrap()));
            }
        }
    }

    #[test]
    fn issuance_authentication_preserves_legacy_trailing_certificate_bytes() {
        let responder = IssuerResponder::new();
        let [leaf, issuer] = responder.chain.as_slice() else {
            panic!("test chain must contain the leaf and its issuer");
        };

        let mut trailing_leaf = leaf.clone();
        trailing_leaf.extend_from_slice(&[0xde, 0xad]);

        let mut trailing_issuer = issuer.clone();
        trailing_issuer.extend_from_slice(&[0xde, 0xad]);

        assert!(contentauth_pki::x509::ParsedCertificate::from_der(&trailing_leaf).is_err());
        assert!(contentauth_pki::x509::ParsedCertificate::from_der(&trailing_issuer).is_err());

        for leaf in [leaf, &trailing_leaf] {
            for issuer in [issuer, &trailing_issuer] {
                assert!(parse_certificate(leaf)
                    .unwrap()
                    .is_issued_by(&parse_certificate(issuer).unwrap()));
            }
        }
    }

    #[test]
    fn issuance_authentication_rejects_malformed_and_unsupported_certificates() {
        let responder = crate::crypto::tests::ocsp::test_responder::IssuerResponder::new();
        let [leaf_der, issuer_der] = responder.chain.as_slice() else {
            panic!("test chain must contain the leaf and its issuer");
        };

        assert!(parse_certificate(&[0xde, 0xad]).is_err());

        let leaf = Certificate::from_der(leaf_der).unwrap();
        let mut mismatched = leaf.clone();
        mismatched.tbs_certificate.signature.oid =
            x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4");
        assert!(!parse_certificate(&mismatched.to_der().unwrap())
            .unwrap()
            .is_issued_by(&parse_certificate(issuer_der).unwrap()));

        let mut unsupported = leaf;
        unsupported.signature_algorithm.oid =
            x509_cert::der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4");
        unsupported.tbs_certificate.signature = unsupported.signature_algorithm.clone();
        assert!(!parse_certificate(&unsupported.to_der().unwrap())
            .unwrap()
            .is_issued_by(&parse_certificate(issuer_der).unwrap()));
    }

    #[test]
    fn issuer_response_preserves_stale_good_and_trusted_time_windows() {
        let responder = IssuerResponder::new();

        for has_next_update in [false, true] {
            let mut basic = responder.basic_response(false);
            let start = basic.tbs_response_data.responses[0].this_update.datetime;
            let end = if has_next_update {
                let end = start + time::Duration::hours(48);
                basic.tbs_response_data.responses[0].next_update = Some(ocsp_time(end));
                end
            } else {
                basic.tbs_response_data.responses[0].next_update = None;
                basic.tbs_response_data.produced_at.datetime + time::Duration::hours(24)
            };

            let der = responder.sign(basic);

            for (now, signing_time, accepted) in [
                (start - time::Duration::seconds(1), Some(start), false),
                (start, None, true),
                (end, None, true),
                (end + time::Duration::seconds(1), None, false),
                (end + time::Duration::days(1), Some(start), true),
                (end + time::Duration::days(1), Some(end), true),
                (
                    end + time::Duration::days(1),
                    Some(start - time::Duration::seconds(1)),
                    true,
                ),
                (
                    end + time::Duration::days(1),
                    Some(end + time::Duration::seconds(1)),
                    false,
                ),
            ] {
                let mut log = StatusTracker::default();
                let parsed = OcspResponse::from_der_checked_at(
                    &der,
                    &responder.chain,
                    signing_time,
                    now,
                    &mut log,
                )
                .unwrap();

                assert_eq!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED), accepted);
                assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
                assert!(!log.has_any_error());
                assert!(parsed.revoked_at.is_none());
            }
        }
    }

    #[test]
    fn issuer_signed_revoked_and_unknown_responses_preserve_status_codes() {
        let responder = IssuerResponder::new();
        let outer = Response::from_der(include_bytes!(
            "../../tests/fixtures/crypto/ocsp/response_revoked.der"
        ))
        .unwrap();

        let revoked =
            BasicOcspResponse::from_der(outer.response_bytes.unwrap().response.as_bytes()).unwrap();

        for (status, expected) in [
            (
                revoked.tbs_response_data.responses[0].cert_status.clone(),
                SIGNING_CREDENTIAL_REVOKED,
            ),
            (CertStatus::Unknown(()), SIGNING_CREDENTIAL_OCSP_UNKNOWN),
        ] {
            let mut basic = responder.basic_response(false);
            basic.tbs_response_data.responses[0].cert_status = status;
            let mut log = StatusTracker::default();
            let parsed = OcspResponse::from_der_checked_at(
                &responder.sign(basic),
                &responder.chain,
                None,
                time::macros::datetime!(2025-03-08 00:00:00 UTC),
                &mut log,
            )
            .unwrap();

            assert_eq!(
                parsed.revoked_at.is_some(),
                expected == SIGNING_CREDENTIAL_REVOKED
            );

            assert!(log.has_status(expected));
            assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        }
    }

    #[test]
    fn delegated_responder_is_selected_by_id_not_certificate_order() {
        let mut basic = basic_response();
        let responder = basic.certs.as_ref().unwrap()[0].clone();
        basic
            .certs
            .as_mut()
            .unwrap()
            .insert(0, Any::from_der(&signing_cert_chain()[1]).unwrap());

        let mut log = StatusTracker::default();
        let parsed = OcspResponse::from_der_checked(
            &encode_response(&basic),
            &signing_cert_chain(),
            Some(time::macros::datetime!(2023-02-01 08:00:00 UTC)),
            &mut log,
        )
        .unwrap();

        assert_eq!(parsed.ocsp_certs.unwrap()[0], responder.to_der().unwrap());

        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        basic.tbs_response_data.responder_id =
            ResponderId::ByKey(OctetString::new(vec![0; 20]).unwrap());
        let mut log = StatusTracker::default();
        let parsed = OcspResponse::from_der_checked(
            &encode_response(&basic),
            &signing_cert_chain(),
            None,
            &mut log,
        )
        .unwrap();

        assert!(parsed.ocsp_certs.is_none());
        assert!(log.logged_items().is_empty());
    }

    pub(crate) fn cert_id_matches_signer(
        cert_id: &crate::crypto::tests::ocsp::asn1::CertId,
        chain: &[Vec<u8>],
    ) -> bool {
        let responder = IssuerResponder::new();
        let mut basic = responder.basic_response(false);
        basic.tbs_response_data.responses[0].cert_id = cert_id.clone();
        let der = responder.delegated_response(basic);
        let verified = contentauth_pki::sdk_compat::verify_ocsp_signature(
            contentauth_pki::ocsp::ParsedOcspResponse::from_der(&der).unwrap(),
            &responder.chain,
        )
        .unwrap();

        verified.responses_for_certificate(chain).count() == 1
    }

    #[test]
    fn cert_id_requires_serial_both_issuer_hashes_and_supported_algorithm() {
        let chain = signing_cert_chain();
        let original = basic_response().tbs_response_data.responses[0]
            .cert_id
            .clone();
        assert!(cert_id_matches_signer(&original, &chain));
        for invalid_chain in [
            vec![],
            chain[..1].to_vec(),
            vec![vec![0], chain[1].clone()],
            vec![chain[0].clone(), vec![0]],
        ] {
            assert!(!cert_id_matches_signer(&original, &invalid_chain));
        }

        let mut wrong_serial = original.clone();
        wrong_serial.serial_number = Int::new(&[0]).unwrap();
        let mut wrong_name = original.clone();
        wrong_name.issuer_name_hash = OctetString::new(vec![0; 20]).unwrap();
        let mut wrong_key = original.clone();
        wrong_key.issuer_key_hash = OctetString::new(vec![0; 20]).unwrap();
        let mut unsupported = original.clone();
        unsupported.hash_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
        for invalid in [wrong_serial, wrong_name, wrong_key, unsupported] {
            assert!(!cert_id_matches_signer(&invalid, &chain));
        }

        let (_, issuer) = X509Certificate::from_der(&chain[1]).unwrap();
        let mut sha256 = original;
        sha256.hash_algorithm.oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        sha256.issuer_name_hash =
            OctetString::new(crate::utils::hash::sha256(issuer.subject().as_raw())).unwrap();
        sha256.issuer_key_hash = OctetString::new(crate::utils::hash::sha256(
            &issuer.public_key().subject_public_key.data,
        ))
        .unwrap();
        assert!(cert_id_matches_signer(&sha256, &chain));
    }

    #[test]
    fn signature_algorithm_hash_mapping_and_unsupported_validator() {
        for signature in [
            "1.2.840.10045.4.3.2",
            "1.2.840.10045.4.3.3",
            "1.2.840.10045.4.3.4",
            "1.2.840.113549.1.1.11",
            "1.2.840.113549.1.1.12",
            "1.2.840.113549.1.1.13",
            "1.3.101.112",
        ] {
            let mut basic = basic_response();
            basic.signature_algorithm.oid = ObjectIdentifier::new(signature).unwrap();
            assert!(
                contentauth_pki::ocsp::ParsedOcspResponse::from_der(&encode_response(&basic))
                    .is_ok()
            );
        }

        let mut basic = basic_response();
        basic.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.3.4");
        assert!(matches!(
            contentauth_pki::ocsp::ParsedOcspResponse::from_der(&encode_response(&basic)),
            Err(contentauth_pki::ocsp::ParseError::UnsupportedAlgorithm)
        ));
    }

    // Re-sign mutated response data so the tests exercise status interpretation,
    // rather than stopping at signature verification.
    #[cfg(feature = "openssl")]
    fn sign_response(basic: BasicOcspResponse) -> Vec<u8> {
        crate::crypto::tests::ocsp::test_responder::TestResponder::new().sign(basic)
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn good_time_boundaries_and_missing_next_update() {
        let mut basic = basic_response();
        let this_update = basic.tbs_response_data.responses[0].this_update.datetime;
        let next_update = this_update + time::Duration::days(1);
        basic.tbs_response_data.responses[0].next_update = Some(ocsp_time(next_update));
        let der = sign_response(basic.clone());
        for (signing_time, accepted) in [
            (Some(this_update - time::Duration::seconds(1)), true),
            (Some(this_update), true),
            (Some(next_update), true),
            (Some(next_update + time::Duration::seconds(1)), false),
        ] {
            let mut log = StatusTracker::default();
            let parsed =
                OcspResponse::from_der_checked(&der, &signing_cert_chain(), signing_time, &mut log)
                    .unwrap();
            assert_eq!(parsed.next_update, next_update);
            assert!(parsed.revoked_at.is_none());
            assert!(!log.has_any_error());
            assert_eq!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED), accepted);
            // Outside the window is inconclusive, never a revocation.
            assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        }

        // Without an attested signing time the response has long expired, which is
        // inconclusive rather than a revocation.
        let mut log = StatusTracker::default();
        let parsed =
            OcspResponse::from_der_checked(&der, &signing_cert_chain(), None, &mut log).unwrap();
        assert_eq!(parsed.next_update, next_update);
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log.has_any_error());

        let mut no_next_update = basic;
        no_next_update.tbs_response_data.responses[0].next_update = None;
        let expiry =
            no_next_update.tbs_response_data.produced_at.datetime + time::Duration::hours(24);
        let der = sign_response(no_next_update);
        for (signing_time, accepted) in
            [(expiry, true), (expiry + time::Duration::seconds(1), false)]
        {
            let mut log = StatusTracker::default();
            let parsed = OcspResponse::from_der_checked(
                &der,
                &signing_cert_chain(),
                Some(signing_time),
                &mut log,
            )
            .unwrap();
            assert!(parsed.revoked_at.is_none());
            assert!(!log.has_any_error());
            assert_eq!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED), accepted);
            assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        }

        let mut future = basic_response();
        let tomorrow = time::OffsetDateTime::from_unix_timestamp(
            (utils::time::utc_now() + time::Duration::days(1)).unix_timestamp(),
        )
        .unwrap();
        future.tbs_response_data.responses[0].this_update = ocsp_time(tomorrow);
        future.tbs_response_data.responses[0].next_update =
            Some(ocsp_time(tomorrow + time::Duration::days(1)));
        let mut log = StatusTracker::default();
        OcspResponse::from_der_checked(
            &sign_response(future),
            &signing_cert_chain(),
            None,
            &mut log,
        )
        .unwrap();
        assert!(log.logged_items().is_empty());
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn good_response_current_time_requires_freshness() {
        let now = time::macros::datetime!(2026-06-01 12:00:00 UTC);
        for (this_update_hours, produced_at_hours, next_update_hours, accepted) in [
            (-48, -48, Some(-24), false),
            (-24, -12, Some(24), true),
            (24, 0, Some(48), false),
            (-48, -48, None, false),
            (-24, -12, None, true),
            (24, 0, None, false),
        ] {
            let mut basic = basic_response();
            basic.tbs_response_data.produced_at =
                ocsp_time(now + time::Duration::hours(produced_at_hours));
            let response = &mut basic.tbs_response_data.responses[0];
            response.this_update = ocsp_time(now + time::Duration::hours(this_update_hours));
            response.next_update =
                next_update_hours.map(|hours| ocsp_time(now + time::Duration::hours(hours)));

            let mut log = StatusTracker::default();
            OcspResponse::from_der_checked_at(
                &sign_response(basic),
                &signing_cert_chain(),
                None,
                now,
                &mut log,
            )
            .unwrap();

            assert_eq!(
                log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED),
                accepted,
                "thisUpdate={this_update_hours}h, producedAt={produced_at_hours}h, nextUpdate={next_update_hours:?}h"
            );
            // Out-of-window responses are inconclusive, never a revocation.
            assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
            assert!(!log.has_any_error());
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn future_responses_are_ignored_regardless_of_certificate_status() {
        let this_update = time::macros::datetime!(2025-03-07 14:53:24 UTC);
        let revoked_at = time::macros::datetime!(2023-01-01 00:00:00 UTC);
        let signing_time = time::macros::datetime!(2023-02-01 08:00:00 UTC);
        for status in [
            CertStatus::Good(()),
            CertStatus::Unknown(()),
            CertStatus::Revoked(RevokedInfo {
                revocation_time: ocsp_time(revoked_at),
                revocation_reason: None,
            }),
            CertStatus::Revoked(RevokedInfo {
                revocation_time: ocsp_time(revoked_at),
                revocation_reason: Some(CrlReason::KeyCompromise),
            }),
            CertStatus::Revoked(RevokedInfo {
                revocation_time: ocsp_time(revoked_at),
                revocation_reason: Some(CrlReason::RemoveFromCRL),
            }),
        ] {
            let mut basic = basic_response();
            basic.tbs_response_data.responses[0].this_update = ocsp_time(this_update);
            basic.tbs_response_data.responses[0].cert_status = status;
            let der = sign_response(basic);
            for signing_time in [None, Some(signing_time)] {
                let mut log = StatusTracker::default();
                let parsed = OcspResponse::from_der_checked_at(
                    &der,
                    &signing_cert_chain(),
                    signing_time,
                    this_update - time::Duration::seconds(1),
                    &mut log,
                )
                .unwrap();
                assert!(log.logged_items().is_empty());
                assert!(parsed.certificate_serial_num.is_empty());
                assert!(parsed.revoked_at.is_none());
            }
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn revocation_reason_and_signing_time_matrix() {
        for reason in [
            None,
            Some(CrlReason::KeyCompromise),
            Some(CrlReason::RemoveFromCRL),
        ] {
            for future in [false, true] {
                let revoked_at = if future {
                    utils::time::utc_now() + time::Duration::days(365)
                } else {
                    time::macros::datetime!(2023-02-01 00:00:00 UTC)
                };
                // DER GeneralizedTime rounds fractional seconds.
                let revoked_at =
                    time::OffsetDateTime::from_unix_timestamp(revoked_at.unix_timestamp()).unwrap();
                let mut basic = basic_response();
                basic.tbs_response_data.responses[0].cert_status =
                    CertStatus::Revoked(RevokedInfo {
                        revocation_time: ocsp_time(revoked_at),
                        revocation_reason: reason,
                    });
                let der = sign_response(basic);
                for signing_time in [
                    None,
                    Some(revoked_at - time::Duration::seconds(1)),
                    Some(revoked_at),
                    Some(revoked_at + time::Duration::seconds(1)),
                ] {
                    let expected_revoked = match reason {
                        None => true,
                        Some(CrlReason::RemoveFromCRL) => {
                            signing_time.map(|st| st >= revoked_at).unwrap_or(!future)
                        }
                        _ => signing_time.map(|st| st >= revoked_at).unwrap_or(true),
                    };

                    let mut log = StatusTracker::default();
                    let parsed = OcspResponse::from_der_checked(
                        &der,
                        &signing_cert_chain(),
                        signing_time,
                        &mut log,
                    )
                    .unwrap();
                    assert_eq!(parsed.revoked_at, expected_revoked.then_some(revoked_at));
                    assert_eq!(log.has_status(SIGNING_CREDENTIAL_REVOKED), expected_revoked);
                    assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
                }
            }
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn matching_good_response_suppresses_earlier_unknown_diagnostics() {
        let mut basic = basic_response();
        basic.tbs_response_data.produced_at =
            ocsp_time(utils::time::utc_now() - time::Duration::hours(1));
        let good = basic.tbs_response_data.responses[0].clone();
        let mut unknown = good.clone();
        unknown.cert_status = CertStatus::Unknown(());
        let mut unrelated = good.clone();
        unrelated.cert_id.serial_number = Int::new(&[0]).unwrap();
        basic.tbs_response_data.responses = vec![unrelated, unknown, good];
        let mut log = StatusTracker::default();
        let parsed = OcspResponse::from_der_checked(
            &sign_response(basic),
            &signing_cert_chain(),
            None,
            &mut log,
        )
        .unwrap();
        assert!(!parsed.certificate_serial_num.is_empty());
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_OCSP_UNKNOWN));
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn fractional_ocsp_status_times_are_rejected_as_invalid_certificates() {
        let fractional =
            time::macros::datetime!(2025-03-07 15:00:00 UTC) + time::Duration::milliseconds(123);
        for field in 0..3 {
            let mut basic = basic_response();
            let single = &mut basic.tbs_response_data.responses[0];
            match field {
                0 => single.this_update = ocsp_time(fractional),
                1 => single.next_update = Some(ocsp_time(fractional)),
                _ => {
                    single.cert_status = CertStatus::Revoked(RevokedInfo {
                        revocation_time: ocsp_time(fractional),
                        revocation_reason: None,
                    });
                }
            }

            let mut log = StatusTracker::default();
            let result = OcspResponse::from_der_checked(
                &sign_response(basic),
                &signing_cert_chain(),
                None,
                &mut log,
            );
            assert!(matches!(result, Err(super::OcspError::InvalidCertificate)));
            assert!(log.logged_items().is_empty());
        }
    }

    #[cfg(feature = "openssl")]
    #[test]
    fn later_good_response_keeps_earlier_revoked_at_but_discards_its_diagnostic() {
        let mut basic = basic_response();
        basic.tbs_response_data.produced_at =
            ocsp_time(utils::time::utc_now() - time::Duration::hours(1));
        let good = basic.tbs_response_data.responses[0].clone();
        let mut revoked = good.clone();
        let revoked_at = time::macros::datetime!(2023-02-01 00:00:00 UTC);
        revoked.cert_status = CertStatus::Revoked(RevokedInfo {
            revocation_time: ocsp_time(revoked_at),
            revocation_reason: None,
        });
        basic.tbs_response_data.responses = vec![revoked, good];
        let mut log = StatusTracker::default();
        let parsed = OcspResponse::from_der_checked(
            &sign_response(basic),
            &signing_cert_chain(),
            None,
            &mut log,
        )
        .unwrap();
        assert_eq!(parsed.revoked_at, Some(revoked_at));
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
    }
}
