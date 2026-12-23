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

//! Signature-verified, issuer-bound OCSP status and time-window evaluation.
//!
//! Responder authorization is performed by the caller before accepting evidence.
//! Uninterpretable or unauthenticated responses supply no evaluation metadata.

use contentauth_pki::ocsp::{ClaimedStatus, ParsedOcspResponse, VerificationError};
use thiserror::Error;
use time::OffsetDateTime;

use crate::{log_item, status_tracker::StatusTracker, validation_status};

const RESPONSE_VALIDITY_SECONDS: i64 = 24 * 60 * 60;
const REMOVE_FROM_CRL_REASON: u8 = cms::x509_cert::ext::pkix::crl::CrlReason::RemoveFromCRL as u8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CheckedStatus {
    Good,
    Revoked { at: OffsetDateTime },
    Unusable,
}

/// Metadata derived from authenticated evidence, with status represented separately.
pub(super) struct ResponseMetadata {
    pub responder_certificates: Vec<Vec<u8>>,
    pub certificate_serial_number: String,
    pub next_update: Option<OffsetDateTime>,
}

#[derive(Debug, Error)]
pub(super) enum EvaluationError {
    #[error("Invalid certificate detected")]
    InvalidCertificate,

    #[error("OCSP verification failed: {0}")]
    Verification(#[source] VerificationError),

    #[error("Certificate revoked")]
    CertificateRevoked,
}

/// Evaluate synchronously at an explicit current time. A signing time affects
/// status windows, but does not permit a response whose thisUpdate is in the future.
pub(super) fn evaluate(
    der: &[u8],
    signing_chain: &[Vec<u8>],
    signing_time: Option<OffsetDateTime>,
    now: OffsetDateTime,
    validation_log: &mut StatusTracker,
) -> Result<Option<(ResponseMetadata, CheckedStatus)>, EvaluationError> {
    let Ok(parsed) = ParsedOcspResponse::from_der(der) else {
        return Ok(None);
    };

    let verified = match contentauth_pki::sdk_compat::verify_ocsp_signature(parsed, signing_chain) {
        Ok(verified) => verified,

        Err(VerificationError::MissingIssuer | VerificationError::UnauthenticatedResponse) => {
            return Ok(None);
        }

        Err(VerificationError::InvalidCertificate) => {
            return Err(EvaluationError::InvalidCertificate);
        }

        Err(VerificationError::InvalidEmbeddedCertificate) => {
            log_item!(
                "",
                "OCSP response ignored: invalid embedded certificate",
                "check_ocsp_response"
            )
            .informational(validation_log);

            return Ok(None);
        }

        Err(error) => return Err(EvaluationError::Verification(error)),
    };

    let mut metadata = ResponseMetadata {
        responder_certificates: verified.responder_certificates().to_vec(),
        certificate_serial_number: String::new(),
        next_update: None,
    };

    let mut status = CheckedStatus::Unusable;
    let mut pending_log = StatusTracker::default();

    for single in verified.responses_for_certificate(signing_chain) {
        let claims = single.claims();
        let this_update = claims
            .this_update()
            .map_err(|_| EvaluationError::InvalidCertificate)?;

        if now.unix_timestamp() < this_update.unix_timestamp() {
            continue;
        }

        let claimed_status = claims
            .status()
            .map_err(|_| EvaluationError::InvalidCertificate)?;

        if metadata.certificate_serial_number.is_empty() {
            metadata.certificate_serial_number = claims.certificate_serial_number();
        }

        match claimed_status {
            ClaimedStatus::Good => {
                let next_update = claims
                    .next_update()
                    .map_err(|_| EvaluationError::InvalidCertificate)?;

                let expires = next_update.map_or(
                    verified.produced_at().unix_timestamp() + RESPONSE_VALIDITY_SECONDS,
                    |time| time.unix_timestamp(),
                );
                metadata.next_update = next_update.or(metadata.next_update);

                let in_range = match signing_time {
                    Some(time) => {
                        time.unix_timestamp() <= expires
                            || time.unix_timestamp() < this_update.unix_timestamp()
                    }

                    None => now.unix_timestamp() <= expires,
                };

                if in_range {
                    log_item!("", "certificate not revoked", "check_ocsp_response")
                        .validation_status(validation_status::SIGNING_CREDENTIAL_NOT_REVOKED)
                        .success(validation_log);

                    return Ok(Some((metadata, CheckedStatus::Good)));
                }
            }

            ClaimedStatus::Revoked {
                revocation_time,
                reason,
            } => {
                let before_revocation = match reason {
                    Some(REMOVE_FROM_CRL_REASON) => {
                        signing_time.unwrap_or(now).unix_timestamp()
                            < revocation_time.unix_timestamp()
                    }

                    Some(_) => signing_time.is_some_and(|time| {
                        time.unix_timestamp() < revocation_time.unix_timestamp()
                    }),

                    None => false,
                };

                if before_revocation {
                    if reason != Some(REMOVE_FROM_CRL_REASON) {
                        return Ok(Some((metadata, CheckedStatus::Unusable)));
                    }

                    continue;
                }

                let message = if reason.is_some() {
                    format!("certificate revoked at: {revocation_time}")
                } else {
                    "certificate revoked".to_owned()
                };

                log_item!("", message, "check_ocsp_response")
                    .validation_status(validation_status::SIGNING_CREDENTIAL_REVOKED)
                    .failure_no_throw(&mut pending_log, EvaluationError::CertificateRevoked);

                status = CheckedStatus::Revoked {
                    at: revocation_time,
                };
            }

            ClaimedStatus::Unknown => {
                log_item!("", "unknown certStatus", "check_ocsp_response")
                    .validation_status(validation_status::SIGNING_CREDENTIAL_OCSP_UNKNOWN)
                    .informational(&mut pending_log);
            }
        }
    }

    validation_log.append(&pending_log);

    Ok(Some((metadata, status)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::crypto::tests::ocsp::{
        asn1::{CertStatus, RevokedInfo},
        test_responder::{ocsp_time, IssuerResponder},
    };

    #[test]
    fn explicit_time_and_typed_status_control_evaluation() {
        let issuer = IssuerResponder::new();
        let now = time::macros::datetime!(2026-12-23 00:00:00 UTC);

        let mut response = issuer.basic_response(false);
        response.tbs_response_data.produced_at = ocsp_time(now - time::Duration::hours(1));
        let single = &mut response.tbs_response_data.responses[0];
        single.this_update = ocsp_time(now - time::Duration::hours(1));
        single.next_update = Some(ocsp_time(now + time::Duration::hours(1)));

        let good = issuer.sign(response.clone());
        let mut log = StatusTracker::default();
        let (metadata, status) = evaluate(&good, &issuer.chain, None, now, &mut log)
            .unwrap()
            .unwrap();

        assert_eq!(status, CheckedStatus::Good);
        assert_eq!(metadata.next_update, Some(now + time::Duration::hours(1)));
        assert_eq!(
            metadata.responder_certificates,
            vec![issuer.chain[1].clone()]
        );
        assert!(log.has_status(validation_status::SIGNING_CREDENTIAL_NOT_REVOKED));

        let mut log = StatusTracker::default();
        let (_, status) = evaluate(
            &good,
            &issuer.chain,
            None,
            now + time::Duration::hours(2),
            &mut log,
        )
        .unwrap()
        .unwrap();

        assert_eq!(status, CheckedStatus::Unusable);
        assert!(log.logged_items().is_empty());

        assert!(evaluate(&[0], &issuer.chain, None, now, &mut log)
            .unwrap()
            .is_none());

        let at = now - time::Duration::hours(2);
        response.tbs_response_data.responses[0].cert_status = CertStatus::Revoked(RevokedInfo {
            revocation_time: ocsp_time(at),
            revocation_reason: None,
        });

        let mut log = StatusTracker::default();
        let (_, status) = evaluate(&issuer.sign(response), &issuer.chain, None, now, &mut log)
            .unwrap()
            .unwrap();

        assert_eq!(status, CheckedStatus::Revoked { at });
        assert!(log.has_status(validation_status::SIGNING_CREDENTIAL_REVOKED));
    }

    #[test]
    fn later_good_single_response_has_no_retained_revocation() {
        let issuer = IssuerResponder::new();
        let now = time::macros::datetime!(2026-12-23 00:00:00 UTC);

        let mut response = issuer.basic_response(false);
        let good = &mut response.tbs_response_data.responses[0];
        good.this_update = ocsp_time(now - time::Duration::hours(1));
        good.next_update = Some(ocsp_time(now + time::Duration::hours(1)));

        let mut revoked = good.clone();
        revoked.cert_status = CertStatus::Revoked(RevokedInfo {
            revocation_time: ocsp_time(now - time::Duration::hours(2)),
            revocation_reason: None,
        });
        response.tbs_response_data.responses.insert(0, revoked);

        let mut log = StatusTracker::default();
        let (_, status) = evaluate(&issuer.sign(response), &issuer.chain, None, now, &mut log)
            .unwrap()
            .unwrap();

        assert_eq!(status, CheckedStatus::Good);
        assert!(log.has_status(validation_status::SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(validation_status::SIGNING_CREDENTIAL_REVOKED));
    }

    #[test]
    fn freshness_boundaries_and_historical_signing_time_use_explicit_clock() {
        let issuer = IssuerResponder::new();
        let now = time::macros::datetime!(2026-12-23 00:00:00 UTC);

        let mut response = issuer.basic_response(false);
        response.tbs_response_data.produced_at = ocsp_time(now);
        let single = &mut response.tbs_response_data.responses[0];
        single.this_update = ocsp_time(now);
        single.next_update = None;
        let der = issuer.sign(response.clone());

        for (clock, signing_time, expected) in [
            (
                now - time::Duration::seconds(1),
                Some(now),
                CheckedStatus::Unusable,
            ),
            (now, None, CheckedStatus::Good),
            (now + time::Duration::days(1), None, CheckedStatus::Good),
            (
                now + time::Duration::days(1) + time::Duration::seconds(1),
                None,
                CheckedStatus::Unusable,
            ),
            (
                now + time::Duration::days(2),
                Some(now - time::Duration::hours(1)),
                CheckedStatus::Good,
            ),
        ] {
            let mut log = StatusTracker::default();
            let (metadata, status) = evaluate(&der, &issuer.chain, signing_time, clock, &mut log)
                .unwrap()
                .unwrap();

            assert_eq!(status, expected);
            assert_eq!(metadata.next_update, None);
            assert_eq!(
                log.has_status(validation_status::SIGNING_CREDENTIAL_NOT_REVOKED),
                expected == CheckedStatus::Good
            );
        }

        response.tbs_response_data.responses[0].cert_status = CertStatus::Unknown(());
        let mut log = StatusTracker::default();
        let (_, status) = evaluate(&issuer.sign(response), &issuer.chain, None, now, &mut log)
            .unwrap()
            .unwrap();

        assert_eq!(status, CheckedStatus::Unusable);
        assert!(log.has_status(validation_status::SIGNING_CREDENTIAL_OCSP_UNKNOWN));
        assert!(!log.has_status(validation_status::SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[test]
    fn revocation_reason_and_signing_time_never_produce_good_with_revoked_metadata() {
        use cms::x509_cert::ext::pkix::CrlReason;

        let issuer = IssuerResponder::new();
        let now = time::macros::datetime!(2026-12-23 00:00:00 UTC);
        let at = now - time::Duration::hours(1);

        for reason in [
            None,
            Some(CrlReason::KeyCompromise),
            Some(CrlReason::RemoveFromCRL),
        ] {
            let mut response = issuer.basic_response(false);
            let single = &mut response.tbs_response_data.responses[0];
            single.this_update = ocsp_time(now - time::Duration::hours(2));
            single.cert_status = CertStatus::Revoked(RevokedInfo {
                revocation_time: ocsp_time(at),
                revocation_reason: reason,
            });
            let der = issuer.sign(response);

            for signing_time in [None, Some(at), Some(at - time::Duration::seconds(1))] {
                let expected = if reason.is_some() && signing_time.is_some_and(|time| time < at) {
                    CheckedStatus::Unusable
                } else {
                    CheckedStatus::Revoked { at }
                };

                let mut log = StatusTracker::default();
                let (_, status) = evaluate(&der, &issuer.chain, signing_time, now, &mut log)
                    .unwrap()
                    .unwrap();

                assert_eq!(status, expected);
                assert_eq!(
                    log.has_status(validation_status::SIGNING_CREDENTIAL_REVOKED),
                    matches!(expected, CheckedStatus::Revoked { .. })
                );
            }
        }
    }
}
