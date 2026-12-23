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

//! SDK-owned OCSP evaluation, evidence selection, and live acquisition.
//!
//! Status acceptance uses typed outcomes; diagnostics are committed only according
//! to the selected evidence source. Independent OCSP mechanics remain in
//! [`contentauth_pki::ocsp`].
//!
//! Live override precedes certificate-status override, the COSE staple, and
//! embedded fallback. An unusable live override retains its diagnostics only if
//! no embedded evidence is accepted. Response lists retain their first accepted
//! good entry while continuing to check for later accepted revocation.
//!
//! Fetched responders are authorized at the current time and report profile
//! diagnostics only on acceptance. Staples use the attested signing time for
//! responder validation; their profile diagnostics remain local to that source.
//! Trust, settings, effects, and diagnostic commitment are SDK policy, not
//! independent `contentauth-pki` policy.

#![allow(deprecated, reason = "Keep legacy SDK response and error identities.")]

use async_generic::async_generic;
use contentauth_pki::{
    ocsp::checking::{CheckingOutcome, CheckingReply, CheckingRequest},
    sdk_compat::{cose::ocsp_response, parse_certificate},
};
use contentauth_sans_io_core::{Step, Workflow};
use coset::CoseSign1;

use crate::{
    context::Context,
    crypto::{
        asn1::rfc3161::TstInfo,
        cose::{
            certificate_chain_from_sign1_for_sdk, validate_cose_tst_info,
            validate_cose_tst_info_async, CertificateTrustError, CertificateTrustPolicy, CoseError,
            TrustAnchorType,
        },
        ocsp::OcspResponse,
    },
    log_item,
    settings::Settings,
    status_tracker::StatusTracker,
    utils,
    validation_status::{
        SIGNING_CREDENTIAL_NOT_REVOKED, SIGNING_CREDENTIAL_OCSP_INACCESSIBLE,
        SIGNING_CREDENTIAL_OCSP_SKIPPED, SIGNING_CREDENTIAL_REVOKED, SIGNING_CREDENTIAL_UNTRUSTED,
    },
};

mod acquisition;
mod evaluation;
mod selection;

use acquisition::{
    resolve_ocsp_request, resolve_ocsp_request_async, CheckingAcquisitionReply,
    CheckingAcquisitionRequest,
};
use evaluation::CheckedStatus;
use selection::{
    Evaluation, EvidenceOutcome, EvidenceReply, EvidenceRequest, EvidenceSource, EvidenceWorkflow,
    SelectionPolicy,
};

/// Given a COSE signature, extract the OCSP data and validate the status of
/// that report.
#[async_generic(async_signature(
    sign1: &CoseSign1,
    data: &[u8],
    fetch_policy: OcspFetchPolicy,
    ctp: &CertificateTrustPolicy,
    ocsp_responses: Option<&Vec<Vec<u8>>>,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &Context,
))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_ocsp_status(
    sign1: &CoseSign1,
    data: &[u8],
    fetch_policy: OcspFetchPolicy,
    ctp: &CertificateTrustPolicy,
    ocsp_responses: Option<&Vec<Vec<u8>>>,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &Context,
) -> Result<OcspResponse, CoseError> {
    let workflow = selection::select_evidence(SelectionPolicy {
        fetch_allowed: fetch_policy == OcspFetchPolicy::FetchAllowed,
        live_override: context.settings().verify.ocsp_fetch_should_override,
        certificate_status_override: context
            .settings()
            .builder
            .certificate_status_should_override
            .unwrap_or(false),
        has_assertions: ocsp_responses.is_some_and(|responses| !responses.is_empty()),
        max_requests: context.settings().verify.max_ocsp_requests,
    });
    if _sync {
        drive_evidence(
            workflow,
            sign1,
            data,
            ctp,
            ocsp_responses,
            tst_info,
            validation_log,
            context,
        )
    } else {
        drive_evidence_async(
            workflow,
            sign1,
            data,
            ctp,
            ocsp_responses,
            tst_info,
            validation_log,
            context,
        )
        .await
    }
}

/// Processes a list of OCSP responses and validates them.
/// Retains the first accepted good response, but checks later entries for revocation.
#[cfg(test)]
#[async_generic]
fn process_ocsp_responses(
    sign1: &CoseSign1,
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    ocsp_response_ders: &[Vec<u8>],
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    settings: &Settings,
) -> Result<OcspResponse, CoseError> {
    let outcome = if _sync {
        evaluate_responses(sign1, data, ctp, ocsp_response_ders, tst_info, settings)
    } else {
        evaluate_responses_async(sign1, data, ctp, ocsp_response_ders, tst_info, settings).await
    };
    finish_evaluation(report_embedded(outcome), validation_log)
}

#[async_generic]
fn evaluate_responses(
    sign1: &CoseSign1,
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    ocsp_response_ders: &[Vec<u8>],
    tst_info: Option<&TstInfo>,
    settings: &Settings,
) -> Result<EvidenceOutcome, CoseError> {
    let mut not_revoked_response = None;

    for ocsp_response_der in ocsp_response_ders {
        let mut current_validation_log = StatusTracker::default();
        let ocsp_response = if _sync {
            evaluate_stapled(
                sign1,
                ocsp_response_der,
                data,
                ctp,
                tst_info,
                &mut current_validation_log,
                settings,
            )
        } else {
            evaluate_stapled_async(
                sign1,
                ocsp_response_der,
                data,
                ctp,
                tst_info,
                &mut current_validation_log,
                settings,
            )
            .await
        };
        match ocsp_response {
            Ok(EvidenceOutcome::Revoked(response)) => {
                return Ok(EvidenceOutcome::Revoked(response))
            }
            Ok(EvidenceOutcome::Good(ocsp_response)) if not_revoked_response.is_none() => {
                not_revoked_response = Some(ocsp_response);
            }
            _ => {}
        }
    }

    if let Some(ocsp_response) = not_revoked_response {
        Ok(EvidenceOutcome::Good(ocsp_response))
    } else {
        Ok(EvidenceOutcome::Unusable(OcspResponse::default()))
    }
}

/// Policy for fetching OCSP responses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OcspFetchPolicy {
    /// Allow internet connection to fetch OCSP response.
    FetchAllowed,

    /// Do not connect and ignore OCSP status if not available.
    DoNotFetch,
}

#[cfg(test)]
#[async_generic]
fn check_stapled_ocsp_response(
    sign1: &CoseSign1,
    ocsp_response_der: &[u8],
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    settings: &Settings,
) -> Result<OcspResponse, CoseError> {
    let outcome = if _sync {
        evaluate_stapled(
            sign1,
            ocsp_response_der,
            data,
            ctp,
            tst_info,
            validation_log,
            settings,
        )
    } else {
        evaluate_stapled_async(
            sign1,
            ocsp_response_der,
            data,
            ctp,
            tst_info,
            validation_log,
            settings,
        )
        .await
    };
    outcome.map(EvidenceOutcome::into_response)
}

#[async_generic]
fn evaluate_stapled(
    sign1: &CoseSign1,
    ocsp_response_der: &[u8],
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    settings: &Settings,
) -> Result<EvidenceOutcome, CoseError> {
    // this timestamp is checked as part of Cose Signature so don't need to log its results here
    let mut local_log_sync = StatusTracker::default();

    // get TstInfo or use supplied value
    let time_stamp_info = match tst_info {
        Some(tst_info) => Ok(tst_info.clone()),
        None => {
            if _sync {
                validate_cose_tst_info(
                    sign1,
                    data,
                    ctp,
                    &mut local_log_sync,
                    settings.verify.verify_timestamp_trust,
                )
            } else {
                validate_cose_tst_info_async(
                    sign1,
                    data,
                    ctp,
                    &mut local_log_sync,
                    settings.verify.verify_timestamp_trust,
                )
                .await
            }
        }
    };

    // If there is a timestamp use it for OCSP cert validation,
    // otherwise follow default rules for OCSP checking
    let (tst_info, signing_time) = match time_stamp_info {
        Ok(tstinfo) => {
            let signing_time = tstinfo.gen_time.clone().into();
            (Some(tstinfo), Some(signing_time))
        }
        Err(_) => (None, None),
    };

    // The OCSP response must pertain to the certificate that signed this
    // manifest, so bind it to that signer's certificate chain.
    let signing_cert_chain = certificate_chain_from_sign1_for_sdk(sign1)?;
    // Ensure the issuing CA is present (§14.5 lets the x5chain omit it).
    let signing_cert_chain = ocsp_signing_chain(&signing_cert_chain, ctp);

    let mut current_validation_log = StatusTracker::default();
    let Ok((ocsp_data, status)) = OcspResponse::evaluate(
        ocsp_response_der,
        &signing_cert_chain,
        signing_time,
        &mut current_validation_log,
    ) else {
        return Ok(EvidenceOutcome::Unusable(OcspResponse::default()));
    };

    // Stapled responder profiles retain their historical time and caller log.
    if !ocsp_responder_authorized(
        &ocsp_data,
        &signing_cert_chain,
        ctp,
        signing_time,
        tst_info.as_ref(),
        validation_log,
    ) {
        return Ok(EvidenceOutcome::Unusable(OcspResponse::default()));
    }

    // only append usable OCSP responses to validation_log
    validation_log.append(&current_validation_log);
    Ok(accepted_outcome(ocsp_data, status))
}

fn accepted_outcome(response: OcspResponse, status: CheckedStatus) -> EvidenceOutcome {
    match status {
        CheckedStatus::Good => EvidenceOutcome::Good(response),
        CheckedStatus::Revoked => EvidenceOutcome::Revoked(response),
        CheckedStatus::Unusable => EvidenceOutcome::Unusable(response),
    }
}

fn report_embedded(result: Result<EvidenceOutcome, CoseError>) -> Evaluation {
    let mut log = StatusTracker::default();
    match &result {
        Ok(EvidenceOutcome::Good(response)) => {
            log_item!(
                "",
                format!(
                    "signing cert not revoked: {}",
                    response.certificate_serial_num
                ),
                "check_ocsp_status"
            )
            .validation_status(SIGNING_CREDENTIAL_NOT_REVOKED)
            .success(&mut log);
        }
        Ok(EvidenceOutcome::Revoked(response)) => {
            log_item!(
                "",
                format!("signing cert revoked: {}", response.certificate_serial_num),
                "check_ocsp_status"
            )
            .validation_status(SIGNING_CREDENTIAL_REVOKED)
            .failure_no_throw(
                &mut log,
                CoseError::CertificateTrustError(CertificateTrustError::CertificateNotTrusted),
            );
        }
        _ => {}
    }
    Evaluation { result, log }
}

fn finish_evaluation(
    evaluation: Evaluation,
    validation_log: &mut StatusTracker,
) -> Result<OcspResponse, CoseError> {
    validation_log.append(&evaluation.log);
    match evaluation.result? {
        EvidenceOutcome::Revoked(_) => Err(CoseError::CertificateTrustError(
            CertificateTrustError::CertificateNotTrusted,
        )),
        outcome => Ok(outcome.into_response()),
    }
}

/// Shared responder authorization, not OCSP status/window or source policy.
/// `signing_time` validates the credential's path; `responder_tst_info` selects
/// historical responder validation for staples, or current time for fetched data.
/// The caller selects the profile log: staples report directly, fetched responses
/// commit their scratch log only after acceptance.
fn ocsp_responder_authorized(
    response: &OcspResponse,
    signing_chain: &[Vec<u8>],
    ctp: &CertificateTrustPolicy,
    signing_time: Option<time::OffsetDateTime>,
    responder_tst_info: Option<&TstInfo>,
    profile_log: &mut StatusTracker,
) -> bool {
    let Some(ocsp_certs) = &response.ocsp_certs else {
        return false;
    };

    let Some(first_cert) = ocsp_certs.first() else {
        return false;
    };

    let responder_time = responder_tst_info.map(|info| info.gen_time.clone().into());

    if signing_chain.get(1) == Some(first_cert) {
        return issuer_response_authorized(signing_chain, ctp, signing_time, responder_time);
    }

    // Only delegated responders require the OCSP signing EKU.
    if crate::crypto::cose::CertificateRole::DelegatedOcspResponder
        .check_profile(
            crate::crypto::cose::CertificateInput::Der(first_cert),
            &CertificateTrustPolicy::new(),
            profile_log,
            responder_tst_info,
        )
        .is_err()
    {
        return false;
    }

    let responder_chain = extend_ocsp_cert_chain(ocsp_certs, signing_chain);
    delegated_response_authorized(&responder_chain, signing_chain, ctp, responder_time)
}

/// Direct CA responses inherit authorization from the credential's issuing
/// path, not an end-entity OCSP EKU (C2PA 2.5 sections 13.5.1 and 14.9.1).
/// Fetched responses authorize the CA now without changing the historical
/// signing time used to validate the credential's path.
fn issuer_response_authorized(
    signing_chain: &[Vec<u8>],
    ctp: &CertificateTrustPolicy,
    signing_time: Option<time::OffsetDateTime>,
    responder_time: Option<time::OffsetDateTime>,
) -> bool {
    let (Some(leaf), Some(issuer_der)) = (signing_chain.first(), signing_chain.get(1)) else {
        return false;
    };

    let Ok(issuer) = parse_certificate(issuer_der) else {
        return false;
    };

    issuer.is_valid_at(responder_time.unwrap_or_else(utils::time::utc_now))
        && ctp
            .check_certificate_trust(
                signing_chain,
                leaf,
                signing_time.map(|t| t.unix_timestamp()),
            )
            .is_ok()
}

fn delegated_response_authorized(
    responder_chain: &[Vec<u8>],
    signing_chain: &[Vec<u8>],
    ctp: &CertificateTrustPolicy,
    signing_time: Option<time::OffsetDateTime>,
) -> bool {
    let Some(responder) = responder_chain.first() else {
        return false;
    };

    let (Some(leaf), Some(issuer)) = (signing_chain.first(), signing_chain.get(1)) else {
        return false;
    };

    let (Ok(leaf), Ok(issuer)) = (parse_certificate(leaf), parse_certificate(issuer)) else {
        return false;
    };

    // CertID hashes identify the selected issuer, not its issuance of the leaf.
    // Even an explicitly trusted responder cannot supply status for another key.
    if !leaf.is_issued_by(&issuer) {
        return false;
    }

    let Ok((trust_type, _)) = ctp.check_certificate_trust(
        responder_chain,
        responder,
        signing_time.map(|t| t.unix_timestamp()),
    ) else {
        return false;
    };

    // An explicitly trusted responder is RFC 6960 case 2. Otherwise case 3
    // requires delegation by the same CA that issued the signing credential.
    matches!(
        trust_type,
        TrustAnchorType::EndEntity | TrustAnchorType::NoCheck
    ) || parse_certificate(responder).is_ok_and(|responder| responder.is_issued_by(&issuer))
}

/// Extends the certificates embedded in an OCSP response with the signer's
/// issuing CA certificates so the responder's path can be validated.
///
/// OCSP responses often embed only the responder certificate itself. A
/// delegated responder is issued directly by the CA that issued the
/// certificate in question (RFC 6960, section 4.2.2.2) — here the signer's
/// issuing CA, which is required to be present in the signer's `x5chain`
/// ([§14.5, X.509 Certificates]). So when the response embeds exactly the
/// responder certificate and its issuer name matches the signer's issuing CA,
/// complete the responder's path with `signing_cert_chain[1..]` (ordered
/// end-entity upward per RFC 9360); otherwise return `ocsp_certs` unchanged.
/// The `x5chain` is untrusted path-building input; trust is still established
/// solely by [`CertificateTrustPolicy::check_certificate_trust`].
///
/// [§14.5, X.509 Certificates]: https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#x509_certificates
fn extend_ocsp_cert_chain(ocsp_certs: &[Vec<u8>], signing_cert_chain: &[Vec<u8>]) -> Vec<Vec<u8>> {
    if let ([responder_der], [_, issuer_der, ..]) = (ocsp_certs, signing_cert_chain) {
        if let Ok(responder) = parse_certificate(responder_der) {
            if responder
                .issuer_candidate([issuer_der.as_slice()])
                .is_some()
            {
                return [ocsp_certs, &signing_cert_chain[1..]].concat();
            }
        }
    }
    ocsp_certs.to_vec()
}

/// Returns the signer chain with its issuing CA at index 1, resolving the
/// issuer from the signing trust anchors when the x5chain omits it (permitted
/// by C2PA §14.5). OCSP request building and CertID matching both need it.
/// A supplied issuer is never repaired; authorization rejects invalid issuance.
fn ocsp_signing_chain(certs: &[Vec<u8>], ctp: &CertificateTrustPolicy) -> Vec<Vec<u8>> {
    if certs.get(1).is_some() {
        return certs.to_vec();
    }

    let Some(leaf_der) = certs.first() else {
        return certs.to_vec();
    };
    let Ok(leaf) = parse_certificate(leaf_der) else {
        return certs.to_vec();
    };

    // Same-subject anchors can carry different keys. Name discovery is only a
    // prefilter: require actual issuance and keep looking after a wrong-key match.
    let mut candidates = ctp
        .signing_trust_anchors()
        .into_iter()
        .flat_map(|anchor| &anchor.trust_anchor_ders)
        .map(Vec::as_slice);

    while let Some(issuer) = leaf.issuer_candidate(candidates.by_ref()) {
        if !leaf.is_issued_by(&issuer) {
            continue;
        }

        let mut chain = Vec::with_capacity(certs.len() + 1);
        chain.push(leaf_der.clone());
        chain.push(issuer.certificate_der().to_vec());
        chain.extend_from_slice(&certs[1..]);
        return chain;
    }

    certs.to_vec()
}

/// Fetches and validates an OCSP response for the given COSE signature.
/// A revoked signing credential returns a certificate trust error.
#[async_generic(async_signature(
    sign1: &CoseSign1,
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &crate::context::Context,
))]
pub(crate) fn fetch_and_check_ocsp_response(
    sign1: &CoseSign1,
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &crate::context::Context,
) -> Result<OcspResponse, CoseError> {
    let workflow = selection::live_only(context.settings().verify.max_ocsp_requests);
    if _sync {
        drive_evidence(
            workflow,
            sign1,
            data,
            ctp,
            None,
            tst_info,
            validation_log,
            context,
        )
    } else {
        drive_evidence_async(
            workflow,
            sign1,
            data,
            ctp,
            None,
            tst_info,
            validation_log,
            context,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
#[async_generic]
fn drive_evidence(
    mut workflow: EvidenceWorkflow,
    sign1: &CoseSign1,
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    ocsp_responses: Option<&Vec<Vec<u8>>>,
    tst_info: Option<&TstInfo>,
    validation_log: &mut StatusTracker,
    context: &Context,
) -> Result<OcspResponse, CoseError> {
    let mut certs = Vec::new();
    let mut signing_time = None;
    let mut live_log = StatusTracker::default();
    let mut leaf = EvidenceOutcome::Unusable(OcspResponse::default());
    let workflow_error =
        |error| CoseError::InternalError(format!("OCSP evidence workflow: {error}"));

    loop {
        match workflow.advance().map_err(workflow_error)? {
            Step::Complete => {
                return finish_evaluation(
                    workflow.finish().map_err(workflow_error)?,
                    validation_log,
                );
            }
            Step::AwaitHost => {}
            step => {
                return Err(CoseError::InternalError(format!(
                    "unexpected OCSP evidence workflow step: {step:?}"
                )));
            }
        }

        let operation = workflow.outstanding_requests().first().ok_or_else(|| {
            CoseError::InternalError("OCSP evidence workflow has no host request".into())
        })?;
        let id = operation.id;

        let reply = match &operation.kind {
            EvidenceRequest::PrepareLive => {
                let prepared = certificate_chain_from_sign1_for_sdk(sign1).map(|chain| {
                    certs = ocsp_signing_chain(&chain, ctp);
                    // Keep the live path's synchronous timestamp validation and its
                    // diagnostic commitment, including in the asynchronous driver.
                    signing_time = match tst_info {
                        Some(info) => Some(info.gen_time.clone().into()),
                        None => validate_cose_tst_info(
                            sign1,
                            data,
                            ctp,
                            &mut live_log,
                            context.settings().verify.verify_timestamp_trust,
                        )
                        .ok()
                        .map(|info| info.gen_time.clone().into()),
                    };
                    certs.clone()
                });
                EvidenceReply::Prepared(prepared.map_err(|error| Evaluation {
                    result: Err(error),
                    log: std::mem::take(&mut live_log),
                }))
            }
            EvidenceRequest::Live(CheckingAcquisitionRequest::Acquisition(request)) => {
                let reply = if _sync {
                    resolve_ocsp_request(request, context)
                } else {
                    resolve_ocsp_request_async(request, context).await
                };

                EvidenceReply::Live(CheckingAcquisitionReply::Acquisition(reply))
            }
            EvidenceRequest::Live(CheckingAcquisitionRequest::Check(CheckingRequest::Check {
                subject_index,
                response,
            })) => {
                let checked = if *subject_index == 0 {
                    evaluate_fetched(response, &certs, ctp, signing_time, &mut live_log)
                } else {
                    let mut ca_log = StatusTracker::default();

                    evaluate_fetched(
                        response,
                        &certs[*subject_index..],
                        ctp,
                        signing_time,
                        &mut ca_log,
                    )
                };
                let revoked = matches!(checked, EvidenceOutcome::Revoked(_));

                if *subject_index == 0 {
                    leaf = checked;
                }

                EvidenceReply::Live(CheckingAcquisitionReply::Checked(CheckingReply::Checked {
                    revoked,
                }))
            }
            EvidenceRequest::Live(CheckingAcquisitionRequest::Check(CheckingRequest::Fetch {
                ..
            })) => {
                return Err(CoseError::InternalError(
                    "composed OCSP workflow exposed an uncomposed fetch".into(),
                ));
            }
            EvidenceRequest::FinishLive(outcome) => {
                let result = finish_live(
                    *outcome,
                    std::mem::replace(&mut leaf, EvidenceOutcome::Missing),
                    &mut live_log,
                    context.settings().verify.max_ocsp_requests,
                );
                EvidenceReply::Evaluated(Evaluation {
                    result,
                    log: std::mem::take(&mut live_log),
                })
            }
            EvidenceRequest::Evaluate(source) => {
                let evaluation = match source {
                    EvidenceSource::CertificateStatus => {
                        let responses = ocsp_responses.map(Vec::as_slice).unwrap_or_default();
                        let result = if _sync {
                            evaluate_responses(
                                sign1,
                                data,
                                ctp,
                                responses,
                                tst_info,
                                context.settings(),
                            )
                        } else {
                            evaluate_responses_async(
                                sign1,
                                data,
                                ctp,
                                responses,
                                tst_info,
                                context.settings(),
                            )
                            .await
                        };
                        report_embedded(result)
                    }
                    EvidenceSource::Staple => {
                        let result = if let Some(der) = ocsp_response(sign1) {
                            let mut discarded_log = StatusTracker::default();
                            if _sync {
                                evaluate_stapled(
                                    sign1,
                                    der,
                                    data,
                                    ctp,
                                    tst_info,
                                    &mut discarded_log,
                                    context.settings(),
                                )
                            } else {
                                evaluate_stapled_async(
                                    sign1,
                                    der,
                                    data,
                                    ctp,
                                    tst_info,
                                    &mut discarded_log,
                                    context.settings(),
                                )
                                .await
                            }
                        } else {
                            Ok(EvidenceOutcome::Missing)
                        };
                        report_embedded(result)
                    }
                    EvidenceSource::Skipped => {
                        let mut log = StatusTracker::default();
                        log_item!("", "OCSP fetching skipped", "check_ocsp_status")
                            .validation_status(SIGNING_CREDENTIAL_OCSP_SKIPPED)
                            .informational(&mut log);
                        Evaluation {
                            result: Ok(EvidenceOutcome::Unusable(OcspResponse::default())),
                            log,
                        }
                    }
                };
                EvidenceReply::Evaluated(evaluation)
            }
        };

        workflow.fulfill(id, reply).map_err(workflow_error)?;
    }
}

fn finish_live(
    outcome: CheckingOutcome,
    leaf: EvidenceOutcome,
    validation_log: &mut StatusTracker,
    max_requests: usize,
) -> Result<EvidenceOutcome, CoseError> {
    match outcome {
        CheckingOutcome::RequestLimitReached { subject_index } => {
            log_item!(
                "",
                format!(
                    "OCSP acquisition for chain certificate {subject_index} stopped at the \
                     configured {}-request limit",
                    max_requests
                ),
                "fetch_and_check_ocsp_response"
            )
            .validation_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE)
            .informational(validation_log);

            return Ok(EvidenceOutcome::Unusable(OcspResponse::default()));
        }
        CheckingOutcome::IssuerRevoked { .. } => {
            log_item!("", "issuing CA revoked", "fetch_and_check_ocsp_response")
                .validation_status(SIGNING_CREDENTIAL_UNTRUSTED)
                .failure_no_throw(validation_log, CertificateTrustError::CertificateNotTrusted);

            return Err(CoseError::CertificateTrustError(
                CertificateTrustError::CertificateNotTrusted,
            ));
        }
        CheckingOutcome::LeafUnavailable => {
            log_item!(
                "",
                "signing cert not fetched".to_string(),
                "fetch_and_check_ocsp_response"
            )
            .validation_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE)
            .informational(validation_log);

            return Ok(EvidenceOutcome::Unusable(OcspResponse::default()));
        }
        CheckingOutcome::LeafChecked => {}
    }

    Ok(leaf)
}

/// Validate a fetched OCSP response for the certificate identified by
/// `subject_chain[0]` (with `subject_chain[1]` its issuer), completing the
/// responder's path from `subject_chain`. Returns the parsed response only if the
/// responder is authorized (RFC 6960 section 3.2); status codes are appended to
/// `validation_log` only on that acceptance.
#[cfg(test)]
fn validate_fetched_ocsp(
    ocsp_response_der: &[u8],
    subject_chain: &[Vec<u8>],
    ctp: &CertificateTrustPolicy,
    signing_time: Option<time::OffsetDateTime>,
    validation_log: &mut StatusTracker,
) -> OcspResponse {
    evaluate_fetched(
        ocsp_response_der,
        subject_chain,
        ctp,
        signing_time,
        validation_log,
    )
    .into_response()
}

fn evaluate_fetched(
    ocsp_response_der: &[u8],
    subject_chain: &[Vec<u8>],
    ctp: &CertificateTrustPolicy,
    signing_time: Option<time::OffsetDateTime>,
    validation_log: &mut StatusTracker,
) -> EvidenceOutcome {
    // Signature and status/window evaluation precede responder authorization.
    // Keep all status/profile diagnostics in scratch until acceptance.
    let mut current_validation_log = StatusTracker::default();

    let (ocsp_data, status) = match OcspResponse::evaluate(
        ocsp_response_der,
        subject_chain,
        signing_time,
        &mut current_validation_log,
    ) {
        Ok(data) => data,
        Err(_) => return EvidenceOutcome::Unusable(OcspResponse::default()),
    };

    // Fetched responder certificates are authorized now, even when credential
    // revocation/path checks use historical signing time. Profile diagnostics
    // remain in the scratch log until this response is accepted.
    if !ocsp_responder_authorized(
        &ocsp_data,
        subject_chain,
        ctp,
        signing_time,
        None,
        &mut current_validation_log,
    ) {
        return EvidenceOutcome::Unusable(OcspResponse::default());
    }

    // Only append usable OCSP responses to validation_log.
    validation_log.append(&current_validation_log);
    // The live path historically retains an earlier matching revocation even
    // when a later good single-response suppresses its diagnostic. Staples
    // instead use the selected status/window evaluation. Both require authorization.
    if ocsp_data.revoked_at.is_some() {
        EvidenceOutcome::Revoked(ocsp_data)
    } else {
        accepted_outcome(ocsp_data, status)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::{
        io::{Cursor, Read},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    #[cfg(not(target_arch = "wasm32"))]
    use async_trait::async_trait;
    use coset::{cbor::value::Value, CoseSign1, Header, Label, ProtectedHeader};
    use der::{asn1::Any, Decode, Encode};
    use ed25519_dalek::Signer;
    use http::{Request, Response};
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;
    use x509_cert::{
        der::{
            asn1::{ObjectIdentifier, OctetString},
            Decode as DerDecode, Encode as DerEncode,
        },
        Certificate,
    };

    #[cfg(not(target_arch = "wasm32"))]
    use super::check_ocsp_status_async;
    use super::{check_ocsp_status, ocsp_signing_chain, OcspFetchPolicy, *};
    #[cfg(feature = "openssl")]
    use crate::crypto::tests::ocsp::test_responder::TestResponder;
    use crate::{
        context::Context,
        crypto::{
            asn1::{rfc3161::MessageImprint, AlgorithmIdentifier, GeneralizedTime},
            cert_chain_pem_to_der,
            cose::{
                parse_cose_sign1_for_sdk as parse_cose_sign1, CertificateTrustPolicy,
                TrustAnchorType,
            },
            ocsp::OcspResponse,
            tests::ocsp::test_responder::{
                encode_response, good_basic_response, ocsp_time, IssuerResponder,
            },
        },
        http::{AsyncHttpResolver, HttpResolverError, SyncHttpResolver},
        settings::Settings,
        status_tracker::StatusTracker,
        store::Store,
        validation_status::{
            SIGNING_CREDENTIAL_INVALID, SIGNING_CREDENTIAL_NOT_REVOKED,
            SIGNING_CREDENTIAL_OCSP_INACCESSIBLE, SIGNING_CREDENTIAL_REVOKED,
        },
        Reader, ValidationState,
    };

    // es256.pub is a two-certificate chain: [signing leaf, intermediate CA]
    fn leaf_and_intermediate() -> Vec<Vec<u8>> {
        let pem = include_bytes!("../../../tests/fixtures/certs/es256.pub");
        cert_chain_pem_to_der(pem).unwrap()
    }

    fn ocsp_signing_chain_fixture() -> Vec<Vec<u8>> {
        let pem = include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem");
        cert_chain_pem_to_der(pem).unwrap()
    }

    #[test]
    fn extends_chain_only_when_responder_issued_by_signing_ca() {
        let chain = leaf_and_intermediate();
        // the leaf stands in for a responder issued by the signer's issuing CA
        assert_eq!(extend_ocsp_cert_chain(&chain[..1], &chain), chain);
        // the intermediate's issuer is the (absent) root: no extension
        assert_eq!(extend_ocsp_cert_chain(&chain[1..], &chain), &chain[1..]);
    }

    #[test]
    fn ocsp_signing_chain_resolves_issuer_from_anchor() {
        let chain = leaf_and_intermediate(); // [leaf, issuing CA]
        let leaf = vec![chain[0].clone()];

        let mut ctp = CertificateTrustPolicy::default();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/certs/es256.pub"),
            "https://c2pa-rs/test",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        // Lone leaf: the issuer (from the anchor) is inserted at index 1.
        assert_eq!(ocsp_signing_chain(&leaf, &ctp), chain);
        // Chain already carrying the issuer is unchanged.
        assert_eq!(ocsp_signing_chain(&chain, &ctp), chain);
        // No matching anchor: unchanged (still just the leaf).
        assert_eq!(
            ocsp_signing_chain(&leaf, &CertificateTrustPolicy::new()),
            leaf
        );

        // Empty chain and an unparseable leaf are returned unchanged.
        assert!(ocsp_signing_chain(&[], &ctp).is_empty());
        let junk_leaf = vec![vec![0xde, 0xad, 0xbe, 0xef]];
        assert_eq!(ocsp_signing_chain(&junk_leaf, &ctp), junk_leaf);

        // A supplied issuer is not silently repaired, even if malformed.
        let leaf_plus_junk = vec![chain[0].clone(), vec![0u8; 4]];
        assert_eq!(ocsp_signing_chain(&leaf_plus_junk, &ctp), leaf_plus_junk);

        // An unparseable trust-anchor cert is skipped.
        let mut junk_ctp = CertificateTrustPolicy::new();
        junk_ctp
            .add_trust_anchors(
                b"-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n",
                "https://c2pa-rs/test",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        assert_eq!(ocsp_signing_chain(&leaf, &junk_ctp), leaf);
    }

    // End-to-end: a revoked leaf whose issuer is the trust anchor (omitted from
    // the x5chain per §14.5) is missed with the lone leaf, but detected once the
    // issuer is resolved from the anchor.
    #[test]
    fn revoked_lone_leaf_detected_after_issuer_resolved() {
        let full_chain = cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"
        ))
        .unwrap();
        let leaf = vec![full_chain[0].clone()];
        let revoked = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der");
        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);

        // Without the issuer, the certId cannot be matched: revoked not applied.
        let mut log = StatusTracker::default();
        let _ = OcspResponse::from_der_checked(revoked, &leaf, Some(test_time), &mut log);
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));

        // Resolve the issuer from the configured anchor, then it is detected.
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"),
            "https://c2pa-rs/test",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let resolved = ocsp_signing_chain(&leaf, &ctp);
        assert_eq!(resolved, full_chain);

        let mut log2 = StatusTracker::default();
        let ocsp_data =
            OcspResponse::from_der_checked(revoked, &resolved, Some(test_time), &mut log2).unwrap();
        assert!(ocsp_data.revoked_at.is_some());
        assert!(log2.has_status(SIGNING_CREDENTIAL_REVOKED));
    }

    #[test]
    fn extend_ocsp_cert_chain_builds_from_subject_issuer() {
        // Regression: the responder path must be built from the subject's own
        // sub-chain (certs[i..]), whose [1] is the subject's real issuer -- not
        // the full leaf-anchored chain. For [leaf, CA, root], validating the CA
        // must use [CA, root] so a root-issued responder chains through.
        let certs = ca_chain();
        let responder = vec![certs[2].clone()]; // stand-in responder issued by root
        assert_eq!(extend_ocsp_cert_chain(&responder, &certs[1..]).len(), 2);
        // The full chain's [1] is the CA, not root, so no path is built.
        assert_eq!(extend_ocsp_cert_chain(&responder, &certs).len(), 1);
    }

    #[test]
    fn validate_fetched_ocsp_rejects_unauthorized_responder() {
        // A validly-signed "revoked" response whose responder is not authorized
        // (does not chain to a trust anchor with the OCSP-signing EKU) is
        // discarded, so no revocation is asserted from it (RFC 6960 section 3.2).
        let rsp = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der");
        let chain = ocsp_signing_chain_fixture();
        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);

        let mut log = StatusTracker::default();
        let resp = validate_fetched_ocsp(
            rsp,
            &chain,
            &CertificateTrustPolicy::default(),
            Some(test_time),
            &mut log,
        );

        assert!(resp.revoked_at.is_none());
    }

    #[test]
    fn validate_fetched_ocsp_accepts_current_responder_for_historical_signing_time() {
        // Live-fetched OCSP responses are signed by responder certificates that
        // rotate frequently (their `notBefore` is often newer than an asset's
        // historical `signing_time`). Here `test_time` (2024-02-01) is after
        // the certificate's `revocationTime` (2023-02-01), but before the
        // responder fixture certificate's `notBefore` (2025-03-07).
        // `validate_fetched_ocsp` must evaluate the responder certificate's
        // validity at current time while still evaluating `revocationTime`
        // against `signing_time`.
        let rsp = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der");
        let chain = ocsp_signing_chain_fixture();
        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);

        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
        ))
        .unwrap();

        let mut log = StatusTracker::default();
        let resp = validate_fetched_ocsp(rsp, &chain, &ctp, Some(test_time), &mut log);

        assert!(resp.revoked_at.is_some());
        assert!(log.has_status(SIGNING_CREDENTIAL_REVOKED));
    }

    #[test]
    fn validate_fetched_ocsp_status_uses_signature_uri() {
        // Regression for #2726: status codes from a fetched OCSP response must
        // carry the claim signature box URI (the caller's current URI), not
        // the "OCSP_RESPONSE" placeholder.
        let rsp = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der");
        let chain = ocsp_signing_chain_fixture();
        let test_time = time::macros::datetime!(2024-02-01 08:00:00 UTC);
        let signature_uri = "self#jumbf=/c2pa/urn:c2pa:test/c2pa.signature";

        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
        ))
        .unwrap();

        let mut log = StatusTracker::default();
        log.push_current_uri(signature_uri);
        validate_fetched_ocsp(rsp, &chain, &ctp, Some(test_time), &mut log);

        let item = log
            .logged_items()
            .iter()
            .find(|item| item.validation_status.as_deref() == Some(SIGNING_CREDENTIAL_REVOKED))
            .unwrap();
        assert_eq!(item.label, signature_uri);
    }

    #[test]
    fn validate_fetched_ocsp_ignores_unusable_response() {
        // An undecodable response yields no cert data and no status.
        let chain = ocsp_signing_chain_fixture();
        let mut log = StatusTracker::default();
        let resp = validate_fetched_ocsp(
            &[0xde, 0xad, 0xbe, 0xef],
            &chain,
            &CertificateTrustPolicy::default(),
            None,
            &mut log,
        );
        assert!(resp.revoked_at.is_none());
        assert!(resp.ocsp_certs.is_none());
    }

    // [leaf(AIA=leaf-ocsp.test), issuing CA(AIA=ca-ocsp.test), root].
    fn ca_chain() -> Vec<Vec<u8>> {
        let pem = include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_ca_chain.pem");
        cert_chain_pem_to_der(pem).unwrap()
    }

    fn sign1_with_x5chain(certs: &[Vec<u8>]) -> CoseSign1 {
        let x5 = Value::Array(certs.iter().map(|c| Value::Bytes(c.clone())).collect());
        let mut unprotected = coset::Header::default();
        unprotected
            .rest
            .push((Label::Text("x5chain".to_string()), x5));
        CoseSign1 {
            protected: coset::ProtectedHeader::default(),
            unprotected,
            payload: None,
            signature: vec![0u8; 8],
        }
    }

    #[test]
    fn process_ocsp_responses_skips_expired_good_response() {
        let chain = ocsp_signing_chain_fixture();
        let sign1 = sign1_with_x5chain(&chain);
        let good = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der").to_vec();
        let revoked =
            include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der").to_vec();
        let tst_info = TstInfo {
            version: 1.into(),
            policy: "1.2.3".parse().unwrap(),
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifier {
                    algorithm: "2.16.840.1.101.3.4.2.1".parse().unwrap(),
                },
                hashed_message: bcder::OctetString::new(bytes::Bytes::from_static(&[0; 32])),
            },
            serial_number: 1.into(),
            gen_time: GeneralizedTime::from_der_bytes(b"\x18\x0f20260201080000Z").unwrap(),
            accuracy: None,
            ordering: None,
            nonce: None,
            tsa: None,
            extensions: None,
        };
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_end_entity_credentials(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
        ))
        .unwrap();
        let settings = Settings::default();
        let mut log = StatusTracker::default();

        let response = process_ocsp_responses(
            &sign1,
            b"data",
            &ctp,
            std::slice::from_ref(&good),
            Some(&tst_info),
            &mut log,
            &settings,
        )
        .unwrap();
        assert!(response.ocsp_certs.is_none());
        assert!(response.revoked_at.is_none());
        assert!(!log.has_any_error());
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        // Skipping an expired good response must not hide a later revocation.
        let mut log = StatusTracker::default();
        let result = process_ocsp_responses(
            &sign1,
            b"data",
            &ctp,
            &[good, revoked],
            Some(&tst_info),
            &mut log,
            &settings,
        );
        assert!(matches!(
            result,
            Err(CoseError::CertificateTrustError(
                CertificateTrustError::CertificateNotTrusted
            ))
        ));
        assert!(log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[c2pa_macros::c2pa_test_async]
    async fn fetched_leaf_revocation_returns_trust_error() {
        struct RevokedResolver {
            calls: Arc<AtomicUsize>,
            der: Vec<u8>,
        }

        impl SyncHttpResolver for RevokedResolver {
            fn http_resolve(
                &self,
                _: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(Response::builder()
                    .status(200)
                    .body(Box::new(Cursor::new(self.der.clone())) as Box<dyn Read>)
                    .unwrap())
            }
        }

        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        impl AsyncHttpResolver for RevokedResolver {
            async fn http_resolve_async(
                &self,
                request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.http_resolve(request)
            }
        }

        let responder = IssuerResponder::new();
        let der = current_issuer_response(&responder, true, true);
        let sign1 = sign1_with_x5chain(&responder.chain);
        let ctp = issuer_policy(&[&responder.chain[1]]);

        for use_async in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let context = Context::new()
                .with_resolver(RevokedResolver {
                    calls: calls.clone(),
                    der: der.clone(),
                })
                .with_resolver_async(RevokedResolver {
                    calls: calls.clone(),
                    der: der.clone(),
                })
                .with_settings(serde_json::json!({
                    "verify": {"ocsp_fetch": true, "ocsp_fetch_should_override": false}
                }))
                .unwrap();
            let mut log = StatusTracker::default();
            let result = if use_async {
                check_ocsp_status_async(
                    &sign1,
                    b"payload",
                    OcspFetchPolicy::FetchAllowed,
                    &ctp,
                    None,
                    None,
                    &mut log,
                    &context,
                )
                .await
            } else {
                check_ocsp_status(
                    &sign1,
                    b"payload",
                    OcspFetchPolicy::FetchAllowed,
                    &ctp,
                    None,
                    None,
                    &mut log,
                    &context,
                )
            };
            assert!(calls.load(Ordering::SeqCst) > 0);
            assert!(log.has_status(SIGNING_CREDENTIAL_REVOKED));
            assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
            assert!(matches!(
                result,
                Err(CoseError::CertificateTrustError(
                    CertificateTrustError::CertificateNotTrusted
                ))
            ));
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn request_limit_is_shared_by_the_chain_and_is_informational() {
        #[derive(Clone)]
        struct UnavailableResolver(Arc<AtomicUsize>);

        impl SyncHttpResolver for UnavailableResolver {
            fn http_resolve(
                &self,
                _: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Response::builder()
                    .status(404)
                    .body(Box::new(std::io::empty()) as Box<dyn Read>)
                    .unwrap())
            }
        }

        #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
        impl AsyncHttpResolver for UnavailableResolver {
            async fn http_resolve_async(
                &self,
                request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.http_resolve(request)
            }
        }

        let mut chain = ca_chain();
        let mut ca = Certificate::from_der(&chain[1]).unwrap();
        let aia = ca
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|extension| extension.extn_id.to_string() == "1.3.6.1.5.5.7.1.1")
            .unwrap();
        let responders = Vec::<Any>::from_der(aia.extn_value.as_bytes()).unwrap();
        aia.extn_value =
            OctetString::new(vec![responders[0].clone(); 17].to_der().unwrap()).unwrap();
        chain[1] = ca.to_der().unwrap();
        let sign1 = sign1_with_x5chain(&chain);
        let ctp = CertificateTrustPolicy::default();

        for limit in [0usize, 1, 16, 18] {
            for use_async in [false, true] {
                let calls = Arc::new(AtomicUsize::new(0));
                let resolver = UnavailableResolver(calls.clone());
                let context = Context::new()
                    .with_resolver(resolver.clone())
                    .with_resolver_async(resolver)
                    .with_settings_value("verify.max_ocsp_requests", limit)
                    .unwrap();
                let mut log = StatusTracker::default();
                let response = if use_async {
                    fetch_and_check_ocsp_response_async(
                        &sign1, b"payload", &ctp, None, &mut log, &context,
                    )
                    .await
                } else {
                    fetch_and_check_ocsp_response(
                        &sign1, b"payload", &ctp, None, &mut log, &context,
                    )
                }
                .unwrap();

                assert_eq!(calls.load(Ordering::SeqCst), limit);
                assert!(response.revoked_at.is_none());
                assert!(response.ocsp_certs.is_none());
                assert!(log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
                assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
                assert!(!log.has_any_error());
            }
        }
    }

    // Drives the full online path against each certificate's own responder.
    #[test]
    fn fetch_and_check_queries_leaf_and_ca() {
        struct OcspResolver;
        impl SyncHttpResolver for OcspResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                let der =
                    include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der")
                        .to_vec();
                Ok(Response::builder()
                    .status(200)
                    .body(Box::new(Cursor::new(der)) as Box<dyn Read>)
                    .unwrap())
            }
        }

        let sign1 = sign1_with_x5chain(&ca_chain());
        let context = Context::new().with_resolver(OcspResolver);
        let ctp = CertificateTrustPolicy::default();
        let mut log = StatusTracker::default();

        // The responses don't identify these certs and the responder is
        // untrusted, so nothing is asserted -- but the leaf and CA responders
        // were both queried and their responses processed without error.
        let result =
            fetch_and_check_ocsp_response(&sign1, b"payload", &ctp, None, &mut log, &context);
        assert!(result.is_ok());
    }

    // Async variant of the full-path drive, covering the async-generated
    // `fetch_and_check_ocsp_response_async` / `fetch_ocsp_response_async`.
    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn fetch_and_check_queries_leaf_and_ca_async() {
        struct OcspResolver;
        #[async_trait]
        impl AsyncHttpResolver for OcspResolver {
            async fn http_resolve_async(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                let der =
                    include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der")
                        .to_vec();
                Ok(Response::builder()
                    .status(200)
                    .body(Box::new(Cursor::new(der)) as Box<dyn Read>)
                    .unwrap())
            }
        }

        let sign1 = sign1_with_x5chain(&ca_chain());
        let context = Context::new().with_resolver_async(OcspResolver);
        let ctp = CertificateTrustPolicy::default();
        let mut log = StatusTracker::default();

        let result =
            fetch_and_check_ocsp_response_async(&sign1, b"payload", &ctp, None, &mut log, &context)
                .await;
        assert!(result.is_ok());
    }

    // When every responder is unreachable, each CA fetch returns None (loop
    // continues) and the leaf is reported inaccessible.
    #[test]
    fn fetch_and_check_handles_unreachable_responders() {
        struct FailingResolver;
        impl SyncHttpResolver for FailingResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                Ok(Response::builder()
                    .status(404)
                    .body(Box::new(std::io::empty()) as Box<dyn Read>)
                    .unwrap())
            }
        }

        let sign1 = sign1_with_x5chain(&ca_chain());
        let context = Context::new().with_resolver(FailingResolver);
        let ctp = CertificateTrustPolicy::default();
        let mut log = StatusTracker::default();

        let result =
            fetch_and_check_ocsp_response(&sign1, b"payload", &ctp, None, &mut log, &context);
        assert!(result.is_ok());
        assert!(log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
    }

    // End-to-end through `check_ocsp_status` (stapled path): a lone-leaf x5chain
    // + a stapled revoked response is only caught once the issuer is resolved
    // from the anchor, proving `ocsp_signing_chain` is wired at the call site.
    #[test]
    fn check_ocsp_status_stapled_revoked_lone_leaf() {
        let full_chain = cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"
        ))
        .unwrap();
        let revoked =
            include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der").to_vec();

        // CoseSign1: lone-leaf x5chain (issuer omitted) + stapled revoked response.
        let mut unprotected = Header::default();
        unprotected.rest.push((
            Label::Text("x5chain".to_string()),
            Value::Array(vec![Value::Bytes(full_chain[0].clone())]),
        ));
        unprotected.rest.push((
            Label::Text("rVals".to_string()),
            Value::Map(vec![(
                Value::Text("ocspVals".to_string()),
                Value::Array(vec![Value::Bytes(revoked)]),
            )]),
        ));
        let sign1 = CoseSign1 {
            protected: ProtectedHeader::default(),
            unprotected,
            payload: None,
            signature: vec![0u8; 8],
        };

        // Trust the OCSP responder directly (an end-entity credential), so the
        // response is authorized independent of the fixture chain's strict-path
        // compliance; the issuer resolution under test is separate.
        let responder = include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem");

        // With the issuing CA as an anchor, the omitted issuer is resolved, the
        // response's certId matches the leaf, and the revoked leaf is rejected.
        let mut anchored = CertificateTrustPolicy::new();
        anchored
            .add_trust_anchors(
                include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"),
                "https://c2pa-rs/test",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        anchored.add_end_entity_credentials(responder).unwrap();

        let context = Context::new();
        let mut log = StatusTracker::default();
        let with_anchor = check_ocsp_status(
            &sign1,
            b"data",
            OcspFetchPolicy::DoNotFetch,
            &anchored,
            None,
            None,
            &mut log,
            &context,
        );
        assert!(with_anchor.is_err());

        // Without the anchor the issuer can't be resolved, so the certId doesn't
        // match and revocation is silently missed (the pre-fix behavior).
        let mut no_anchor = CertificateTrustPolicy::new();
        no_anchor.add_end_entity_credentials(responder).unwrap();
        let mut log2 = StatusTracker::default();
        let without_anchor = check_ocsp_status(
            &sign1,
            b"data",
            OcspFetchPolicy::DoNotFetch,
            &no_anchor,
            None,
            None,
            &mut log2,
            &context,
        );
        assert!(without_anchor.is_ok());

        // The stapled response could not be used and fetching is disabled, so
        // the validator has skipped the OCSP check.
        assert!(log2.has_status(SIGNING_CREDENTIAL_OCSP_SKIPPED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_OCSP_SKIPPED));
    }

    // Same wiring, through the fetch path (`fetch_and_check_ocsp_response`, the
    // other `ocsp_signing_chain` call site): resolving the issuer is what lets
    // the OCSP request be built, so the lone leaf is queried rather than skipped.
    #[test]
    fn check_ocsp_status_fetch_resolves_issuer_for_lone_leaf() {
        let full_chain = cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"
        ))
        .unwrap();

        // Lone-leaf x5chain, no stapled response, so the fetch path is used.
        let mut unprotected = Header::default();
        unprotected.rest.push((
            Label::Text("x5chain".to_string()),
            Value::Array(vec![Value::Bytes(full_chain[0].clone())]),
        ));
        let sign1 = CoseSign1 {
            protected: ProtectedHeader::default(),
            unprotected,
            payload: None,
            signature: vec![0u8; 8],
        };

        struct RevokedResolver;
        impl SyncHttpResolver for RevokedResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                let der =
                    include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der")
                        .to_vec();
                Ok(Response::builder()
                    .status(200)
                    .body(Box::new(Cursor::new(der)) as Box<dyn Read>)
                    .unwrap())
            }
        }

        let context = Context::new().with_resolver(RevokedResolver);

        // With the issuing CA as anchor, the omitted issuer is resolved, so the
        // OCSP request can be built and fetched (not reported inaccessible).
        let mut anchored = CertificateTrustPolicy::new();
        anchored
            .add_trust_anchors(
                include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"),
                "https://c2pa-rs/test",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        let mut log = StatusTracker::default();
        let _ = check_ocsp_status(
            &sign1,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            None,
            None,
            &mut log,
            &context,
        );
        assert!(!log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));

        // Without it the issuer can't be resolved, no request is built, and the
        // status is reported inaccessible.
        let mut log2 = StatusTracker::default();
        let _ = check_ocsp_status(
            &sign1,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &CertificateTrustPolicy::new(),
            None,
            None,
            &mut log2,
            &context,
        );
        assert!(log2.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
    }

    #[test]
    fn check_ocsp_status_fetch_override_bypasses_staple_and_falls_back_on_failure() {
        fn sign1_with_staple(ocsp: Option<Vec<u8>>) -> CoseSign1 {
            let full_chain = cert_chain_pem_to_der(include_bytes!(
                "../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"
            ))
            .unwrap();

            let mut unprotected = Header::default();
            unprotected.rest.push((
                Label::Text("x5chain".to_string()),
                Value::Array(full_chain.into_iter().map(Value::Bytes).collect()),
            ));
            if let Some(ocsp_bytes) = ocsp {
                unprotected.rest.push((
                    Label::Text("rVals".to_string()),
                    Value::Map(vec![(
                        Value::Text("ocspVals".to_string()),
                        Value::Array(vec![Value::Bytes(ocsp_bytes)]),
                    )]),
                ));
            }

            CoseSign1 {
                protected: ProtectedHeader::default(),
                unprotected,
                payload: None,
                signature: vec![0u8; 8],
            }
        }

        let mut anchored = CertificateTrustPolicy::new();
        anchored
            .add_trust_anchors(
                include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"),
                "https://c2pa-rs/test",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        anchored
            .add_end_entity_credentials(include_bytes!(
                "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
            ))
            .unwrap();

        #[derive(Clone)]
        struct CountingSyncResolver {
            counter: Arc<AtomicUsize>,
            status: u16,
            body: Vec<u8>,
        }

        impl SyncHttpResolver for CountingSyncResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.counter.fetch_add(1, Ordering::SeqCst);
                if self.status == 200 {
                    Ok(Response::builder()
                        .status(200)
                        .body(Box::new(Cursor::new(self.body.clone())) as Box<dyn Read>)
                        .unwrap())
                } else {
                    Ok(Response::builder()
                        .status(self.status)
                        .body(Box::new(std::io::empty()) as Box<dyn Read>)
                        .unwrap())
                }
            }
        }

        let good = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der").to_vec();
        let revoked =
            include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der").to_vec();

        for staple in [false, true] {
            let sign1 = sign1_with_staple(staple.then(|| revoked.clone()));
            let assertions = vec![revoked.clone()];
            let counter = Arc::new(AtomicUsize::new(0));
            let context = Context::new()
                .with_resolver(CountingSyncResolver {
                    counter: counter.clone(),
                    status: 200,
                    body: good.clone(),
                })
                .with_settings(serde_json::json!({
                    "verify": {
                        "ocsp_fetch_should_override": true,
                        "max_ocsp_requests": 0
                    }
                }))
                .unwrap();
            let mut log = StatusTracker::default();

            let result = check_ocsp_status(
                &sign1,
                b"data",
                OcspFetchPolicy::FetchAllowed,
                &anchored,
                (!staple).then_some(&assertions),
                None,
                &mut log,
                &context,
            );

            assert!(result.is_err());
            assert_eq!(counter.load(Ordering::SeqCst), 0);
            assert!(log.has_status(SIGNING_CREDENTIAL_REVOKED));
            assert!(!log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
            assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        }

        // Case 1 (Default ocsp_fetch_should_override == false, OcspFetchPolicy::FetchAllowed, stapled response_revoked.der)
        let sign1_revoked = sign1_with_staple(Some(revoked.clone()));
        let counter1 = Arc::new(AtomicUsize::new(0));
        let resolver1 = CountingSyncResolver {
            counter: counter1.clone(),
            status: 200,
            body: good.clone(),
        };
        let context1 = Context::new().with_resolver(resolver1);
        let mut log1 = StatusTracker::default();
        let result1 = check_ocsp_status(
            &sign1_revoked,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            None,
            None,
            &mut log1,
            &context1,
        );
        assert!(result1.is_err());
        assert!(log1.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert_eq!(counter1.load(Ordering::SeqCst), 0);

        // Case 2 (Live OCSP response supersedes static stapled responses when override is enabled).
        // The live response must be current: the stale fixture cannot establish "not revoked".
        #[cfg(feature = "openssl")]
        {
            let mut anchored = anchored.clone();
            let live_good = trusted_fresh_good_response(&mut anchored);
            let counter2 = Arc::new(AtomicUsize::new(0));
            let resolver2 = CountingSyncResolver {
                counter: counter2.clone(),
                status: 200,
                body: live_good,
            };
            let settings2 = Settings::new()
                .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
                .unwrap();
            let context2 = Context::new()
                .with_settings(settings2)
                .unwrap()
                .with_resolver(resolver2);
            let mut log2 = StatusTracker::default();
            let result2 = check_ocsp_status(
                &sign1_revoked,
                b"data",
                OcspFetchPolicy::FetchAllowed,
                &anchored,
                None,
                None,
                &mut log2,
                &context2,
            );
            assert!(result2.is_ok());
            assert!(counter2.load(Ordering::SeqCst) > 0);
            assert!(log2.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
            assert!(!log2.has_status(SIGNING_CREDENTIAL_REVOKED));
        }

        // Case 2b: when override is enabled and live fetch fails with 404, fallback to assertion_responses preserves revocation
        let assertion_responses = vec![good.clone(), revoked.clone()];
        let sign1_without_staple = sign1_with_staple(None);
        let counter2b = Arc::new(AtomicUsize::new(0));
        let resolver2b = CountingSyncResolver {
            counter: counter2b.clone(),
            status: 404,
            body: vec![],
        };
        let settings2b = Settings::new()
            .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
            .unwrap();
        let context2b = Context::new()
            .with_settings(settings2b)
            .unwrap()
            .with_resolver(resolver2b);
        let mut log2b = StatusTracker::default();
        let result2b = check_ocsp_status(
            &sign1_without_staple,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            Some(&assertion_responses),
            None,
            &mut log2b,
            &context2b,
        );
        assert!(result2b.is_err());
        assert!(counter2b.load(Ordering::SeqCst) > 0);
        assert!(log2b.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log2b.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        // Case 3 (Override enabled, live response_revoked.der overrides stapled response_good.der)
        let sign1_good = sign1_with_staple(Some(good.clone()));
        let counter3 = Arc::new(AtomicUsize::new(0));
        let resolver3 = CountingSyncResolver {
            counter: counter3.clone(),
            status: 200,
            body: revoked.clone(),
        };
        let settings3 = Settings::new()
            .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
            .unwrap();
        let context3 = Context::new()
            .with_settings(settings3)
            .unwrap()
            .with_resolver(resolver3);
        let mut log3 = StatusTracker::default();
        let result3 = check_ocsp_status(
            &sign1_good,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            None,
            None,
            &mut log3,
            &context3,
        );
        assert!(result3.is_err());
        assert!(counter3.load(Ordering::SeqCst) > 0);
        assert!(log3.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log3.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        // Case 4 (Override enabled, live fetch fails with 404 -> falls back to stapled response_revoked.der)
        let counter4 = Arc::new(AtomicUsize::new(0));
        let resolver4 = CountingSyncResolver {
            counter: counter4.clone(),
            status: 404,
            body: vec![],
        };
        let settings4 = Settings::new()
            .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
            .unwrap();
        let context4 = Context::new()
            .with_settings(settings4)
            .unwrap()
            .with_resolver(resolver4);
        let mut log4 = StatusTracker::default();
        let result4 = check_ocsp_status(
            &sign1_revoked,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            None,
            None,
            &mut log4,
            &context4,
        );
        assert!(result4.is_err());
        assert!(counter4.load(Ordering::SeqCst) > 0);
        assert!(log4.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log4.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));

        // Case 5 (Override enabled, live fetch fails with 404 and no staple/assertion present -> logs SIGNING_CREDENTIAL_OCSP_INACCESSIBLE)
        let sign1_no_staple = sign1_with_staple(None);
        let counter5 = Arc::new(AtomicUsize::new(0));
        let resolver5 = CountingSyncResolver {
            counter: counter5.clone(),
            status: 404,
            body: vec![],
        };
        let settings5 = Settings::new()
            .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
            .unwrap();
        let context5 = Context::new()
            .with_settings(settings5)
            .unwrap()
            .with_resolver(resolver5);
        let mut log5 = StatusTracker::default();
        let result5 = check_ocsp_status(
            &sign1_no_staple,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            None,
            None,
            &mut log5,
            &context5,
        );
        assert!(result5.is_ok());
        assert!(counter5.load(Ordering::SeqCst) > 0);
        assert!(log5.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn check_ocsp_status_fetch_override_async() {
        let full_chain = cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"
        ))
        .unwrap();
        let revoked =
            include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der").to_vec();

        let mut unprotected = Header::default();
        unprotected.rest.push((
            Label::Text("x5chain".to_string()),
            Value::Array(full_chain.into_iter().map(Value::Bytes).collect()),
        ));
        unprotected.rest.push((
            Label::Text("rVals".to_string()),
            Value::Map(vec![(
                Value::Text("ocspVals".to_string()),
                Value::Array(vec![Value::Bytes(revoked)]),
            )]),
        ));
        let sign1_revoked = CoseSign1 {
            protected: ProtectedHeader::default(),
            unprotected,
            payload: None,
            signature: vec![0u8; 8],
        };

        let mut anchored = CertificateTrustPolicy::new();
        anchored
            .add_trust_anchors(
                include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"),
                "https://c2pa-rs/test",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        anchored
            .add_end_entity_credentials(include_bytes!(
                "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
            ))
            .unwrap();

        #[derive(Clone)]
        struct CountingAsyncResolver {
            counter: Arc<AtomicUsize>,
            status: u16,
            body: Vec<u8>,
        }

        #[async_trait]
        impl AsyncHttpResolver for CountingAsyncResolver {
            async fn http_resolve_async(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.counter.fetch_add(1, Ordering::SeqCst);
                if self.status == 200 {
                    Ok(Response::builder()
                        .status(200)
                        .body(Box::new(Cursor::new(self.body.clone())) as Box<dyn Read>)
                        .unwrap())
                } else {
                    Ok(Response::builder()
                        .status(self.status)
                        .body(Box::new(std::io::empty()) as Box<dyn Read>)
                        .unwrap())
                }
            }
        }

        // 1. Live OCSP response supersedes static stapled responses when override is enabled.
        // The live response must be current: the stale fixture cannot establish "not revoked".
        #[cfg(feature = "openssl")]
        {
            let mut anchored = anchored.clone();
            let live_good = trusted_fresh_good_response(&mut anchored);
            let counter1 = Arc::new(AtomicUsize::new(0));
            let resolver1 = CountingAsyncResolver {
                counter: counter1.clone(),
                status: 200,
                body: live_good,
            };
            let settings1 = Settings::new()
                .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
                .unwrap();
            let context1 = Context::new()
                .with_settings(settings1)
                .unwrap()
                .with_resolver_async(resolver1);
            let mut log1 = StatusTracker::default();
            let result1 = check_ocsp_status_async(
                &sign1_revoked,
                b"data",
                OcspFetchPolicy::FetchAllowed,
                &anchored,
                None,
                None,
                &mut log1,
                &context1,
            )
            .await;
            assert!(result1.is_ok());
            assert!(counter1.load(Ordering::SeqCst) > 0);
            assert!(log1.has_status(crate::validation_status::SIGNING_CREDENTIAL_NOT_REVOKED));
            assert!(!log1.has_status(SIGNING_CREDENTIAL_REVOKED));
        }

        // 2. When the AsyncHttpResolver returns 404, check_ocsp_status_async falls back to the stapled response_revoked.der
        let counter2 = Arc::new(AtomicUsize::new(0));
        let resolver2 = CountingAsyncResolver {
            counter: counter2.clone(),
            status: 404,
            body: vec![],
        };
        let settings2 = Settings::new()
            .with_json(r#"{"verify": {"ocsp_fetch_should_override": true}}"#)
            .unwrap();
        let context2 = Context::new()
            .with_settings(settings2)
            .unwrap()
            .with_resolver_async(resolver2);
        let mut log2 = StatusTracker::default();
        let result2 = check_ocsp_status_async(
            &sign1_revoked,
            b"data",
            OcspFetchPolicy::FetchAllowed,
            &anchored,
            None,
            None,
            &mut log2,
            &context2,
        )
        .await;
        assert!(result2.is_err());
        assert!(counter2.load(Ordering::SeqCst) > 0);
        assert!(log2.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log2.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
    }

    #[test]
    fn reader_ocsp_fetch_should_override_implies_ocsp_fetch_and_falls_back() {
        #[derive(Clone)]
        struct CountingSyncResolver {
            counter: Arc<AtomicUsize>,
            status: u16,
            body: Vec<u8>,
        }

        impl SyncHttpResolver for CountingSyncResolver {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                self.counter.fetch_add(1, Ordering::SeqCst);
                if self.status == 200 {
                    Ok(Response::builder()
                        .status(200)
                        .body(Box::new(Cursor::new(self.body.clone())) as Box<dyn Read>)
                        .unwrap())
                } else {
                    Ok(Response::builder()
                        .status(self.status)
                        .body(Box::new(std::io::empty()) as Box<dyn Read>)
                        .unwrap())
                }
            }
        }

        // Subcase A: crate::claim::check_ocsp_status with ocsp_fetch: false, ocsp_fetch_should_override: true
        let full_chain = cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"
        ))
        .unwrap();
        let good = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der").to_vec();
        let revoked =
            include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der").to_vec();

        let mut unprotected = Header::default();
        unprotected.rest.push((
            Label::Text("x5chain".to_string()),
            Value::Array(full_chain.into_iter().map(Value::Bytes).collect()),
        ));
        unprotected.rest.push((
            Label::Text("rVals".to_string()),
            Value::Map(vec![(
                Value::Text("ocspVals".to_string()),
                Value::Array(vec![Value::Bytes(good)]),
            )]),
        ));
        let sign1_with_good_staple = CoseSign1 {
            protected: ProtectedHeader::default(),
            unprotected,
            payload: None,
            signature: vec![0u8; 8],
        };

        let mut anchored = CertificateTrustPolicy::new();
        anchored
            .add_trust_anchors(
                include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_chain.pem"),
                "https://c2pa-rs/test",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();
        anchored
            .add_end_entity_credentials(include_bytes!(
                "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
            ))
            .unwrap();

        let counter_a = Arc::new(AtomicUsize::new(0));
        let resolver_a = CountingSyncResolver {
            counter: counter_a.clone(),
            status: 200,
            body: revoked,
        };
        let settings_a = Settings::new()
            .with_json(r#"{"verify": {"ocsp_fetch": false, "ocsp_fetch_should_override": true}}"#)
            .unwrap();
        let context_a = Context::new()
            .with_settings(settings_a)
            .unwrap()
            .with_resolver(resolver_a);
        let mut log_a = StatusTracker::default();
        let _ = crate::cose_validator::check_ocsp_status(
            &sign1_with_good_staple,
            b"data",
            &anchored,
            None,
            None,
            &mut log_a,
            &context_a,
        );
        assert!(counter_a.load(Ordering::SeqCst) > 0);
        assert!(log_a.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log_a.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        let test_settings = include_str!("../../../tests/fixtures/test_settings.toml");
        let ocsp_jpg = include_bytes!("../../../tests/fixtures/ocsp.jpg");

        for (status, body) in [(404, vec![]), (200, vec![42; 1_000_001])] {
            let counter_b = Arc::new(AtomicUsize::new(0));
            let resolver_b = CountingSyncResolver {
                counter: counter_b.clone(),
                status,
                body,
            };
            let settings_b = Settings::new()
                .with_toml(test_settings)
                .unwrap()
                .with_json(r#"{"verify": {"verify_trust": false, "ocsp_fetch": false, "ocsp_fetch_should_override": true}}"#)
                .unwrap();
            let context_b = Context::new()
                .with_settings(settings_b)
                .unwrap()
                .with_resolver(resolver_b);
            let reader = Reader::from_context(context_b)
                .with_stream("image/jpeg", Cursor::new(ocsp_jpg))
                .unwrap();
            assert!(counter_b.load(Ordering::SeqCst) > 0);
            assert_eq!(reader.validation_state(), ValidationState::Valid);
        }
    }

    fn staple(sign1: &mut CoseSign1, value: Value) {
        sign1
            .unprotected
            .rest
            .push((Label::Text("rVals".into()), value));
    }

    fn rvals(responses: Vec<Value>) -> Value {
        Value::Map(vec![(
            Value::Text("ocspVals".into()),
            Value::Array(responses),
        )])
    }

    fn trusted_responder() -> CertificateTrustPolicy {
        let mut policy = CertificateTrustPolicy::new();
        policy
            .add_end_entity_credentials(include_bytes!(
                "../../../tests/fixtures/crypto/ocsp/ocsp_responder.pem"
            ))
            .unwrap();
        policy
    }

    #[test]
    fn ocsp_response_requires_rvals_map_array_and_first_byte_string() {
        assert!(ocsp_response(&CoseSign1::default()).is_none());
        for value in [
            Value::Null,
            Value::Map(vec![(Value::Text("other".into()), Value::Array(vec![]))]),
            Value::Map(vec![(
                Value::Text("ocspVals".into()),
                Value::Bytes(vec![1]),
            )]),
            rvals(vec![]),
            rvals(vec![Value::Null, Value::Bytes(vec![1])]),
        ] {
            let mut sign1 = CoseSign1::default();
            staple(&mut sign1, value);
            assert!(ocsp_response(&sign1).is_none());
        }

        let mut sign1 = CoseSign1::default();
        sign1.unprotected.rest.push((Label::Int(42), Value::Null));
        staple(
            &mut sign1,
            Value::Map(vec![
                (Value::Text("other".into()), Value::Null),
                (
                    Value::Text("ocspVals".into()),
                    Value::Array(vec![Value::Bytes(vec![1, 2]), Value::Bytes(vec![3])]),
                ),
            ]),
        );
        assert_eq!(ocsp_response(&sign1), Some([1, 2].as_slice()));
    }

    #[test]
    fn chain_extension_leaves_incomplete_malformed_and_already_complete_paths_unchanged() {
        let chain = leaf_and_intermediate();
        for (responder, signer) in [
            (vec![], chain.clone()),
            (chain.clone(), chain.clone()),
            (chain[..1].to_vec(), vec![]),
            (chain[..1].to_vec(), chain[..1].to_vec()),
            (vec![vec![0]], chain.clone()),
            (chain[..1].to_vec(), vec![chain[0].clone(), vec![0]]),
        ] {
            assert_eq!(extend_ocsp_cert_chain(&responder, &signer), responder);
        }
    }

    // All HTTP must remain local to the fixture resolver, including accidental
    // fallbacks from malformed or untrusted stapled responses.
    struct RecordingResolver {
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl crate::http::SyncHttpResolver for RecordingResolver {
        fn http_resolve(
            &self,
            _: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Box<dyn std::io::Read>>, crate::http::HttpResolverError>
        {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(http::Response::builder()
                .status(404)
                .body(Box::new(std::io::empty()) as Box<dyn std::io::Read>)
                .unwrap())
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[async_trait::async_trait]
    impl crate::http::AsyncHttpResolver for RecordingResolver {
        async fn http_resolve_async(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Box<dyn std::io::Read>>, crate::http::HttpResolverError>
        {
            crate::http::SyncHttpResolver::http_resolve(self, request)
        }
    }

    // A single matrix is shared by the sync and async entry points to ensure
    // async_generic's generated policy branches have identical observable effects.
    #[derive(Clone, Copy, Debug)]
    enum StatusCase {
        Missing,
        Empty,
        InvalidStaple,
        GoodStaple,
        StaleGoodStapleFetches,
        StaleStapleUsesSupplied,
        RevokedStaple,
        SuppliedGood,
        SuppliedRevoked,
        SuppliedInvalid,
        OverrideGood,
        OverrideRevoked,
        OverrideEmpty,
        OverrideMissing,
        StapleWins,
        InvalidStapleUsesSupplied,
        FetchIgnoresSupplied,
        InvalidStapleFetches,
        UntrustedStapleFetches,
    }

    /// The "good" OCSP response used by a matrix run. The bundled fixture is stale,
    /// so without a trusted timestamp it is unusable evidence; on the OpenSSL backend
    /// the matrix also runs with a freshly signed response to cover the "good" paths.
    struct GoodVariant {
        fresh: bool,
        good: Vec<u8>,
        ctp: CertificateTrustPolicy,
    }

    fn good_variants() -> Vec<GoodVariant> {
        #[allow(unused_mut)]
        let mut variants = vec![GoodVariant {
            fresh: false,
            good: STALE_GOOD.to_vec(),
            ctp: trusted_responder(),
        }];

        #[cfg(feature = "openssl")]
        {
            let mut ctp = trusted_responder();
            let good = trusted_fresh_good_response(&mut ctp);
            variants.push(GoodVariant {
                fresh: true,
                good,
                ctp,
            });
        }

        variants
    }

    const STALE_GOOD: &[u8] =
        include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der");

    fn status_case(
        case: StatusCase,
        good: &[u8],
    ) -> (CoseSign1, Vec<Vec<u8>>, bool, OcspFetchPolicy, bool) {
        let good = good.to_vec();
        let stale = STALE_GOOD.to_vec();
        let revoked =
            include_bytes!("../../../tests/fixtures/crypto/ocsp/response_revoked.der").to_vec();
        let mut sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());
        let mut supplied = vec![];
        let mut override_status = false;
        let mut fetch = OcspFetchPolicy::DoNotFetch;
        let mut trusted = true;
        match case {
            StatusCase::Missing | StatusCase::Empty => {}
            StatusCase::InvalidStaple => staple(&mut sign1, rvals(vec![Value::Bytes(vec![0])])),
            StatusCase::GoodStaple => staple(&mut sign1, rvals(vec![Value::Bytes(good)])),
            StatusCase::StaleGoodStapleFetches => {
                fetch = OcspFetchPolicy::FetchAllowed;
                staple(&mut sign1, rvals(vec![Value::Bytes(stale)]));
            }
            StatusCase::StaleStapleUsesSupplied => {
                staple(&mut sign1, rvals(vec![Value::Bytes(stale)]));
                supplied = vec![good];
            }
            StatusCase::RevokedStaple => staple(&mut sign1, rvals(vec![Value::Bytes(revoked)])),
            StatusCase::SuppliedGood => supplied = vec![vec![0], good],
            StatusCase::SuppliedRevoked => supplied = vec![vec![0], revoked],
            StatusCase::SuppliedInvalid => supplied = vec![vec![0]],
            StatusCase::OverrideGood => {
                override_status = true;
                staple(&mut sign1, rvals(vec![Value::Bytes(revoked)]));
                supplied = vec![good];
            }
            StatusCase::OverrideRevoked => {
                override_status = true;
                staple(&mut sign1, rvals(vec![Value::Bytes(good)]));
                supplied = vec![revoked];
            }
            StatusCase::OverrideEmpty | StatusCase::OverrideMissing => override_status = true,
            StatusCase::StapleWins => {
                staple(&mut sign1, rvals(vec![Value::Bytes(good)]));
                supplied = vec![revoked];
            }
            StatusCase::InvalidStapleUsesSupplied => {
                staple(&mut sign1, rvals(vec![Value::Bytes(vec![0])]));
                supplied = vec![good];
            }
            StatusCase::FetchIgnoresSupplied => {
                fetch = OcspFetchPolicy::FetchAllowed;
                supplied = vec![good];
            }
            StatusCase::InvalidStapleFetches => {
                fetch = OcspFetchPolicy::FetchAllowed;
                staple(&mut sign1, rvals(vec![Value::Bytes(vec![0])]));
            }
            StatusCase::UntrustedStapleFetches => {
                fetch = OcspFetchPolicy::FetchAllowed;
                trusted = false;
                staple(&mut sign1, rvals(vec![Value::Bytes(good)]));
            }
        }
        (sign1, supplied, override_status, fetch, trusted)
    }

    fn assert_status_case(
        case: StatusCase,
        fresh: bool,
        result: Result<OcspResponse, CoseError>,
        log: &StatusTracker,
        calls: usize,
    ) {
        // A stale "good" response is unusable evidence: it neither asserts "not
        // revoked" nor fails validation, so an unusable staple defers to any supplied
        // responses (e.g. a stale staple no longer "wins" over a supplied revocation).
        let revoked = matches!(
            case,
            StatusCase::RevokedStaple | StatusCase::SuppliedRevoked | StatusCase::OverrideRevoked
        ) || (!fresh && matches!(case, StatusCase::StapleWins));
        let good = fresh
            && matches!(
                case,
                StatusCase::GoodStaple
                    | StatusCase::StaleStapleUsesSupplied
                    | StatusCase::SuppliedGood
                    | StatusCase::OverrideGood
                    | StatusCase::StapleWins
                    | StatusCase::InvalidStapleUsesSupplied
            );
        // With online fetching disabled, an unusable staple whose supplied responses
        // (if any) establish no status means the online check was skipped.
        let skipped = matches!(
            case,
            StatusCase::Missing
                | StatusCase::Empty
                | StatusCase::InvalidStaple
                | StatusCase::OverrideEmpty
                | StatusCase::OverrideMissing
        ) || (!fresh
            && matches!(
                case,
                StatusCase::GoodStaple
                    | StatusCase::StaleStapleUsesSupplied
                    | StatusCase::InvalidStapleUsesSupplied
            ));
        let fetched = matches!(
            case,
            StatusCase::FetchIgnoresSupplied
                | StatusCase::InvalidStapleFetches
                | StatusCase::UntrustedStapleFetches
                | StatusCase::StaleGoodStapleFetches
        );
        let ctx = format!("{case:?} (fresh: {fresh})");
        assert_eq!(result.is_err(), revoked, "{ctx}");
        assert_eq!(log.has_status(SIGNING_CREDENTIAL_REVOKED), revoked, "{ctx}");
        assert_eq!(
            log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED),
            good,
            "{ctx}"
        );
        assert_eq!(
            log.has_status(SIGNING_CREDENTIAL_OCSP_SKIPPED),
            skipped,
            "{ctx}"
        );
        assert_eq!(
            log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE),
            fetched,
            "{ctx}"
        );
        assert_eq!(calls > 0, fetched, "{ctx}");
        if let Ok(response) = result {
            assert_eq!(!response.ocsp_der.is_empty(), good, "{ctx}");
        }
    }

    const STATUS_CASES: [StatusCase; 19] = [
        StatusCase::Missing,
        StatusCase::Empty,
        StatusCase::InvalidStaple,
        StatusCase::GoodStaple,
        StatusCase::StaleGoodStapleFetches,
        StatusCase::StaleStapleUsesSupplied,
        StatusCase::RevokedStaple,
        StatusCase::SuppliedGood,
        StatusCase::SuppliedRevoked,
        StatusCase::SuppliedInvalid,
        StatusCase::OverrideGood,
        StatusCase::OverrideRevoked,
        StatusCase::OverrideEmpty,
        StatusCase::OverrideMissing,
        StatusCase::StapleWins,
        StatusCase::InvalidStapleUsesSupplied,
        StatusCase::FetchIgnoresSupplied,
        StatusCase::InvalidStapleFetches,
        StatusCase::UntrustedStapleFetches,
    ];

    #[test]
    fn check_status_policy_matrix() {
        for variant in good_variants() {
            for case in STATUS_CASES {
                let (sign1, supplied, override_status, fetch, trusted) =
                    status_case(case, &variant.good);
                let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let context = Context::new()
                    .with_resolver(RecordingResolver {
                        calls: calls.clone(),
                    })
                    .with_settings_value(
                        "builder.certificate_status_should_override",
                        override_status,
                    )
                    .unwrap();
                let untrusted = CertificateTrustPolicy::new();
                let ctp = if trusted { &variant.ctp } else { &untrusted };

                let mut log = StatusTracker::default();
                let result = check_ocsp_status(
                    &sign1,
                    b"payload",
                    fetch,
                    ctp,
                    if matches!(case, StatusCase::Missing | StatusCase::OverrideMissing) {
                        None
                    } else {
                        Some(&supplied)
                    },
                    None,
                    &mut log,
                    &context,
                );
                assert_status_case(
                    case,
                    variant.fresh,
                    result,
                    &log,
                    calls.load(std::sync::atomic::Ordering::SeqCst),
                );
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn check_status_policy_matrix_async() {
        for variant in good_variants() {
            for case in STATUS_CASES {
                let (sign1, supplied, override_status, fetch, trusted) =
                    status_case(case, &variant.good);
                let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let context = Context::new()
                    .with_resolver_async(RecordingResolver {
                        calls: calls.clone(),
                    })
                    .with_settings_value(
                        "builder.certificate_status_should_override",
                        override_status,
                    )
                    .unwrap();
                let untrusted = CertificateTrustPolicy::new();
                let ctp = if trusted { &variant.ctp } else { &untrusted };

                let mut log = StatusTracker::default();
                let result = check_ocsp_status_async(
                    &sign1,
                    b"payload",
                    fetch,
                    ctp,
                    if matches!(case, StatusCase::Missing | StatusCase::OverrideMissing) {
                        None
                    } else {
                        Some(&supplied)
                    },
                    None,
                    &mut log,
                    &context,
                )
                .await;
                assert_status_case(
                    case,
                    variant.fresh,
                    result,
                    &log,
                    calls.load(std::sync::atomic::Ordering::SeqCst),
                );
            }
        }
    }

    /// The fixture's "good" response data, re-dated to be valid at the current time.
    fn fresh_basic_response() -> crate::crypto::tests::ocsp::asn1::BasicOcspResponse {
        let now =
            time::OffsetDateTime::from_unix_timestamp(utils::time::utc_now().unix_timestamp())
                .unwrap();
        let mut basic = good_basic_response();
        basic.tbs_response_data.produced_at = ocsp_time(now - time::Duration::hours(1));
        let single = &mut basic.tbs_response_data.responses[0];
        single.this_update = ocsp_time(now - time::Duration::hours(1));
        single.next_update = Some(ocsp_time(now + time::Duration::hours(24)));
        basic
    }

    fn issuer_response_fixture() -> (
        crate::crypto::tests::ocsp::test_responder::IssuerResponder,
        CertificateTrustPolicy,
        Vec<u8>,
    ) {
        let responder = IssuerResponder::new();
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            &pem::encode(&pem::Pem::new("CERTIFICATE", responder.chain[1].clone())).into_bytes(),
            "https://c2pa-rs/test",
            crate::crypto::cose::TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let der = current_issuer_response(&responder, false, false);
        (responder, ctp, der)
    }

    fn issuer_policy(issuers: &[&[u8]]) -> CertificateTrustPolicy {
        let mut policy = CertificateTrustPolicy::new();

        for issuer in issuers {
            policy
                .add_trust_anchors(
                    pem::encode(&pem::Pem::new("CERTIFICATE", issuer.to_vec())).as_bytes(),
                    "https://c2pa-rs/test",
                    TrustAnchorType::Manifest,
                    None,
                )
                .unwrap();
        }

        policy
    }

    fn current_issuer_response(
        issuer: &IssuerResponder,
        delegated: bool,
        revoked: bool,
    ) -> Vec<u8> {
        use crate::crypto::tests::ocsp::asn1::{CertStatus, RevokedInfo};

        let fresh = fresh_basic_response();
        let mut basic = issuer.basic_response(false);
        basic.tbs_response_data.produced_at = fresh.tbs_response_data.produced_at;
        let single = &mut basic.tbs_response_data.responses[0];
        single.this_update = fresh.tbs_response_data.responses[0].this_update.clone();
        single.next_update = fresh.tbs_response_data.responses[0].next_update.clone();

        if revoked {
            single.cert_status = CertStatus::Revoked(RevokedInfo {
                revocation_time: ocsp_time(single.this_update.datetime - time::Duration::days(1)),
                revocation_reason: None,
            });
        }

        if delegated {
            issuer.delegated_response(basic)
        } else {
            issuer.sign(basic)
        }
    }

    #[test]
    fn accepted_good_in_list_does_not_hide_later_accepted_revocation() {
        let (responder, ctp, good) = issuer_response_fixture();
        let revoked = current_issuer_response(&responder, false, true);
        let sign1 = sign1_with_x5chain(&responder.chain);
        let context = Context::new();
        for responses in [
            vec![good.clone(), revoked.clone()],
            vec![revoked.clone(), good.clone()],
        ] {
            let mut log = StatusTracker::default();
            let result = check_ocsp_status(
                &sign1,
                b"payload",
                OcspFetchPolicy::DoNotFetch,
                &ctp,
                Some(&responses),
                None,
                &mut log,
                &context,
            );
            assert!(matches!(
                result,
                Err(CoseError::CertificateTrustError(
                    CertificateTrustError::CertificateNotTrusted
                ))
            ));
            assert!(log.has_status(SIGNING_CREDENTIAL_REVOKED));
            assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        }
    }

    #[test]
    fn verified_status_requires_authorization_before_becoming_typed_evidence() {
        let (responder, ctp, good) = issuer_response_fixture();
        let revoked = current_issuer_response(&responder, false, true);
        let sign1 = sign1_with_x5chain(&responder.chain);
        let settings = Settings::new();
        for (der, expected) in [
            (good, CheckedStatus::Good),
            (revoked, CheckedStatus::Revoked),
        ] {
            let (_, status) =
                OcspResponse::evaluate(&der, &responder.chain, None, &mut StatusTracker::default())
                    .unwrap();
            assert_eq!(status, expected);

            let mut log = StatusTracker::default();
            let outcome = evaluate_fetched(&der, &responder.chain, &ctp, None, &mut log);
            assert!(matches!(
                (expected, outcome),
                (CheckedStatus::Good, EvidenceOutcome::Good(_))
                    | (CheckedStatus::Revoked, EvidenceOutcome::Revoked(_))
            ));

            let untrusted = CertificateTrustPolicy::new();
            for fetched in [false, true] {
                let mut log = StatusTracker::default();
                let outcome = if fetched {
                    evaluate_fetched(&der, &responder.chain, &untrusted, None, &mut log)
                } else {
                    evaluate_stapled(
                        &sign1, &der, b"payload", &untrusted, None, &mut log, &settings,
                    )
                    .unwrap()
                };
                assert!(matches!(outcome, EvidenceOutcome::Unusable(_)));
                assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
            }
        }
    }

    #[test]
    fn deprecated_policy_alias_and_checker_preserve_response_identity_and_reporting() {
        let (responder, ctp, good) = issuer_response_fixture();
        let responses = vec![good.clone()];
        let sign1 = sign1_with_x5chain(&responder.chain);
        let context = Context::new();
        let policy: crate::crypto::cose::OcspFetchPolicy = OcspFetchPolicy::DoNotFetch;
        let mut legacy_log = StatusTracker::default();
        let legacy: crate::crypto::ocsp::OcspResponse = crate::crypto::cose::check_ocsp_status(
            &sign1,
            b"payload",
            policy.clone(),
            &ctp,
            Some(&responses),
            None,
            &mut legacy_log,
            &context,
        )
        .unwrap();
        let mut log = StatusTracker::default();
        let current = check_ocsp_status(
            &sign1,
            b"payload",
            policy,
            &ctp,
            Some(&responses),
            None,
            &mut log,
            &context,
        )
        .unwrap();
        assert_eq!(legacy.ocsp_der, good);
        assert_eq!(current.ocsp_der, legacy.ocsp_der);
        assert_eq!(current.next_update, legacy.next_update);
        assert_eq!(
            current.certificate_serial_num,
            legacy.certificate_serial_num
        );
        assert_eq!(log.logged_items(), legacy_log.logged_items());
    }

    #[test]
    fn issuer_fallback_skips_wrong_keys_and_never_repairs_supplied_issuers() {
        let actual = IssuerResponder::new();
        let other = IssuerResponder::with_seed([44; 32]);
        let leaf = &actual.chain[..1];

        for issuers in [
            [&other.chain[1][..], &actual.chain[1]],
            [&actual.chain[1][..], &other.chain[1]],
        ] {
            let policy = issuer_policy(&issuers);
            assert_eq!(ocsp_signing_chain(leaf, &policy), actual.chain);

            for supplied in [&other.chain[1][..], &[0xde, 0xad][..]] {
                let supplied = vec![actual.chain[0].clone(), supplied.to_vec()];
                assert_eq!(ocsp_signing_chain(&supplied, &policy), supplied);
            }

            assert_eq!(ocsp_signing_chain(&actual.chain, &policy), actual.chain);
        }

        let policy = issuer_policy(&[&other.chain[1]]);
        assert_eq!(ocsp_signing_chain(leaf, &policy), leaf);
    }

    #[test]
    fn issuer_binding_preserves_real_status_in_both_candidate_orders() {
        let actual = IssuerResponder::new();
        let other = IssuerResponder::with_seed([44; 32]);

        for issuers in [
            [&other.chain[1][..], &actual.chain[1]],
            [&actual.chain[1][..], &other.chain[1]],
        ] {
            let policy = issuer_policy(&issuers);

            for delegated in [false, true] {
                for revoked in [false, true] {
                    let der = current_issuer_response(&actual, delegated, revoked);
                    let expected_status = if revoked {
                        SIGNING_CREDENTIAL_REVOKED
                    } else {
                        SIGNING_CREDENTIAL_NOT_REVOKED
                    };

                    for supplied in [&actual.chain[..1], &actual.chain] {
                        let resolved = ocsp_signing_chain(supplied, &policy);
                        let mut log = StatusTracker::default();
                        let fetched =
                            validate_fetched_ocsp(&der, &resolved, &policy, None, &mut log);
                        assert_eq!(fetched.ocsp_der, der);
                        assert!(log.has_status(expected_status));

                        let mut log = StatusTracker::default();
                        let stapled = check_stapled_ocsp_response(
                            &sign1_with_x5chain(supplied),
                            &der,
                            b"payload",
                            &policy,
                            None,
                            &mut log,
                            Context::new().settings(),
                        )
                        .unwrap();
                        assert_eq!(stapled.ocsp_der, der);
                        assert!(log.has_status(expected_status));
                    }

                    // A true issuer in the trust list cannot repair invalid
                    // supplied input; absence of a true fallback yields no status.
                    for (supplied, policy) in [
                        (
                            vec![actual.chain[0].clone(), other.chain[1].clone()],
                            &policy,
                        ),
                        (vec![actual.chain[0].clone(), vec![0xde, 0xad]], &policy),
                        (
                            actual.chain[..1].to_vec(),
                            &issuer_policy(&[&other.chain[1]]),
                        ),
                    ] {
                        let resolved = ocsp_signing_chain(&supplied, policy);
                        let mut log = StatusTracker::default();
                        let fetched =
                            validate_fetched_ocsp(&der, &resolved, policy, None, &mut log);
                        assert!(fetched.ocsp_der.is_empty());
                        assert!(log.logged_items().is_empty());

                        let mut log = StatusTracker::default();
                        let stapled = check_stapled_ocsp_response(
                            &sign1_with_x5chain(&supplied),
                            &der,
                            b"payload",
                            policy,
                            None,
                            &mut log,
                            Context::new().settings(),
                        )
                        .unwrap();
                        assert!(stapled.ocsp_der.is_empty());
                        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
                        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
                    }
                }
            }
        }
    }

    #[test]
    fn delegated_status_rejects_leaf_issued_by_another_same_name_key() {
        let actual = IssuerResponder::new();
        let other = IssuerResponder::with_seed([44; 32]);
        let wrong_chain = vec![actual.chain[0].clone(), other.chain[1].clone()];
        let leaf = parse_certificate(&actual.chain[0]).unwrap();
        assert!(leaf.is_issued_by(&parse_certificate(&actual.chain[1]).unwrap()));
        assert!(!leaf.is_issued_by(&parse_certificate(&other.chain[1]).unwrap()));
        assert!(leaf.issuer_candidate([other.chain[1].as_slice()]).is_some());
        let mut accepted = Vec::new();

        for delegated in [false, true] {
            for revoked in [false, true] {
                let der = current_issuer_response(&other, delegated, revoked);
                // Authenticate the signed response and bind its CertID to B,
                // proving that a missing status below is an authorization result.
                let mut log = StatusTracker::default();
                let parsed =
                    OcspResponse::from_der_checked(&der, &wrong_chain, None, &mut log).unwrap();

                if delegated {
                    assert_eq!(parsed.ocsp_der, der);
                    assert!(log.has_status(if revoked {
                        SIGNING_CREDENTIAL_REVOKED
                    } else {
                        SIGNING_CREDENTIAL_NOT_REVOKED
                    }));
                }

                for pinned_responder in [false, true] {
                    let mut policy = issuer_policy(&[&other.chain[1]]);
                    policy
                        .add_end_entity_credentials(
                            pem::encode(&pem::Pem::new("CERTIFICATE", actual.chain[0].clone()))
                                .as_bytes(),
                        )
                        .unwrap();

                    if pinned_responder && delegated {
                        policy
                            .add_end_entity_credentials(
                                pem::encode(&pem::Pem::new(
                                    "CERTIFICATE",
                                    parsed.ocsp_certs.as_ref().unwrap()[0].clone(),
                                ))
                                .as_bytes(),
                            )
                            .unwrap();
                    }

                    let mut log = StatusTracker::default();
                    let fetched =
                        validate_fetched_ocsp(&der, &wrong_chain, &policy, None, &mut log);

                    if !fetched.ocsp_der.is_empty() || !log.logged_items().is_empty() {
                        accepted.push(("fetched", delegated, revoked, pinned_responder));
                    }

                    let mut log = StatusTracker::default();
                    let stapled = check_stapled_ocsp_response(
                        &sign1_with_x5chain(&wrong_chain),
                        &der,
                        b"payload",
                        &policy,
                        None,
                        &mut log,
                        Context::new().settings(),
                    )
                    .unwrap();

                    if !stapled.ocsp_der.is_empty()
                        || log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED)
                        || log.has_status(SIGNING_CREDENTIAL_REVOKED)
                    {
                        accepted.push(("stapled", delegated, revoked, pinned_responder));
                    }
                }
            }
        }

        assert!(accepted.is_empty(), "incorrectly accepted: {accepted:?}");
    }

    #[test]
    fn issuer_signed_ocsp_is_accepted_from_staple_assertion_and_fetch() {
        let (responder, ctp, der) = issuer_response_fixture();
        let context = Context::new();
        // The issuer has no OCSP-signing EKU; its authority is the signed
        // credential's issuing path, including when resolved from an anchor.
        for chain in [&responder.chain[..], &responder.chain[..1]] {
            let sign1 = sign1_with_x5chain(chain);
            let mut log = StatusTracker::default();
            let parsed = check_stapled_ocsp_response(
                &sign1,
                &der,
                b"payload",
                &ctp,
                None,
                &mut log,
                context.settings(),
            )
            .unwrap();

            assert_eq!(parsed.ocsp_der, der);
            assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

            let mut log = StatusTracker::default();
            let parsed = process_ocsp_responses(
                &sign1,
                b"payload",
                &ctp,
                std::slice::from_ref(&der),
                None,
                &mut log,
                context.settings(),
            )
            .unwrap();

            assert_eq!(parsed.ocsp_der, der);
            assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        }

        let mut log = StatusTracker::default();
        let parsed = validate_fetched_ocsp(&der, &responder.chain, &ctp, None, &mut log);
        assert_eq!(parsed.ocsp_der, der);
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        let mut log = StatusTracker::default();
        let parsed = validate_fetched_ocsp(
            &der,
            &responder.chain,
            &CertificateTrustPolicy::new(),
            None,
            &mut log,
        );
        assert!(parsed.ocsp_der.is_empty());
        assert!(log.logged_items().is_empty());
    }

    #[test]
    fn issuer_signed_ocsp_jpg_ingredient_staple_is_accepted() {
        let context = Context::new();
        let (manifest, _) = Store::load_jumbf_from_stream(
            "image/jpeg",
            &mut Cursor::new(include_bytes!("../../../tests/fixtures/ocsp.jpg")),
            &context,
        )
        .unwrap();

        let store =
            Store::from_jumbf_with_context(&manifest, &mut StatusTracker::default(), &context)
                .unwrap();

        let mut issuer_signed_count = 0;

        for claim in store.claims() {
            let data = claim.data().unwrap();
            let sign1 =
                parse_cose_sign1(claim.signature_val(), &data, &mut StatusTracker::default())
                    .unwrap();

            let der = ocsp_response(&sign1).unwrap();
            let outer = crate::crypto::tests::ocsp::asn1::Response::from_der(der).unwrap();
            let basic = crate::crypto::tests::ocsp::asn1::BasicOcspResponse::from_der(
                outer.response_bytes.unwrap().response.as_bytes(),
            )
            .unwrap();

            if basic.certs.is_some() {
                continue;
            }

            issuer_signed_count += 1;
            let chain = certificate_chain_from_sign1_for_sdk(&sign1).unwrap();
            assert!(matches!(
                basic.tbs_response_data.responder_id,
                crate::crypto::tests::ocsp::asn1::ResponderId::ByKey(_)
            ));

            let mut ctp = CertificateTrustPolicy::new();
            ctp.add_trust_anchors(
                pem::encode(&pem::Pem::new("CERTIFICATE", chain[1].clone())).as_bytes(),
                "https://c2pa-rs/test",
                crate::crypto::cose::TrustAnchorType::Manifest,
                None,
            )
            .unwrap();

            let mut timestamp = supplied_timestamp();
            timestamp.gen_time = crate::crypto::asn1::GeneralizedTime::from_der_bytes(
                &basic.tbs_response_data.responses[0]
                    .this_update
                    .to_der()
                    .unwrap(),
            )
            .unwrap();

            let mut log = StatusTracker::default();
            let parsed = check_stapled_ocsp_response(
                &sign1,
                der,
                &data,
                &ctp,
                Some(&timestamp),
                &mut log,
                context.settings(),
            )
            .unwrap();

            assert_eq!(parsed.ocsp_der, der);
            assert_eq!(parsed.ocsp_certs.as_ref().unwrap()[0], chain[1],);

            assert_eq!(
                parsed.certificate_serial_num,
                x509_parser::num_bigint::BigInt::from_signed_bytes_be(
                    basic.tbs_response_data.responses[0]
                        .cert_id
                        .serial_number
                        .as_bytes()
                )
                .to_string(),
            );

            assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
            assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        }

        assert_eq!(
            issuer_signed_count, 1,
            "exercise the issue #2722 ingredient"
        );
    }

    #[test]
    fn fetched_issuer_response_keeps_historical_leaf_validation_time() {
        let (mut responder, _, _) = issuer_response_fixture();
        let mut leaf = x509_cert::Certificate::from_der(&responder.chain[0]).unwrap();
        leaf.tbs_certificate.validity.not_after = x509_cert::time::Time::GeneralTime(
            x509_cert::der::asn1::GeneralizedTime::from_system_time(
                time::macros::datetime!(2025-06-01 00:00:00 UTC).into(),
            )
            .unwrap(),
        );

        leaf.signature = x509_cert::der::asn1::BitString::from_bytes(
            &ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                .sign(&leaf.tbs_certificate.to_der().unwrap())
                .to_bytes(),
        )
        .unwrap();

        responder.chain[0] = leaf.to_der().unwrap();
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            pem::encode(&pem::Pem::new("CERTIFICATE", responder.chain[1].clone())).as_bytes(),
            "https://c2pa-rs/test",
            crate::crypto::cose::TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let mut log = StatusTracker::default();
        let parsed = validate_fetched_ocsp(
            &responder.sign(responder.basic_response(false)),
            &responder.chain,
            &ctp,
            Some(time::macros::datetime!(2025-03-07 15:00:00 UTC)),
            &mut log,
        );
        assert!(!parsed.ocsp_der.is_empty());
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn issuer_signed_ocsp_async_uses_resolved_issuer() {
        let (responder, ctp, der) = issuer_response_fixture();
        let context = Context::new();
        let sign1 = sign1_with_x5chain(&responder.chain[..1]);
        let mut log = StatusTracker::default();
        let parsed = check_stapled_ocsp_response_async(
            &sign1,
            &der,
            b"payload",
            &ctp,
            None,
            &mut log,
            context.settings(),
        )
        .await
        .unwrap();

        assert_eq!(parsed.ocsp_der, der);
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
    }

    #[test]
    fn issuer_response_rejects_ca_outside_validity_even_with_pinned_leaf() {
        let (responder, mut ctp, der) = issuer_response_fixture();
        ctp.add_end_entity_credentials(
            pem::encode(&pem::Pem::new("CERTIFICATE", responder.chain[0].clone())).as_bytes(),
        )
        .unwrap();

        for future in [false, true] {
            let mut chain = responder.chain.clone();
            let mut issuer = x509_cert::Certificate::from_der(&chain[1]).unwrap();
            if future {
                issuer.tbs_certificate.validity.not_before =
                    issuer.tbs_certificate.validity.not_after;
            } else {
                issuer.tbs_certificate.validity.not_after =
                    issuer.tbs_certificate.validity.not_before;
            }

            chain[1] = issuer.to_der().unwrap();
            let mut log = StatusTracker::default();
            let parsed = validate_fetched_ocsp(&der, &chain, &ctp, None, &mut log);
            assert!(parsed.ocsp_der.is_empty());
            assert!(log.logged_items().is_empty());
        }
    }

    #[test]
    fn delegated_response_requires_issuing_ca_or_explicit_responder_trust() {
        let (responder, ctp, der) = issuer_response_fixture();
        let outer = crate::crypto::tests::ocsp::asn1::Response::from_der(&der).unwrap();
        let basic = crate::crypto::tests::ocsp::asn1::BasicOcspResponse::from_der(
            outer.response_bytes.unwrap().response.as_bytes(),
        )
        .unwrap();
        let der = responder.delegated_response(basic);
        let mut log = StatusTracker::default();
        let parsed = validate_fetched_ocsp(&der, &responder.chain, &ctp, None, &mut log);
        assert_eq!(parsed.ocsp_der, der);
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        let responder_chain =
            extend_ocsp_cert_chain(parsed.ocsp_certs.as_ref().unwrap(), &responder.chain);
        let wrong_chain = ocsp_signing_chain_fixture();
        assert!(!super::delegated_response_authorized(
            &responder_chain,
            &wrong_chain,
            &ctp,
            None,
        ));

        let mut pinned = CertificateTrustPolicy::new();
        pinned
            .add_end_entity_credentials(
                pem::encode(&pem::Pem::new("CERTIFICATE", responder_chain[0].clone())).as_bytes(),
            )
            .unwrap();

        assert!(super::delegated_response_authorized(
            &responder_chain,
            &wrong_chain,
            &pinned,
            None,
        ));
    }

    #[test]
    fn responder_authorization_rejects_incomplete_and_malformed_chains() {
        let (responder, ctp, _) = issuer_response_fixture();
        for chain in [
            vec![],
            responder.chain[..1].to_vec(),
            vec![responder.chain[0].clone(), vec![0xde, 0xad]],
        ] {
            assert!(!super::issuer_response_authorized(&chain, &ctp, None, None));
        }

        assert!(!super::delegated_response_authorized(
            &[],
            &responder.chain,
            &ctp,
            None,
        ));
    }

    /// Trusts a new ephemeral test responder in `ctp` and returns a currently valid
    /// "good" response signed by it. The bundled fixture is long expired and so
    /// cannot establish "not revoked" without a trusted time-stamp.
    #[cfg(feature = "openssl")]
    fn trusted_fresh_good_response(ctp: &mut CertificateTrustPolicy) -> Vec<u8> {
        let responder = TestResponder::new();
        ctp.add_end_entity_credentials(&responder.cert_pem())
            .unwrap();
        responder.sign(fresh_basic_response())
    }

    /// A trust policy that trusts the ephemeral test responder, plus a stale
    /// "Good" response (the fixture's data) and a freshly signed "Good" response,
    /// both signed by that responder.
    #[cfg(feature = "openssl")]
    fn stale_and_fresh_good_responses() -> (CertificateTrustPolicy, Vec<u8>, Vec<u8>) {
        let responder = TestResponder::new();
        let mut policy = CertificateTrustPolicy::new();
        policy
            .add_end_entity_credentials(&responder.cert_pem())
            .unwrap();

        // Same data as the stale fixture (long expired), signed by the trusted responder
        // so it reaches the freshness check instead of being dropped as untrusted.
        let stale = responder.sign(good_basic_response());
        (policy, stale, responder.sign(fresh_basic_response()))
    }

    // With a trusted timestamp, a "good" response whose window ended before the
    // attested time is inconclusive: it must neither fail validation as revoked nor
    // hide a later usable response or the online-fetch fallback.
    #[cfg(feature = "openssl")]
    #[test]
    fn out_of_window_response_with_timestamp_is_inconclusive() {
        let timestamp = supplied_timestamp();
        let attested: time::OffsetDateTime = timestamp.gen_time.clone().into();
        let responder = TestResponder::new();
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_end_entity_credentials(&responder.cert_pem())
            .unwrap();
        let response_for = |this_update_hours: i64, next_update_hours: i64| {
            let this_update = attested + time::Duration::hours(this_update_hours);
            let mut basic = good_basic_response();
            basic.tbs_response_data.produced_at = ocsp_time(this_update);
            let single = &mut basic.tbs_response_data.responses[0];
            single.this_update = ocsp_time(this_update);
            single.next_update = Some(ocsp_time(
                attested + time::Duration::hours(next_update_hours),
            ));
            responder.sign(basic)
        };
        let expired = response_for(-48, -24);
        let valid = response_for(-1, 24);

        let supplied = vec![expired.clone(), valid.clone()];
        let mut log = StatusTracker::default();
        let response = check_ocsp_status(
            &sign1_with_x5chain(&ocsp_signing_chain_fixture()),
            b"payload",
            OcspFetchPolicy::DoNotFetch,
            &ctp,
            Some(&supplied),
            Some(&timestamp),
            &mut log,
            &Context::new(),
        )
        .unwrap();
        assert_eq!(response.ocsp_der, valid);
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));

        let mut sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());
        staple(&mut sign1, rvals(vec![Value::Bytes(expired)]));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = Context::new().with_resolver(RecordingResolver {
            calls: calls.clone(),
        });
        let mut log = StatusTracker::default();
        check_ocsp_status(
            &sign1,
            b"payload",
            OcspFetchPolicy::FetchAllowed,
            &ctp,
            None,
            Some(&timestamp),
            &mut log,
            &context,
        )
        .unwrap();
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // A stale response is inconclusive, so it must not stop a later usable response
    // from being considered, regardless of order.
    #[cfg(feature = "openssl")]
    #[test]
    fn stale_good_response_does_not_hide_fresh_good_response() {
        let (ctp, stale, fresh) = stale_and_fresh_good_responses();
        let sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());

        for override_status in [false, true] {
            for supplied in [
                vec![stale.clone(), fresh.clone()],
                vec![fresh.clone(), stale.clone()],
            ] {
                let context = Context::new()
                    .with_settings_value(
                        "builder.certificate_status_should_override",
                        override_status,
                    )
                    .unwrap();
                let mut log = StatusTracker::default();
                let response = check_ocsp_status(
                    &sign1,
                    b"payload",
                    OcspFetchPolicy::DoNotFetch,
                    &ctp,
                    Some(&supplied),
                    None,
                    &mut log,
                    &context,
                )
                .unwrap();

                assert_eq!(response.ocsp_der, fresh);
                assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
            }
        }
    }

    #[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
    #[tokio::test]
    async fn stale_good_response_does_not_hide_fresh_good_response_async() {
        let (ctp, stale, fresh) = stale_and_fresh_good_responses();
        let sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());
        let supplied = vec![stale, fresh.clone()];
        let context = Context::new()
            .with_settings_value("builder.certificate_status_should_override", true)
            .unwrap();

        let mut log = StatusTracker::default();
        let response = check_ocsp_status_async(
            &sign1,
            b"payload",
            OcspFetchPolicy::DoNotFetch,
            &ctp,
            Some(&supplied),
            None,
            &mut log,
            &context,
        )
        .await
        .unwrap();

        assert_eq!(response.ocsp_der, fresh);
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
    }

    fn supplied_timestamp() -> TstInfo {
        TstInfo {
            version: bcder::Integer::from(1u8),
            policy: "1.2.3.4".parse().unwrap(),
            message_imprint: MessageImprint {
                hash_algorithm: AlgorithmIdentifier {
                    algorithm: "2.16.840.1.101.3.4.2.1".parse().unwrap(),
                },
                hashed_message: bcder::OctetString::new(bytes::Bytes::from_static(&[0; 32])),
            },
            serial_number: bcder::Integer::from(1u8),
            gen_time: GeneralizedTime::from_der_bytes(b"\x18\x0f20250307150000Z").unwrap(),
            accuracy: None,
            ordering: None,
            nonce: None,
            tsa: None,
            extensions: None,
        }
    }

    #[test]
    fn responder_time_differs_between_stapled_and_fetched_historical_status() {
        let timestamp = supplied_timestamp();
        let signing_time = Some(timestamp.gen_time.clone().into());
        let chain = ocsp_signing_chain_fixture();
        let mut basic = good_basic_response();
        let cert = &mut basic.certs.as_mut().unwrap()[0];
        let mut responder = Certificate::from_der(&cert.to_der().unwrap()).unwrap();
        let now = utils::time::utc_now();
        responder.tbs_certificate.validity.not_before = x509_cert::time::Time::UtcTime(
            x509_cert::der::asn1::UtcTime::from_system_time(
                (now - time::Duration::hours(1)).into(),
            )
            .unwrap(),
        );
        responder.tbs_certificate.validity.not_after = x509_cert::time::Time::UtcTime(
            x509_cert::der::asn1::UtcTime::from_system_time((now + time::Duration::days(1)).into())
                .unwrap(),
        );

        let responder_der = responder.to_der().unwrap();
        *cert = Any::from_der(&responder_der).unwrap();
        let der = encode_response(&basic);
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_end_entity_credentials(
            pem::encode(&pem::Pem::new("CERTIFICATE", responder_der)).as_bytes(),
        )
        .unwrap();

        let mut log = StatusTracker::default();
        let stapled = check_stapled_ocsp_response(
            &sign1_with_x5chain(&chain),
            &der,
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            Context::new().settings(),
        )
        .unwrap();

        assert!(stapled.ocsp_der.is_empty());
        assert!(log.has_any_error());
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        let mut log = StatusTracker::default();
        let fetched = validate_fetched_ocsp(&der, &chain, &ctp, signing_time, &mut log);
        assert_eq!(fetched.ocsp_der, der);
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(!log.has_any_error());
    }

    #[test]
    fn supplied_timestamp_bypasses_missing_cose_timestamp_for_stapled_and_fetched_paths() {
        let sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());
        let timestamp = supplied_timestamp();
        let ctp = trusted_responder();
        let context = Context::new();
        let good = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der");
        let mut log = StatusTracker::default();
        let response = check_stapled_ocsp_response(
            &sign1,
            good,
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            context.settings(),
        )
        .unwrap();
        assert!(!response.ocsp_der.is_empty());
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));

        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = context.with_resolver(RecordingResolver {
            calls: calls.clone(),
        });
        let mut log = StatusTracker::default();
        fetch_and_check_ocsp_response(
            &sign1,
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            &context,
        )
        .unwrap();
        assert!(log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn supplied_timestamp_async_and_bad_signing_chain() {
        let sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());
        let timestamp = supplied_timestamp();
        let ctp = trusted_responder();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = Context::new().with_resolver_async(RecordingResolver {
            calls: calls.clone(),
        });
        let good = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der");
        let mut log = StatusTracker::default();
        let response = check_stapled_ocsp_response_async(
            &sign1,
            good,
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            context.settings(),
        )
        .await
        .unwrap();
        assert!(!response.ocsp_der.is_empty());
        assert!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        let mut log = StatusTracker::default();
        fetch_and_check_ocsp_response_async(
            &sign1,
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            &context,
        )
        .await
        .unwrap();
        assert!(log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        let mut log = StatusTracker::default();
        assert!(check_stapled_ocsp_response_async(
            &CoseSign1::default(),
            good,
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            context.settings(),
        )
        .await
        .is_err());
        assert!(fetch_and_check_ocsp_response_async(
            &CoseSign1::default(),
            b"payload",
            &ctp,
            Some(&timestamp),
            &mut log,
            &context,
        )
        .await
        .is_err());
        assert!(log.logged_items().is_empty());
    }

    #[test]
    fn bad_signing_chain_errors_are_discarded_only_by_response_list_processing() {
        let sign1 = CoseSign1::default();
        let ctp = trusted_responder();
        let context = Context::new();
        let good = include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der");
        let mut log = StatusTracker::default();
        assert!(check_stapled_ocsp_response(
            &sign1,
            good,
            b"payload",
            &ctp,
            None,
            &mut log,
            context.settings(),
        )
        .is_err());
        assert!(
            fetch_and_check_ocsp_response(&sign1, b"payload", &ctp, None, &mut log, &context,)
                .is_err()
        );
        let response = process_ocsp_responses(
            &sign1,
            b"payload",
            &ctp,
            &[good.to_vec()],
            None,
            &mut log,
            context.settings(),
        )
        .unwrap();
        assert!(response.ocsp_der.is_empty());
        assert!(log.logged_items().is_empty());
    }

    fn response_without_responder_extensions() -> Vec<u8> {
        let mut outer = crate::crypto::tests::ocsp::asn1::Response::from_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/response_good.der"
        ))
        .unwrap();
        let bytes = outer.response_bytes.as_mut().unwrap();
        let mut basic = crate::crypto::tests::ocsp::asn1::BasicOcspResponse::from_der(
            bytes.response.as_bytes(),
        )
        .unwrap();
        // The responder certificate is outside ResponseData: changing its
        // profile leaves the OCSP signature and certificate binding intact.
        let cert = &mut basic.certs.as_mut().unwrap()[0];
        let mut decoded = x509_cert::Certificate::from_der(&cert.to_der().unwrap()).unwrap();
        decoded.tbs_certificate.extensions = None;
        *cert = Any::from_der(&decoded.to_der().unwrap()).unwrap();
        bytes.response = der::asn1::OctetString::new(basic.to_der().unwrap()).unwrap();
        outer.to_der().unwrap()
    }

    #[test]
    fn ocsp_responder_requires_ocsp_signing_eku() {
        let timestamp = supplied_timestamp();
        let context = Context::new();
        let chain = ocsp_signing_chain_fixture();
        let sign1 = sign1_with_x5chain(&chain);
        for purpose in [
            "1.3.6.1.4.1.62558.2.1",
            "1.3.6.1.5.5.7.3.4",
            "1.3.6.1.5.5.7.3.8",
            "1.3.6.1.5.5.7.3.9",
        ] {
            let is_ocsp = purpose == "1.3.6.1.5.5.7.3.9";
            let mut basic = good_basic_response();
            let cert_der = &mut basic.certs.as_mut().unwrap()[0];
            let mut cert = x509_cert::Certificate::from_der(&cert_der.to_der().unwrap()).unwrap();
            // The response signature covers ResponseData, not this certificate.
            // Trust the edited certificate directly to isolate its role profile.
            let eku = cert
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|ext| ext.extn_id == ObjectIdentifier::new_unwrap("2.5.29.37"))
                .unwrap();
            eku.extn_value = OctetString::new(
                vec![ObjectIdentifier::new(purpose).unwrap()]
                    .to_der()
                    .unwrap(),
            )
            .unwrap();
            cert.tbs_certificate.validity.not_after = x509_cert::time::Time::UtcTime(
                x509_cert::der::asn1::UtcTime::from_system_time(
                    (utils::time::utc_now() + time::Duration::days(1)).into(),
                )
                .unwrap(),
            );
            *cert_der = Any::from_der(&cert.to_der().unwrap()).unwrap();
            let pem = pem::encode(&pem::Pem::new("CERTIFICATE", cert.to_der().unwrap()));
            let mut ctp = CertificateTrustPolicy::default();
            ctp.add_end_entity_credentials(pem.as_bytes()).unwrap();
            let der = encode_response(&basic);

            let mut log = StatusTracker::default();
            let stapled = check_stapled_ocsp_response(
                &sign1,
                &der,
                b"payload",
                &ctp,
                Some(&timestamp),
                &mut log,
                context.settings(),
            )
            .unwrap();
            assert_eq!(!stapled.ocsp_der.is_empty(), is_ocsp);
            assert_eq!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED), is_ocsp);
            assert_eq!(log.has_status(SIGNING_CREDENTIAL_INVALID), !is_ocsp);

            let mut log = StatusTracker::default();
            let fetched = validate_fetched_ocsp(
                &der,
                &chain,
                &ctp,
                Some(timestamp.gen_time.clone().into()),
                &mut log,
            );
            assert_eq!(!fetched.ocsp_der.is_empty(), is_ocsp);
            assert_eq!(log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED), is_ocsp);

            if !is_ocsp {
                assert!(log.logged_items().is_empty());
            }
        }
    }

    #[test]
    fn invalid_responder_profile_and_untrusted_responder_do_not_assert_good_status() {
        let sign1 = sign1_with_x5chain(&ocsp_signing_chain_fixture());
        let der = response_without_responder_extensions();
        let context = Context::new();
        let ctp = trusted_responder();
        let mut log = StatusTracker::default();
        let response = check_stapled_ocsp_response(
            &sign1,
            &der,
            b"payload",
            &ctp,
            None,
            &mut log,
            context.settings(),
        )
        .unwrap();
        assert!(response.ocsp_der.is_empty());
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(log.has_any_error());

        for (der, ctp) in [
            (der.as_slice(), trusted_responder()),
            (
                include_bytes!("../../../tests/fixtures/crypto/ocsp/response_good.der").as_slice(),
                CertificateTrustPolicy::new(),
            ),
        ] {
            let mut log = StatusTracker::default();
            let response =
                validate_fetched_ocsp(der, &ocsp_signing_chain_fixture(), &ctp, None, &mut log);
            assert!(response.ocsp_der.is_empty());
            assert!(log.logged_items().is_empty());
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn invalid_stapled_responder_profile_async() {
        let mut log = StatusTracker::default();
        let response = check_stapled_ocsp_response_async(
            &sign1_with_x5chain(&ocsp_signing_chain_fixture()),
            &response_without_responder_extensions(),
            b"payload",
            &trusted_responder(),
            None,
            &mut log,
            Context::new().settings(),
        )
        .await
        .unwrap();
        assert!(response.ocsp_der.is_empty());
        assert!(!log.has_status(SIGNING_CREDENTIAL_NOT_REVOKED));
        assert!(log.has_any_error());
    }

    struct RevokedCaResolver(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl crate::http::SyncHttpResolver for RevokedCaResolver {
        fn http_resolve(
            &self,
            _: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Box<dyn std::io::Read>>, crate::http::HttpResolverError>
        {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(http::Response::builder()
                .status(200)
                .body(Box::new(std::io::Cursor::new(include_bytes!(
                    "../../../tests/fixtures/crypto/ocsp/response_revoked.der"
                ))) as Box<dyn std::io::Read>)
                .unwrap())
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[async_trait::async_trait]
    impl crate::http::AsyncHttpResolver for RevokedCaResolver {
        async fn http_resolve_async(
            &self,
            request: http::Request<Vec<u8>>,
        ) -> Result<http::Response<Box<dyn std::io::Read>>, crate::http::HttpResolverError>
        {
            crate::http::SyncHttpResolver::http_resolve(self, request)
        }
    }

    fn chain_with_revoked_issuer_slot() -> CoseSign1 {
        let chain = ocsp_signing_chain_fixture();
        // Isolate this function's CA-status policy, not certificate path
        // validation: put the fixture's revoked subject in the CA slot so its
        // existing signed response identifies certs[1] using certs[2] as issuer.
        sign1_with_x5chain(&[chain[0].clone(), chain[0].clone(), chain[1].clone()])
    }

    #[test]
    fn revoked_ca_stops_before_leaf_fetch_and_reports_untrusted_not_leaf_revoked() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = Context::new().with_resolver(RevokedCaResolver(calls.clone()));
        let mut log = StatusTracker::default();
        let result = fetch_and_check_ocsp_response(
            &chain_with_revoked_issuer_slot(),
            b"payload",
            &trusted_responder(),
            Some(&supplied_timestamp()),
            &mut log,
            &context,
        );
        assert!(matches!(
            result,
            Err(CoseError::CertificateTrustError(
                CertificateTrustError::CertificateNotTrusted
            ))
        ));
        assert!(log.has_status(SIGNING_CREDENTIAL_UNTRUSTED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_OCSP_INACCESSIBLE));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn revoked_ca_stops_before_leaf_fetch_async() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = Context::new().with_resolver_async(RevokedCaResolver(calls.clone()));
        let mut log = StatusTracker::default();
        let result = fetch_and_check_ocsp_response_async(
            &chain_with_revoked_issuer_slot(),
            b"payload",
            &trusted_responder(),
            Some(&supplied_timestamp()),
            &mut log,
            &context,
        )
        .await;
        assert!(matches!(
            result,
            Err(CoseError::CertificateTrustError(
                CertificateTrustError::CertificateNotTrusted
            ))
        ));
        assert!(log.has_status(SIGNING_CREDENTIAL_UNTRUSTED));
        assert!(!log.has_status(SIGNING_CREDENTIAL_REVOKED));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
