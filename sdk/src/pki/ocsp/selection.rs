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

use contentauth_pki::ocsp::checking::CheckingOutcome;
use contentauth_sans_io_core::{CoroutineWorkflow, Host, Nested, ProtocolError, Request};

use super::{
    acquisition::{checking_acquisition, CheckingAcquisitionReply, CheckingAcquisitionRequest},
    CoseError, OcspResponse, StatusTracker,
};

/// Only authorized, signature-verified status/window evaluations are accepted.
pub(super) enum EvidenceOutcome {
    Good(OcspResponse),
    Revoked(OcspResponse),
    Unusable(OcspResponse),
    Missing,
}

impl std::fmt::Debug for EvidenceOutcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Good(_) => "AcceptedGood",
            Self::Revoked(_) => "AcceptedRevoked",
            Self::Unusable(_) => "Unusable",
            Self::Missing => "Missing",
        })
    }
}

impl EvidenceOutcome {
    pub(super) fn into_response(self) -> OcspResponse {
        match self {
            Self::Good(response) | Self::Revoked(response) | Self::Unusable(response) => response,
            Self::Missing => OcspResponse::default(),
        }
    }
}

#[derive(Debug)]
pub(super) struct Evaluation {
    pub result: Result<EvidenceOutcome, CoseError>,
    pub log: StatusTracker,
}

impl Evaluation {
    fn definitive(&self) -> bool {
        matches!(
            self.result,
            Err(_) | Ok(EvidenceOutcome::Good(_) | EvidenceOutcome::Revoked(_))
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EvidenceSource {
    CertificateStatus,
    Staple,
    Skipped,
}

#[derive(Debug)]
pub(super) enum EvidenceRequest {
    PrepareLive,
    Live(CheckingAcquisitionRequest),
    FinishLive(CheckingOutcome),
    Evaluate(EvidenceSource),
}

#[derive(Debug)]
pub(super) enum EvidenceReply {
    Prepared(Result<Vec<Vec<u8>>, Evaluation>),
    Live(CheckingAcquisitionReply),
    Evaluated(Evaluation),
}

impl Request for EvidenceRequest {
    type Reply = EvidenceReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::PrepareLive => "prepared OCSP signing chain",
            Self::Live(request) => request.expected_reply(),
            Self::FinishLive(_) | Self::Evaluate(_) => "evaluated OCSP evidence",
        }
    }

    fn accepts(&self, reply: &Self::Reply) -> bool {
        match (self, reply) {
            (Self::PrepareLive, EvidenceReply::Prepared(_))
            | (Self::FinishLive(_) | Self::Evaluate(_), EvidenceReply::Evaluated(_)) => true,
            (Self::Live(request), EvidenceReply::Live(reply)) => request.accepts(reply),
            _ => false,
        }
    }
}

pub(super) type EvidenceWorkflow = CoroutineWorkflow<EvidenceRequest, Evaluation, ProtocolError>;

pub(super) struct SelectionPolicy {
    pub fetch_allowed: bool,
    pub live_override: bool,
    pub certificate_status_override: bool,
    pub has_assertions: bool,
    pub max_requests: usize,
}

async fn evaluate(
    host: &Host<EvidenceRequest>,
    request: EvidenceRequest,
) -> Result<Evaluation, ProtocolError> {
    let expected = request.expected_reply();

    host.ask(request, |id, reply| match reply {
        EvidenceReply::Evaluated(evaluation) => Ok(evaluation),
        _ => Err(ProtocolError::ReplyMismatch { id, expected }),
    })
    .await
}

async fn live(
    host: &Host<EvidenceRequest>,
    max_requests: usize,
) -> Result<Evaluation, ProtocolError> {
    let certs = host
        .ask(EvidenceRequest::PrepareLive, |id, reply| match reply {
            EvidenceReply::Prepared(prepared) => Ok(prepared),
            _ => Err(ProtocolError::ReplyMismatch {
                id,
                expected: "prepared OCSP signing chain",
            }),
        })
        .await?;

    let certs = match certs {
        Ok(certs) => certs,
        Err(evaluation) => return Ok(evaluation),
    };

    let mut checking = Nested::<_, EvidenceRequest>::new(checking_acquisition(certs, max_requests));

    while let Some(operation) = checking.next().await? {
        let expected = operation.kind.expected_reply();

        let reply = host
            .ask(
                EvidenceRequest::Live(operation.kind),
                |id, reply| match reply {
                    EvidenceReply::Live(reply) => Ok(reply),
                    _ => Err(ProtocolError::ReplyMismatch { id, expected }),
                },
            )
            .await?;

        checking.fulfill(operation.id, reply)?;
    }

    evaluate(host, EvidenceRequest::FinishLive(checking.finish()?)).await
}

pub(super) fn live_only(max_requests: usize) -> EvidenceWorkflow {
    CoroutineWorkflow::new(move |host| async move { live(&host, max_requests).await })
}

/// Preserve source precedence without consulting reporting diagnostics.
pub(super) fn select_evidence(policy: SelectionPolicy) -> EvidenceWorkflow {
    CoroutineWorkflow::new(move |host| async move {
        let fallback = if policy.fetch_allowed && policy.live_override {
            let result = live(&host, policy.max_requests).await?;

            if result.definitive() {
                return Ok(result);
            }

            Some(result)
        } else {
            None
        };

        if policy.certificate_status_override && policy.has_assertions {
            let result = evaluate(
                &host,
                EvidenceRequest::Evaluate(EvidenceSource::CertificateStatus),
            )
            .await?;

            if fallback.is_none() || result.definitive() {
                return Ok(result);
            }
        }

        let staple = evaluate(&host, EvidenceRequest::Evaluate(EvidenceSource::Staple)).await?;
        let has_staple = !matches!(staple.result, Ok(EvidenceOutcome::Missing));

        if matches!(
            staple.result,
            Ok(EvidenceOutcome::Good(_) | EvidenceOutcome::Revoked(_))
        ) {
            return Ok(staple);
        }

        if has_staple && !policy.fetch_allowed {
            if policy.has_assertions {
                let result = evaluate(
                    &host,
                    EvidenceRequest::Evaluate(EvidenceSource::CertificateStatus),
                )
                .await?;

                if result.definitive() {
                    return Ok(result);
                }
            }

            return evaluate(&host, EvidenceRequest::Evaluate(EvidenceSource::Skipped)).await;
        }

        if let Some(fallback) = fallback {
            if policy.has_assertions {
                let result = evaluate(
                    &host,
                    EvidenceRequest::Evaluate(EvidenceSource::CertificateStatus),
                )
                .await?;

                if result.definitive() {
                    return Ok(result);
                }
            }

            return Ok(fallback);
        }

        if policy.fetch_allowed {
            live(&host, policy.max_requests).await
        } else {
            let source = if policy.has_assertions {
                EvidenceSource::CertificateStatus
            } else {
                EvidenceSource::Skipped
            };

            evaluate(&host, EvidenceRequest::Evaluate(source)).await
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use contentauth_pki::ocsp::{
        acquisition::{AcquisitionReply, AcquisitionRequest},
        checking::{CheckingReply, CheckingRequest},
    };
    use contentauth_sans_io_core::{Step, Workflow};

    use super::*;
    use crate::{crypto::cert_chain_pem_to_der, log_item};

    #[derive(Clone, Copy)]
    enum Verdict {
        Good,
        Revoked,
        Unusable,
        Missing,
        Fatal,
    }

    fn evaluation(verdict: Verdict, marker: &'static str) -> Evaluation {
        let mut log = StatusTracker::default();

        log_item!("", "source diagnostic", "selection_test")
            .validation_status(marker)
            .informational(&mut log);

        // Deliberately contradict the outcome: reporting must not drive selection.
        log_item!("", "unusable response claims good", "selection_test")
            .validation_status(crate::validation_status::SIGNING_CREDENTIAL_NOT_REVOKED)
            .informational(&mut log);

        let response = OcspResponse::default();
        let result = match verdict {
            Verdict::Good => Ok(EvidenceOutcome::Good(response)),
            Verdict::Revoked => Ok(EvidenceOutcome::Revoked(response)),
            Verdict::Unusable => Ok(EvidenceOutcome::Unusable(response)),
            Verdict::Missing => Ok(EvidenceOutcome::Missing),
            Verdict::Fatal => Err(CoseError::InternalError("fatal evidence error".into())),
        };

        Evaluation { result, log }
    }

    fn fulfill(
        workflow: &mut EvidenceWorkflow,
        reply: impl FnOnce(&EvidenceRequest) -> EvidenceReply,
    ) {
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;

        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        assert_eq!(workflow.outstanding_requests()[0].id, id);

        let wrong = if matches!(
            workflow.outstanding_requests()[0].kind,
            EvidenceRequest::PrepareLive
        ) {
            EvidenceReply::Evaluated(evaluation(Verdict::Missing, "wrong"))
        } else {
            EvidenceReply::Prepared(Ok(Vec::new()))
        };

        assert!(workflow.fulfill(id, wrong).is_err());
        assert_eq!(workflow.outstanding_requests()[0].id, id);

        let reply = reply(&workflow.outstanding_requests()[0].kind);
        workflow.fulfill(id, reply).unwrap();
    }

    fn transcript(
        policy: SelectionPolicy,
        live: Verdict,
        staple: Verdict,
        assertions: Verdict,
    ) -> (Evaluation, Vec<&'static str>) {
        let mut workflow = select_evidence(policy);
        let mut trace = Vec::new();

        while workflow.advance().unwrap() == Step::AwaitHost {
            assert!(trace.len() < 10);

            fulfill(&mut workflow, |request| match request {
                EvidenceRequest::PrepareLive => {
                    trace.push("prepare");

                    EvidenceReply::Prepared(Ok(vec![vec![0]; 3]))
                }

                EvidenceRequest::FinishLive(CheckingOutcome::RequestLimitReached { .. }) => {
                    trace.push("live");

                    EvidenceReply::Evaluated(evaluation(live, "live"))
                }

                EvidenceRequest::Evaluate(source) => {
                    let (verdict, marker) = match source {
                        EvidenceSource::Staple => (staple, "staple"),
                        EvidenceSource::CertificateStatus => (assertions, "assertions"),
                        EvidenceSource::Skipped => (Verdict::Unusable, "skipped"),
                    };

                    trace.push(marker);

                    EvidenceReply::Evaluated(evaluation(verdict, marker))
                }

                request => panic!("unexpected request: {request:?}"),
            });
        }

        (workflow.finish().unwrap(), trace)
    }

    #[test]
    fn typed_outcomes_select_sources_and_discard_fallback_diagnostics() {
        use Verdict::*;

        for (live, staple, assertions, winner, trace) in [
            (Good, Revoked, Revoked, "live", vec!["prepare", "live"]),
            (Revoked, Good, Good, "live", vec!["prepare", "live"]),
            (Fatal, Good, Good, "live", vec!["prepare", "live"]),
            (
                Unusable,
                Good,
                Revoked,
                "staple",
                vec!["prepare", "live", "staple"],
            ),
            (
                Unusable,
                Revoked,
                Good,
                "staple",
                vec!["prepare", "live", "staple"],
            ),
            (
                Unusable,
                Missing,
                Revoked,
                "assertions",
                vec!["prepare", "live", "staple", "assertions"],
            ),
            (
                Unusable,
                Unusable,
                Unusable,
                "live",
                vec!["prepare", "live", "staple", "assertions"],
            ),
        ] {
            let (selected, actual) = transcript(
                SelectionPolicy {
                    fetch_allowed: true,
                    live_override: true,
                    certificate_status_override: false,
                    has_assertions: true,
                    max_requests: 0,
                },
                live,
                staple,
                assertions,
            );

            assert_eq!(actual, trace);

            for marker in ["live", "staple", "assertions", "skipped"] {
                assert_eq!(selected.log.has_status(marker), marker == winner);
            }

            if matches!(live, Fatal) {
                assert!(selected.result.is_err());
            }
        }
    }

    #[test]
    fn disabled_fetch_and_certificate_override_preserve_source_precedence() {
        use Verdict::*;

        for (override_status, has_assertions, staple, assertions, winner, trace) in [
            (true, true, Revoked, Good, "assertions", vec!["assertions"]),
            (true, true, Good, Unusable, "assertions", vec!["assertions"]),
            (false, true, Good, Revoked, "staple", vec!["staple"]),
            (
                false,
                true,
                Unusable,
                Revoked,
                "assertions",
                vec!["staple", "assertions"],
            ),
            (
                false,
                true,
                Unusable,
                Unusable,
                "skipped",
                vec!["staple", "assertions", "skipped"],
            ),
            (
                false,
                true,
                Missing,
                Unusable,
                "assertions",
                vec!["staple", "assertions"],
            ),
            (
                false,
                false,
                Missing,
                Unusable,
                "skipped",
                vec!["staple", "skipped"],
            ),
        ] {
            let (selected, actual) = transcript(
                SelectionPolicy {
                    fetch_allowed: false,
                    live_override: true,
                    certificate_status_override: override_status,
                    has_assertions,
                    max_requests: 16,
                },
                Fatal,
                staple,
                assertions,
            );

            assert_eq!(actual, trace);
            assert!(selected.log.has_status(winner));
            assert!(!selected.log.has_status("live"));
        }
    }

    fn chain() -> Vec<Vec<u8>> {
        cert_chain_pem_to_der(include_bytes!(
            "../../../tests/fixtures/crypto/ocsp/ocsp_ca_chain.pem"
        ))
        .unwrap()
    }

    #[test]
    fn nested_selection_suspends_and_cancellation_preserves_leaf_allowance() {
        let mut workflow = select_evidence(SelectionPolicy {
            fetch_allowed: true,
            live_override: true,
            certificate_status_override: true,
            has_assertions: true,
            max_requests: 1,
        });

        let mut progress = 0;
        let mut http_calls = 0;
        let mut checks = Vec::new();

        while workflow.advance().unwrap() == Step::AwaitHost {
            fulfill(&mut workflow, |request| match request {
                EvidenceRequest::PrepareLive => EvidenceReply::Prepared(Ok(chain())),

                EvidenceRequest::Live(CheckingAcquisitionRequest::Acquisition(request)) => {
                    let reply = match request {
                        AcquisitionRequest::Progress { step, total } => {
                            assert_eq!((*step, *total), (1, 1));
                            progress += 1;

                            AcquisitionReply::Continue(progress != 1)
                        }

                        AcquisitionRequest::HttpGet(_) => {
                            http_calls += 1;

                            AcquisitionReply::Http(Ok(http::Response::builder()
                                .status(200)
                                .body(vec![1])
                                .unwrap()))
                        }
                    };

                    EvidenceReply::Live(CheckingAcquisitionReply::Acquisition(reply))
                }

                EvidenceRequest::Live(CheckingAcquisitionRequest::Check(
                    CheckingRequest::Check {
                        subject_index,
                        response,
                    },
                )) => {
                    assert_eq!(response, &[1]);
                    checks.push(*subject_index);

                    EvidenceReply::Live(CheckingAcquisitionReply::Checked(CheckingReply::Checked {
                        revoked: false,
                    }))
                }

                EvidenceRequest::FinishLive(outcome) => {
                    assert_eq!(*outcome, CheckingOutcome::LeafChecked);

                    EvidenceReply::Evaluated(evaluation(Verdict::Good, "live"))
                }

                request => panic!("unexpected request: {request:?}"),
            });
        }

        assert_eq!(progress, 2);
        assert_eq!(http_calls, 1);
        assert_eq!(checks, [0]);
        assert!(matches!(
            workflow.finish().unwrap().result,
            Ok(EvidenceOutcome::Good(_))
        ));
    }

    #[test]
    fn nested_selection_shares_request_limit_and_reports_unavailable_fallback() {
        for limit in 0..=2 {
            let mut workflow = select_evidence(SelectionPolicy {
                fetch_allowed: true,
                live_override: true,
                certificate_status_override: false,
                has_assertions: false,
                max_requests: limit,
            });

            let mut calls = 0;

            while workflow.advance().unwrap() == Step::AwaitHost {
                fulfill(&mut workflow, |request| match request {
                    EvidenceRequest::PrepareLive => EvidenceReply::Prepared(Ok(chain())),

                    EvidenceRequest::Live(CheckingAcquisitionRequest::Acquisition(request)) => {
                        let reply = match request {
                            AcquisitionRequest::Progress { .. } => AcquisitionReply::Continue(true),

                            AcquisitionRequest::HttpGet(_) => {
                                calls += 1;

                                AcquisitionReply::Http(Ok(http::Response::builder()
                                    .status(404)
                                    .body(Vec::new())
                                    .unwrap()))
                            }
                        };

                        EvidenceReply::Live(CheckingAcquisitionReply::Acquisition(reply))
                    }

                    EvidenceRequest::FinishLive(outcome) => {
                        assert_eq!(
                            *outcome,
                            match limit {
                                0 => CheckingOutcome::RequestLimitReached { subject_index: 1 },
                                1 => CheckingOutcome::RequestLimitReached { subject_index: 0 },
                                _ => CheckingOutcome::LeafUnavailable,
                            }
                        );

                        EvidenceReply::Evaluated(evaluation(Verdict::Unusable, "live"))
                    }

                    EvidenceRequest::Evaluate(EvidenceSource::Staple) => {
                        EvidenceReply::Evaluated(evaluation(Verdict::Missing, "staple"))
                    }

                    request => panic!("unexpected request: {request:?}"),
                });
            }

            assert_eq!(calls, limit);
            assert!(workflow.finish().unwrap().log.has_status("live"));
        }
    }
}
