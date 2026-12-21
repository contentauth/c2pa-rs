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
// license.

//! Ordered, bounded, host-driven OCSP acquisition.
//!
//! The host performs progress/cancellation checks, HTTP, and bounded body reads.
//! Non-200 and oversized responses try the next responder; transport/read failures
//! stop acquisition. There are no retries or concurrent requests. Completion
//! returns opaque, unverified bytes, not a signature, freshness, or trust verdict.

use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine};
use contentauth_sans_io_core::{CoroutineWorkflow, Host, ProtocolError, Request};
use http::{header, Request as HttpRequest, Response as HttpResponse};
use thiserror::Error;
use url::Url;

use crate::{ocsp, x509::ParsedCertificate, MAX_RESPONSE_BYTES};

/// Failures preparing or driving acquisition, not certificate validity verdicts.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AcquisitionError {
    /// Invalid workflow interaction.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// Certificate responder discovery failed.
    #[error(transparent)]
    Discovery(#[from] ocsp::DiscoveryError),

    /// Strict request encoding failed.
    #[error(transparent)]
    Request(#[from] ocsp::RequestError),

    /// Host policy stopped acquisition before another HTTP request.
    #[error("OCSP request limit reached")]
    RequestLimitReached,
}

/// A host-side failure, without potentially sensitive transport diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FetchFailure {
    /// Transport or body reading failed; do not contact another responder.
    Transport,

    /// Body size exceeded the limit; try the next responder.
    ResponseTooLarge,

    /// Host policy prohibits further requests; do not try another responder.
    RequestLimitReached,
}

/// An external operation required by acquisition.
#[derive(Clone)]
pub enum AcquisitionRequest {
    /// Ask host progress/cancellation policy before preparing each request.
    Progress {
        /// One-based responder attempt, including duplicate URIs.
        step: u32,

        /// Total syntactically valid responder URIs.
        total: u32,
    },

    /// Perform this GET using host transport, credentials, and network policy.
    ///
    /// Read only successful (200) bodies, ignoring `Content-Length`.
    HttpGet(HttpRequest<Vec<u8>>),
}

impl fmt::Debug for AcquisitionRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Progress { step, total } => formatter
                .debug_struct("Progress")
                .field("step", step)
                .field("total", total)
                .finish(),
            Self::HttpGet(_) => formatter.write_str("HttpGet { .. }"),
        }
    }
}

/// Owned host input. Debug output omits response headers and bytes.
#[derive(Clone)]
pub enum AcquisitionReply {
    /// Whether host policy permits this responder attempt.
    Continue(bool),

    /// A bounded response, including non-200 status, or a host failure.
    Http(Result<HttpResponse<Vec<u8>>, FetchFailure>),
}

impl fmt::Debug for AcquisitionReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Continue(permit) => formatter.debug_tuple("Continue").field(permit).finish(),

            Self::Http(Ok(response)) => formatter
                .debug_struct("Http")
                .field("status", &response.status())
                .field("body_len", &response.body().len())
                .finish_non_exhaustive(),

            Self::Http(Err(failure)) => formatter.debug_tuple("Http").field(failure).finish(),
        }
    }
}

impl Request for AcquisitionRequest {
    type Reply = AcquisitionReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::Progress { .. } => "permission to continue",
            Self::HttpGet(_) => "HTTP response or fetch failure",
        }
    }

    fn accepts(&self, reply: &Self::Reply) -> bool {
        matches!(
            (self, reply),
            (Self::Progress { .. }, AcquisitionReply::Continue(_))
                | (Self::HttpGet(_), AcquisitionReply::Http(_))
        )
    }
}

/// Original response bytes, with no assertion about DER, signature, or trust.
pub struct UnverifiedOcspResponse(Vec<u8>);

impl fmt::Debug for UnverifiedOcspResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnverifiedOcspResponse")
            .field("body_len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl UnverifiedOcspResponse {
    /// Transfer the unchanged bytes to the host's existing OCSP checker.
    pub fn into_der(self) -> Vec<u8> {
        self.0
    }
}

/// Resumable acquisition. `None` means no response, including cancellation.
pub type AcquisitionWorkflow =
    CoroutineWorkflow<AcquisitionRequest, Option<UnverifiedOcspResponse>, AcquisitionError>;

/// Discover responders and prepare a request for this subject/issuer pair.
///
/// Uses the subject's already selected parsing mode for discovery, but strict
/// request encoding. Preserves AIA order and duplicates, skipping invalid URLs.
/// Discovery and request construction do not establish actual issuance or trust.
pub fn acquire(
    subject: &ParsedCertificate<'_>,
    issuer_der: &[u8],
) -> Result<AcquisitionWorkflow, AcquisitionError> {
    let responders = subject
        .ocsp_responder_uris()?
        .into_iter()
        .filter_map(|uri| Url::parse(&uri).ok())
        .collect();

    let request = ocsp::request_der(subject.certificate_der(), issuer_der)?;

    Ok(acquire_from_responders(
        responders,
        STANDARD.encode(request),
    ))
}

fn acquire_from_responders(responders: Vec<Url>, request: String) -> AcquisitionWorkflow {
    CoroutineWorkflow::new(
        move |host| async move { acquire_response(host, responders, request).await },
    )
}

async fn acquire_response(
    host: Host<AcquisitionRequest>,
    responders: Vec<Url>,
    encoded_request: String,
) -> Result<Option<UnverifiedOcspResponse>, AcquisitionError> {
    host.set_phase("FetchingOCSP");
    let total = responders.len() as u32;

    for (step, responder) in (1..).zip(responders) {
        let permit = host
            .ask(AcquisitionRequest::Progress { step, total }, |id, reply| {
                let AcquisitionReply::Continue(permit) = reply else {
                    return Err(AcquisitionError::Protocol(ProtocolError::ReplyMismatch {
                        id,
                        expected: "permission to continue",
                    }));
                };

                Ok::<_, AcquisitionError>(permit)
            })
            .await?;

        if !permit {
            return Ok(None);
        }

        let Ok(url) = responder.join(&encoded_request) else {
            return Ok(None);
        };

        let mut request = HttpRequest::get(url.as_str());

        if let Some(host) = url.host() {
            request = request.header(header::HOST, host.to_string());
        }

        let Ok(request) = request.body(Vec::new()) else {
            return Ok(None);
        };

        let response = host
            .ask(AcquisitionRequest::HttpGet(request), |id, reply| {
                let AcquisitionReply::Http(response) = reply else {
                    return Err(AcquisitionError::Protocol(ProtocolError::ReplyMismatch {
                        id,
                        expected: "HTTP response or fetch failure",
                    }));
                };

                Ok::<_, AcquisitionError>(response)
            })
            .await?;

        match response {
            Ok(response) if response.status() != 200 => continue,
            Ok(response) if response.body().len() > MAX_RESPONSE_BYTES => continue,
            Ok(response) => return Ok(Some(UnverifiedOcspResponse(response.into_body()))),
            Err(FetchFailure::ResponseTooLarge) => continue,
            Err(FetchFailure::Transport) => return Ok(None),
            Err(FetchFailure::RequestLimitReached) => {
                return Err(AcquisitionError::RequestLimitReached);
            }
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use contentauth_sans_io_core::{Step, Workflow};

    use super::*;

    #[test]
    fn public_acquisition_prepares_subject_request_and_rejects_invalid_issuer() {
        let chain: Vec<_> = pem::parse_many(include_bytes!(
            "../../../sdk/tests/fixtures/crypto/ocsp/ocsp_ca_chain.pem"
        ))
        .unwrap()
        .into_iter()
        .map(pem::Pem::into_contents)
        .collect();

        let subject = ParsedCertificate::from_der(&chain[0]).unwrap();
        assert!(matches!(
            acquire(&subject, b"invalid issuer"),
            Err(AcquisitionError::Request(
                ocsp::RequestError::MalformedIssuer
            ))
        ));

        let mut workflow = acquire(&subject, &chain[1]).unwrap();
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;
        workflow
            .fulfill(id, AcquisitionReply::Continue(true))
            .unwrap();
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);

        let AcquisitionRequest::HttpGet(request) = &workflow.outstanding_requests()[0].kind else {
            unreachable!()
        };

        assert_eq!(request.headers()[header::HOST], "leaf-ocsp.test");
        let encoded = STANDARD.encode(ocsp::request_der(&chain[0], &chain[1]).unwrap());
        let responder = Url::parse(&subject.ocsp_responder_uris().unwrap()[0]).unwrap();
        assert_eq!(
            request.uri().to_string(),
            responder.join(&encoded).unwrap().as_str()
        );

        let id = workflow.outstanding_requests()[0].id;
        workflow
            .fulfill(
                id,
                AcquisitionReply::Http(Ok(HttpResponse::new(vec![1, 2, 3]))),
            )
            .unwrap();
        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert_eq!(workflow.finish().unwrap().unwrap().into_der(), [1, 2, 3]);
    }

    #[test]
    fn wrong_replies_preserve_requests_and_fail_if_host_checks_are_bypassed() {
        for http_stage in [false, true] {
            let mut workflow = workflow();

            if http_stage {
                permit(&mut workflow, 1);
            }

            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let operation = &workflow.outstanding_requests()[0];
            let id = operation.id;
            let expected = operation.kind.expected_reply();
            let wrong_reply = || {
                if http_stage {
                    AcquisitionReply::Continue(true)
                } else {
                    AcquisitionReply::Http(Err(FetchFailure::Transport))
                }
            };

            assert!(matches!(
                workflow.fulfill(id, wrong_reply()),
                Err(AcquisitionError::Protocol(
                    ProtocolError::ReplyMismatch { .. }
                ))
            ));
            assert_eq!(workflow.outstanding_requests()[0].id, id);
            workflow.fulfill_unchecked(id, wrong_reply());
            assert!(matches!(
                workflow.advance(),
                Err(AcquisitionError::Protocol(ProtocolError::ReplyMismatch {
                    expected: actual, ..
                })) if actual == expected
            ));
            assert!(workflow.outstanding_requests().is_empty());
            assert!(workflow.finish().is_err());
        }
    }

    #[test]
    fn acquisition_diagnostics_never_expose_http_secrets_or_response_bytes() {
        let secret = "private-response-and-credentials";

        let mut request = HttpRequest::get(format!("https://user:{secret}@example.test/{secret}"))
            .header(header::AUTHORIZATION, secret)
            .body(secret.as_bytes().to_vec())
            .unwrap();

        request
            .headers_mut()
            .insert(header::COOKIE, secret.parse().unwrap());

        let response = HttpResponse::builder()
            .header(header::SET_COOKIE, secret)
            .body(secret.as_bytes().to_vec())
            .unwrap();

        let diagnostics = [
            format!("{:?}", AcquisitionRequest::HttpGet(request)),
            format!("{:?}", AcquisitionRequest::Progress { step: 1, total: 2 }),
            format!("{:?}", AcquisitionReply::Continue(false)),
            format!("{:?}", AcquisitionReply::Http(Ok(response))),
            format!("{:?}", AcquisitionReply::Http(Err(FetchFailure::Transport))),
            format!("{:?}", UnverifiedOcspResponse(secret.as_bytes().to_vec())),
        ];

        for diagnostic in diagnostics {
            assert!(!diagnostic.contains(secret));
            assert!(!diagnostic.contains(&format!("{:?}", secret.as_bytes())));
        }
    }

    fn workflow() -> AcquisitionWorkflow {
        acquire_from_responders(
            vec![
                Url::parse("https://first.test/ocsp").unwrap(),
                Url::parse("https://second.test/ocsp").unwrap(),
            ],
            "request/base64+".into(),
        )
    }

    #[test]
    fn request_limit_is_distinct_from_unavailable_and_stops_fallback() {
        let mut workflow = workflow();
        permit(&mut workflow, 1);
        reply(
            &mut workflow,
            AcquisitionReply::Http(Err(FetchFailure::RequestLimitReached)),
        );

        assert!(matches!(
            workflow.advance(),
            Err(AcquisitionError::RequestLimitReached)
        ));
        assert!(workflow.outstanding_requests().is_empty());
        assert!(workflow.finish().is_err());
    }

    fn reply(workflow: &mut AcquisitionWorkflow, reply: AcquisitionReply) {
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;
        workflow.fulfill(id, reply).unwrap();
    }

    fn permit(workflow: &mut AcquisitionWorkflow, step: u32) {
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);

        assert!(matches!(
            workflow.outstanding_requests()[0].kind,
            AcquisitionRequest::Progress { step: current, total: 2 } if current == step
        ));

        reply(workflow, AcquisitionReply::Continue(true));
    }

    #[test]
    fn fallback_is_ordered_and_success_is_not_verification() {
        for failure in [
            AcquisitionReply::Http(Ok(HttpResponse::builder()
                .status(503)
                .body(vec![])
                .unwrap())),
            AcquisitionReply::Http(Err(FetchFailure::ResponseTooLarge)),
            AcquisitionReply::Http(Ok(HttpResponse::builder()
                .status(503)
                .body(vec![0; MAX_RESPONSE_BYTES + 1])
                .unwrap())),
            AcquisitionReply::Http(Ok(HttpResponse::new(vec![0; MAX_RESPONSE_BYTES + 1]))),
        ] {
            let mut workflow = workflow();
            permit(&mut workflow, 1);
            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);

            let AcquisitionRequest::HttpGet(request) = &workflow.outstanding_requests()[0].kind
            else {
                unreachable!()
            };

            assert_eq!(request.uri(), "https://first.test/request/base64+");
            assert_eq!(request.headers()[header::HOST], "first.test");
            assert!(request.body().is_empty());

            reply(&mut workflow, failure);
            permit(&mut workflow, 2);

            reply(
                &mut workflow,
                AcquisitionReply::Http(Ok(HttpResponse::new(b"not DER".to_vec()))),
            );

            assert_eq!(workflow.advance().unwrap(), Step::Complete);
            assert_eq!(workflow.finish().unwrap().unwrap().into_der(), b"not DER");
        }
    }

    #[test]
    fn cancellation_and_transport_stop_without_fallback() {
        let mut cancelled = workflow();
        reply(&mut cancelled, AcquisitionReply::Continue(false));
        assert_eq!(cancelled.advance().unwrap(), Step::Complete);
        assert!(cancelled.finish().unwrap().is_none());

        let mut failed = workflow();
        permit(&mut failed, 1);
        reply(
            &mut failed,
            AcquisitionReply::Http(Err(FetchFailure::Transport)),
        );

        assert_eq!(failed.advance().unwrap(), Step::Complete);
        assert!(failed.finish().unwrap().is_none());
    }

    #[test]
    fn exact_limit_and_empty_bodies_are_preserved_without_fallback() {
        for length in [0, MAX_RESPONSE_BYTES] {
            let mut workflow = workflow();
            permit(&mut workflow, 1);
            reply(
                &mut workflow,
                AcquisitionReply::Http(Ok(HttpResponse::new(vec![42; length]))),
            );

            assert_eq!(workflow.advance().unwrap(), Step::Complete);
            assert_eq!(workflow.finish().unwrap().unwrap().into_der().len(), length);
        }
    }

    #[test]
    fn cancellation_precedes_unjoinable_url_and_invalid_replies_are_rejected() {
        let mut workflow = acquire_from_responders(
            vec![Url::parse("mailto:ocsp@example.test").unwrap()],
            "request".into(),
        );
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);

        let id = workflow.outstanding_requests()[0].id;
        assert!(workflow
            .fulfill(id, AcquisitionReply::Http(Err(FetchFailure::Transport)))
            .is_err());

        workflow
            .fulfill(id, AcquisitionReply::Continue(true))
            .unwrap();
        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert!(workflow.finish().unwrap().is_none());
    }

    #[test]
    fn empty_exhausted_and_unrepresentable_requests_finish_without_response() {
        let mut empty = acquire_from_responders(Vec::new(), "request".into());
        assert_eq!(empty.advance().unwrap(), Step::Complete);
        assert!(empty.finish().unwrap().is_none());

        let mut exhausted = workflow();
        for step in 1..=2 {
            permit(&mut exhausted, step);
            reply(
                &mut exhausted,
                AcquisitionReply::Http(Ok(HttpResponse::builder()
                    .status(404)
                    .body(Vec::new())
                    .unwrap())),
            );
        }

        assert_eq!(exhausted.advance().unwrap(), Step::Complete);
        assert!(exhausted.finish().unwrap().is_none());

        let mut oversized_uri = acquire_from_responders(
            vec![Url::parse("https://example.test/").unwrap()],
            "x".repeat(100_000),
        );
        reply(&mut oversized_uri, AcquisitionReply::Continue(true));

        assert_eq!(oversized_uri.advance().unwrap(), Step::Complete);
        assert!(oversized_uri.finish().unwrap().is_none());

        let mut hostless =
            acquire_from_responders(vec![Url::parse("file:///ocsp/").unwrap()], "request".into());
        reply(&mut hostless, AcquisitionReply::Continue(true));

        assert_eq!(hostless.advance().unwrap(), Step::Complete);
        assert!(hostless.finish().unwrap().is_none());
    }
}
