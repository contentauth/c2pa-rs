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

use std::io::{self, Read};

use async_generic::async_generic;
#[cfg(test)]
use contentauth_pki::ocsp;
use contentauth_pki::{
    ocsp::{
        acquisition::{
            acquire, AcquisitionError, AcquisitionReply, AcquisitionRequest, AcquisitionWorkflow,
            FetchFailure,
        },
        checking::{check_chain, CheckingOutcome, CheckingReply, CheckingRequest},
    },
    sdk_compat::parse_certificate,
    MAX_RESPONSE_BYTES,
};
use contentauth_sans_io_core::{CoroutineWorkflow, Host, Nested, ProtocolError, Request};
#[cfg(test)]
use contentauth_sans_io_core::{Step, Workflow};
#[cfg(test)]
use http::header;

#[cfg(test)]
use crate::crypto::base64;
use crate::{
    context::{Context, ProgressPhase},
    http::{HttpResolverError, MaxResponseBodySize},
};

// Preserve the existing fetch budget; verification-side budgets are tracked in #3026.
const MAX_OCSP_RESPONSE_SIZE: usize = MAX_RESPONSE_BYTES;
const OCSP_READ_BUFFER_SIZE: usize = 8192;

fn read_ocsp_response(body: impl Read) -> Result<Vec<u8>, HttpResolverError> {
    let mut body = body.take(MAX_OCSP_RESPONSE_SIZE as u64 + 1);
    let mut response = Vec::new();
    let mut chunk = [0; OCSP_READ_BUFFER_SIZE];

    loop {
        let count = match body.read(&mut chunk) {
            Ok(0) => return Ok(response),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };

        let needed = response.len() + count;

        if needed > MAX_OCSP_RESPONSE_SIZE {
            return Err(HttpResolverError::ResponseTooLarge);
        }

        if needed > response.capacity() {
            // Explicit growth avoids read_to_end's speculative allocation past the budget.
            let capacity = response
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(MAX_OCSP_RESPONSE_SIZE);
            response.reserve_exact(capacity - response.len());
        }

        response.extend_from_slice(&chunk[..count]);
    }
}

// Retain the pre-workflow request construction as a differential test oracle.
#[cfg(test)]
struct OcspRequestData {
    request_str: String,
    url: url::Url,
}

// Build OCSP requests for the certificate at `subject_index`, read from its own
// AIA responder(s) with `certs[subject_index + 1]` as the issuer. This lets each
// certificate in the chain (the leaf and each issuing CA) be queried, not just
// the leaf.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
fn process_ocsp_responders(
    certs: &[Vec<u8>],
    subject_index: usize,
) -> Option<Vec<OcspRequestData>> {
    let expected = legacy_ocsp_responders(certs, subject_index);
    let mut actual_urls = Vec::new();

    if let Some(mut workflow) = certs
        .get(subject_index)
        .and_then(|der| parse_certificate(der).ok())
        .and_then(|subject| acquire(&subject, certs.get(subject_index + 1)?).ok())
    {
        while workflow.advance().unwrap() == Step::AwaitHost {
            let operation = &workflow.outstanding_requests()[0];
            let id = operation.id;
            let reply = match &operation.kind {
                AcquisitionRequest::Progress { .. } => AcquisitionReply::Continue(true),
                AcquisitionRequest::HttpGet(request) => {
                    actual_urls.push(request.uri().to_string());

                    AcquisitionReply::Http(Ok(http::Response::builder()
                        .status(404)
                        .body(Vec::new())
                        .unwrap()))
                }
            };

            workflow.fulfill(id, reply).unwrap();
        }

        assert!(workflow.finish().unwrap().is_none());
    }

    let expected_urls: Vec<_> = expected
        .iter()
        .flatten()
        .map_while(|request| request.url.join(&request.request_str).ok())
        .map(|url| url.to_string())
        .collect();
    assert_eq!(actual_urls, expected_urls);

    expected
}

#[cfg(test)]
fn legacy_ocsp_responders(certs: &[Vec<u8>], subject_index: usize) -> Option<Vec<OcspRequestData>> {
    let subject_der = certs.get(subject_index)?;
    let issuer_der = certs.get(subject_index + 1)?;

    let cert = parse_certificate(subject_der).ok()?;

    // Keep discovery/request failures informational to the caller. Request DER
    // remains strict even though AIA discovery uses SDK-compatible parsing.
    let responders = cert.ocsp_responder_uris().ok()?;
    let request_str = base64::encode(&ocsp::request_der(subject_der, issuer_der).ok()?);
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

#[cfg(test)]
#[async_generic]
fn fetch_ocsp_response(
    certs: &[Vec<u8>],
    subject_index: usize,
    context: &Context,
) -> Option<Vec<u8>> {
    let mut remaining_requests = context.settings().verify.max_ocsp_requests;

    let result = if _sync {
        fetch_ocsp_response_with_budget(certs, subject_index, context, &mut remaining_requests)
    } else {
        fetch_ocsp_response_with_budget_async(
            certs,
            subject_index,
            context,
            &mut remaining_requests,
        )
        .await
    };

    match result {
        Ok(response) => response,
        Err(_) => {
            log::debug!("OCSP acquisition stopped at the configured request limit");
            None
        }
    }
}

/// Local resource-policy exhaustion, not a certificate validity verdict.
#[derive(Debug)]
#[cfg(test)]
pub(crate) struct OcspRequestLimitReached;

/// The composed workflow exposes only host effects and accepted checking verdicts.
#[derive(Clone, Debug)]
pub(crate) enum CheckingAcquisitionRequest {
    Acquisition(AcquisitionRequest),
    Check(CheckingRequest),
}

#[derive(Clone, Debug)]
pub(crate) enum CheckingAcquisitionReply {
    Acquisition(AcquisitionReply),
    Checked(CheckingReply),
}

impl Request for CheckingAcquisitionRequest {
    type Reply = CheckingAcquisitionReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::Acquisition(request) => request.expected_reply(),
            Self::Check(request) => request.expected_reply(),
        }
    }

    fn accepts(&self, reply: &Self::Reply) -> bool {
        match (self, reply) {
            (Self::Acquisition(request), CheckingAcquisitionReply::Acquisition(reply)) => {
                request.accepts(reply)
            }
            (Self::Check(request), CheckingAcquisitionReply::Checked(reply)) => {
                request.accepts(reply)
            }
            _ => false,
        }
    }
}

fn prepare_ocsp_acquisition(
    certs: &[Vec<u8>],
    subject_index: usize,
) -> Option<AcquisitionWorkflow> {
    let subject = parse_certificate(certs.get(subject_index)?).ok()?;
    match acquire(&subject, certs.get(subject_index + 1)?) {
        Ok(workflow) => Some(workflow),
        Err(error) => {
            log::debug!("Could not prepare OCSP acquisition: {error}");
            None
        }
    }
}

async fn acquire_for_checking(
    host: &Host<CheckingAcquisitionRequest>,
    workflow: AcquisitionWorkflow,
    remaining_requests: &mut usize,
) -> Result<Option<Vec<u8>>, AcquisitionError> {
    let mut acquisition = Nested::<_, CheckingAcquisitionRequest>::new(workflow);
    while let Some(operation) = acquisition.next().await? {
        let reply = if matches!(operation.kind, AcquisitionRequest::HttpGet(_))
            && *remaining_requests == 0
        {
            AcquisitionReply::Http(Err(FetchFailure::RequestLimitReached))
        } else {
            if matches!(operation.kind, AcquisitionRequest::HttpGet(_)) {
                *remaining_requests -= 1;
            }

            let expected = operation.kind.expected_reply();
            host.ask(
                CheckingAcquisitionRequest::Acquisition(operation.kind),
                |id, reply| match reply {
                    CheckingAcquisitionReply::Acquisition(reply) => Ok(reply),
                    _ => Err(ProtocolError::ReplyMismatch { id, expected }),
                },
            )
            .await?
        };
        acquisition.fulfill(operation.id, reply)?;
    }

    Ok(acquisition.finish()?.map(|response| response.into_der()))
}

pub(crate) fn checking_acquisition(
    certs: Vec<Vec<u8>>,
    mut remaining_requests: usize,
) -> CoroutineWorkflow<CheckingAcquisitionRequest, CheckingOutcome, ProtocolError> {
    CoroutineWorkflow::new(move |host| async move {
        let mut checking = Nested::<_, CheckingAcquisitionRequest>::new(check_chain(&certs));
        while let Some(operation) = checking.next().await? {
            let reply = match operation.kind {
                CheckingRequest::Fetch { subject_index } => {
                    host.set_phase("FetchingOCSP");

                    if remaining_requests == 0 {
                        CheckingReply::RequestLimitReached
                    } else if let Some(acquisition) =
                        prepare_ocsp_acquisition(&certs, subject_index)
                    {
                        match acquire_for_checking(&host, acquisition, &mut remaining_requests)
                            .await
                        {
                            Ok(response) => CheckingReply::Fetched(response),
                            Err(AcquisitionError::RequestLimitReached) => {
                                CheckingReply::RequestLimitReached
                            }
                            Err(AcquisitionError::Protocol(error)) => {
                                log::error!("OCSP acquisition workflow failed: {error}");
                                return Err(error);
                            }
                            Err(error) => {
                                log::error!("OCSP acquisition workflow failed: {error}");
                                CheckingReply::Fetched(None)
                            }
                        }
                    } else {
                        CheckingReply::Fetched(None)
                    }
                }
                request @ CheckingRequest::Check { .. } => {
                    host.set_phase("CheckingOCSP");
                    let expected = request.expected_reply();
                    host.ask(
                        CheckingAcquisitionRequest::Check(request),
                        |id, reply| match reply {
                            CheckingAcquisitionReply::Checked(reply) => Ok(reply),
                            _ => Err(ProtocolError::ReplyMismatch { id, expected }),
                        },
                    )
                    .await?
                }
            };
            checking.fulfill(operation.id, reply)?;
        }

        checking.finish()
    })
}

/// Drive acquisition against the remaining chain-wide HTTP request allowance.
///
/// Checks this subject's AIA extension and retrieves raw DER bytes, without
/// implying validity. Both fetch APIs accept at most 1,000,000 body bytes,
/// ignoring `Content-Length`. They consume at most one extra byte to detect
/// overflow and try the next AIA responder on overflow. SDK response-vector
/// capacity requests are bounded by that budget, plus an 8192-byte stack read
/// buffer. This does not bound buffering inside the HTTP resolver.
#[cfg(test)]
#[async_generic]
pub(crate) fn fetch_ocsp_response_with_budget(
    certs: &[Vec<u8>],
    subject_index: usize,
    context: &Context,
    remaining_requests: &mut usize,
) -> Result<Option<Vec<u8>>, OcspRequestLimitReached> {
    if *remaining_requests == 0 {
        return Err(OcspRequestLimitReached);
    }

    let Some(mut workflow) = prepare_ocsp_acquisition(certs, subject_index) else {
        return Ok(None);
    };

    loop {
        match workflow.advance() {
            Ok(Step::Complete) => {
                return match workflow.finish() {
                    Ok(response) => Ok(response.map(|response| response.into_der())),
                    Err(error) => {
                        log::error!("OCSP acquisition workflow failed: {error}");
                        Ok(None)
                    }
                };
            }
            Ok(Step::AwaitHost) => {}
            Err(AcquisitionError::RequestLimitReached) => {
                return Err(OcspRequestLimitReached);
            }
            result => {
                log::error!("Unexpected OCSP acquisition workflow step: {result:?}");
                return Ok(None);
            }
        }

        let Some(operation) = workflow.outstanding_requests().first() else {
            log::error!("OCSP acquisition workflow has no host request");
            return Ok(None);
        };

        let id = operation.id;
        let reply = if matches!(operation.kind, AcquisitionRequest::HttpGet(_))
            && *remaining_requests == 0
        {
            AcquisitionReply::Http(Err(FetchFailure::RequestLimitReached))
        } else {
            if matches!(operation.kind, AcquisitionRequest::HttpGet(_)) {
                *remaining_requests -= 1;
            }

            if _sync {
                resolve_ocsp_request(&operation.kind, context)
            } else {
                resolve_ocsp_request_async(&operation.kind, context).await
            }
        };

        if let Err(error) = workflow.fulfill(id, reply) {
            log::error!("Could not fulfill OCSP acquisition request: {error}");
            return Ok(None);
        }
    }
}

#[async_generic]
pub(crate) fn resolve_ocsp_request(
    request: &AcquisitionRequest,
    context: &Context,
) -> AcquisitionReply {
    match request {
        AcquisitionRequest::Progress { step, total } => AcquisitionReply::Continue(
            context
                .check_progress(ProgressPhase::FetchingOCSP, *step, *total)
                .is_ok(),
        ),
        AcquisitionRequest::HttpGet(request) => {
            let mut request = request.clone();
            request
                .extensions_mut()
                .insert(MaxResponseBodySize(MAX_OCSP_RESPONSE_SIZE as u64));

            let response = if _sync {
                context.resolver().http_resolve(request)
            } else {
                context.resolver_async().http_resolve_async(request).await
            };

            let response = response.and_then(|response| {
                let (parts, body) = response.into_parts();
                let bytes = if parts.status == 200 {
                    read_ocsp_response(body)?
                } else {
                    Vec::new()
                };

                Ok(http::Response::from_parts(parts, bytes))
            });

            AcquisitionReply::Http(response.map_err(|error| match error {
                HttpResolverError::ResponseTooLarge => {
                    log::warn!(
                        "OCSP response exceeds the {MAX_OCSP_RESPONSE_SIZE}-byte fetch limit"
                    );

                    FetchFailure::ResponseTooLarge
                }
                error => {
                    log::debug!("Could not fetch OCSP response: {error}");
                    FetchFailure::Transport
                }
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use std::{
        io::{self, Cursor, Read},
        sync::{Arc, Mutex},
    };

    use der::Encode;
    use http::{Request, Response};
    use x509_cert::{
        attr::AttributeTypeAndValue,
        der::{
            asn1::{Any, ObjectIdentifier, OctetString, Utf8StringRef},
            Decode as DerDecode, Encode as DerEncode,
        },
        name::{RdnSequence, RelativeDistinguishedName},
        Certificate,
    };

    use super::*;
    use crate::{
        crypto::{cert_chain_pem_to_der, tests::ocsp::asn1::OcspRequest},
        http::{HttpResolverError, SyncHttpResolver},
    };

    // [leaf(AIA=leaf-ocsp.test), issuing CA(AIA=ca-ocsp.test), root].
    fn ca_chain() -> Vec<Vec<u8>> {
        let pem = include_bytes!("../../../tests/fixtures/crypto/ocsp/ocsp_ca_chain.pem");
        cert_chain_pem_to_der(pem).unwrap()
    }

    type ComposedWorkflow =
        CoroutineWorkflow<CheckingAcquisitionRequest, CheckingOutcome, ProtocolError>;

    fn reply_to_composed(
        workflow: &mut ComposedWorkflow,
        reply: impl FnOnce(&CheckingAcquisitionRequest) -> CheckingAcquisitionReply,
    ) {
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        assert_eq!(workflow.outstanding_requests()[0].id, id);
        let reply = reply(&workflow.outstanding_requests()[0].kind);
        workflow.fulfill(id, reply).unwrap();
    }

    fn composed_progress(workflow: &mut ComposedWorkflow, expected: (u32, u32), permit: bool) {
        reply_to_composed(workflow, |request| {
            let CheckingAcquisitionRequest::Acquisition(AcquisitionRequest::Progress {
                step,
                total,
            }) = request
            else {
                panic!("expected progress, got {request:?}");
            };
            assert_eq!((*step, *total), expected);
            CheckingAcquisitionReply::Acquisition(AcquisitionReply::Continue(permit))
        });
    }

    fn composed_http(workflow: &mut ComposedWorkflow, expected_uri: &str, status: u16) {
        reply_to_composed(workflow, |request| {
            let CheckingAcquisitionRequest::Acquisition(AcquisitionRequest::HttpGet(request)) =
                request
            else {
                panic!("expected HTTP, got {request:?}");
            };
            assert_eq!(request.uri().to_string(), expected_uri);
            CheckingAcquisitionReply::Acquisition(AcquisitionReply::Http(Ok(
                http::Response::builder()
                    .status(status)
                    .body(vec![1, 2, 3])
                    .unwrap(),
            )))
        });
    }

    fn composed_check(workflow: &mut ComposedWorkflow, expected_index: usize, revoked: bool) {
        reply_to_composed(workflow, |request| {
            let CheckingAcquisitionRequest::Check(CheckingRequest::Check {
                subject_index,
                response,
            }) = request
            else {
                panic!("expected checking, got {request:?}");
            };
            assert_eq!(*subject_index, expected_index);
            assert_eq!(response, &[1, 2, 3]);
            CheckingAcquisitionReply::Checked(CheckingReply::Checked { revoked })
        });
    }

    fn expected_uri(chain: &[Vec<u8>], index: usize) -> String {
        let request = &process_ocsp_responders(chain, index).unwrap()[0];
        request.url.join(&request.request_str).unwrap().to_string()
    }

    #[test]
    fn composed_transcript_suspends_through_acquisition_and_checks_issuer_before_leaf() {
        let chain = chain_with_responders(2);
        for issuer_revoked in [false, true] {
            let mut workflow = checking_acquisition(chain.clone(), 3);
            composed_progress(&mut workflow, (1, 1), true);
            composed_http(&mut workflow, &expected_uri(&chain, 1), 200);
            composed_check(&mut workflow, 1, issuer_revoked);

            if !issuer_revoked {
                composed_progress(&mut workflow, (1, 2), true);
                composed_http(&mut workflow, &expected_uri(&chain, 0), 404);
                composed_progress(&mut workflow, (2, 2), true);
                composed_http(&mut workflow, &expected_uri(&chain, 0), 200);
                composed_check(&mut workflow, 0, false);
            }

            assert_eq!(workflow.advance().unwrap(), Step::Complete);
            assert_eq!(
                workflow.finish().unwrap(),
                if issuer_revoked {
                    CheckingOutcome::IssuerRevoked { subject_index: 1 }
                } else {
                    CheckingOutcome::LeafChecked
                }
            );
        }
    }

    #[test]
    fn composed_budget_spans_issuer_leaf_and_fallback_without_eager_parsing() {
        let chain = chain_with_responders(2);
        for limit in 0..=3 {
            let mut workflow = checking_acquisition(chain.clone(), limit);
            let mut calls = 0;
            let mut progress = Vec::new();
            while workflow.advance().unwrap() == Step::AwaitHost {
                reply_to_composed(&mut workflow, |request| match request {
                    CheckingAcquisitionRequest::Acquisition(AcquisitionRequest::Progress {
                        step,
                        total,
                    }) => {
                        progress.push((*step, *total));
                        CheckingAcquisitionReply::Acquisition(AcquisitionReply::Continue(true))
                    }
                    CheckingAcquisitionRequest::Acquisition(AcquisitionRequest::HttpGet(
                        request,
                    )) => {
                        assert_eq!(
                            request.uri().to_string(),
                            expected_uri(&chain, if calls == 0 { 1 } else { 0 })
                        );
                        calls += 1;
                        CheckingAcquisitionReply::Acquisition(AcquisitionReply::Http(Ok(
                            http::Response::builder()
                                .status(404)
                                .body(Vec::new())
                                .unwrap(),
                        )))
                    }
                    request => panic!("unexpected request: {request:?}"),
                });
            }

            assert_eq!(calls, limit);
            assert_eq!(
                workflow.finish().unwrap(),
                match limit {
                    0 => CheckingOutcome::RequestLimitReached { subject_index: 1 },
                    1 | 2 => CheckingOutcome::RequestLimitReached { subject_index: 0 },
                    _ => CheckingOutcome::LeafUnavailable,
                }
            );
            assert_eq!(
                progress,
                match limit {
                    0 => vec![],
                    1 => vec![(1, 1)],
                    _ => vec![(1, 1), (1, 2), (2, 2)],
                }
            );
        }

        let mut workflow = checking_acquisition(vec![vec![0]; 3], 0);
        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert_eq!(
            workflow.finish().unwrap(),
            CheckingOutcome::RequestLimitReached { subject_index: 1 }
        );
    }

    #[test]
    fn composed_cancellation_preserves_allowance_for_leaf_and_rejects_wrong_replies() {
        let chain = ca_chain();
        let mut workflow = checking_acquisition(chain.clone(), 1);
        composed_progress(&mut workflow, (1, 1), false);
        composed_progress(&mut workflow, (1, 1), true);

        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let operation = &workflow.outstanding_requests()[0];
        let id = operation.id;
        assert!(workflow
            .fulfill(
                id,
                CheckingAcquisitionReply::Acquisition(AcquisitionReply::Continue(false)),
            )
            .is_err());
        assert_eq!(workflow.outstanding_requests()[0].id, id);

        composed_http(&mut workflow, &expected_uri(&chain, 0), 200);
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;
        assert!(workflow
            .fulfill(
                id,
                CheckingAcquisitionReply::Acquisition(AcquisitionReply::Continue(true)),
            )
            .is_err());
        composed_check(&mut workflow, 0, false);
        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert_eq!(workflow.finish().unwrap(), CheckingOutcome::LeafChecked);
    }

    fn responder_hosts(certs: &[Vec<u8>], subject_index: usize) -> Vec<String> {
        process_ocsp_responders(certs, subject_index)
            .unwrap()
            .iter()
            .filter_map(|r| r.url.host_str().map(|h| h.to_string()))
            .collect()
    }

    #[test]
    fn each_cert_is_queried_against_its_own_responder() {
        let certs = ca_chain();

        // The leaf is queried against its own responder...
        let leaf_hosts = responder_hosts(&certs, 0);
        assert!(leaf_hosts.iter().any(|h| h == "leaf-ocsp.test"));
        assert!(!leaf_hosts.iter().any(|h| h == "ca-ocsp.test"));

        // ...and the issuing CA against its own responder (the fix: previously
        // the CA was never contacted, so a revoked CA went undetected).
        let ca_hosts = responder_hosts(&certs, 1);
        assert!(ca_hosts.iter().any(|h| h == "ca-ocsp.test"));
    }

    #[test]
    fn request_encodes_subject_serial_issuer_hashes_and_null_sha1_parameters() {
        let certs = ca_chain();
        let responder = crate::crypto::tests::ocsp::test_responder::IssuerResponder::new();

        for index in [0, 1] {
            let requests = process_ocsp_responders(&certs, index).unwrap();
            let der = base64::decode(&requests[0].request_str).unwrap();
            let legacy = [
                "MFUwUzBRME8wTTAJBgUrDgMCGgUABBQa2/JoQrMj4aR+VAaKzP+LjQ5Q0QQU+93y+LQMz86adDYZ8PMYY3Z3z3QCFDzSZO5vqh1pggrF+39mB7kE4nJJ",
                "MFUwUzBRME8wTTAJBgUrDgMCGgUABBSLorQ2YQOuwX6j1DOQK9ar1FYeKQQUIheS55pWuyONZIEvwpjp7qYH3h0CFA6XdpoOK5irLSqBCzozE7Wi23MD",
            ];

            assert_eq!(der, base64::decode(legacy[index]).unwrap());

            let variants = |der: &[u8]| {
                let mut trailing = der.to_vec();
                trailing.extend_from_slice(b"trailing");
                assert_eq!(&der[..2], &[0x30, 0x82]);

                let mut nonminimal_length = vec![0x30, 0x83, 0x00];
                nonminimal_length.extend_from_slice(&der[2..]);
                [trailing, nonminimal_length]
            };

            for (subject_variant, subject) in variants(&certs[index]).into_iter().enumerate() {
                for (issuer_variant, issuer) in variants(&certs[index + 1]).into_iter().enumerate()
                {
                    let request = process_ocsp_responders(&[subject.clone(), issuer], 0);

                    if subject_variant == 0 || issuer_variant == 0 {
                        assert!(request.is_none());
                    } else {
                        assert_eq!(
                            base64::decode(&request.unwrap()[0].request_str).unwrap(),
                            der
                        );
                    }
                }
            }

            let request = <OcspRequest as der::Decode>::from_der(&der).unwrap();
            assert!(request.optional_signature.is_none());
            let tbs = request.tbs_request;
            assert!(tbs.requestor_name.is_none());
            assert!(tbs.request_extensions.is_none());
            assert_eq!(tbs.request_list.len(), 1);
            let id = &tbs.request_list[0].req_cert;
            assert_eq!(id.hash_algorithm.oid.to_string(), "1.3.14.3.2.26");
            assert_eq!(
                id.hash_algorithm
                    .parameters
                    .as_ref()
                    .unwrap()
                    .to_der()
                    .unwrap(),
                &[0x05, 0x00]
            );

            let mut basic = responder.basic_response(false);
            basic.tbs_response_data.responses[0].cert_id = id.clone();
            let response_der = responder.delegated_response(basic);
            let verified = contentauth_pki::sdk_compat::verify_ocsp_signature(
                contentauth_pki::ocsp::ParsedOcspResponse::from_der(&response_der).unwrap(),
                &certs[index..],
            )
            .unwrap();

            assert_eq!(
                verified.responses_for_certificate(&certs[index..]).count(),
                1
            );
        }
    }

    #[test]
    fn unsigned_request_der_matches_independent_openssl_encoding() {
        let certs = ca_chain();

        // openssl ocsp -issuer issuer.pem -cert subject.pem -no_nonce -reqout request.der
        let expected = [
            concat!(
                "305530533051304f304d300906052b0e03021a05000414",
                "1adbf26842b323e1a47e54068accff8b8d0e50d10414",
                "fbddf2f8b40ccfce9a743619f0f318637677cf740214",
                "3cd264ee6faa1d69820ac5fb7f6607b904e27249",
            ),
            concat!(
                "305530533051304f304d300906052b0e03021a05000414",
                "8ba2b4366103aec17ea3d433902bd6abd4561e290414",
                "221792e79a56bb238d64812fc298e9eea607de1d0214",
                "0e97769a0e2b98ab2d2a810b3a3313b5a2db7303",
            ),
        ];

        for (index, expected) in expected.into_iter().enumerate() {
            let requests = process_ocsp_responders(&certs, index).unwrap();
            let actual = base64::decode(&requests[0].request_str).unwrap();

            assert_eq!(hex::encode(actual), expected, "certificate {index}");
        }
    }

    #[test]
    fn issuer_name_hash_uses_reencoded_rdn_order_not_received_bytes() {
        let certs = ca_chain();
        let mut issuer = Certificate::from_der(&certs[1]).unwrap();
        let attributes: Vec<_> = ["OCSP issuer A", "OCSP issuer BBB"]
            .into_iter()
            .map(|name| AttributeTypeAndValue {
                oid: ObjectIdentifier::new_unwrap("2.5.4.3"),
                value: Any::encode_from(&Utf8StringRef::new(name).unwrap()).unwrap(),
            })
            .collect();
        let rdn = RelativeDistinguishedName::try_from(attributes).unwrap();
        let reversed = rdn
            .0
            .iter()
            .map(|attribute| attribute.to_der().unwrap())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .flatten()
            .collect::<Vec<_>>();
        issuer.tbs_certificate.subject = RdnSequence(vec![rdn]);

        let canonical_name = issuer.tbs_certificate.subject.to_der().unwrap();
        let reversed_set = crate::crypto::asn1::reconstruct_der_bytes(0x31, &reversed).unwrap();
        let received_name =
            crate::crypto::asn1::reconstruct_der_bytes(0x30, &reversed_set).unwrap();
        assert_ne!(canonical_name, received_name);

        let canonical_issuer = issuer.to_der().unwrap();
        let mut received_issuer = canonical_issuer.clone();
        let name_offset = received_issuer
            .windows(canonical_name.len())
            .position(|window| window == canonical_name)
            .unwrap();
        received_issuer[name_offset..name_offset + canonical_name.len()]
            .copy_from_slice(&received_name);

        let canonical = process_ocsp_responders(&[certs[0].clone(), canonical_issuer], 0).unwrap();
        let received =
            process_ocsp_responders(&[certs[0].clone(), received_issuer.clone()], 0).unwrap();
        assert_eq!(received[0].request_str, canonical[0].request_str);

        let encoded = base64::decode(&received[0].request_str).unwrap();
        let request = <OcspRequest as der::Decode>::from_der(&encoded).unwrap();
        assert!(crate::crypto::ocsp::tests::cert_id_matches_signer(
            &request.tbs_request.request_list[0].req_cert,
            &[certs[0].clone(), received_issuer],
        ));
    }

    #[test]
    fn request_building_rejects_missing_invalid_certificates_and_aia() {
        let certs = ca_chain();
        for chain in [
            vec![vec![], certs[1].clone()],
            vec![certs[0].clone(), vec![]],
        ] {
            assert!(process_ocsp_responders(&chain, 0).is_none());
        }

        assert!(process_ocsp_responders(&[], 0).is_none());
        assert!(process_ocsp_responders(&certs, 2).is_none());
        assert!(process_ocsp_responders(&certs, 3).is_none());
        assert!(process_ocsp_responders(&[vec![0], certs[1].clone()], 0).is_none());
        // The root has no OCSP AIA; supplying an issuer does not invent one.
        assert!(process_ocsp_responders(&[certs[2].clone(), certs[2].clone()], 0).is_none());

        let mut leaf = Certificate::from_der(&certs[0]).unwrap();
        let mut aia = leaf
            .tbs_certificate
            .extensions
            .as_ref()
            .unwrap()
            .iter()
            .find(|e| e.extn_id.to_string() == "1.3.6.1.5.5.7.1.1")
            .unwrap()
            .clone();

        for extensions in [
            vec![aia.clone(), aia.clone()],
            {
                aia.extn_value = OctetString::new(vec![0xff]).unwrap();

                vec![aia.clone()]
            },
            {
                aia.extn_value = OctetString::new(vec![0x30, 0]).unwrap();

                vec![aia]
            },
        ] {
            leaf.tbs_certificate.extensions = Some(extensions);
            let chain = vec![leaf.to_der().unwrap(), certs[1].clone()];

            assert!(process_ocsp_responders(&chain, 0).is_none());

            let (resolver, requests) = resolver(Reply::Bytes);
            let context = Context::new().with_resolver(resolver);

            assert!(fetch_ocsp_response(&chain, 0, &context).is_none());
            assert!(requests.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn requests_share_cert_id_without_reordering_or_deduplicating_valid_aia_urls() {
        let mut certs = ca_chain();
        let mut leaf = Certificate::from_der(&certs[0]).unwrap();
        let extension = leaf
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|extension| extension.extn_id.to_string() == "1.3.6.1.5.5.7.1.1")
            .unwrap();

        let original: Vec<Any> = Vec::from_der(extension.extn_value.as_bytes()).unwrap();
        let mut invalid = original[0].value().to_vec();
        let uri = b"http://leaf-ocsp.test";
        let start = invalid.windows(uri.len()).position(|w| w == uri).unwrap();
        invalid[start..start + uri.len()].fill(b'!');

        let invalid = Any::new(x509_cert::der::Tag::Sequence, invalid).unwrap();
        let mut next = original[0].value().to_vec();
        next[start..start + uri.len()].copy_from_slice(b"http://next-ocsp.test");
        let next = Any::new(x509_cert::der::Tag::Sequence, next).unwrap();
        extension.extn_value = OctetString::new(
            vec![
                invalid.clone(),
                next.clone(),
                original[0].clone(),
                invalid,
                next,
            ]
            .to_der()
            .unwrap(),
        )
        .unwrap();

        certs[0] = leaf.to_der().unwrap();

        assert_eq!(
            responder_hosts(&certs, 0),
            ["next-ocsp.test", "leaf-ocsp.test", "next-ocsp.test"]
        );

        let encoded = process_ocsp_responders(&certs, 0).unwrap();
        assert!(encoded
            .iter()
            .all(|request| request.request_str == encoded[0].request_str));

        let (resolver, requests) = resolver(Reply::Bytes);
        let context = Context::new().with_resolver(resolver);

        assert_eq!(
            fetch_ocsp_response(&certs, 0, &context),
            Some(vec![1, 2, 3])
        );

        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[derive(Clone, Copy)]
    enum Reply {
        Bytes,
        NoLength,
        InvalidLength,
        NonTextLength,
        CombinedLength,
        ConflictingLength,
        ZeroLength,
        ShortLength,
        LongLength,
        HugeLength,
        Chunked,
        NonSuccess,
        TransportError,
        ReadError,
        AtLimit,
        ChunkedAtLimit,
        Oversize,
        ChunkedOversize,
        Infinite,
    }

    const REPLIES: &[Reply] = &[
        Reply::Bytes,
        Reply::NoLength,
        Reply::InvalidLength,
        Reply::NonTextLength,
        Reply::CombinedLength,
        Reply::ConflictingLength,
        Reply::ZeroLength,
        Reply::ShortLength,
        Reply::LongLength,
        Reply::HugeLength,
        Reply::Chunked,
        Reply::NonSuccess,
        Reply::TransportError,
        Reply::ReadError,
        Reply::AtLimit,
        Reply::ChunkedAtLimit,
        Reply::Oversize,
        Reply::ChunkedOversize,
        Reply::Infinite,
    ];

    type RecordedRequests = Arc<Mutex<Vec<Request<Vec<u8>>>>>;

    #[derive(Default)]
    struct ReadStats {
        bytes: usize,
        calls: usize,
        max_buffer: usize,
    }

    struct TestResolver {
        reply: Reply,
        requests: RecordedRequests,
        reads: Arc<Mutex<ReadStats>>,
        later_reply: Option<Reply>,
    }

    struct RecordingReader {
        body: Box<dyn Read>,
        reads: Arc<Mutex<ReadStats>>,
        chunk_size: usize,
        consumed: usize,
    }

    impl Read for RecordingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let mut reads = self.reads.lock().unwrap();
            reads.calls += 1;
            reads.max_buffer = reads.max_buffer.max(buffer.len());
            assert!(buffer.len() <= OCSP_READ_BUFFER_SIZE);
            let count = buffer.len().min(self.chunk_size);
            let count = self.body.read(&mut buffer[..count])?;
            reads.bytes += count;
            self.consumed += count;
            assert!(self.consumed <= MAX_OCSP_RESPONSE_SIZE + 1);
            Ok(count)
        }
    }

    struct BrokenReader;
    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("fixture read failure"))
        }
    }

    impl SyncHttpResolver for TestResolver {
        fn http_resolve(
            &self,
            request: Request<Vec<u8>>,
        ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
            let reply = {
                let mut requests = self.requests.lock().unwrap();
                let reply = if requests.is_empty() {
                    self.reply
                } else {
                    self.later_reply.unwrap_or(self.reply)
                };

                requests.push(request);
                reply
            };

            if matches!(reply, Reply::TransportError) {
                return Err(HttpResolverError::Other("fixture transport failure".into()));
            }

            let mut response = Response::builder().status(if matches!(reply, Reply::NonSuccess) {
                503
            } else {
                200
            });
            response = match reply {
                Reply::Bytes => response.header(header::CONTENT_LENGTH, "3"),
                Reply::InvalidLength => response.header(header::CONTENT_LENGTH, "not-a-number"),
                Reply::NonTextLength => response.header(
                    header::CONTENT_LENGTH,
                    http::HeaderValue::from_bytes(&[0xff]).unwrap(),
                ),
                Reply::CombinedLength => response.header(header::CONTENT_LENGTH, "3, 999999999"),
                Reply::ConflictingLength => response
                    .header(header::CONTENT_LENGTH, "3")
                    .header(header::CONTENT_LENGTH, "999999999"),
                Reply::ZeroLength => response.header(header::CONTENT_LENGTH, "0"),
                Reply::ShortLength => response.header(header::CONTENT_LENGTH, "1"),
                Reply::LongLength => response.header(header::CONTENT_LENGTH, "1000001"),
                Reply::HugeLength => {
                    response.header(header::CONTENT_LENGTH, "18446744073709551615")
                }
                Reply::Chunked | Reply::ChunkedAtLimit | Reply::ChunkedOversize => {
                    response.header(header::TRANSFER_ENCODING, "chunked")
                }
                Reply::Oversize => response.header(header::CONTENT_LENGTH, "3"),
                _ => response,
            };

            let body: Box<dyn Read> = match reply {
                Reply::ReadError => Box::new(BrokenReader),
                Reply::AtLimit | Reply::ChunkedAtLimit => {
                    Box::new(io::repeat(42).take(MAX_OCSP_RESPONSE_SIZE as u64))
                }
                Reply::Oversize | Reply::ChunkedOversize => {
                    Box::new(io::repeat(42).take(MAX_OCSP_RESPONSE_SIZE as u64 + 1))
                }
                Reply::Infinite => Box::new(io::repeat(42)),
                _ => Box::new(Cursor::new(vec![1, 2, 3])),
            };

            let body: Box<dyn Read> = Box::new(RecordingReader {
                body,
                reads: self.reads.clone(),
                chunk_size: match reply {
                    Reply::Chunked => 1,
                    Reply::ChunkedAtLimit | Reply::ChunkedOversize => 1023,
                    _ => OCSP_READ_BUFFER_SIZE,
                },
                consumed: 0,
            });

            Ok(response.body(body).unwrap())
        }
    }

    fn resolver(reply: Reply) -> (TestResolver, RecordedRequests) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        (
            TestResolver {
                reply,
                requests: requests.clone(),
                reads: Arc::new(Mutex::new(ReadStats::default())),
                later_reply: None,
            },
            requests,
        )
    }

    fn assert_fetch_result(reply: Reply, result: Option<Vec<u8>>, reads: &ReadStats) {
        match reply {
            Reply::NonSuccess | Reply::TransportError | Reply::ReadError => {
                assert!(result.is_none());
                assert_eq!(reads.bytes, 0);
            }
            Reply::Oversize | Reply::ChunkedOversize | Reply::Infinite => {
                assert!(result.is_none());
                assert_eq!(reads.bytes, MAX_OCSP_RESPONSE_SIZE + 1);
            }
            Reply::AtLimit | Reply::ChunkedAtLimit => {
                let result = result.unwrap();
                assert_eq!(result.len(), MAX_OCSP_RESPONSE_SIZE);
                assert!(result.iter().all(|byte| *byte == 42));
                assert!(result.capacity() <= MAX_OCSP_RESPONSE_SIZE);
                assert_eq!(reads.bytes, MAX_OCSP_RESPONSE_SIZE);
            }
            _ => {
                let result = result.unwrap();
                assert_eq!(result, [1, 2, 3]);
                assert!(result.capacity() <= OCSP_READ_BUFFER_SIZE);
                assert_eq!(reads.bytes, 3);

                if matches!(reply, Reply::Chunked) {
                    assert_eq!(reads.calls, 4);
                }
            }
        }

        assert!(reads.max_buffer <= OCSP_READ_BUFFER_SIZE);
    }

    #[test]
    fn fetch_transport_status_body_limits_and_request_shape() {
        for &reply in REPLIES {
            let (resolver, requests) = resolver(reply);
            let reads = resolver.reads.clone();
            let context = Context::new().with_resolver(resolver);
            let result = fetch_ocsp_response(&ca_chain(), 0, &context);
            assert_fetch_result(reply, result, &reads.lock().unwrap());

            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].method(), http::Method::GET);
            assert_eq!(requests[0].headers()[header::HOST], "leaf-ocsp.test");
            assert_eq!(
                requests[0]
                    .extensions()
                    .get::<crate::http::RequestTimeout>(),
                Some(&crate::http::RequestTimeout(
                    std::time::Duration::from_secs(10)
                ))
            );
            assert!(requests[0].body().is_empty());
            let request_data = process_ocsp_responders(&ca_chain(), 0).unwrap();
            assert_eq!(
                requests[0].uri().to_string(),
                request_data[0]
                    .url
                    .join(&request_data[0].request_str)
                    .unwrap()
                    .as_str()
            );
        }
    }

    #[test]
    fn cancelled_progress_never_contacts_resolver() {
        let (resolver, requests) = resolver(Reply::Bytes);
        let context = Context::new()
            .with_resolver(resolver)
            .with_progress_callback(|phase, step, total| {
                assert_eq!(phase, ProgressPhase::FetchingOCSP);
                assert_eq!((step, total), (1, 1));
                false
            });
        assert!(fetch_ocsp_response(&ca_chain(), 0, &context).is_none());
        assert!(requests.lock().unwrap().is_empty());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[async_trait::async_trait]
    impl crate::http::AsyncHttpResolver for TestResolver {
        async fn http_resolve_async(
            &self,
            request: Request<Vec<u8>>,
        ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
            self.http_resolve(request)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn async_fetch_obeys_transport_failures_and_cancellation() {
        for &reply in REPLIES {
            let (resolver, requests) = resolver(reply);
            let reads = resolver.reads.clone();
            let context = Context::new().with_resolver_async(resolver);
            let result = fetch_ocsp_response_async(&ca_chain(), 1, &context).await;
            assert_fetch_result(reply, result, &reads.lock().unwrap());

            assert_eq!(
                requests.lock().unwrap()[0].headers()[header::HOST],
                "ca-ocsp.test"
            );
        }

        let (resolver, requests) = resolver(Reply::Bytes);
        let context = Context::new()
            .with_resolver_async(resolver)
            .with_progress_callback(|_, _, _| false);
        assert!(fetch_ocsp_response_async(&ca_chain(), 0, &context)
            .await
            .is_none());
        assert!(requests.lock().unwrap().is_empty());
    }

    fn chain_with_two_responders() -> Vec<Vec<u8>> {
        chain_with_responders(2)
    }

    fn chain_with_responders(count: usize) -> Vec<Vec<u8>> {
        let mut certs = ca_chain();
        let mut leaf = Certificate::from_der(&certs[0]).unwrap();
        let extension = leaf
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|extension| extension.extn_id.to_string() == "1.3.6.1.5.5.7.1.1")
            .unwrap();

        // Fetching parses AIA without checking the certificate's signature.
        let responders = Vec::<Any>::from_der(extension.extn_value.as_bytes()).unwrap();
        let responders = vec![responders[0].clone(); count];
        extension.extn_value = OctetString::new(responders.to_der().unwrap()).unwrap();
        certs[0] = leaf.to_der().unwrap();
        assert_eq!(process_ocsp_responders(&certs, 0).unwrap().len(), count);
        certs
    }

    #[test]
    fn request_budget_bounds_fallbacks_and_is_not_replenished_between_subjects() {
        let certs = chain_with_responders(17);

        for reply in [Reply::NonSuccess, Reply::Oversize] {
            for limit in [0, 1, 2, 16] {
                let (resolver, requests) = resolver(reply);
                let context = Context::new().with_resolver(resolver);
                let mut remaining = limit;
                assert!(
                    fetch_ocsp_response_with_budget(&certs, 0, &context, &mut remaining).is_err()
                );

                assert_eq!(remaining, 0);
                assert_eq!(requests.lock().unwrap().len(), limit);

                assert!(
                    fetch_ocsp_response_with_budget(&certs, 1, &context, &mut remaining).is_err()
                );

                assert_eq!(requests.lock().unwrap().len(), limit);
            }
        }

        let (resolver, requests) = resolver(Reply::NonSuccess);
        let context = Context::new().with_resolver(resolver);
        assert!(fetch_ocsp_response(&certs, 0, &context).is_none());
        assert_eq!(requests.lock().unwrap().len(), 16);
    }

    #[test]
    fn final_permitted_request_can_succeed_and_cancellation_does_not_spend_budget() {
        for cancel in [false, true] {
            let (mut resolver, requests) = resolver(Reply::NonSuccess);
            resolver.later_reply = Some(Reply::Bytes);
            let context = Context::new()
                .with_resolver(resolver)
                .with_progress_callback(move |_, _, _| !cancel);
            let mut remaining = 2;
            let response = fetch_ocsp_response_with_budget(
                &chain_with_two_responders(),
                0,
                &context,
                &mut remaining,
            )
            .unwrap();

            assert_eq!(response, if cancel { None } else { Some(vec![1, 2, 3]) });
            assert_eq!(remaining, if cancel { 2 } else { 0 });
            assert_eq!(requests.lock().unwrap().len(), if cancel { 0 } else { 2 });
        }
    }

    #[test]
    fn oversize_response_falls_back_to_next_responder_and_honors_cancellation() {
        let certs = chain_with_two_responders();

        for cancel in [false, true] {
            let (mut resolver, requests) = resolver(Reply::Oversize);
            resolver.later_reply = Some(Reply::Bytes);
            let context = Context::new()
                .with_resolver(resolver)
                .with_progress_callback(move |_, step, total| {
                    assert_eq!(total, 2);
                    !cancel || step == 1
                });

            let result = fetch_ocsp_response(&certs, 0, &context);
            assert_eq!(result, if cancel { None } else { Some(vec![1, 2, 3]) });
            assert_eq!(requests.lock().unwrap().len(), if cancel { 1 } else { 2 });
        }
    }

    #[test]
    fn first_usable_responder_keeps_precedence() {
        let (mut resolver, requests) = resolver(Reply::Bytes);
        resolver.later_reply = Some(Reply::Oversize);
        let context = Context::new().with_resolver(resolver);
        assert_eq!(
            fetch_ocsp_response(&chain_with_two_responders(), 0, &context),
            Some(vec![1, 2, 3])
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn scheduled_fetch_bounds_an_oversized_response_and_falls_back() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// The first responder streams a body far past the limit; the second answers.
        struct Responders(AtomicUsize, Arc<AtomicUsize>);

        struct Counted(io::Take<io::Repeat>, Arc<AtomicUsize>);

        impl Read for Counted {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1.fetch_add(n, Ordering::SeqCst);
                Ok(n)
            }
        }

        impl SyncHttpResolver for Responders {
            fn http_resolve(
                &self,
                _request: Request<Vec<u8>>,
            ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
                let body: Box<dyn Read> = if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                    let oversized = io::repeat(42).take(16 * MAX_OCSP_RESPONSE_SIZE as u64);
                    Box::new(Counted(oversized, Arc::clone(&self.1)))
                } else {
                    Box::new(Cursor::new(vec![1, 2, 3]))
                };
                Ok(Response::new(body))
            }
        }

        let read = Arc::new(AtomicUsize::new(0));
        let scheduler = crate::http::RequestScheduler::new(std::num::NonZeroUsize::MIN).unwrap();
        let context = Context::new()
            .with_resolver(Responders(AtomicUsize::new(0), Arc::clone(&read)))
            .with_request_scheduler(scheduler);

        let result = fetch_ocsp_response(&chain_with_two_responders(), 0, &context);
        assert_eq!(result, Some(vec![1, 2, 3]));
        assert_eq!(read.load(Ordering::SeqCst), MAX_OCSP_RESPONSE_SIZE + 1);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn async_oversize_response_falls_back_and_honors_cancellation() {
        let certs = chain_with_two_responders();

        for cancel in [false, true] {
            let (mut resolver, requests) = resolver(Reply::Oversize);
            resolver.later_reply = Some(Reply::Bytes);
            let context = Context::new()
                .with_resolver_async(resolver)
                .with_progress_callback(move |_, step, total| {
                    assert_eq!(total, 2);
                    !cancel || step == 1
                });

            let result = fetch_ocsp_response_async(&certs, 0, &context).await;
            assert_eq!(result, if cancel { None } else { Some(vec![1, 2, 3]) });
            assert_eq!(requests.lock().unwrap().len(), if cancel { 1 } else { 2 });
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn async_first_usable_responder_keeps_precedence() {
        let (mut resolver, requests) = resolver(Reply::Bytes);
        resolver.later_reply = Some(Reply::Oversize);
        let context = Context::new().with_resolver_async(resolver);
        assert_eq!(
            fetch_ocsp_response_async(&chain_with_two_responders(), 0, &context).await,
            Some(vec![1, 2, 3])
        );
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn bounded_reader_reports_typed_overflow_and_retries_interrupted_reads() {
        assert_eq!(MAX_OCSP_RESPONSE_SIZE, 1_000_000);
        assert_eq!(OCSP_READ_BUFFER_SIZE, 8192);
        assert!(matches!(
            read_ocsp_response(io::repeat(42)),
            Err(HttpResolverError::ResponseTooLarge)
        ));

        struct InterruptedReader(bool);

        impl Read for InterruptedReader {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                if !self.0 {
                    self.0 = true;
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    io::empty().read(buffer)
                }
            }
        }

        assert!(read_ocsp_response(InterruptedReader(false))
            .unwrap()
            .is_empty());
        assert!(matches!(
            read_ocsp_response(BrokenReader),
            Err(HttpResolverError::Io(_))
        ));
    }
}
