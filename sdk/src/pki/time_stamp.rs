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

//! Functions for working with [RFC 3161] time stamp service providers.
//!
//! SDK context, retry policy, trust decisions, and reporting remain here;
//! reusable timestamp mechanics are supplied by `contentauth_pki`.
//!
//! # Migrating from `crypto::time_stamp`
//!
//! Replace `c2pa::crypto::time_stamp` imports with `c2pa::pki::time_stamp`.
//! The old public paths directly reexport these items, preserving type identity,
//! provider implementations, error conversions, and behavior. Those aliases are
//! deprecated in 0.93.0 for removal in 0.94.0 (mid-March 2027).
//! The already deprecated request-message and certificate-lookup helpers remain
//! only in `crypto::time_stamp`, with their separate replacement guidance.
//!
//! [RFC 3161]: https://www.ietf.org/rfc/rfc3161.txt

use std::time::Duration;

use async_generic::async_generic;
use async_trait::async_trait;
use bcder::{decode::Constructed, encode::Values};
use contentauth_pki::{
    sdk_compat::verified_timestamp_info,
    timestamp::{
        acquisition::{acquire_with_body, AcquisitionError, AcquisitionReply, AcquisitionRequest},
        verification::{
            signer_certificate_from_token, ParsedTimestamp, VerificationError,
            VerificationErrorKind, VerificationStage,
        },
    },
    MAX_RESPONSE_BYTES,
};
use contentauth_sans_io_core::{
    CoroutineWorkflow, Host, Nested, ProtocolError, Request, Step, Workflow,
};
use http::header;
use rand::RngExt;
use thiserror::Error;

use crate::{
    context::Context,
    crypto::asn1::rfc3161::{TimeStampReq, TstInfo},
    http::{HttpResolverError, MaxResponseBodySize, RequestTimeout},
    log_item,
    maybe_send_sync::MaybeSync,
    pki::x509::{CertificateInput, CertificateRole, CertificateTrustPolicy, TrustAnchorType},
    status_tracker::StatusTracker,
    validation_status::{
        TIMESTAMP_MALFORMED, TIMESTAMP_MISMATCH, TIMESTAMP_OUTSIDE_VALIDITY, TIMESTAMP_TRUSTED,
        TIMESTAMP_UNTRUSTED, TIMESTAMP_VALIDATED,
    },
};

/// Describes errors that can occur when requesting or verifying an [RFC 3161]
/// time stamp.
///
/// Additional failure variants may be introduced; downstream matches must
/// include a wildcard arm.
///
/// [RFC 3161]: https://www.ietf.org/rfc/rfc3161.txt
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TimeStampError {
    /// The time stamp uses a certificate that was not valid at the time of
    /// signing.
    ///
    /// This typically occurs when the certificate is used beyond its period of
    /// validity, but may also occur when the certificate has not yet become
    /// valid.
    #[error("time stamp has an expired certificate")]
    ExpiredCertificate,

    /// The time stamp in the signature did not match the signed data.
    #[error("time stamp does not match data")]
    InvalidData,

    /// The time stamp uses an unsupported signing or hash algorithm.
    #[error("time stamp contains an unsupported algorithm")]
    UnsupportedAlgorithm,

    /// The time stamp authority is not on trust list
    #[error("time stamp authority is untrusted")]
    Untrusted,

    /// An error was encountered when decoding the time stamp response.
    #[error("decode error ({0})")]
    DecodeError(String),

    /// An I/O error occurred while processing the HTTPS time stamp response.
    #[error(transparent)]
    IoError(#[from] std::io::Error),

    /// The time stamp service did not respond with the same nonce as provided.
    #[error("nonce mismatch")]
    NonceMismatch,

    /// The time stamp service responded with an error condition.
    #[error("service responded with an HTTP error (status = {0}, content-type = {1:?})")]
    HttpErrorResponse(u16, Option<String>),

    /// Unable to complete the HTTPS time stamp request.
    ///
    /// This error should be used _only_ if no response is received from the
    /// time stamp service. Any error response from the service should be
    /// described using `HttpRequestError`.
    #[error("unable to complete HTTP request ({0})")]
    HttpConnectionError(String),

    /// An unexpected internal error occurred while requesting the time stamp
    /// response.
    #[error("internal error ({0})")]
    InternalError(String),

    /// An error occurred while resolving the http request.
    #[error(transparent)]
    HttpResolverError(#[from] HttpResolverError),

    /// The timestamp response exceeded the 1,000,000-byte acquisition limit.
    #[error("timestamp response exceeds 1000000 bytes")]
    ResponseTooLarge,
}

impl From<AcquisitionError> for TimeStampError {
    fn from(error: AcquisitionError) -> Self {
        match error {
            AcquisitionError::Protocol(error) => Self::InternalError(error.to_string()),
            AcquisitionError::InvalidRequest(error) => Self::InternalError(error),

            AcquisitionError::HttpRequestError(error) => {
                Self::HttpResolverError(HttpResolverError::Http(error))
            }

            AcquisitionError::DecodeError(error) => Self::DecodeError(error),

            AcquisitionError::HttpErrorResponse(response) => {
                let content_type = response
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);

                Self::HttpErrorResponse(response.status(), content_type)
            }

            AcquisitionError::Transport(error) => Self::HttpConnectionError(error),
            AcquisitionError::NonceMismatch => Self::NonceMismatch,
            AcquisitionError::ResponseTooLarge => Self::ResponseTooLarge,
            error => {
                Self::InternalError(format!("unrecognized timestamp acquisition error: {error}"))
            }
        }
    }
}

impl From<VerificationError> for TimeStampError {
    fn from(error: VerificationError) -> Self {
        match error.kind {
            VerificationErrorKind::DecodeError(message) => Self::DecodeError(message),

            VerificationErrorKind::InvalidData | VerificationErrorKind::NoMatchingCertificate => {
                Self::InvalidData
            }

            VerificationErrorKind::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            VerificationErrorKind::SignatureMismatch => Self::Untrusted,

            kind => Self::InternalError(format!(
                "unrecognized timestamp verification error: {kind}; stage: {:?}; {}",
                error.stage, error.diagnostic
            )),
        }
    }
}

/// A `TimeStampProvider` implementation can contact a [RFC 3161] time stamp
/// service and generate a corresponding time stamp for a specific piece of
/// data.
///
/// [RFC 3161]: https://datatracker.ietf.org/doc/html/rfc3161
pub trait TimeStampProvider {
    /// Return the URL for time stamp service.
    fn time_stamp_service_url(&self) -> Option<String> {
        None
    }

    /// Additional request headers to pass to the time stamp service.
    ///
    /// IMPORTANT: You should not include the "Content-type" header here.
    /// That is provided by default.
    fn time_stamp_request_headers(&self) -> Option<Vec<(String, String)>> {
        None
    }

    /// Generate the request body for the HTTPS request to the time stamp
    /// service.
    fn time_stamp_request_body(&self, message: &[u8]) -> Result<Vec<u8>, TimeStampError> {
        default_timestamp_request_body(message)
    }

    /// Request a [RFC 3161] time stamp over an arbitrary data packet.
    ///
    /// The default implementation will send the request to the URL
    /// provided by [`Self::time_stamp_service_url()`], if any.
    ///
    /// [RFC 3161]: https://datatracker.ietf.org/doc/html/rfc3161
    ///
    /// Uses the caller's resolver, network policy, and time-stamp request settings from `context`.
    fn send_time_stamp_request(
        &self,
        message: &[u8],
        context: &Context,
    ) -> Option<Result<Vec<u8>, TimeStampError>> {
        if let Some(url) = self.time_stamp_service_url() {
            if let Ok(body) = self.time_stamp_request_body(message) {
                let headers: Option<Vec<(String, String)>> = self.time_stamp_request_headers();

                return Some(default_rfc3161_request(
                    &url, headers, &body, message, context,
                ));
            }
        }

        None
    }
}

/// An `AsyncTimeStampProvider` implementation can contact a [RFC 3161] time
/// stamp service and generate a corresponding time stamp for a specific piece
/// of data.
///
/// This is identical to [`TimeStampProvider`] except for performing its work
/// asynchronously.
///
/// [RFC 3161]: https://datatracker.ietf.org/doc/html/rfc3161
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
pub trait AsyncTimeStampProvider: MaybeSync {
    /// Return the URL for time stamp service.
    fn time_stamp_service_url(&self) -> Option<String> {
        None
    }

    /// Additional request headers to pass to the time stamp service.
    ///
    /// IMPORTANT: You should not include the "Content-type" header here.
    /// That is provided by default.
    fn time_stamp_request_headers(&self) -> Option<Vec<(String, String)>> {
        None
    }

    /// Generate the request body for the HTTPS request to the time stamp
    /// service.
    fn time_stamp_request_body(&self, message: &[u8]) -> Result<Vec<u8>, TimeStampError> {
        default_timestamp_request_body(message)
    }

    /// Request a [RFC 3161] time stamp over an arbitrary data packet.
    ///
    /// The default implementation will send the request to the URL
    /// provided by [`Self::time_stamp_service_url()`], if any.
    ///
    /// [RFC 3161]: https://datatracker.ietf.org/doc/html/rfc3161
    /// Uses the caller's resolver, network policy, and timeout settings from `context`.
    /// Request-body generation and transport failures are returned as
    /// `Some(Err(_))`, not treated as disabled timestamping.
    async fn send_time_stamp_request(
        &self,
        message: &[u8],
        context: &Context,
    ) -> Option<Result<Vec<u8>, TimeStampError>> {
        if let Some(url) = self.time_stamp_service_url() {
            return Some(match self.time_stamp_request_body(message) {
                Ok(body) => {
                    let headers = self.time_stamp_request_headers();

                    default_rfc3161_request_async(&url, headers, &body, message, context).await
                }

                Err(error) => Err(error),
            });
        }

        None
    }
}

pub(crate) fn default_timestamp_request_body(data: &[u8]) -> Result<Vec<u8>, TimeStampError> {
    let mut random = [0u8; 8];
    rand::rng().fill(&mut random);

    let nonce = contentauth_pki::timestamp::acquisition::Nonce::new(u64::from_le_bytes(random));

    contentauth_pki::timestamp::acquisition::request_body(data, nonce).map_err(Into::into)
}

/// Request an [RFC 3161] time stamp for a given piece of data from a timestamp
/// provider.
///
/// If successful, responds with the raw bytestream of the response.
///
/// [RFC 3161]: https://datatracker.ietf.org/doc/html/rfc3161
#[async_generic]
pub fn default_rfc3161_request(
    url: &str,
    headers: Option<Vec<(String, String)>>,
    data: &[u8],
    message: &[u8],
    context: &Context,
) -> Result<Vec<u8>, TimeStampError> {
    let request = Constructed::decode(
        bcder::decode::SliceSource::new(data),
        bcder::Mode::Der,
        TimeStampReq::take_from,
    )
    .map_err(|_err| {
        TimeStampError::InternalError("failure to decode Constructed TimeStampReq".to_string())
    })?;

    let ts = if _sync {
        time_stamp_request_http_with_retries(url, headers, &request, context)?
    } else {
        time_stamp_request_http_async(url, headers, &request, context).await?
    };

    let mut local_log = StatusTracker::default();
    let ctp = CertificateTrustPolicy::passthrough();

    // Make sure the time stamp is valid before we return it.
    if _sync {
        verify_time_stamp(&ts, message, &ctp, &mut local_log, false)?;
    } else {
        verify_time_stamp_async(&ts, message, &ctp, &mut local_log, false).await?;
    }

    Ok(ts)
}

/// Sends a blocking time-stamp request, and sends it again after a transient failure.
///
/// The number of attempts and the pause between them come from the context's settings
/// ([`Core::time_stamp_request_attempts`], [`Core::time_stamp_retry_delay_in_ms`]). Only the
/// blocking path retries on native and WASI targets. The workflow yields delays to
/// this host, which sleeps, and exposes acquisition's HTTP requests through the
/// same workflow. Async and browser WASM requests remain single-attempt.
///
/// [`Core::time_stamp_request_attempts`]: crate::settings::Core::time_stamp_request_attempts
/// [`Core::time_stamp_retry_delay_in_ms`]: crate::settings::Core::time_stamp_retry_delay_in_ms
fn time_stamp_request_http_with_retries(
    url: &str,
    headers: Option<Vec<(String, String)>>,
    timestamp_request: &TimeStampReq,
    context: &Context,
) -> Result<Vec<u8>, TimeStampError> {
    #[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
    let core = &context.settings().core;
    #[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
    let attempts = core.time_stamp_request_attempts.max(1);
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    let attempts = 1;
    #[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
    let delay = Duration::from_millis(core.time_stamp_retry_delay_in_ms);
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    let delay = Duration::ZERO;

    drive_timestamp(
        retry_workflow(
            attempts,
            delay,
            timestamp_http_request(url, headers, timestamp_request)?,
        ),
        context,
    )
}

/// SDK retry policy composed with PKI acquisition, exposing only host effects.
#[derive(Clone, Debug)]
enum RetryRequest {
    Http(AcquisitionRequest),
    Delay(Duration),
}

enum RetryReply {
    Http(Result<http::Response<Vec<u8>>, TimeStampError>),
    Delayed,
}

impl std::fmt::Debug for RetryReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(Ok(response)) => formatter
                .debug_struct("HttpResponse")
                .field("status", &response.status())
                .field("body_len", &response.body().len())
                .finish_non_exhaustive(),
            Self::Http(Err(_)) => formatter.write_str("HttpFailure { .. }"),
            Self::Delayed => formatter.write_str("Delayed"),
        }
    }
}

impl Request for RetryRequest {
    type Reply = RetryReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::Http(request) => request.expected_reply(),
            Self::Delay(_) => "elapsed timestamp retry delay",
        }
    }

    fn accepts(&self, reply: &Self::Reply) -> bool {
        matches!(
            (self, reply),
            (Self::Http(_), RetryReply::Http(_)) | (Self::Delay(_), RetryReply::Delayed)
        )
    }
}

fn retry_protocol_error(error: ProtocolError) -> TimeStampError {
    TimeStampError::InternalError(error.to_string())
}

/// Acquisition success is not timestamp verification or trust acceptance.
///
/// Keep the domain result as output so the coroutine engine does not replace a
/// typed SDK error with its textual workflow-failure diagnostic.
fn retry_workflow(
    attempts: u32,
    mut delay: Duration,
    request: http::Request<Vec<u8>>,
) -> CoroutineWorkflow<RetryRequest, Result<Vec<u8>, TimeStampError>, ProtocolError> {
    CoroutineWorkflow::new(move |host| async move {
        let attempts = attempts.max(1);
        let mut attempt = 1;

        loop {
            host.set_phase("Timestamp acquisition");

            let result = acquire_timestamp(&host, &request).await;

            match result {
                Err(error) if attempt < attempts && is_transient(&error) => {
                    if !delay.is_zero() {
                        host.set_phase("Timestamp retry delay");

                        host.ask(RetryRequest::Delay(delay), |id, reply| match reply {
                            RetryReply::Delayed => Ok(()),

                            _ => Err(ProtocolError::ReplyMismatch {
                                id,
                                expected: "elapsed timestamp retry delay",
                            }),
                        })
                        .await?;
                    }

                    delay = delay.saturating_mul(2);
                    attempt += 1;
                }

                result => return Ok(result),
            }
        }
    })
}

async fn acquire_timestamp(
    host: &Host<RetryRequest>,
    request: &http::Request<Vec<u8>>,
) -> Result<Vec<u8>, TimeStampError> {
    let mut acquisition: Nested<_, RetryRequest> = Nested::new(acquire_with_body(
        request.uri().clone(),
        request.headers().clone(),
        request.body(),
    )?);

    while let Some(operation) = acquisition.next().await? {
        host.set_phase(acquisition.phase());

        // Keep SDK resolver/read errors typed instead of converting them to the
        // acquisition vocabulary's textual transport failure.
        let response = host
            .ask(
                RetryRequest::Http(operation.kind),
                |id, reply| match reply {
                    RetryReply::Http(result) => result,
                    _ => Err(retry_protocol_error(ProtocolError::ReplyMismatch {
                        id,
                        expected: "HTTP response or transport failure",
                    })),
                },
            )
            .await?;

        acquisition.fulfill(operation.id, AcquisitionReply::Http(Ok(response)))?;
    }

    Ok(acquisition.finish()?.into_der())
}

/// Whether another attempt of a time-stamp request may succeed: no answer, a timeout, or an
/// HTTP status that asks to try again later.
fn is_transient(err: &TimeStampError) -> bool {
    match err {
        TimeStampError::HttpErrorResponse(status, _) => {
            matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
        }

        TimeStampError::HttpConnectionError(_) | TimeStampError::IoError(_) => true,
        TimeStampError::HttpResolverError(
            HttpResolverError::Io(_) | HttpResolverError::Other(_),
        ) => true,
        _ => false,
    }
}

fn timestamp_http_request(
    url: &str,
    headers: Option<Vec<(String, String)>>,
    timestamp_request: &TimeStampReq,
) -> Result<http::Request<Vec<u8>>, TimeStampError> {
    let mut body = Vec::new();

    timestamp_request
        .encode_ref()
        .write_encoded(bcder::Mode::Der, &mut body)?;

    let mut request = http::Request::post(url);

    for (name, value) in headers.unwrap_or_default() {
        request = request.header(name, value);
    }

    Ok(request.body(body).map_err(HttpResolverError::Http)?)
}

#[cfg(test)]
fn time_stamp_request_http(
    url: &str,
    headers: Option<Vec<(String, String)>>,
    timestamp_request: &TimeStampReq,
    context: &Context,
) -> Result<Vec<u8>, TimeStampError> {
    drive_timestamp(
        retry_workflow(
            1,
            Duration::ZERO,
            timestamp_http_request(url, headers, timestamp_request)?,
        ),
        context,
    )
}

async fn time_stamp_request_http_async(
    url: &str,
    headers: Option<Vec<(String, String)>>,
    timestamp_request: &TimeStampReq,
    context: &Context,
) -> Result<Vec<u8>, TimeStampError> {
    drive_timestamp_async(
        retry_workflow(
            1,
            Duration::ZERO,
            timestamp_http_request(url, headers, timestamp_request)?,
        ),
        context,
    )
    .await
}

#[async_generic]
fn drive_timestamp(
    mut workflow: CoroutineWorkflow<RetryRequest, Result<Vec<u8>, TimeStampError>, ProtocolError>,
    context: &Context,
) -> Result<Vec<u8>, TimeStampError> {
    loop {
        match workflow.advance().map_err(retry_protocol_error)? {
            Step::Complete => return workflow.finish().map_err(retry_protocol_error)?,
            Step::AwaitHost => {}

            _ => {
                return Err(TimeStampError::InternalError(
                    "unexpected timestamp workflow step".into(),
                ))
            }
        }

        let operation = workflow.outstanding_requests().first().ok_or_else(|| {
            TimeStampError::InternalError("timestamp workflow has no HTTP request".into())
        })?;

        let id = operation.id;
        let reply = match &operation.kind {
            RetryRequest::Http(AcquisitionRequest::HttpPost(request)) => {
                let response = if _sync {
                    resolve_timestamp_http(request.clone(), context)
                } else {
                    resolve_timestamp_http_async(request.clone(), context).await
                };

                RetryReply::Http(response)
            }

            RetryRequest::Delay(delay) => {
                if _sync {
                    if cfg!(all(target_arch = "wasm32", not(target_os = "wasi"))) {
                        return Err(TimeStampError::InternalError(format!(
                            "timestamp retry delay {delay:?} is unsupported in browser WASM"
                        )));
                    }

                    #[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
                    std::thread::sleep(*delay);

                    RetryReply::Delayed
                } else {
                    return Err(TimeStampError::InternalError(format!(
                        "timestamp retry delay {delay:?} is unsupported for the async host"
                    )));
                }
            }
        };

        workflow.fulfill(id, reply).map_err(retry_protocol_error)?;
    }
}

#[async_generic]
fn resolve_timestamp_http(
    mut request: http::Request<Vec<u8>>,
    context: &Context,
) -> Result<http::Response<Vec<u8>>, TimeStampError> {
    use std::io::Read;

    // Let acquisition distinguish an exact-limit body from one-byte overflow,
    // while bounding buffering in the host's optional request scheduler.
    request
        .extensions_mut()
        .insert(MaxResponseBodySize(MAX_RESPONSE_BYTES as u64 + 1));

    request
        .extensions_mut()
        .insert(RequestTimeout(Duration::from_millis(
            context.settings().core.time_stamp_request_timeout_in_ms,
        )));

    let response = if _sync {
        context.resolver().http_resolve(request)?
    } else {
        context.resolver_async().http_resolve_async(request).await?
    };

    let (parts, body) = response.into_parts();

    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());

    let mut bytes = Vec::new();

    // Preserve HTTP-error precedence without reading an error body. Never
    // reserve from Content-Length; one extra byte detects an oversized reply.
    if parts.status == 200 && content_type == Some("application/timestamp-reply") {
        body.take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
    }

    Ok(http::Response::from_parts(parts, bytes))
}

#[cfg(all(test, feature = "openssl", not(target_arch = "wasm32")))]
const TIMESTAMP_OID_STR: &str = "1.3.6.1.5.5.7.3.8";

fn report_crypto_failure(error: &VerificationError, log: &mut StatusTracker) {
    let status = match (&error.stage, &error.kind) {
        (VerificationStage::SignerIdentifier, _) => return,
        (VerificationStage::Certificates | VerificationStage::Signature, _) => TIMESTAMP_UNTRUSTED,
        (VerificationStage::MessageImprint, VerificationErrorKind::UnsupportedAlgorithm) => {
            TIMESTAMP_UNTRUSTED
        }

        (VerificationStage::MessageImprint, _)
        | (VerificationStage::SignedAttributes, VerificationErrorKind::InvalidData) => {
            TIMESTAMP_MISMATCH
        }

        _ => TIMESTAMP_MALFORMED,
    };

    log_item!("", error.diagnostic, "verify_time_stamp")
        .validation_status(status)
        .informational(log);
}

/// Verify timestamp cryptography, temporal validity, and SDK-selected TSA policy.
///
/// The reusable crate supplies authenticated facts, not an accepted signing time.
/// Legacy callers may explicitly skip profile/trust checks as before. Both APIs
/// perform deterministic cryptography synchronously; async does not add I/O.
#[async_generic]
#[allow(deprecated, reason = "Apply SDK-owned TSA trust policy internally.")]
pub fn verify_time_stamp(
    ts: &[u8],
    data: &[u8],
    ctp: &CertificateTrustPolicy,
    validation_log: &mut StatusTracker,
    verify_trust: bool,
) -> Result<TstInfo, TimeStampError> {
    let parsed = ParsedTimestamp::parse(ts).map_err(|error| {
        report_crypto_failure(&error, validation_log);

        // The historical verifier intentionally normalized envelope failures.
        if error.stage == VerificationStage::Envelope {
            TimeStampError::DecodeError("unable to find signed data".into())
        } else {
            error.into()
        }
    })?;

    let mut last_err = TimeStampError::InvalidData;
    let mut current_validation_log = StatusTracker::default();

    for candidate in parsed.verify_signatures() {
        current_validation_log = StatusTracker::default();

        let signed = match candidate {
            Ok(signed) => signed,
            Err(error) => {
                if error.kind != VerificationErrorKind::NoMatchingCertificate {
                    report_crypto_failure(&error, &mut current_validation_log);
                    last_err = error.into();
                }

                continue;
            }
        };

        let common_name: String = signed
            .parsed_signer_certificate()
            .subject_common_names()
            .collect();

        let signing_time = signed.generation_time().unix_timestamp();
        let (not_before, not_after) = signed.signer_validity();
        let accuracy_margin = signed.accuracy_seconds();

        if !(signing_time >= not_before.saturating_sub(accuracy_margin)
            && signing_time <= not_after.saturating_add(accuracy_margin))
        {
            log_item!(
                "",
                "timestamp signer outside of certificate validity",
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_OUTSIDE_VALIDITY)
            .informational(&mut current_validation_log);

            last_err = TimeStampError::ExpiredCertificate;
            continue;
        }

        let verified = match signed.verify_message_imprint(data) {
            Ok(verified) => verified,
            Err(error) => {
                if error.kind == VerificationErrorKind::InvalidData {
                    log_item!(
                        "",
                        format!("timestamp message digest did not match: {}", &common_name),
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_MISMATCH)
                    .informational(&mut current_validation_log);
                } else {
                    report_crypto_failure(&error, &mut current_validation_log);
                }

                last_err = error.into();
                continue;
            }
        };

        log_item!(
            "",
            format!("timestamp message digest matched: {}", &common_name),
            "verify_time_stamp"
        )
        .validation_status(TIMESTAMP_VALIDATED)
        .success(&mut current_validation_log);

        let tst = verified_timestamp_info(&verified);

        // The certificate must be on the trust list to be considered valid.
        if verify_trust {
            // Order certificates from leaf to root before trust validation.
            let candidates = verified.signature().certificate_candidates().map_err(|_| {
                TimeStampError::DecodeError("failed to parse certificates".to_string())
            })?;

            let leaf = contentauth_pki::sdk_compat::legacy_certificate(candidates.leaf().clone());

            let ordered_cert_ders: Vec<_> = candidates
                .certificates()
                .map(|certificate| certificate.certificate_der().to_vec())
                .collect();

            let mut profile_log = StatusTracker::default();

            let profile_result = CertificateRole::TimestampSigner.check_profile(
                CertificateInput::Parsed(&leaf),
                &CertificateTrustPolicy::new(),
                &mut profile_log,
                Some(&tst),
            );

            let profile_failed = profile_result.is_err()
                || profile_log
                    .logged_items()
                    .iter()
                    .any(|item| item.kind == crate::status_tracker::LogKind::Failure);

            // The shared profile checker uses claim-signer failure codes. TSA
            // failures reject only the timestamp (C2PA 2.5, section 14.8.2).
            for item in profile_log.logged_items_mut() {
                item.kind = crate::status_tracker::LogKind::Informational;

                item.validation_status = Some(
                    if item.validation_status.as_deref()
                        == Some(crate::validation_status::SIGNING_CREDENTIAL_EXPIRED)
                    {
                        TIMESTAMP_OUTSIDE_VALIDITY
                    } else {
                        TIMESTAMP_UNTRUSTED
                    }
                    .into(),
                );
            }

            current_validation_log.append(&profile_log);

            if profile_failed {
                log_item!(
                    "",
                    format!("timestamp cert untrusted: {}", &common_name),
                    "verify_time_stamp"
                )
                .validation_status(TIMESTAMP_UNTRUSTED)
                .informational(&mut current_validation_log);

                last_err = TimeStampError::Untrusted;
                continue;
            }

            // Per C2PA §14.4.3, the private credential store applies only to
            // manifest signers, never to time-stamps; drop it before checking
            // timestamp trust so a private entry cannot act as a TSA. C2PA also
            // keeps TSA anchors separate from signer anchors, so restrict the
            // check to TSA anchors - a signer anchor must not vouch for a token.
            let mut ts_ctp = ctp.clone();
            ts_ctp.clear_end_entity_credentials();

            match ts_ctp.check_certificate_trust_for(
                Some(TrustAnchorType::TSA),
                &ordered_cert_ders[0..],
                &ordered_cert_ders[0],
                Some(signing_time),
            ) {
                Err(_) => {
                    log_item!(
                        "",
                        format!("timestamp cert untrusted: {}", &common_name),
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_UNTRUSTED)
                    .informational(&mut current_validation_log);

                    last_err = TimeStampError::Untrusted;
                    continue;
                }

                Ok((_trust_type, trust_uri)) => {
                    log_item!(
                        "",
                        format!(
                            "timestamp cert trusted: {}, trust list: {}",
                            &common_name, &trust_uri
                        ),
                        "verify_time_stamp"
                    )
                    .validation_status(TIMESTAMP_TRUSTED)
                    .set_trust_list_uri(&trust_uri)
                    .success(&mut current_validation_log);

                    validation_log.append(&current_validation_log);
                    return Ok(tst);
                }
            }
        } else {
            // Preserve 1.x compatibility, since there were no trust lists for timestamps.
            log_item!(
                "",
                format!("legacy timestamp cert trusted: {}", &common_name),
                "verify_time_stamp"
            )
            .validation_status(TIMESTAMP_TRUSTED)
            .success(&mut current_validation_log);

            // If we find a valid value, we're done.
            validation_log.append(&current_validation_log);
            return Ok(tst);
        }
    }

    validation_log.append(&current_validation_log);
    Err(last_err)
}

pub(crate) fn tsa_signer_certificate_from_token(
    ts: &[u8],
) -> Result<Option<Vec<u8>>, TimeStampError> {
    signer_certificate_from_token(ts).map_err(Into::into)
}

#[cfg(all(test, feature = "openssl", not(target_arch = "wasm32")))]
fn generalized_time_to_datetime<T: Into<time::OffsetDateTime>>(gt: T) -> time::OffsetDateTime {
    gt.into()
}

#[cfg(test)]
mod error_tests {
    use super::*;

    #[test]
    fn verification_failures_retain_sdk_error_categories_and_details() {
        use contentauth_pki::timestamp::verification::VerificationStage;

        for (kind, expected) in [
            (
                VerificationErrorKind::DecodeError("invalid CMS".into()),
                "decode error (invalid CMS)",
            ),
            (
                VerificationErrorKind::InvalidData,
                "time stamp does not match data",
            ),
            (
                VerificationErrorKind::NoMatchingCertificate,
                "time stamp does not match data",
            ),
            (
                VerificationErrorKind::UnsupportedAlgorithm,
                "time stamp contains an unsupported algorithm",
            ),
            (
                VerificationErrorKind::SignatureMismatch,
                "time stamp authority is untrusted",
            ),
        ] {
            let error = VerificationError {
                stage: VerificationStage::Signature,
                kind,
                diagnostic: "timestamp verification failed",
            };

            assert_eq!(TimeStampError::from(error).to_string(), expected);
        }
    }

    #[test]
    fn acquisition_failures_retain_sdk_error_categories_and_details() {
        use contentauth_sans_io_core::ProtocolError;

        assert!(matches!(
            TimeStampError::from(AcquisitionError::Protocol(ProtocolError::WorkflowNotComplete)),
            TimeStampError::InternalError(message)
                if message == ProtocolError::WorkflowNotComplete.to_string()
        ));

        assert!(matches!(
            TimeStampError::from(AcquisitionError::InvalidRequest("invalid DER".into())),
            TimeStampError::InternalError(message) if message == "invalid DER"
        ));

        assert!(matches!(
            TimeStampError::from(AcquisitionError::DecodeError("invalid CMS".into())),
            TimeStampError::DecodeError(message) if message == "invalid CMS"
        ));

        assert!(matches!(
            TimeStampError::from(AcquisitionError::Transport("host cancelled".into())),
            TimeStampError::HttpConnectionError(message) if message == "host cancelled"
        ));

        assert!(matches!(
            TimeStampError::from(AcquisitionError::NonceMismatch),
            TimeStampError::NonceMismatch
        ));

        assert!(matches!(
            TimeStampError::from(AcquisitionError::ResponseTooLarge),
            TimeStampError::ResponseTooLarge
        ));

        assert!(matches!(
            http::Request::post("bad\nuri")
                .body(Vec::<u8>::new())
                .map_err(AcquisitionError::HttpRequestError)
                .map_err(TimeStampError::from),
            Err(TimeStampError::HttpResolverError(HttpResolverError::Http(
                _
            )))
        ));
    }
}

#[cfg(test)]
mod provider_tests {
    #![allow(clippy::unwrap_used)]

    use bcder::decode::Constructed;
    use sha2::{Digest, Sha256};
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::crypto::asn1::rfc3161::TimeStampReq;

    #[test]
    fn default_request_has_sha256_imprint_nonce_and_certificate_request() {
        for data in [b"".as_slice(), b"payload"] {
            let encoded = default_timestamp_request_body(data).unwrap();

            let request = Constructed::decode(
                encoded.as_slice(),
                bcder::Mode::Der,
                TimeStampReq::take_from,
            )
            .unwrap();

            assert_eq!(request.version, bcder::Integer::from(1));

            assert_eq!(
                request.message_imprint.hash_algorithm.algorithm.to_string(),
                "2.16.840.1.101.3.4.2.1"
            );

            assert_eq!(
                request.message_imprint.hashed_message.to_bytes().as_ref(),
                Sha256::digest(data).as_slice()
            );

            assert!(request.nonce.is_some());
            assert_eq!(request.cert_req, Some(true));
            assert!(request.req_policy.is_none());
            assert!(request.extensions.is_none());
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn default_providers_do_not_request_timestamps_without_a_url() {
        struct DefaultProvider;
        impl TimeStampProvider for DefaultProvider {}
        #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
        impl AsyncTimeStampProvider for DefaultProvider {}

        assert!(TimeStampProvider::time_stamp_service_url(&DefaultProvider).is_none());
        assert!(TimeStampProvider::time_stamp_request_headers(&DefaultProvider).is_none());
        assert!(TimeStampProvider::time_stamp_request_body(&DefaultProvider, b"data").is_ok());

        assert!(TimeStampProvider::send_time_stamp_request(
            &DefaultProvider,
            b"data",
            &crate::Context::new()
        )
        .is_none());

        assert!(AsyncTimeStampProvider::time_stamp_service_url(&DefaultProvider).is_none());
        assert!(AsyncTimeStampProvider::time_stamp_request_headers(&DefaultProvider).is_none());
        assert!(AsyncTimeStampProvider::time_stamp_request_body(&DefaultProvider, b"data").is_ok());

        assert!(AsyncTimeStampProvider::send_time_stamp_request(
            &DefaultProvider,
            b"data",
            &crate::Context::new()
        )
        .await
        .is_none());
    }

    #[c2pa_macros::c2pa_test_async]
    async fn request_body_failure_is_propagated_by_async_provider() {
        struct InvalidBody;
        impl TimeStampProvider for InvalidBody {
            fn time_stamp_service_url(&self) -> Option<String> {
                Some("https://unused.invalid/".into())
            }

            fn time_stamp_request_body(&self, _message: &[u8]) -> Result<Vec<u8>, TimeStampError> {
                Err(TimeStampError::InternalError("test body failure".into()))
            }
        }
        #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
        #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
        impl AsyncTimeStampProvider for InvalidBody {
            fn time_stamp_service_url(&self) -> Option<String> {
                TimeStampProvider::time_stamp_service_url(self)
            }

            fn time_stamp_request_body(&self, message: &[u8]) -> Result<Vec<u8>, TimeStampError> {
                TimeStampProvider::time_stamp_request_body(self, message)
            }
        }

        assert!(TimeStampProvider::send_time_stamp_request(
            &InvalidBody,
            b"data",
            &crate::Context::new()
        )
        .is_none());

        assert!(matches!(
            AsyncTimeStampProvider::send_time_stamp_request(
                &InvalidBody,
                b"data",
                &crate::Context::new()
            )
            .await,
            Some(Err(TimeStampError::InternalError(message))) if message == "test body failure"
        ));
    }
}

#[cfg(test)]
mod request_tests {
    #![allow(clippy::unwrap_used)]

    use std::{
        collections::VecDeque,
        io::{self, Cursor, Read},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    use async_trait::async_trait;
    use http::{Request, Response};
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::{
        crypto::tests::time_stamp::response_der,
        http::{AsyncHttpResolver, SyncHttpResolver},
        pki::time_stamp::default_timestamp_request_body,
    };

    #[derive(Clone)]
    struct FixtureResolver {
        status: u16,
        content_type: Option<&'static str>,
        content_length: Option<&'static str>,
        body: Vec<u8>,
        fail_read: bool,
        fail_resolve: bool,
        bytes_read: Arc<AtomicUsize>,
        expected_body: Option<Vec<u8>>,
    }

    impl FixtureResolver {
        fn new(body: Vec<u8>) -> Self {
            Self {
                status: 200,
                content_type: Some("application/timestamp-reply"),
                content_length: None,
                body,
                fail_read: false,
                fail_resolve: false,
                bytes_read: Arc::new(AtomicUsize::new(0)),
                expected_body: None,
            }
        }

        fn context(self) -> Context {
            Context::new()
                .with_resolver(self.clone())
                .with_resolver_async(self)
        }
    }

    struct BrokenReader;

    impl Read for BrokenReader {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("test read failure"))
        }
    }

    struct CountedReader {
        body: Cursor<Vec<u8>>,
        bytes_read: Arc<AtomicUsize>,
    }

    impl Read for CountedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = self.body.read(buf)?;
            self.bytes_read.fetch_add(count, Ordering::SeqCst);
            Ok(count)
        }
    }

    impl SyncHttpResolver for FixtureResolver {
        fn http_resolve(
            &self,
            request: Request<Vec<u8>>,
        ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri(), "https://tsa.example/");

            assert_eq!(
                request.headers()[header::CONTENT_TYPE],
                "application/timestamp-query"
            );

            assert_eq!(request.headers()["x-test"], "characterization");

            assert!(Constructed::decode(
                request.body().as_slice(),
                bcder::Mode::Der,
                TimeStampReq::take_from
            )
            .is_ok());

            if let Some(expected) = &self.expected_body {
                assert_eq!(request.body(), expected);
            }

            if self.fail_resolve {
                return Err(HttpResolverError::SyncHttpResolverNotImplemented);
            }

            let mut response = Response::builder().status(self.status);

            if let Some(value) = self.content_type {
                response = response.header(header::CONTENT_TYPE, value);
            }

            if let Some(value) = self.content_length {
                response = response.header(header::CONTENT_LENGTH, value);
            }

            let body: Box<dyn Read> = if self.fail_read {
                Box::new(BrokenReader)
            } else {
                Box::new(CountedReader {
                    body: Cursor::new(self.body.clone()),
                    bytes_read: self.bytes_read.clone(),
                })
            };

            Ok(response.body(body).unwrap())
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl AsyncHttpResolver for FixtureResolver {
        async fn http_resolve_async(
            &self,
            request: Request<Vec<u8>>,
        ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
            self.http_resolve(request)
        }
    }

    fn request() -> TimeStampReq {
        Constructed::decode(
            default_timestamp_request_body(b"data").unwrap().as_slice(),
            bcder::Mode::Der,
            TimeStampReq::take_from,
        )
        .unwrap()
    }

    fn headers() -> Option<Vec<(String, String)>> {
        Some(vec![("x-test".into(), "characterization".into())])
    }

    fn timestamp_workflow(
        attempts: u32,
        delay: Duration,
    ) -> CoroutineWorkflow<RetryRequest, Result<Vec<u8>, TimeStampError>, ProtocolError> {
        let body = contentauth_pki::timestamp::acquisition::request_body(
            b"data",
            contentauth_pki::timestamp::acquisition::Nonce::new(42),
        )
        .unwrap();
        let request =
            Constructed::decode(body.as_slice(), bcder::Mode::Der, TimeStampReq::take_from)
                .unwrap();

        retry_workflow(
            attempts,
            delay,
            timestamp_http_request("https://tsa.example/", headers(), &request).unwrap(),
        )
    }

    fn timestamp_reply(status: u16, body: Vec<u8>) -> RetryReply {
        RetryReply::Http(Ok(Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/timestamp-reply")
            .body(body)
            .unwrap()))
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[c2pa_macros::c2pa_test_async]
    async fn scheduler_bounds_timestamp_response_and_retains_typed_errors() {
        for extra in 0..=2 {
            let length = MAX_RESPONSE_BYTES + extra;
            let resolver = FixtureResolver::new(vec![0; length]);
            let scheduler =
                crate::http::RequestScheduler::new(std::num::NonZeroUsize::MIN).unwrap();
            let context = Context::new()
                .with_resolver(resolver)
                .with_request_scheduler(scheduler);

            let sync_result =
                time_stamp_request_http("https://tsa.example/", headers(), &request(), &context);
            let async_result = time_stamp_request_http_async(
                "https://tsa.example/",
                headers(),
                &request(),
                &context,
            )
            .await;

            for result in [sync_result, async_result] {
                match extra {
                    0 => {
                        assert!(matches!(result, Err(TimeStampError::DecodeError(_))))
                    }
                    1 => {
                        assert!(matches!(result, Err(TimeStampError::ResponseTooLarge)));
                    }
                    _ => {
                        assert_eq!(extra, 2);
                        assert!(matches!(
                            result,
                            Err(TimeStampError::HttpResolverError(
                                HttpResolverError::ResponseTooLarge
                            ))
                        ));
                    }
                }
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn malformed_uri_and_headers_keep_typed_errors() {
        let context = FixtureResolver::new(Vec::new()).context();

        for (url, headers) in [
            ("bad\nuri", headers()),
            (
                "https://tsa.example/",
                Some(vec![("bad\nheader".into(), "value".into())]),
            ),
        ] {
            for result in [
                time_stamp_request_http(url, headers.clone(), &request(), &context),
                time_stamp_request_http_async(url, headers, &request(), &context).await,
            ] {
                assert!(matches!(
                    result,
                    Err(TimeStampError::HttpResolverError(HttpResolverError::Http(
                        _
                    )))
                ));
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn status_content_type_decode_and_transport_failures_propagate() {
        let request = request();

        for (status, content_type) in [
            (503, Some("application/timestamp-reply")),
            (201, Some("application/timestamp-reply")),
            (200, Some("application/octet-stream")),
            (200, Some("application/timestamp-reply; charset=binary")),
            (200, None),
        ] {
            let mut resolver = FixtureResolver::new(Vec::new());
            resolver.status = status;
            resolver.content_type = content_type;
            resolver.fail_read = true;
            let context = resolver.context();

            for result in [
                time_stamp_request_http("https://tsa.example/", headers(), &request, &context),
                time_stamp_request_http_async(
                    "https://tsa.example/",
                    headers(),
                    &request,
                    &context,
                )
                .await,
            ] {
                assert!(
                    matches!(result, Err(TimeStampError::HttpErrorResponse(s, c)) if s == status && c.as_deref() == content_type)
                );
            }
        }

        for (read, resolve) in [(false, false), (true, false), (false, true)] {
            let mut resolver = FixtureResolver::new(vec![0]);
            resolver.fail_read = read;
            resolver.fail_resolve = resolve;
            let context = resolver.context();

            for result in [
                time_stamp_request_http("https://tsa.example/", headers(), &request, &context),
                time_stamp_request_http_async(
                    "https://tsa.example/",
                    headers(),
                    &request,
                    &context,
                )
                .await,
            ] {
                assert!(match result {
                    Err(TimeStampError::IoError(_)) => read,
                    Err(TimeStampError::HttpResolverError(_)) => resolve,
                    Err(TimeStampError::DecodeError(_)) => !read && !resolve,
                    _ => false,
                });
            }
        }

        let context = FixtureResolver::new(Vec::new()).context();

        assert!(matches!(
            default_rfc3161_request(
                "https://tsa.example/",
                headers(),
                b"invalid",
                b"data",
                &context
            ),
            Err(TimeStampError::InternalError(_))
        ));

        assert!(matches!(
            default_rfc3161_request_async(
                "https://tsa.example/",
                headers(),
                b"invalid",
                b"data",
                &context
            )
            .await,
            Err(TimeStampError::InternalError(_))
        ));
    }

    /// One scripted answer of [`SequenceResolver`].
    enum Outcome {
        Status(u16),
        Unreachable,
        Disallowed,
    }

    /// Answers each request with the next scripted outcome, then with a well-formed response,
    /// and records the timeout each request carried.
    #[derive(Clone)]
    struct SequenceResolver {
        outcomes: Arc<Mutex<VecDeque<Outcome>>>,
        timeouts: Arc<Mutex<Vec<Option<RequestTimeout>>>>,
    }

    impl SequenceResolver {
        fn new(outcomes: Vec<Outcome>) -> Self {
            Self {
                outcomes: Arc::new(Mutex::new(outcomes.into())),
                timeouts: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn calls(&self) -> usize {
            self.timeouts.lock().unwrap().len()
        }
    }

    impl SyncHttpResolver for SequenceResolver {
        fn http_resolve(
            &self,
            request: Request<Vec<u8>>,
        ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
            self.timeouts
                .lock()
                .unwrap()
                .push(request.extensions().get::<RequestTimeout>().copied());

            let (status, body) = match self.outcomes.lock().unwrap().pop_front() {
                Some(Outcome::Unreachable) => {
                    return Err(HttpResolverError::Io(io::Error::from(
                        io::ErrorKind::ConnectionRefused,
                    )))
                }

                Some(Outcome::Disallowed) => {
                    return Err(HttpResolverError::UriDisallowed {
                        uri: request.uri().to_string(),
                    })
                }

                Some(Outcome::Status(status)) => (status, Vec::new()),
                None => (200, response_der(2, None)),
            };

            let body: Box<dyn Read> = Box::new(Cursor::new(body));
            Ok(Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/timestamp-reply")
                .body(body)
                .unwrap())
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
    impl AsyncHttpResolver for SequenceResolver {
        async fn http_resolve_async(
            &self,
            request: Request<Vec<u8>>,
        ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
            self.http_resolve(request)
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn async_requests_remain_single_attempt() {
        let resolver = SequenceResolver::new(vec![Outcome::Status(503)]);
        let context = Context::new()
            .with_settings_value("core.time_stamp_request_attempts", 3u32)
            .unwrap()
            .with_settings_value("core.time_stamp_retry_delay_in_ms", 50u64)
            .unwrap()
            .with_resolver_async(resolver.clone());

        assert!(matches!(
            default_rfc3161_request_async(
                "https://tsa.example/",
                None,
                &default_timestamp_request_body(b"data").unwrap(),
                b"data",
                &context,
            )
            .await,
            Err(TimeStampError::HttpErrorResponse(503, _))
        ));

        assert_eq!(resolver.calls(), 1);
    }

    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    #[wasm_bindgen_test]
    fn browser_requests_remain_single_attempt() {
        let resolver = SequenceResolver::new(vec![Outcome::Status(503)]);

        assert!(matches!(
            request_with_retries(&resolver, 3),
            Err(TimeStampError::HttpErrorResponse(503, _))
        ));

        assert_eq!(resolver.calls(), 1);
    }

    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[test]
    fn retry_workflow_yields_correlated_delays_and_replays_deterministically(
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Drive the same host transcript twice, without a clock, network, or sleep.
        let mut traces = Vec::new();

        for _ in 0..2 {
            let mut workflow = timestamp_workflow(4, Duration::MAX / 2);
            let mut trace = Vec::new();
            let mut bodies = Vec::new();

            for delay in [
                Duration::MAX / 2,
                Duration::MAX - Duration::from_nanos(1),
                Duration::MAX,
            ] {
                assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
                let operation = &workflow.outstanding_requests()[0];
                let RetryRequest::Http(AcquisitionRequest::HttpPost(request)) = &operation.kind
                else {
                    return Err("expected exposed HTTP request".into());
                };
                assert_eq!(request.method(), http::Method::POST);
                assert_eq!(request.uri(), "https://tsa.example/");
                assert_eq!(request.headers()["x-test"], "characterization");
                assert_eq!(
                    request.headers()[header::CONTENT_TYPE],
                    "application/timestamp-query"
                );
                bodies.push(request.body().clone());
                let id = operation.id;
                assert!(!trace.contains(&id));
                trace.push(id);

                assert!(matches!(
                    workflow.fulfill(id, RetryReply::Delayed),
                    Err(ProtocolError::ReplyMismatch { .. })
                ));

                workflow
                    .fulfill(id, timestamp_reply(503, Vec::new()))
                    .unwrap();

                assert!(matches!(
                    workflow.fulfill(id, RetryReply::Delayed),
                    Err(ProtocolError::UnknownRequest(_))
                ));

                assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
                let operation = &workflow.outstanding_requests()[0];
                assert!(matches!(operation.kind, RetryRequest::Delay(value) if value == delay));
                let id = operation.id;
                assert!(!trace.contains(&id));
                trace.push(id);

                assert!(matches!(
                    workflow
                        .fulfill(id, timestamp_reply(200, Vec::new()))
                        .map_err(retry_protocol_error),
                    Err(TimeStampError::InternalError(message))
                        if message.contains(&id.to_string())
                            && message.contains("elapsed timestamp retry delay")
                ));

                assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
                assert_eq!(workflow.outstanding_requests()[0].id, id);

                workflow.fulfill(id, RetryReply::Delayed).unwrap();
            }

            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let operation = &workflow.outstanding_requests()[0];
            let RetryRequest::Http(AcquisitionRequest::HttpPost(request)) = &operation.kind else {
                return Err("expected exposed HTTP request".into());
            };
            bodies.push(request.body().clone());
            let id = operation.id;
            assert!(!trace.contains(&id));
            trace.push(id);

            workflow
                .fulfill(id, timestamp_reply(200, response_der(2, None)))
                .unwrap();

            assert_eq!(workflow.advance().unwrap(), Step::Complete);
            assert_eq!(workflow.finish().unwrap().unwrap(), response_der(2, None));
            assert!(bodies.windows(2).all(|pair| pair[0] == pair[1]));
            traces.push((trace, bodies));
        }

        assert_eq!(traces[0], traces[1]);
        Ok(())
    }

    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[test]
    fn retry_workflow_clamps_attempts_skips_zero_delay_and_keeps_last_error() {
        for attempts in [0, 1, 3] {
            let mut workflow = timestamp_workflow(attempts, Duration::ZERO);

            for attempt in 0..attempts.max(1) {
                assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
                let operation = &workflow.outstanding_requests()[0];
                assert!(matches!(operation.kind, RetryRequest::Http(_)));
                let id = operation.id;

                workflow
                    .fulfill(
                        id,
                        RetryReply::Http(Ok(Response::builder()
                            .status(429)
                            .header(header::CONTENT_TYPE, attempt.to_string())
                            .body(Vec::new())
                            .unwrap())),
                    )
                    .unwrap();
            }

            assert_eq!(workflow.advance().unwrap(), Step::Complete);

            assert!(matches!(
                workflow.finish().unwrap(),
                Err(TimeStampError::HttpErrorResponse(429, Some(value)))
                    if value == (attempts.max(1) - 1).to_string()
            ));
        }

        let mut workflow = timestamp_workflow(3, Duration::from_millis(50));
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;

        workflow
            .fulfill(id, timestamp_reply(200, vec![0; MAX_RESPONSE_BYTES + 1]))
            .unwrap();

        assert_eq!(workflow.advance().unwrap(), Step::Complete);

        assert!(matches!(
            workflow.finish().unwrap(),
            Err(TimeStampError::ResponseTooLarge)
        ));
    }

    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[test]
    fn retry_workflow_preserves_transient_errors_and_typed_final_io_failure() {
        let errors = [408, 429, 500, 502, 503, 504]
            .into_iter()
            .map(|status| TimeStampError::HttpErrorResponse(status, None))
            .chain([
                TimeStampError::HttpConnectionError("unreachable".into()),
                TimeStampError::IoError(io::Error::from(io::ErrorKind::UnexpectedEof)),
                TimeStampError::HttpResolverError(HttpResolverError::Io(io::Error::from(
                    io::ErrorKind::TimedOut,
                ))),
            ]);

        for error in errors {
            let mut workflow = timestamp_workflow(2, Duration::from_millis(17));
            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let id = workflow.outstanding_requests()[0].id;
            workflow.fulfill(id, RetryReply::Http(Err(error))).unwrap();

            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let operation = &workflow.outstanding_requests()[0];

            assert!(matches!(
                operation.kind,
                RetryRequest::Delay(delay) if delay == Duration::from_millis(17)
            ));

            let id = operation.id;
            workflow.fulfill(id, RetryReply::Delayed).unwrap();
            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let operation = &workflow.outstanding_requests()[0];
            assert!(matches!(operation.kind, RetryRequest::Http(_)));
            let id = operation.id;

            workflow
                .fulfill(
                    id,
                    RetryReply::Http(Err(TimeStampError::IoError(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "last attempt",
                    )))),
                )
                .unwrap();

            assert_eq!(workflow.advance().unwrap(), Step::Complete);

            assert!(matches!(
                workflow.finish().unwrap(),
                Err(TimeStampError::IoError(error))
                    if error.kind() == io::ErrorKind::ConnectionReset
                        && error.to_string() == "last attempt"
            ));
        }
    }

    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[test]
    fn retry_workflow_stops_on_acquisition_decode_failure_after_retry() {
        let mut workflow = timestamp_workflow(3, Duration::ZERO);
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        assert!(matches!(
            workflow.finish(),
            Err(ProtocolError::WorkflowNotComplete)
        ));

        let mut workflow = timestamp_workflow(3, Duration::ZERO);
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let first = workflow.outstanding_requests()[0].id;
        workflow
            .fulfill(first, timestamp_reply(503, Vec::new()))
            .unwrap();
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let second = workflow.outstanding_requests()[0].id;
        assert_ne!(first, second);
        assert!(matches!(
            workflow.fulfill(first, timestamp_reply(200, response_der(2, None))),
            Err(ProtocolError::UnknownRequest(_))
        ));
        workflow
            .fulfill(second, timestamp_reply(200, vec![0]))
            .unwrap();

        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert!(workflow.outstanding_requests().is_empty());
        assert!(matches!(
            workflow.fulfill(second, timestamp_reply(200, response_der(2, None))),
            Err(ProtocolError::WorkflowComplete)
        ));
        assert!(matches!(
            workflow.finish().unwrap(),
            Err(TimeStampError::DecodeError(_))
        ));
    }

    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[test]
    fn retry_workflow_diagnostics_omit_http_secrets() {
        let request = RetryRequest::Http(AcquisitionRequest::HttpPost(
            Request::post("https://tsa.example/private-secret")
                .header("authorization", "private-secret")
                .body(b"private-secret".to_vec())
                .unwrap(),
        ));
        let replies = [
            timestamp_reply(200, b"private-secret".to_vec()),
            RetryReply::Http(Err(TimeStampError::HttpConnectionError(
                "private-secret".into(),
            ))),
        ];
        assert!(!format!("{request:?}").contains("private-secret"));
        for reply in replies {
            assert!(!format!("{reply:?}").contains("private-secret"));
        }
    }

    /// Sends a request through `resolver` with the given attempts, a 2 s timeout, and no pause.
    fn request_with_retries(
        resolver: &SequenceResolver,
        attempts: u32,
    ) -> Result<Vec<u8>, TimeStampError> {
        let context = Context::new()
            .with_settings_value("core.time_stamp_request_attempts", attempts)
            .unwrap()
            .with_settings_value("core.time_stamp_request_timeout_in_ms", 2000u64)
            .unwrap()
            .with_settings_value("core.time_stamp_retry_delay_in_ms", 0u64)
            .unwrap()
            .with_resolver(resolver.clone());

        time_stamp_request_http_with_retries("https://tsa.example/", None, &request(), &context)
    }

    #[test]
    fn transient_failures_are_retried_with_a_timeout_on_each_attempt() {
        let resolver = SequenceResolver::new(vec![Outcome::Unreachable, Outcome::Status(503)]);

        assert_eq!(
            request_with_retries(&resolver, 3).unwrap(),
            response_der(2, None)
        );

        assert_eq!(resolver.calls(), 3);

        assert!(resolver
            .timeouts
            .lock()
            .unwrap()
            .iter()
            .all(|timeout| *timeout == Some(RequestTimeout(Duration::from_millis(2000)))));
    }

    #[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
    #[test]
    fn blocking_host_completes_nonzero_delays_between_acquisition_attempts() {
        let resolver = SequenceResolver::new(vec![Outcome::Unreachable, Outcome::Status(503)]);
        let context = Context::new()
            .with_settings_value("core.time_stamp_request_attempts", 3u32)
            .unwrap()
            .with_settings_value("core.time_stamp_retry_delay_in_ms", 1u64)
            .unwrap()
            .with_resolver(resolver.clone());

        assert_eq!(
            time_stamp_request_http_with_retries(
                "https://tsa.example/",
                None,
                &request(),
                &context,
            )
            .unwrap(),
            response_der(2, None)
        );

        assert_eq!(resolver.calls(), 3);
    }

    #[test]
    fn retries_stop_after_the_last_attempt() {
        for attempts in [1, 2, 5] {
            let resolver =
                SequenceResolver::new((0..attempts + 1).map(|_| Outcome::Status(429)).collect());

            assert!(matches!(
                request_with_retries(&resolver, attempts),
                Err(TimeStampError::HttpErrorResponse(429, _))
            ));

            assert_eq!(resolver.calls(), attempts as usize);
        }
    }

    #[test]
    fn permanent_failures_are_not_retried() {
        let resolver = SequenceResolver::new(vec![Outcome::Status(400)]);

        assert!(matches!(
            request_with_retries(&resolver, 3),
            Err(TimeStampError::HttpErrorResponse(400, _))
        ));

        assert_eq!(resolver.calls(), 1);

        let resolver = SequenceResolver::new(vec![Outcome::Disallowed]);

        assert!(matches!(
            request_with_retries(&resolver, 3),
            Err(TimeStampError::HttpResolverError(
                HttpResolverError::UriDisallowed { .. }
            ))
        ));

        assert_eq!(resolver.calls(), 1);
    }

    #[c2pa_macros::c2pa_test_async]
    async fn non_granted_response_is_preserved_by_transport() {
        let response = response_der(2, None);
        let context = FixtureResolver::new(response.clone()).context();

        assert_eq!(
            time_stamp_request_http("https://tsa.example/", headers(), &request(), &context)
                .unwrap(),
            response
        );

        assert_eq!(
            time_stamp_request_http_async("https://tsa.example/", headers(), &request(), &context)
                .await
                .unwrap(),
            response
        );
    }

    #[c2pa_macros::c2pa_test_async]
    async fn bounded_reads_detect_overflow_and_ignore_hostile_content_length() {
        let request = request();

        for content_length in [
            Some("0"),
            Some("18446744073709551615"),
            Some("invalid"),
            None,
        ] {
            let mut resolver = FixtureResolver::new(vec![0; MAX_RESPONSE_BYTES + 100]);
            resolver.content_length = content_length;
            let bytes_read = resolver.bytes_read.clone();
            let context = resolver.context();

            assert!(matches!(
                time_stamp_request_http("https://tsa.example/", headers(), &request, &context),
                Err(TimeStampError::ResponseTooLarge)
            ));

            assert_eq!(bytes_read.swap(0, Ordering::SeqCst), MAX_RESPONSE_BYTES + 1);

            assert!(matches!(
                time_stamp_request_http_async(
                    "https://tsa.example/",
                    headers(),
                    &request,
                    &context
                )
                .await,
                Err(TimeStampError::ResponseTooLarge)
            ));

            assert_eq!(bytes_read.load(Ordering::SeqCst), MAX_RESPONSE_BYTES + 1);
        }

        let response = response_der(2, None);
        let mut resolver = FixtureResolver::new(response.clone());
        resolver.content_length = Some("18446744073709551615");
        let context = resolver.context();

        assert_eq!(
            time_stamp_request_http("https://tsa.example/", headers(), &request, &context).unwrap(),
            response
        );

        assert_eq!(
            time_stamp_request_http_async("https://tsa.example/", headers(), &request, &context)
                .await
                .unwrap(),
            response
        );
    }

    #[c2pa_macros::c2pa_test_async]
    async fn exact_response_limit_preserves_the_complete_der() {
        use der::Encode;

        #[derive(der::Sequence)]
        struct Status {
            status: u8,
            text: Vec<String>,
        }

        #[derive(der::Sequence)]
        struct Response {
            status: Status,
        }

        let encode = |length| {
            Response {
                status: Status {
                    status: 2,
                    text: vec!["x".repeat(length)],
                },
            }
            .to_der()
            .unwrap()
        };

        let overhead = encode(MAX_RESPONSE_BYTES).len() - MAX_RESPONSE_BYTES;
        let response = encode(MAX_RESPONSE_BYTES - overhead);
        assert_eq!(response.len(), MAX_RESPONSE_BYTES);
        let resolver = FixtureResolver::new(response.clone());
        let bytes_read = resolver.bytes_read.clone();
        let context = resolver.context();

        assert_eq!(
            time_stamp_request_http("https://tsa.example/", headers(), &request(), &context)
                .unwrap(),
            response
        );

        assert_eq!(bytes_read.swap(0, Ordering::SeqCst), MAX_RESPONSE_BYTES);

        assert_eq!(
            time_stamp_request_http_async("https://tsa.example/", headers(), &request(), &context)
                .await
                .unwrap(),
            response
        );

        assert_eq!(bytes_read.load(Ordering::SeqCst), MAX_RESPONSE_BYTES);
        assert!(!is_transient(&TimeStampError::ResponseTooLarge));
    }

    #[c2pa_macros::c2pa_test_async]
    async fn customized_request_and_typed_http_errors_have_sync_async_parity() {
        let mut request = request();
        request.nonce = None;
        request.cert_req = Some(false);
        request.req_policy = Some("1.2.3.4".parse().unwrap());
        let mut body = Vec::new();

        request
            .encode_ref()
            .write_encoded(bcder::Mode::Der, &mut body)
            .unwrap();

        let response = response_der(2, None);
        let mut resolver = FixtureResolver::new(response.clone());
        resolver.expected_body = Some(body);
        let context = resolver.context();

        assert_eq!(
            time_stamp_request_http("https://tsa.example/", headers(), &request, &context).unwrap(),
            response
        );

        assert_eq!(
            time_stamp_request_http_async("https://tsa.example/", headers(), &request, &context)
                .await
                .unwrap(),
            response
        );

        for result in [
            time_stamp_request_http(
                "https://tsa.example/",
                Some(vec![("bad\nheader".into(), "x".into())]),
                &request,
                &context,
            ),
            time_stamp_request_http_async(
                "https://tsa.example/",
                Some(vec![("bad\nheader".into(), "x".into())]),
                &request,
                &context,
            )
            .await,
        ] {
            assert!(matches!(
                result,
                Err(TimeStampError::HttpResolverError(HttpResolverError::Http(
                    _
                )))
            ));
        }
    }

    #[cfg(all(feature = "openssl", not(target_arch = "wasm32")))]
    #[c2pa_macros::c2pa_test_async]
    async fn valid_response_is_verified_and_nonce_mismatch_is_rejected() {
        use openssl::hash::MessageDigest;

        use crate::pki::time_stamp::message_imprint_regression::{build_token, OID_SHA256};

        let token = build_token(OID_SHA256, MessageDigest::sha256(), b"data");
        let response = response_der(0, Some(&token));
        let mut request = request();
        request.nonce = None;

        for content_length in [None, Some("invalid"), Some("0"), Some("4096")] {
            let mut resolver = FixtureResolver::new(response.clone());
            resolver.content_length = content_length;
            let context = resolver.context();
            let mut body = Vec::new();

            request
                .encode_ref()
                .write_encoded(bcder::Mode::Der, &mut body)
                .unwrap();

            assert_eq!(
                default_rfc3161_request(
                    "https://tsa.example/",
                    headers(),
                    &body,
                    b"data",
                    &context
                )
                .unwrap(),
                response
            );

            assert_eq!(
                default_rfc3161_request_async(
                    "https://tsa.example/",
                    headers(),
                    &body,
                    b"data",
                    &context
                )
                .await
                .unwrap(),
                response
            );
        }

        let mut body = Vec::new();

        request
            .encode_ref()
            .write_encoded(bcder::Mode::Der, &mut body)
            .unwrap();

        let context = FixtureResolver::new(response.clone()).context();

        for result in [
            default_rfc3161_request(
                "https://tsa.example/",
                headers(),
                &body,
                b"wrong message",
                &context,
            ),
            default_rfc3161_request_async(
                "https://tsa.example/",
                headers(),
                &body,
                b"wrong message",
                &context,
            )
            .await,
        ] {
            assert!(matches!(result, Err(TimeStampError::InvalidData)));
        }

        request.nonce = Some(bcder::Integer::from(1));
        let context = FixtureResolver::new(response).context();

        assert!(matches!(
            time_stamp_request_http("https://tsa.example/", headers(), &request, &context),
            Err(TimeStampError::NonceMismatch)
        ));

        assert!(matches!(
            time_stamp_request_http_async("https://tsa.example/", headers(), &request, &context)
                .await,
            Err(TimeStampError::NonceMismatch)
        ));
    }
}

#[cfg(test)]
mod rsa_pss_ski_regression {
    //! SDK trust and status regressions for RSA timestamp profiles and SKI signers.

    #![allow(clippy::unwrap_used)]

    use contentauth_pki::sdk_compat::{SignedData, SignerIdentifier, SignerInfos};
    use der::{
        asn1::{Any, ObjectIdentifier, OctetString as DerOctetString},
        Decode, Encode,
    };
    use x509_cert::der::{Decode as DerDecode, Encode as DerEncode};

    use super::*;

    const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    const RSA_PSS: &str = "1.2.840.113549.1.1.10";
    const MGF1: &str = "1.2.840.113549.1.1.8";

    const DATA: &[u8] = b"RSA timestamp regression";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    const PS256: &[u8] = include_bytes!("../../tests/fixtures/crypto/time_stamp/ps256.tst");
    const PS384: &[u8] = include_bytes!("../../tests/fixtures/crypto/time_stamp/ps384.tst");
    const PS512: &[u8] = include_bytes!("../../tests/fixtures/crypto/time_stamp/ps512.tst");
    const PKCS1: &[u8] = include_bytes!("../../tests/fixtures/crypto/time_stamp/rsa-pkcs1.tst");

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut output = vec![tag];
        let length = body.len();

        if length < 128 {
            output.push(length as u8);
        } else if length < 256 {
            output.extend([0x81, length as u8]);
        } else {
            output.extend([0x82, (length >> 8) as u8, length as u8]);
        }

        output.extend(body);
        output
    }

    fn algorithm(oid: &str, parameters: Option<Vec<u8>>) -> spki::AlgorithmIdentifierOwned {
        spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new(oid).unwrap(),
            parameters: parameters.map(|value| Any::from_der(&value).unwrap()),
        }
    }

    fn hash_algorithm(hash: &str) -> Vec<u8> {
        Encode::to_der(&algorithm(hash, Some(vec![5, 0]))).unwrap()
    }

    fn pss(hash: &str, mgf_hash: &str, salt: u8, trailer: Option<u8>) -> Vec<u8> {
        let mut fields = tlv(0xa0, &hash_algorithm(hash));
        fields.extend(tlv(
            0xa1,
            &Encode::to_der(&algorithm(MGF1, Some(hash_algorithm(mgf_hash)))).unwrap(),
        ));
        fields.extend(tlv(0xa2, &tlv(2, &[salt])));

        if let Some(trailer) = trailer {
            fields.extend(tlv(0xa3, &tlv(2, &[trailer])));
        }

        tlv(0x30, &fields)
    }

    fn decode(token: &[u8]) -> SignedData {
        let content = cms::content_info::ContentInfo::from_der(token).unwrap();
        SignedData::from_der(&content.content.to_der().unwrap()).unwrap()
    }

    fn encode(sd: &SignedData) -> Vec<u8> {
        let mut content = cms::content_info::ContentInfo::from_der(PS256).unwrap();
        content.content = Any::from_der(&Encode::to_der(sd).unwrap()).unwrap();
        Encode::to_der(&content).unwrap()
    }

    fn certificate(sd: &SignedData) -> x509_cert::Certificate {
        let certificate = sd.certificates.as_ref().unwrap().iter().next().unwrap();
        x509_cert::Certificate::from_der(&certificate.to_der().unwrap()).unwrap()
    }

    fn change_certificate(sd: &mut SignedData, change: impl FnOnce(&mut x509_cert::Certificate)) {
        let mut cert = certificate(sd);
        change(&mut cert);
        sd.certificates = Some(
            vec![Any::from_der(&cert.to_der().unwrap()).unwrap()]
                .try_into()
                .unwrap(),
        );
    }

    fn verify(token: &[u8]) -> (Result<TstInfo, TimeStampError>, StatusTracker) {
        let mut log = StatusTracker::default();
        let result = verify_time_stamp(
            token,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        );
        (result, log)
    }

    #[test]
    fn rsa_profiles_reach_validated_and_trusted_sdk_statuses() {
        for token in [PS256, PS384, PS512, PKCS1] {
            let sd = decode(token);

            assert_eq!(
                certificate(&sd)
                    .tbs_certificate
                    .subject_public_key_info
                    .algorithm
                    .oid
                    .to_string(),
                RSA_ENCRYPTION
            );

            let (result, log) = verify(token);

            assert!(result.is_ok(), "{result:?}: {log:?}");
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_TRUSTED));
            assert!(!log.has_status(TIMESTAMP_UNTRUSTED));
        }
    }

    #[test]
    #[allow(
        deprecated,
        reason = "Exercise SDK TSA policy through retained low-level configuration."
    )]
    fn rsa_profiles_and_ski_signers_reach_normal_tsa_trust_validation() {
        for token in [PS256, PS384, PS512, PKCS1] {
            let mut sd = decode(token);
            let cert_der = tsa_signer_certificate_from_token(token).unwrap().unwrap();
            let pem = pem::encode(&pem::Pem::new("CERTIFICATE", cert_der));
            let mut policy = CertificateTrustPolicy::new();
            policy
                .add_trust_anchors(pem.as_bytes(), "test:tsa", TrustAnchorType::TSA, None)
                .unwrap();

            for ski in [false, true] {
                if ski {
                    let cert = certificate(&sd);
                    let extension = cert
                        .tbs_certificate
                        .extensions
                        .as_ref()
                        .unwrap()
                        .iter()
                        .find(|extension| extension.extn_id.to_string() == "2.5.29.14")
                        .unwrap();
                    let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
                    signer.version = cms::content_info::CmsVersion::V3;
                    signer.sid = SignerIdentifier::SubjectKeyIdentifier(
                        DerOctetString::from_der(extension.extn_value.as_bytes())
                            .unwrap()
                            .into(),
                    );
                    sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
                }

                let mut log = StatusTracker::default();
                let result = verify_time_stamp(&encode(&sd), DATA, &policy, &mut log, true);
                assert!(result.is_ok(), "{result:?}: {log:?}");
                assert!(log.has_status(TIMESTAMP_VALIDATED));
                assert!(log.has_status(TIMESTAMP_TRUSTED));
                assert!(!log.has_status(TIMESTAMP_UNTRUSTED));
            }
        }
    }

    #[test]
    fn pss_profiles_reject_unsupported_and_inconsistent_parameters() {
        let mut sd = decode(PS256);
        let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();

        for parameters in [
            vec![0x30, 0],
            pss("1.3.14.3.2.26", "1.3.14.3.2.26", 20, None),
            pss("2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.4", 28, None),
            pss(SHA384, SHA384, 48, None),
            pss(SHA256, SHA384, 32, None),
            pss(SHA256, SHA256, 0, None),
            pss(SHA256, SHA256, 33, None),
            pss(SHA256, SHA256, 32, Some(2)),
            tlv(0x30, &tlv(0xa0, &hash_algorithm(SHA256))),
            tlv(
                0x30,
                &[
                    tlv(0xa0, &hash_algorithm(SHA256)),
                    tlv(
                        0xa1,
                        &Encode::to_der(&algorithm("1.2.3.4", Some(hash_algorithm(SHA256))))
                            .unwrap(),
                    ),
                    tlv(0xa2, &tlv(2, &[32])),
                ]
                .concat(),
            ),
        ] {
            signer.signature_algorithm.parameters = Some(Any::from_der(&parameters).unwrap());
            sd.signer_infos = SignerInfos(vec![signer.clone()].try_into().unwrap());
            let (result, log) = verify(&encode(&sd));

            assert!(result.is_err(), "{parameters:02x?}");
            assert!(log.has_status(TIMESTAMP_MALFORMED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));
        }
    }

    #[test]
    fn pss_actual_salt_must_match_the_declared_profile() {
        for token in [
            include_bytes!("../../tests/fixtures/crypto/time_stamp/ps256-salt0.tst").as_slice(),
            include_bytes!("../../tests/fixtures/crypto/time_stamp/ps256-saltmax.tst").as_slice(),
        ] {
            assert!(verify(token).0.is_err());

            let mut sd = decode(token);
            let mut signer = sd.signer_infos.0.iter().collect::<Vec<_>>()[0].clone();
            signer.signature_algorithm = algorithm(RSA_PSS, Some(pss(SHA256, SHA256, 32, None)));
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let (result, log) = verify(&encode(&sd));

            assert!(matches!(result, Err(TimeStampError::Untrusted)));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));
        }
    }

    #[test]
    fn both_signer_lookup_sites_accept_ski_and_preserve_issuer_serial() {
        let mut sd = decode(PS256);
        let expected = tsa_signer_certificate_from_token(PS256).unwrap().unwrap();
        assert!(verify(PS256).0.is_ok());
        let extension = certificate(&sd)
            .tbs_certificate
            .extensions
            .as_ref()
            .unwrap()
            .iter()
            .find(|extension| extension.extn_id.to_string() == "2.5.29.14")
            .unwrap()
            .extn_value
            .clone();
        let identifier = DerOctetString::from_der(extension.as_bytes()).unwrap();
        let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
        signer.version = cms::content_info::CmsVersion::V3;
        signer.sid = SignerIdentifier::SubjectKeyIdentifier(identifier.clone().into());
        sd.signer_infos = SignerInfos(vec![signer.clone()].try_into().unwrap());
        let token = encode(&sd);
        assert_eq!(
            tsa_signer_certificate_from_token(&token).unwrap(),
            Some(expected)
        );
        let (result, log) = verify(&token);
        assert!(result.is_ok(), "{result:?}: {log:?}");
        assert!(log.has_status(TIMESTAMP_VALIDATED));

        for value in [
            None,
            Some(vec![4, 1, 0]),
            Some(identifier.as_bytes().to_vec()),
            Some(vec![4, 20, 1]),
            Some(vec![5, 0]),
            Some([extension.as_bytes().to_vec(), vec![5, 0]].concat()),
        ] {
            let mut changed = sd.clone();
            change_certificate(&mut changed, |cert| {
                let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
                if let Some(value) = value {
                    let extension = extensions
                        .iter_mut()
                        .find(|extension| extension.extn_id.to_string() == "2.5.29.14")
                        .unwrap();
                    extension.extn_value = x509_cert::der::asn1::OctetString::new(value).unwrap();
                } else {
                    extensions.retain(|extension| extension.extn_id.to_string() != "2.5.29.14");
                }
            });
            let token = encode(&changed);
            assert!(tsa_signer_certificate_from_token(&token).unwrap().is_none());
            assert!(matches!(verify(&token).0, Err(TimeStampError::InvalidData)));
        }

        signer.sid = SignerIdentifier::SubjectKeyIdentifier(
            DerOctetString::new(extension.as_bytes()).unwrap().into(),
        );
        sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
        let token = encode(&sd);
        assert!(tsa_signer_certificate_from_token(&token).unwrap().is_none());
        assert!(matches!(verify(&token).0, Err(TimeStampError::InvalidData)));
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod verification_tests {
    #[test]
    fn malformed_tokens_are_reported_without_changing_legacy_lookup() {
        use super::*;
        let mut log = StatusTracker::default();

        assert!(matches!(
            verify_time_stamp(
                b"not DER",
                b"",
                &CertificateTrustPolicy::default(),
                &mut log,
                false
            ),
            Err(TimeStampError::DecodeError(_))
        ));

        assert!(log.has_status(TIMESTAMP_MALFORMED));

        // A non-SEQUENCE is treated as an absent optional token by lookup.
        assert!(tsa_signer_certificate_from_token(b"not DER")
            .expect("non-SEQUENCE is treated as an absent token")
            .is_none());
    }
}

/// Builds a signed RFC 3161 token locally so `verify_time_stamp` is exercised end to end.
#[cfg(all(test, feature = "openssl", not(target_arch = "wasm32")))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[allow(
    deprecated,
    reason = "Exercise SDK TSA policy through retained low-level configuration."
)]
pub(crate) mod message_imprint_regression {
    use contentauth_pki::sdk_compat::{SignedData, SignerIdentifier, SignerInfos};
    use der::{asn1::ObjectIdentifier, Any, Decode, Encode};
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::{hash, MessageDigest},
        nid::Nid,
        pkey::PKey,
        sign::Signer,
        x509::{
            extension::{AuthorityKeyIdentifier, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
            X509Builder, X509NameBuilder, X509,
        },
    };
    use x509_cert::{der::Decode as DerDecode, time::Time, Certificate};

    use super::{
        generalized_time_to_datetime, tsa_signer_certificate_from_token, verify_time_stamp,
    };
    use crate::{
        pki::{
            time_stamp::TimeStampError,
            x509::{CertificateTrustPolicy, TrustAnchorType},
        },
        status_tracker::StatusTracker,
        validation_status::{
            SIGNING_CREDENTIAL_INVALID, TIMESTAMP_MALFORMED, TIMESTAMP_MISMATCH,
            TIMESTAMP_OUTSIDE_VALIDITY, TIMESTAMP_TRUSTED, TIMESTAMP_UNTRUSTED,
            TIMESTAMP_VALIDATED,
        },
    };

    const OID_MD5: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
    pub(crate) const OID_SHA1: &[u8] = &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a];
    const OID_SHA224: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
    ];
    pub(crate) const OID_SHA256: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    const OID_SHA384: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
    ];
    const OID_SHA512: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    const OID_SHA3_256: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08,
    ];
    const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    const OID_SIGNED_DATA: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
    ];
    const OID_TST_INFO: &[u8] = &[
        0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
    ];
    const OID_POLICY: &[u8] = &[0x06, 0x03, 0x2a, 0x03, 0x04];

    // DER integer 1
    const INT_1: &[u8] = &[0x02, 0x01, 0x01];

    const DATA: &[u8] = b"claim signature bytes";

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = vec![tag];
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.extend([0x81, len as u8]);
        } else {
            out.extend([0x82, (len >> 8) as u8, len as u8]);
        }
        out.extend_from_slice(body);
        out
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// Returns a signed time-stamp token (genTime 2020-01-01) whose messageImprint
    /// covers `data` using the given digest.
    pub(crate) fn build_token(
        imprint_oid: &[u8],
        imprint_md: MessageDigest,
        data: &[u8],
    ) -> Vec<u8> {
        build_token_with(imprint_oid, imprint_md, data, TokenOptions::default())
    }

    pub(crate) fn build_token_at(data: &[u8], gen_time: &[u8]) -> Vec<u8> {
        build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            data,
            TokenOptions {
                gen_time: Some(gen_time),
                profile_extensions: true,
                signed_attrs: true,
                ..Default::default()
            },
        )
    }

    #[derive(Default)]
    struct TokenOptions<'a> {
        gen_time: Option<&'a [u8]>,
        certificate_validity: Option<(i64, i64)>,
        certificate_serial: Option<&'a openssl::bn::BigNumRef>,
        accuracy: Option<&'a [u8]>,
        signed_time: Option<(u8, &'a [u8])>,
        signed_attrs: bool,
        profile_extensions: bool,
        signer_eku: Option<&'a str>,
        omit_eku: bool,
        cms_digest: Option<(&'a [u8], MessageDigest)>,
    }

    fn test_certificate(
        purpose: Option<&str>,
        profile_extensions: bool,
        not_before: i64,
        not_after: i64,
        serial: Option<&openssl::bn::BigNumRef>,
    ) -> (PKey<openssl::pkey::Private>, openssl::x509::X509) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Test TSA")
            .unwrap();
        let name = name.build();

        let mut cb = X509Builder::new().unwrap();
        cb.set_version(2).unwrap();
        let default_serial = BigNum::from_u32(1).unwrap();
        cb.set_serial_number(&serial.unwrap_or(&default_serial).to_asn1_integer().unwrap())
            .unwrap();
        cb.set_subject_name(&name).unwrap();
        cb.set_issuer_name(&name).unwrap();
        cb.set_pubkey(&key).unwrap();
        // Windows' Unix-time conversion rejects pre-epoch dates.
        let asn1_time = |seconds| {
            let date = time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
            Asn1Time::from_str_x509(
                &date
                    .format(time::macros::format_description!(
                        "[year][month][day][hour][minute][second]Z"
                    ))
                    .unwrap(),
            )
            .unwrap()
        };
        cb.set_not_before(&asn1_time(not_before)).unwrap();
        cb.set_not_after(&asn1_time(not_after)).unwrap();

        if let Some(purpose) = purpose {
            let mut eku = ExtendedKeyUsage::new();
            eku.other(purpose);
            cb.append_extension(eku.build().unwrap()).unwrap();
        }

        if profile_extensions {
            cb.append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            let ski = SubjectKeyIdentifier::new()
                .build(&cb.x509v3_context(None, None))
                .unwrap();
            cb.append_extension(ski).unwrap();
            let aki = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&cb.x509v3_context(None, None))
                .unwrap();
            cb.append_extension(aki).unwrap();
        }

        cb.sign(&key, MessageDigest::sha256()).unwrap();
        (key, cb.build())
    }

    fn build_token_with(
        imprint_oid: &[u8],
        imprint_md: MessageDigest,
        data: &[u8],
        options: TokenOptions<'_>,
    ) -> Vec<u8> {
        let purpose = if options.omit_eku {
            None
        } else {
            Some(options.signer_eku.unwrap_or(super::TIMESTAMP_OID_STR))
        };
        let (not_before, not_after) = options
            .certificate_validity
            .unwrap_or((1_500_000_000, 1_900_000_000));

        let (key, cert) = test_certificate(
            purpose,
            options.profile_extensions,
            not_before,
            not_after,
            options.certificate_serial,
        );

        let imprint_hash = hash(imprint_md, data).unwrap();
        let message_imprint = tlv(
            0x30,
            &cat(&[
                &tlv(0x30, &cat(&[imprint_oid, &[0x05, 0x00]])),
                &tlv(0x04, &imprint_hash),
            ]),
        );
        let tst_info = tlv(
            0x30,
            &cat(&[
                INT_1,
                OID_POLICY,
                &message_imprint,
                INT_1,
                &tlv(0x18, options.gen_time.unwrap_or(b"20200101000000Z")),
                options.accuracy.unwrap_or_default(),
            ]),
        );

        let (cms_oid, cms_md) = options
            .cms_digest
            .unwrap_or((OID_SHA256, MessageDigest::sha256()));
        let attributes = if options.signed_attrs {
            let mut attrs = vec![
                tlv(
                    0x30,
                    &cat(&[
                        &[
                            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03,
                        ],
                        &tlv(0x31, OID_TST_INFO),
                    ]),
                ),
                tlv(
                    0x30,
                    &cat(&[
                        &[
                            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04,
                        ],
                        &tlv(0x31, &tlv(0x04, &hash(cms_md, &tst_info).unwrap())),
                    ]),
                ),
            ];
            if let Some((tag, time)) = options.signed_time {
                attrs.push(tlv(
                    0x30,
                    &cat(&[
                        &[
                            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05,
                        ],
                        &tlv(0x31, &tlv(tag, time)),
                    ]),
                ));
            }
            attrs.sort();
            Some(attrs.concat())
        } else {
            None
        };

        let tbs = attributes
            .as_ref()
            .map(|attrs| tlv(0x31, attrs))
            .unwrap_or_else(|| tst_info.clone());
        let signature = Signer::new(cms_md, &key)
            .unwrap()
            .sign_oneshot_to_vec(&tbs)
            .unwrap();

        let cert_der = cert.to_der().unwrap();
        let (_, parsed_cert) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
        let issuer_and_serial = tlv(
            0x30,
            &cat(&[
                &cert.issuer_name().to_der().unwrap(),
                &tlv(0x02, parsed_cert.raw_serial()),
            ]),
        );
        let signature_oid: &[u8] = match cms_oid {
            OID_SHA1 => &[6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 1],
            OID_SHA384 => &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3],
            OID_SHA512 => &[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4],
            _ => OID_ECDSA_SHA256,
        };

        let signer_info = tlv(
            0x30,
            &cat(&[
                INT_1,
                &issuer_and_serial,
                &tlv(0x30, cms_oid),
                &attributes
                    .as_ref()
                    .map(|attrs| tlv(0xa0, attrs))
                    .unwrap_or_default(),
                &tlv(0x30, signature_oid),
                &tlv(0x04, &signature),
            ]),
        );
        let signed_data = tlv(
            0x30,
            &cat(&[
                &[0x02, 0x01, 0x03],
                &tlv(0x31, &tlv(0x30, cms_oid)),
                &tlv(
                    0x30,
                    &cat(&[OID_TST_INFO, &tlv(0xa0, &tlv(0x04, &tst_info))]),
                ),
                &tlv(0xa0, &cert.to_der().unwrap()),
                &tlv(0x31, &signer_info),
            ]),
        );

        tlv(0x30, &cat(&[OID_SIGNED_DATA, &tlv(0xa0, &signed_data)]))
    }

    #[test]
    fn certificates_with_utc_and_generalized_time_validity_are_accepted() {
        for (not_after, generalized) in [(2_524_607_999, false), (2_524_608_000, true)] {
            for signed_attrs in [false, true] {
                let token = build_token_with(
                    OID_SHA256,
                    MessageDigest::sha256(),
                    DATA,
                    TokenOptions {
                        certificate_validity: Some((0, not_after)),
                        signed_attrs,
                        ..Default::default()
                    },
                );

                let cert_der = super::tsa_signer_certificate_from_token(&token)
                    .unwrap()
                    .unwrap();
                let cert = Certificate::from_der(&cert_der).unwrap();
                let validity = cert.tbs_certificate.validity;

                assert!(matches!(&validity.not_before, Time::UtcTime(_)));
                assert_eq!(
                    matches!(&validity.not_after, Time::GeneralTime(_)),
                    generalized
                );
                assert_eq!(validity.not_before.to_unix_duration().as_secs(), 0);
                assert_eq!(
                    validity.not_after.to_unix_duration().as_secs(),
                    not_after as u64
                );

                let mut log = StatusTracker::default();
                let tst = verify_time_stamp(
                    &token,
                    DATA,
                    &CertificateTrustPolicy::default(),
                    &mut log,
                    false,
                )
                .unwrap();

                assert_eq!(
                    generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
                    1_577_836_800
                );
                assert!(log.has_status(TIMESTAMP_VALIDATED));
                assert!(log.has_status(TIMESTAMP_TRUSTED));
            }
        }
    }

    #[test]
    fn certificates_with_pre_epoch_utc_validity_are_accepted() {
        for signed_attrs in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    certificate_validity: Some((-631_152_000, 2_524_608_000)),
                    signed_attrs,
                    ..Default::default()
                },
            );
            let certificate = super::tsa_signer_certificate_from_token(&token)
                .unwrap()
                .unwrap();
            let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
            assert_eq!(parsed.validity().not_before.timestamp(), -631_152_000);

            let mut log = StatusTracker::default();
            let tst = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            )
            .unwrap();

            assert_eq!(
                generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
                1_577_836_800
            );
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_TRUSTED));
        }
    }

    #[test]
    fn allowed_message_imprint_algorithms_are_accepted() {
        for (name, oid, md) in [
            ("SHA-256", OID_SHA256, MessageDigest::sha256()),
            ("SHA-384", OID_SHA384, MessageDigest::sha384()),
            ("SHA-512", OID_SHA512, MessageDigest::sha512()),
        ] {
            let token = build_token(oid, md, DATA);
            let mut log = StatusTracker::default();

            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            );
            assert!(result.is_ok(), "{name}: {result:?}");
            let tst = result.unwrap();

            assert_eq!(
                generalized_time_to_datetime(tst.gen_time.clone()).unix_timestamp(),
                1_577_836_800,
                "{name}"
            );
            assert!(log.has_status(TIMESTAMP_VALIDATED), "{name}");
            assert!(log.has_status(TIMESTAMP_TRUSTED), "{name}");
        }
    }

    #[test]
    fn disallowed_message_imprint_algorithms_are_untrusted_and_ignored() {
        // Each token has a valid signature and a matching imprint; only the algorithm is
        // disallowed (C2PA 15.8.2: anything other than SHA-256/384/512).
        for (name, oid, md) in [
            ("SHA-1", OID_SHA1, MessageDigest::sha1()),
            ("SHA-224", OID_SHA224, MessageDigest::sha224()),
            ("SHA3-256", OID_SHA3_256, MessageDigest::sha3_256()),
            ("MD5", OID_MD5, MessageDigest::md5()),
        ] {
            let token = build_token(oid, md, DATA);
            let mut log = StatusTracker::default();

            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            );

            assert!(
                matches!(result, Err(TimeStampError::UnsupportedAlgorithm)),
                "{name}: {result:?}"
            );
            assert!(log.has_status(TIMESTAMP_UNTRUSTED), "{name}");
            assert!(!log.has_status(TIMESTAMP_VALIDATED), "{name}");
            assert!(!log.has_status(TIMESTAMP_TRUSTED), "{name}");
        }
    }

    #[test]
    fn mismatched_imprint_is_rejected() {
        // Guards against the positive tests passing without the imprint being compared.
        let token = build_token(OID_SHA256, MessageDigest::sha256(), DATA);
        let mut log = StatusTracker::default();

        let result = verify_time_stamp(
            &token,
            b"different data",
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        );

        assert!(matches!(result, Err(TimeStampError::InvalidData)));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
    }

    /// Regression for the private-credential-store timestamp-authority bypass.
    ///
    /// Per C2PA §14.4.3 the private credential store "shall not apply to
    /// validating time-stamps". A verifier that privately trusts a signer's
    /// own certificate must not thereby accept that certificate as a trusted
    /// time-stamping authority, whose attested time could otherwise suppress
    /// the signer certificate's expiry.
    #[test]
    fn private_credential_store_is_not_a_timestamp_authority() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..TokenOptions::default()
            },
        );
        let signer_der = tsa_signer_certificate_from_token(&token)
            .unwrap()
            .expect("token carries its signer certificate");
        let signer_pem = X509::from_der(&signer_der).unwrap().to_pem().unwrap();

        // The TSA signer certificate is present only in the private credential
        // store, with no trust anchors. It must NOT be accepted for time-stamps.
        let mut ctp = CertificateTrustPolicy::default();
        ctp.add_end_entity_credentials(&signer_pem).unwrap();

        let mut log = StatusTracker::default();
        let result = verify_time_stamp(&token, DATA, &ctp, &mut log, true);
        assert!(
            matches!(result, Err(TimeStampError::Untrusted)),
            "private-store signer must not be a trusted TSA: {result:?}"
        );
        assert!(log.has_status(TIMESTAMP_UNTRUSTED));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));

        // Positive control: the same certificate on the TSA trust list is
        // legitimately accepted, so the fix does not over-block real TSAs.
        let mut trusted_ctp = CertificateTrustPolicy::default();
        trusted_ctp
            .add_trust_anchors(
                &signer_pem,
                "http://tsa_trust_list",
                TrustAnchorType::TSA,
                None,
            )
            .unwrap();

        let mut trusted_log = StatusTracker::default();
        let trusted = verify_time_stamp(&token, DATA, &trusted_ctp, &mut trusted_log, true);
        assert!(
            trusted.is_ok(),
            "a TSA on the trust list must verify: {trusted:?}"
        );
        assert!(trusted_log.has_status(TIMESTAMP_TRUSTED));
    }

    /// A time-stamp must validate against the TSA trust list, not signer
    /// anchors: C2PA keeps those lists separate, so a token chaining only to a
    /// manifest (signer) trust anchor must not be reported trusted.
    #[test]
    fn manifest_trust_anchor_is_not_a_timestamp_authority() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..TokenOptions::default()
            },
        );
        let signer_der = tsa_signer_certificate_from_token(&token)
            .unwrap()
            .expect("token carries its signer certificate");
        let signer_pem = X509::from_der(&signer_der).unwrap().to_pem().unwrap();

        // The TSA signer certificate is trusted only as a manifest-signer
        // anchor; it must not thereby be accepted for time-stamps.
        let mut ctp = CertificateTrustPolicy::new();
        ctp.add_trust_anchors(
            &signer_pem,
            "http://manifest_trust_list",
            TrustAnchorType::Manifest,
            None,
        )
        .unwrap();

        let mut log = StatusTracker::default();
        let result = verify_time_stamp(&token, DATA, &ctp, &mut log, true);
        assert!(
            matches!(result, Err(TimeStampError::Untrusted)),
            "a signer anchor must not vouch for a time-stamp: {result:?}"
        );
        assert!(log.has_status(TIMESTAMP_UNTRUSTED));
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
    }

    fn decode_token(token: &[u8]) -> SignedData {
        let content = cms::content_info::ContentInfo::from_der(token).unwrap();
        SignedData::from_der(&content.content.to_der().unwrap()).unwrap()
    }

    fn encode_token(sd: &SignedData) -> Vec<u8> {
        tlv(
            0x30,
            &cat(&[OID_SIGNED_DATA, &tlv(0xa0, &sd.to_der().unwrap())]),
        )
    }

    #[test]
    fn malformed_unused_certificate_precedes_trust_and_message_imprint() {
        let mut signed_data = decode_token(&build_token(OID_SHA256, MessageDigest::sha256(), DATA));
        let mut certificates: Vec<_> = signed_data
            .certificates
            .as_ref()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        certificates.push(der::Any::from_der(&[0x30, 0x00]).unwrap());
        signed_data.certificates = Some(certificates.try_into().unwrap());

        let token = encode_token(&signed_data);
        let verify = |data: &[u8], trust| {
            let mut log = StatusTracker::default();
            let result = verify_time_stamp(
                &token,
                data,
                &CertificateTrustPolicy::default(),
                &mut log,
                trust,
            );

            (result, log)
        };

        for (data, trust) in [
            (DATA, false),
            (DATA, true),
            (b"wrong message".as_slice(), true),
        ] {
            let (result, log) = verify(data, trust);

            assert!(matches!(
                result,
                Err(TimeStampError::DecodeError(message))
                    if message == "time stamp certificate could not be processed"
            ));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(!log.has_status(TIMESTAMP_VALIDATED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));
        }
    }

    fn check_error(token: &[u8], status: &str) -> TimeStampError {
        let mut log = StatusTracker::default();

        let error = verify_time_stamp(
            token,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut log,
            false,
        )
        .unwrap_err();

        assert!(log.has_status(status), "{error:?}: {log:?}");
        assert!(!log.has_status(TIMESTAMP_TRUSTED));
        error
    }

    #[test]
    fn signed_attributes_validate_all_supported_cms_digests() {
        for (oid, md) in [
            (OID_SHA1, MessageDigest::sha1()),
            (OID_SHA256, MessageDigest::sha256()),
            (OID_SHA384, MessageDigest::sha384()),
            (OID_SHA512, MessageDigest::sha512()),
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    signed_attrs: true,
                    cms_digest: Some((oid, md)),
                    ..Default::default()
                },
            );
            let mut log = StatusTracker::default();
            assert_eq!(
                verify_time_stamp(
                    &token,
                    DATA,
                    &CertificateTrustPolicy::default(),
                    &mut log,
                    false
                )
                .is_ok(),
                oid != OID_SHA1,
                "{log:?}"
            );
            // SHA-1 is accepted as a CMS content digest, but EC/SHA-1
            // signatures are not supported by the signature validator.
            assert_eq!(log.has_status(TIMESTAMP_VALIDATED), oid != OID_SHA1);
        }
    }

    #[test]
    fn signed_signing_time_does_not_override_expired_tst_info_time() {
        for (tag, time) in [
            (0x17, b"210102030405Z".as_slice()),
            (0x18, b"20210102030405Z".as_slice()),
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    gen_time: Some(b"20400101000000Z"),
                    signed_attrs: true,
                    signed_time: Some((tag, time)),
                    ..Default::default()
                },
            );
            let mut log = StatusTracker::default();
            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false,
            );
            assert!(matches!(result, Err(TimeStampError::ExpiredCertificate)));
            assert!(log.has_status(crate::validation_status::TIMESTAMP_OUTSIDE_VALIDITY));
        }
        // An invalid signing-time value is ignored, not a malformed-token error.
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                signed_attrs: true,
                signed_time: Some((0x04, b"not a time")),
                ..Default::default()
            },
        );
        let tst = verify_time_stamp(
            &token,
            DATA,
            &CertificateTrustPolicy::default(),
            &mut StatusTracker::default(),
            false,
        )
        .unwrap();
        assert_eq!(
            generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
            1_577_836_800
        );
    }

    #[test]
    fn signed_message_digest_failures_have_distinct_statuses() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                signed_attrs: true,
                ..Default::default()
            },
        );
        for case in 0..6 {
            let mut sd = decode_token(&token);
            let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
            let mut attrs: Vec<_> = signer
                .signed_attrs
                .take()
                .unwrap()
                .iter()
                .cloned()
                .collect();
            let pos = attrs
                .iter()
                .position(|a| a.oid == ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"))
                .unwrap();
            match case {
                0 => {
                    attrs.remove(pos);
                }
                1 => {
                    attrs[pos].values = vec![
                        Any::from_der(&[0x04, 0x01, 1]).unwrap(),
                        Any::from_der(&[0x04, 0x01, 2]).unwrap(),
                    ]
                    .try_into()
                    .unwrap()
                }
                2 => {
                    attrs[pos].values = vec![Any::from_der(&[0x02, 0x01, 1]).unwrap()]
                        .try_into()
                        .unwrap()
                }
                3 => {
                    attrs[pos].values = vec![Any::from_der(&[0x04, 0x01, 1]).unwrap()]
                        .try_into()
                        .unwrap()
                }
                5 => attrs[pos].values = Default::default(),
                _ => signer.digest_alg.oid = ObjectIdentifier::new_unwrap("1.2.3.4"),
            }
            signer.signed_attrs = Some(attrs.try_into().unwrap());
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let status = if case == 3 {
                TIMESTAMP_MISMATCH
            } else {
                TIMESTAMP_MALFORMED
            };

            let error = check_error(&encode_token(&sd), status);
            if case == 5 {
                // The cardinality guard rejects an empty SET before the
                // subsequent first-value lookup can return None.
                assert!(matches!(&error, TimeStampError::DecodeError(message)
                    if message == "message digest attribute has 0 values, should have one"));
            }

            assert!(if case == 3 {
                matches!(error, TimeStampError::InvalidData)
            } else {
                matches!(error, TimeStampError::DecodeError(_))
            });
        }
    }

    #[test]
    fn token_structure_and_signature_failures_are_not_trusted() {
        let token = build_token(OID_SHA256, MessageDigest::sha256(), DATA);
        let sd = decode_token(&token);
        let mut missing = sd.clone();
        missing.certificates = None;
        assert!(matches!(
            check_error(&encode_token(&missing), TIMESTAMP_UNTRUSTED),
            TimeStampError::DecodeError(_)
        ));
        assert!(
            super::tsa_signer_certificate_from_token(&encode_token(&missing))
                .unwrap()
                .is_none()
        );
        for content in [None, Some(der::asn1::OctetString::new([0x30, 0]).unwrap())] {
            let mut broken = sd.clone();
            broken.encap_content_info.econtent = content;
            assert!(matches!(
                check_error(&encode_token(&broken), TIMESTAMP_MALFORMED),
                TimeStampError::InvalidData
            ));
        }

        let mut bad_signature = sd.clone();
        let mut signer = bad_signature.signer_infos.0.iter().next().unwrap().clone();
        signer.signature = der::asn1::OctetString::new([0]).unwrap();
        bad_signature.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
        assert!(matches!(
            check_error(&encode_token(&bad_signature), TIMESTAMP_UNTRUSTED),
            TimeStampError::Untrusted
        ));
        let mut no_signers = sd;
        no_signers.signer_infos = SignerInfos(Default::default());
        let mut log = StatusTracker::default();
        assert!(matches!(
            verify_time_stamp(
                &encode_token(&no_signers),
                DATA,
                &CertificateTrustPolicy::default(),
                &mut log,
                false
            ),
            Err(TimeStampError::InvalidData)
        ));
        assert!(
            super::tsa_signer_certificate_from_token(&encode_token(&no_signers))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn certificate_validity_and_accuracy_boundaries() {
        for time in [b"20170101000000Z".as_slice(), b"20310101000000Z".as_slice()] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    gen_time: Some(time),
                    ..Default::default()
                },
            );
            assert!(matches!(
                check_error(&token, TIMESTAMP_OUTSIDE_VALIDITY),
                TimeStampError::ExpiredCertificate
            ));
        }
        // notBefore is 2017-07-14T02:40:00Z; one microsecond of accuracy
        // deliberately rounds up to a one-second validation margin.
        for (time, accuracy, valid) in [
            (b"20170714024000Z".as_slice(), None, true),
            (b"20300317174640Z".as_slice(), None, true),
            (b"20170714023959Z".as_slice(), None, false),
            (
                b"20170714023959Z".as_slice(),
                Some([0x30, 3, 0x81, 1, 1].as_slice()),
                true,
            ),
            (
                b"20170714023958Z".as_slice(),
                Some([0x30, 3, 0x81, 1, 1].as_slice()),
                false,
            ),
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    gen_time: Some(time),
                    accuracy,
                    ..Default::default()
                },
            );
            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            );
            assert_eq!(result.is_ok(), valid, "{time:?}: {result:?}");
        }
    }

    #[test]
    fn certificates_with_pre_epoch_and_generalized_time_validity_are_accepted() {
        for signed_attrs in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    certificate_validity: Some((-631_152_000, 2_524_608_000)),
                    signed_attrs,
                    ..Default::default()
                },
            );

            let tst = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            )
            .unwrap();

            assert_eq!(
                generalized_time_to_datetime(tst.gen_time).unix_timestamp(),
                1_577_836_800
            );
        }
    }

    #[test]
    fn signer_lookup_matches_issuer_serial_and_decoded_ski() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..Default::default()
            },
        );
        let expected = super::tsa_signer_certificate_from_token(&token)
            .unwrap()
            .unwrap();
        for raw_extension in [false, true] {
            let mut sd = decode_token(&token);
            let raw = sd
                .certificates
                .as_ref()
                .unwrap()
                .iter()
                .next()
                .expect("test token contains a certificate");
            let cert = x509_cert::Certificate::from_der(&raw.to_der().unwrap()).unwrap();
            let ski = cert
                .tbs_certificate
                .extensions
                .as_ref()
                .unwrap()
                .iter()
                .find(|e| e.extn_id.to_string() == "2.5.29.14")
                .unwrap()
                .extn_value
                .clone();
            let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
            signer.sid = SignerIdentifier::SubjectKeyIdentifier(
                (if raw_extension {
                    der::asn1::OctetString::new(ski.as_bytes()).unwrap()
                } else {
                    der::asn1::OctetString::from_der(ski.as_bytes()).unwrap()
                })
                .into(),
            );
            signer.version = cms::content_info::CmsVersion::V3;
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let token = encode_token(&sd);
            assert_eq!(
                super::tsa_signer_certificate_from_token(&token).unwrap(),
                if raw_extension {
                    None
                } else {
                    Some(expected.clone())
                }
            );
            let result = verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            );
            assert_eq!(result.is_ok(), !raw_extension);
        }
    }

    #[test]
    fn timestamp_trust_requires_timestamp_signing_eku() {
        for purpose in [
            Some("1.3.6.1.4.1.62558.2.1"),
            Some("1.3.6.1.5.5.7.3.1"),
            Some("1.3.6.1.5.5.7.3.4"),
            Some("1.3.6.1.5.5.7.3.9"),
            Some(super::TIMESTAMP_OID_STR),
            None,
        ] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    profile_extensions: true,
                    signer_eku: purpose,
                    omit_eku: purpose.is_none(),
                    ..Default::default()
                },
            );
            let cert = super::tsa_signer_certificate_from_token(&token)
                .unwrap()
                .unwrap();
            let pem = openssl::x509::X509::from_der(&cert)
                .unwrap()
                .to_pem()
                .unwrap();
            let mut policy = CertificateTrustPolicy::default();
            policy
                .add_trust_anchors(&pem, "test:tsa", TrustAnchorType::TSA, None)
                .unwrap();
            let mut log = StatusTracker::default();
            let result = verify_time_stamp(&token, DATA, &policy, &mut log, true);
            assert!(log.has_status(TIMESTAMP_VALIDATED));

            if purpose == Some(super::TIMESTAMP_OID_STR) {
                assert!(result.is_ok(), "{result:?}: {log:?}");
                assert!(log.has_status(TIMESTAMP_TRUSTED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_INVALID));
            } else {
                assert!(matches!(result, Err(TimeStampError::Untrusted)));
                assert!(log.has_status(TIMESTAMP_UNTRUSTED));
                assert!(!log.has_status(SIGNING_CREDENTIAL_INVALID));
                assert!(!log.has_status(TIMESTAMP_TRUSTED));
            }

            let mut assertion_log = StatusTracker::default();
            assert_eq!(
                crate::crypto::cose::trusted_cawg_timestamp_token(
                    &token,
                    DATA,
                    &policy,
                    &mut assertion_log,
                )
                .is_some(),
                purpose == Some(super::TIMESTAMP_OID_STR),
            );
            assert!(!assertion_log.has_status(SIGNING_CREDENTIAL_INVALID));
        }
    }

    #[allow(
        deprecated,
        reason = "Exercise TSA rejection through retained COSE signing."
    )]
    #[c2pa_macros::c2pa_test_async]
    async fn rejected_tsa_does_not_invalidate_trusted_manifest() {
        use std::io::Cursor;

        use coset::{cbor::value::Value, Label, SignatureContext, TaggedCborSerializable};

        use crate::{
            crypto::cose::{
                parse_cose_sign1_for_sdk as parse_cose_sign1, sign, trusted_cawg_timestamp,
                TimeStampStorage,
            },
            pki::{cose::RawSignerCoseSigner, x509::TrustAnchorType},
            utils::{
                test::{create_test_store, create_test_streams},
                test_signer::test_signer,
            },
            validation_status::{
                CLAIM_SIGNATURE_MISMATCH, SIGNING_CREDENTIAL_EXPIRED, SIGNING_CREDENTIAL_INVALID,
            },
            Context, Reader, SigningAlg, ValidationState,
        };

        let (format, mut input, mut output) = create_test_streams("earth_apollo17.jpg");
        let mut store = create_test_store().unwrap();

        store
            .save_to_stream(
                format,
                &mut input,
                &mut output,
                test_signer(SigningAlg::Es256).as_ref(),
                &Context::new(),
            )
            .unwrap();

        const ATTESTED: i64 = 1_577_836_800; // This is 2020-01-01T00:00:00Z.
        const START: i64 = 1_500_000_000;
        const END: i64 = 4_102_444_800; // This is 2100-01-01T00:00:00Z.

        for (claim_case, not_before, not_after, valid_now, valid_then) in [
            ("valid", START, END, true, true),
            ("expired", START, ATTESTED + 1, false, true),
            ("future", END - 1, END, false, false),
            ("at_not_before", ATTESTED, END, true, true),
            ("before_not_before", ATTESTED + 1, END, true, false),
            ("after_not_after", START, ATTESTED - 1, false, false),
            ("bad_claim_eku", START, END, false, false),
            ("bad_claim_signature", START, END, false, false),
            ("untrusted_claim", START, END, true, true),
        ] {
            let purpose = if claim_case == "bad_claim_eku" {
                "1.3.6.1.5.5.7.3.1"
            } else {
                "1.3.6.1.4.1.62558.2.1"
            };

            let (key, cert) = test_certificate(Some(purpose), true, not_before, not_after, None);

            let raw_signer = c2pa_raw_crypto::signer_from_private_key(
                &key.private_key_to_pem_pkcs8().unwrap(),
                SigningAlg::Es256,
            )
            .unwrap();

            let chain = vec![cert.to_der().unwrap()];
            let data = store.provenance_claim().unwrap().data().unwrap();

            let signature = sign(
                &RawSignerCoseSigner::new(raw_signer.as_ref(), &chain),
                &data,
                None,
                TimeStampStorage::V2_sigTst2_CTT,
                &Context::new(),
            )
            .unwrap();

            for timestamp_case in [
                "wrong_eku",
                "missing_eku",
                "trusted",
                "bad_imprint",
                "untrusted",
                "bad_signature",
                "absent",
            ] {
                let mut sign1 =
                    parse_cose_sign1(&signature, &data, &mut StatusTracker::default()).unwrap();

                if claim_case == "bad_claim_signature" {
                    sign1.signature[0] ^= 1;
                }

                let mut signature_cbor = Vec::new();

                coset::cbor::into_writer(
                    &Value::Bytes(sign1.signature.clone()),
                    &mut signature_cbor,
                )
                .unwrap();

                let tbs = coset::sig_structure_data(
                    SignatureContext::CounterSignature,
                    sign1.protected.clone(),
                    None,
                    &[],
                    &signature_cbor,
                );

                let mut token = build_token_with(
                    OID_SHA256,
                    MessageDigest::sha256(),
                    if timestamp_case == "bad_imprint" {
                        b"unrelated"
                    } else {
                        &tbs
                    },
                    TokenOptions {
                        profile_extensions: true,
                        signer_eku: (timestamp_case == "wrong_eku").then_some("1.3.6.1.5.5.7.3.1"),
                        omit_eku: timestamp_case == "missing_eku",
                        ..Default::default()
                    },
                );

                let tsa = crate::pki::time_stamp::tsa_signer_certificate_from_token(&token)
                    .unwrap()
                    .unwrap();

                let tsa_pem = openssl::x509::X509::from_der(&tsa)
                    .unwrap()
                    .to_pem()
                    .unwrap();

                if timestamp_case == "bad_signature" {
                    let mut signed_data = decode_token(&token);
                    let mut signer = signed_data
                        .signer_infos
                        .0
                        .iter()
                        .collect::<Vec<_>>()
                        .remove(0)
                        .clone();
                    let mut signature = signer.signature.as_bytes().to_vec();
                    *signature.last_mut().unwrap() ^= 1;
                    signer.signature = der::asn1::OctetString::new(signature).unwrap();
                    signed_data.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
                    token = encode_token(&signed_data);
                }

                if timestamp_case != "absent" {
                    sign1.unprotected.rest.push((
                        Label::Text("sigTst2".into()),
                        Value::Map(vec![(
                            Value::Text("tstTokens".into()),
                            Value::Array(vec![Value::Map(vec![(
                                Value::Text("val".into()),
                                Value::Bytes(token),
                            )])]),
                        )]),
                    ));
                }

                let mut policy = CertificateTrustPolicy::default();
                let mut anchors = Vec::new();

                if claim_case != "untrusted_claim" {
                    anchors.push(serde_json::json!({
                        "trust_anchors": String::from_utf8(cert.to_pem().unwrap()).unwrap(),
                        "trust_kind": "manifest",
                        "trust_uri": "test:claim"
                    }));
                }

                if timestamp_case != "untrusted" {
                    policy
                        .add_trust_anchors(&tsa_pem, "test:tsa", TrustAnchorType::TSA, None)
                        .unwrap();

                    anchors.push(serde_json::json!({
                        "trust_anchors": String::from_utf8(tsa_pem).unwrap(),
                        "trust_kind": "tsa",
                        "trust_uri": "test:tsa"
                    }));
                }

                assert_eq!(
                    trusted_cawg_timestamp(&sign1, &data, &policy, &mut StatusTracker::default())
                        .is_some(),
                    timestamp_case == "trusted",
                    "{claim_case}/{timestamp_case}: CAWG association",
                );

                store
                    .provenance_claim_mut()
                    .unwrap()
                    .set_signature_val(sign1.to_tagged_vec().unwrap());

                let manifest = store.to_jumbf_internal(0).unwrap();

                let context = Context::new()
                    .with_settings_value("verify.ocsp_fetch", false)
                    .unwrap()
                    .with_settings_value("verify.verify_timestamp_trust", true)
                    .unwrap()
                    .with_settings_value("verify.verify_trust", true)
                    .unwrap()
                    .with_settings_value("trust.anchors", anchors)
                    .unwrap();

                for asynchronous in [false, true] {
                    let reader = Reader::from_context(
                        Context::new()
                            .with_settings(context.settings().clone())
                            .unwrap(),
                    );

                    let stream = Cursor::new(output.get_ref().clone());

                    let reader = if asynchronous {
                        reader
                            .with_manifest_data_and_stream_async(&manifest, format, stream)
                            .await
                    } else {
                        reader.with_manifest_data_and_stream(&manifest, format, stream)
                    }
                    .unwrap();

                    let expected_valid = if timestamp_case == "trusted" {
                        valid_then
                    } else {
                        valid_now
                    };

                    assert_eq!(
                        reader.validation_state(),
                        if expected_valid {
                            if claim_case == "untrusted_claim" {
                                ValidationState::Valid
                            } else {
                                ValidationState::Trusted
                            }
                        } else {
                            ValidationState::Invalid
                        },
                        "{claim_case}/{timestamp_case}, async={asynchronous}: {reader}",
                    );

                    let results =
                        serde_json::to_value(reader.validation_results().unwrap()).unwrap();

                    let active = &results["activeManifest"];

                    let has = |kind: &str, code: &str| {
                        active[kind]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|s| s["code"] == code)
                    };

                    assert_eq!(
                        has("success", TIMESTAMP_TRUSTED),
                        timestamp_case == "trusted"
                    );

                    assert_eq!(
                        has("failure", SIGNING_CREDENTIAL_INVALID),
                        claim_case == "bad_claim_eku"
                    );

                    if claim_case == "untrusted_claim" {
                        assert!(has(
                            "failure",
                            crate::validation_status::SIGNING_CREDENTIAL_UNTRUSTED
                        ));

                        assert!(!has(
                            "success",
                            crate::validation_status::SIGNING_CREDENTIAL_TRUSTED
                        ));
                    }

                    if matches!(
                        timestamp_case,
                        "wrong_eku" | "missing_eku" | "untrusted" | "bad_signature"
                    ) {
                        assert!(has("informational", TIMESTAMP_UNTRUSTED));
                    }

                    if timestamp_case == "bad_imprint" {
                        assert!(
                            has(
                                "informational",
                                crate::validation_status::TIMESTAMP_MISMATCH
                            ),
                            "{claim_case}/{timestamp_case}: {reader}",
                        );
                    }

                    if !expected_valid
                        && claim_case != "bad_claim_eku"
                        && claim_case != "bad_claim_signature"
                    {
                        assert!(has("failure", SIGNING_CREDENTIAL_EXPIRED));
                    }

                    if claim_case == "bad_claim_signature" {
                        assert!(has("failure", CLAIM_SIGNATURE_MISMATCH));
                    }
                }
            }
        }
    }

    #[test]
    fn timestamp_trust_respects_tsa_anchor_list() {
        let token = build_token_with(
            OID_SHA256,
            MessageDigest::sha256(),
            DATA,
            TokenOptions {
                profile_extensions: true,
                ..Default::default()
            },
        );
        let cert = super::tsa_signer_certificate_from_token(&token)
            .unwrap()
            .unwrap();
        let pem = openssl::x509::X509::from_der(&cert)
            .unwrap()
            .to_pem()
            .unwrap();

        for kind in [TrustAnchorType::Manifest, TrustAnchorType::CAWG] {
            let mut policy = CertificateTrustPolicy::new();
            policy
                .add_trust_anchors(&pem, "test:legacy", kind, None)
                .unwrap();

            let mut log = StatusTracker::default();
            assert!(matches!(
                verify_time_stamp(&token, DATA, &policy, &mut log, true),
                Err(TimeStampError::Untrusted)
            ));
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));

            policy
                .add_trust_anchors(
                    include_bytes!(
                        "../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
                    ),
                    "test:unrelated_tsa",
                    TrustAnchorType::TSA,
                    None,
                )
                .unwrap();
            let mut log = StatusTracker::default();
            assert!(matches!(
                verify_time_stamp(&token, DATA, &policy, &mut log, true),
                Err(TimeStampError::Untrusted)
            ));
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(!log.has_status(TIMESTAMP_TRUSTED));

            policy
                .add_trust_anchors(&pem, "test:tsa", TrustAnchorType::TSA, None)
                .unwrap();
            let mut log = StatusTracker::default();
            let trusted_tst = verify_time_stamp(&token, DATA, &policy, &mut log, true).unwrap();
            assert_eq!(
                generalized_time_to_datetime(trusted_tst.gen_time).unix_timestamp(),
                1_577_836_800
            );
            assert!(log.has_status(TIMESTAMP_TRUSTED));
            assert!(!log.has_status(TIMESTAMP_UNTRUSTED));
            assert!(log
                .logged_items()
                .iter()
                .any(|item| item.description.contains("test:tsa")));
        }
    }

    #[test]
    fn trust_is_separate_from_signature_and_profile_validation() {
        for valid_profile in [false, true] {
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    profile_extensions: valid_profile,
                    ..Default::default()
                },
            );
            let mut policy = CertificateTrustPolicy::default();
            policy.clear();
            let mut log = StatusTracker::default();
            assert!(
                matches!(
                    verify_time_stamp(&token, DATA, &policy, &mut log, true),
                    Err(TimeStampError::Untrusted)
                ),
                "{log:?}"
            );
            assert!(log.has_status(TIMESTAMP_VALIDATED));
            assert!(log.has_status(TIMESTAMP_UNTRUSTED));
            if valid_profile {
                let cert = super::tsa_signer_certificate_from_token(&token)
                    .unwrap()
                    .unwrap();
                let pem = openssl::x509::X509::from_der(&cert)
                    .unwrap()
                    .to_pem()
                    .unwrap();
                policy
                    .add_trust_anchors(&pem, "test:tsa", TrustAnchorType::TSA, None)
                    .unwrap();
                let mut log = StatusTracker::default();
                assert!(
                    verify_time_stamp(&token, DATA, &policy, &mut log, true).is_ok(),
                    "{log:?}"
                );
                assert!(log.has_status(TIMESTAMP_TRUSTED));
            }
        }
    }

    #[test]
    fn signer_lookup_preserves_signed_and_long_legacy_serials() {
        for (magnitude, negative) in [
            (vec![0x80], false),
            (vec![0x80], true),
            (vec![0x01; 32], false),
        ] {
            let mut serial = BigNum::from_slice(&magnitude).unwrap();
            serial.set_negative(negative);
            let token = build_token_with(
                OID_SHA256,
                MessageDigest::sha256(),
                DATA,
                TokenOptions {
                    certificate_serial: Some(&serial),
                    ..Default::default()
                },
            );
            assert!(super::tsa_signer_certificate_from_token(&token)
                .unwrap()
                .is_some());
            assert!(verify_time_stamp(
                &token,
                DATA,
                &CertificateTrustPolicy::default(),
                &mut StatusTracker::default(),
                false,
            )
            .is_ok());

            if magnitude.len() == 1 {
                let mut sd = decode_token(&token);
                let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
                let id = match &mut signer.sid {
                    SignerIdentifier::IssuerAndSerialNumber(id) => Some(id),
                    _ => None,
                }
                .expect("issuer/serial signer");
                let opposite = if negative {
                    &[0x00, 0x80][..]
                } else {
                    &[0x80][..]
                };
                id.serial_number = der::asn1::Int::new(opposite).unwrap();
                sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
                assert!(super::tsa_signer_certificate_from_token(&encode_token(&sd))
                    .unwrap()
                    .is_none());
            }
        }
    }

    #[test]
    fn signer_lookup_handles_missing_serial_ski_and_unsupported_cert_choices() {
        let token = build_token(OID_SHA256, MessageDigest::sha256(), DATA);
        for ski in [false, true] {
            let mut sd = decode_token(&token);
            let mut signer = sd.signer_infos.0.iter().next().unwrap().clone();
            if ski {
                signer.sid = SignerIdentifier::SubjectKeyIdentifier(
                    der::asn1::OctetString::new([1, 2, 3]).unwrap().into(),
                );
            } else if let SignerIdentifier::IssuerAndSerialNumber(sn) = &mut signer.sid {
                sn.serial_number = der::asn1::Int::new(&[99]).unwrap();
            }
            sd.signer_infos = SignerInfos(vec![signer].try_into().unwrap());
            let token = encode_token(&sd);
            assert!(super::tsa_signer_certificate_from_token(&token)
                .unwrap()
                .is_none());
            assert!(matches!(
                verify_time_stamp(
                    &token,
                    DATA,
                    &CertificateTrustPolicy::default(),
                    &mut StatusTracker::default(),
                    false
                ),
                Err(TimeStampError::InvalidData)
            ));
        }

        let mut sd = decode_token(&token);
        let other = der::Any::from_der(&tlv(0xa3, &cat(&[OID_POLICY, &[0x05, 0]]))).unwrap();
        sd.certificates = Some(vec![other].try_into().unwrap());
        let token = encode_token(&sd);
        assert!(super::tsa_signer_certificate_from_token(&token).is_err());
        assert!(matches!(
            check_error(&token, TIMESTAMP_UNTRUSTED),
            TimeStampError::DecodeError(_)
        ));
    }
}
