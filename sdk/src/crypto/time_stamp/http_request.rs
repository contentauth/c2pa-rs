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

use std::time::Duration;

use async_generic::async_generic;
use bcder::{decode::Constructed, encode::Values};
use contentauth_pki::{
    timestamp::acquisition::{acquire_with_body, AcquisitionReply, AcquisitionRequest},
    MAX_RESPONSE_BYTES,
};
use contentauth_sans_io_core::{CoroutineWorkflow, ProtocolError, Request, Step, Workflow};
use http::header;

use crate::{
    context::Context,
    crypto::{
        asn1::rfc3161::TimeStampReq,
        cose::CertificateTrustPolicy,
        time_stamp::{
            verify::{verify_time_stamp, verify_time_stamp_async},
            TimeStampError,
        },
    },
    http::{HttpResolverError, MaxResponseBodySize, RequestTimeout},
    status_tracker::StatusTracker,
};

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
/// this host, which sleeps; async and browser WASM requests remain single-attempt.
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

    let mut workflow = retry_workflow(attempts, delay);

    loop {
        match workflow.advance().map_err(retry_protocol_error)? {
            Step::Complete => return workflow.finish().map_err(retry_protocol_error)?,
            Step::AwaitHost => {}

            _ => {
                return Err(TimeStampError::InternalError(
                    "unexpected timestamp retry workflow step".into(),
                ))
            }
        }

        let operation = workflow.outstanding_requests().first().ok_or_else(|| {
            TimeStampError::InternalError("timestamp retry workflow has no request".into())
        })?;

        let id = operation.id;

        let reply = match operation.kind {
            RetryRequest::Acquire => RetryReply::Acquired(time_stamp_request_http(
                url,
                headers.clone(),
                timestamp_request,
                context,
            )),

            RetryRequest::Delay(delay) => {
                if cfg!(all(target_arch = "wasm32", not(target_os = "wasi"))) {
                    return Err(TimeStampError::InternalError(format!(
                        "timestamp retry delay {delay:?} is unsupported in browser WASM"
                    )));
                }

                #[cfg(not(all(target_arch = "wasm32", not(target_os = "wasi"))))]
                std::thread::sleep(delay);

                RetryReply::Delayed
            }
        };

        workflow.fulfill(id, reply).map_err(retry_protocol_error)?;
    }
}

/// SDK retry policy, separate from PKI acquisition and host HTTP/timer effects.
#[derive(Clone, Copy, Debug)]
enum RetryRequest {
    Acquire,
    Delay(Duration),
}

#[derive(Debug)]
enum RetryReply {
    Acquired(Result<Vec<u8>, TimeStampError>),
    Delayed,
}

impl Request for RetryRequest {
    type Reply = RetryReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::Acquire => "timestamp acquisition result",
            Self::Delay(_) => "elapsed timestamp retry delay",
        }
    }

    fn accepts(&self, reply: &Self::Reply) -> bool {
        matches!(
            (self, reply),
            (Self::Acquire, RetryReply::Acquired(_)) | (Self::Delay(_), RetryReply::Delayed)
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
) -> CoroutineWorkflow<RetryRequest, Result<Vec<u8>, TimeStampError>, ProtocolError> {
    CoroutineWorkflow::new(move |host| async move {
        let attempts = attempts.max(1);
        let mut attempt = 1;

        loop {
            host.set_phase("Timestamp acquisition");

            let result = host
                .ask(RetryRequest::Acquire, |id, reply| match reply {
                    RetryReply::Acquired(result) => Ok(result),

                    _ => Err(ProtocolError::ReplyMismatch {
                        id,
                        expected: "timestamp acquisition result",
                    }),
                })
                .await?;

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

#[async_generic]
fn time_stamp_request_http(
    url: &str,
    headers: Option<Vec<(String, String)>>,
    timestamp_request: &TimeStampReq,
    context: &Context,
) -> Result<Vec<u8>, TimeStampError> {
    use std::io::Read;

    let mut body = Vec::new();

    timestamp_request
        .encode_ref()
        .write_encoded(bcder::Mode::Der, &mut body)?;

    let mut request = http::Request::post(url);

    for (name, value) in headers.unwrap_or_default() {
        request = request.header(name, value);
    }

    let (parts, ()) = request
        .body(())
        .map_err(HttpResolverError::Http)?
        .into_parts();

    let mut workflow = acquire_with_body(parts.uri, parts.headers, &body)?;

    loop {
        match workflow.advance()? {
            Step::Complete => return Ok(workflow.finish()?.into_der()),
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
        let AcquisitionRequest::HttpPost(request) = &operation.kind;
        let mut request = request.clone();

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

        workflow.fulfill(
            id,
            AcquisitionReply::Http(Ok(http::Response::from_parts(parts, bytes))),
        )?;
    }
}

#[cfg(test)]
mod tests {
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
        crypto::{tests::time_stamp::response_der, time_stamp::default_timestamp_request_body},
        http::{AsyncHttpResolver, SyncHttpResolver},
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
    fn retry_workflow_yields_correlated_delays_and_replays_deterministically() {
        // Drive the same host transcript twice, without a clock, network, or sleep.
        let mut traces = Vec::new();

        for _ in 0..2 {
            let mut workflow = retry_workflow(4, Duration::MAX / 2);
            let mut trace = Vec::new();

            for delay in [
                Duration::MAX / 2,
                Duration::MAX - Duration::from_nanos(1),
                Duration::MAX,
            ] {
                assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
                let operation = &workflow.outstanding_requests()[0];
                assert!(matches!(operation.kind, RetryRequest::Acquire));
                let id = operation.id;
                assert!(!trace.contains(&id));
                trace.push(id);

                assert!(matches!(
                    workflow.fulfill(id, RetryReply::Delayed),
                    Err(ProtocolError::ReplyMismatch { .. })
                ));

                workflow
                    .fulfill(
                        id,
                        RetryReply::Acquired(Err(TimeStampError::HttpErrorResponse(503, None))),
                    )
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
                        .fulfill(id, RetryReply::Acquired(Ok(Vec::new())))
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
            let id = workflow.outstanding_requests()[0].id;
            assert!(!trace.contains(&id));
            trace.push(id);

            workflow
                .fulfill(id, RetryReply::Acquired(Ok(vec![1, 2, 3])))
                .unwrap();

            assert_eq!(workflow.advance().unwrap(), Step::Complete);
            assert_eq!(workflow.finish().unwrap().unwrap(), [1, 2, 3]);
            traces.push(trace);
        }

        assert_eq!(traces[0], traces[1]);
    }

    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    #[test]
    fn retry_workflow_clamps_attempts_skips_zero_delay_and_keeps_last_error() {
        for attempts in [0, 1, 3] {
            let mut workflow = retry_workflow(attempts, Duration::ZERO);

            for attempt in 0..attempts.max(1) {
                assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
                let operation = &workflow.outstanding_requests()[0];
                assert!(matches!(operation.kind, RetryRequest::Acquire));
                let id = operation.id;

                workflow
                    .fulfill(
                        id,
                        RetryReply::Acquired(Err(TimeStampError::HttpErrorResponse(
                            429,
                            Some(attempt.to_string()),
                        ))),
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

        let mut workflow = retry_workflow(3, Duration::from_millis(50));
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;

        workflow
            .fulfill(
                id,
                RetryReply::Acquired(Err(TimeStampError::ResponseTooLarge)),
            )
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
            let mut workflow = retry_workflow(2, Duration::from_millis(17));
            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let id = workflow.outstanding_requests()[0].id;
            workflow
                .fulfill(id, RetryReply::Acquired(Err(error)))
                .unwrap();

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
            assert!(matches!(operation.kind, RetryRequest::Acquire));
            let id = operation.id;

            workflow
                .fulfill(
                    id,
                    RetryReply::Acquired(Err(TimeStampError::IoError(io::Error::new(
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

        use crate::crypto::time_stamp::verify::message_imprint_regression::{
            build_token, OID_SHA256,
        };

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
