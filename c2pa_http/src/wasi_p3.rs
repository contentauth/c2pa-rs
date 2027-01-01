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

use std::{
    future::{poll_fn, Future},
    io::{self, Cursor, Read},
    pin::pin,
    task::Poll,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use wasip3::{
    clocks::monotonic_clock,
    http::{client, types::ErrorCode},
    http_compat::{http_from_wasi_response, http_into_wasi_request},
};

use crate::{
    check_content_length, AsyncHttpResolver, HttpResolverError, MaxResponseBodySize, RequestTimeout,
};

pub(crate) struct Impl;

pub(crate) fn new() -> Impl {
    Impl
}

pub(crate) fn with_redirects() -> Option<Impl> {
    // The Context's redirect policy follows redirects above the transport.
    None
}

#[async_trait(?Send)]
impl AsyncHttpResolver for Impl {
    async fn http_resolve_async(
        &self,
        request: Request<Vec<u8>>,
    ) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
        let Some(&RequestTimeout(timeout)) = request.extensions().get() else {
            return resolve(request).await;
        };

        // Use a single deadline for the whole operation, including response body reads.
        let nanos = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
        let mut deadline = pin!(monotonic_clock::wait_for(nanos));
        let mut response = pin!(resolve(request));
        poll_fn(|cx| {
            if deadline.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut).into()));
            }
            response.as_mut().poll(cx)
        })
        .await
    }
}

pub(super) fn with_body_limit(
    mut request: Request<Vec<u8>>,
    limit: Option<u64>,
) -> Request<Vec<u8>> {
    if let Some(limit) = limit {
        let extensions = request.extensions_mut();
        let limit = extensions
            .get::<MaxResponseBodySize>()
            .map_or(limit, |current| current.0.min(limit));
        extensions.insert(MaxResponseBodySize(limit));
    }
    request
}

async fn resolve(request: Request<Vec<u8>>) -> Result<Response<Box<dyn Read>>, HttpResolverError> {
    let limit = request
        .extensions()
        .get::<MaxResponseBodySize>()
        .map(|limit| limit.0);
    let request = http_into_wasi_request(request.map(|body| Full::new(Bytes::from(body))))?;
    let response = http_from_wasi_response(client::send(request).await?)?;
    if let Some(limit) = limit {
        check_content_length(response.headers(), limit)?;
    }

    // The resolver trait returns a synchronous Read. Finish reading the host stream
    // asynchronously here so callers can read the returned Cursor without blocking.
    let (parts, mut body) = response.into_parts();
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(chunk) = frame?.into_data() {
            if limit.is_some_and(|limit| bytes.len() as u64 + chunk.len() as u64 > limit) {
                return Err(HttpResolverError::ResponseTooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
    }
    Ok(Response::from_parts(parts, Box::new(Cursor::new(bytes))))
}

impl From<ErrorCode> for HttpResolverError {
    fn from(error: ErrorCode) -> Self {
        Self::Other(Box::new(error))
    }
}
