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

//! Legacy COSE timestamp-header fixture construction.

#![allow(
    deprecated,
    reason = "Exercise retained legacy COSE timestamp-header behavior."
)]

use async_generic::async_generic;
use contentauth_pki::sdk_compat::cose::countersignature_input;
use coset::{HeaderBuilder, ProtectedHeader};

use crate::{
    crypto::cose::{
        request_signing_timestamp, request_signing_timestamp_async, CoseError, CoseSigner,
        TimeStampStorage,
    },
    pki::cose::AsyncCoseSigner,
    Result,
};

/// Given a COSE [`ProtectedHeader`] and an arbitrary block of data, use the
/// provided [`TimeStampProvider`] or [`AsyncTimeStampProvider`] to request a
/// timestamp for that block of data.
///
/// [`TimeStampProvider`]: crate::pki::time_stamp::TimeStampProvider
/// [`AsyncTimeStampProvider`]: crate::pki::time_stamp::AsyncTimeStampProvider
#[async_generic(
    async_signature(
        ts_provider: &dyn AsyncCoseSigner,
        data: &[u8],
        p_header: &ProtectedHeader,
        header_builder: HeaderBuilder,
        tss: TimeStampStorage,
        context: &crate::Context,
    ))]
pub(crate) fn add_sigtst_header(
    ts_provider: &dyn CoseSigner,
    data: &[u8],
    p_header: &ProtectedHeader,
    header_builder: HeaderBuilder,
    tss: TimeStampStorage,
    context: &crate::Context,
) -> Result<HeaderBuilder, CoseError> {
    let sd = countersignature_input(p_header, data);

    let timestamp = if _sync {
        request_signing_timestamp(ts_provider, &sd, tss, context)?
    } else {
        request_signing_timestamp_async(ts_provider, &sd, tss, context).await?
    };

    let Some(container) = timestamp else {
        return Ok(header_builder);
    };

    let bytes = container
        .to_cbor()
        .map_err(|error| CoseError::CborGenerationError(error.to_string()))?;

    let value = coset::cbor::from_reader(bytes.as_slice())
        .map_err(|error| CoseError::CborGenerationError(error.to_string()))?;

    let label = match tss {
        TimeStampStorage::V1_sigTst => "sigTst",
        TimeStampStorage::V2_sigTst2_CTT => "sigTst2",
    };

    Ok(header_builder.text_value(label.into(), value))
}
