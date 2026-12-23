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

use async_generic::async_generic;
use contentauth_pki::cose::{
    signing::workflow::{
        self, SigningEnvelope, SigningOperation, SigningOrder, SigningReply, SigningWorkflowError,
        TimestampMetadata,
    },
    ContentType as SigningContentType, PayloadStorage, PreparedSignature, UnprotectedHeader,
};
use contentauth_sans_io_core::{Step, Workflow};
use coset::{
    cbor::value::Value, iana::EnumI64, CborSerializable, ContentType, Header, Label,
    RegisteredLabel,
};

use crate::{
    crypto::cose::{
        sigtst::{request_signing_timestamp, request_signing_timestamp_async},
        CoseError, TimeStampStorage,
    },
    pki::cose::{AsyncCoseSigner, CoseSigner},
};

/// Given an arbitrary block of data and a [`CoseSigner`] or [`AsyncCoseSigner`]
/// instance, generate a COSE signature for that block of data.
///
/// Returns a byte vector that is a `Cose_Sign1` data structure.
///
/// From [§14.5, X.509 Certificates] of the C2PA Technical Specification:
///
/// > X.509 Certificates are stored as defined by [RFC 9360] (CBOR Object
/// > Signing and Encryption (COSE): Header Parameters for Carrying and
/// > Referencing X.509 Certificates). For convenience, the definition of
/// > `x5chain` is copied below.
/// >
/// > ...
/// >
/// > `x5chain`: This header parameter contains an ordered array of X.509
/// > certificates. The certificates are to be ordered starting with the
/// > certificate containing the end-entity key followed by the certificate that
/// > signed it, and so on. There is no requirement for the entire chain to be
/// > present in the element if there is reason to believe that the relying
/// > party already has, or can locate, the missing certificates. This means
/// > that the relying party is still required to do path building but that a
/// > candidate path is proposed in this header parameter.
/// >
/// > The trust mechanism MUST process any certificates in this parameter as
/// > untrusted input. The presence of a self-signed certificate in the
/// > parameter MUST NOT cause the update of the set of trust anchors without
/// > some out-of-band confirmation. As the contents of this header parameter
/// > are untrusted input, the header parameter can be in either the protected
/// > or unprotected header bucket. Sending the header parameter in the
/// > unprotected header bucket allows an intermediary to remove or add
/// > certificates.
/// >
/// > The end-entity certificate MUST be integrity protected by COSE. This can,
/// > for example, be done by sending the header parameter in the protected
/// > header, sending an `x5chain` in the unprotected header combined with an
/// > `x5t` in the protected header, or including the end-entity certificate in
/// > the `external_aad`.
/// >
/// > This header parameter allows for a single X.509 certificate or a chain of
/// > X.509 certificates to be carried in the message.
/// >
/// > * If a single certificate is conveyed, it is placed in a CBOR byte string.
/// > * If multiple certificates are conveyed, a CBOR array of byte strings is
/// > used, with each certificate being in its own byte string.
///
/// [§14.5, X.509 Certificates]: https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#x509_certificates
/// [RFC 9360]: https://datatracker.ietf.org/doc/html/rfc9360
#[async_generic(async_signature(
    signer: &dyn AsyncCoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    tss: TimeStampStorage,
    context: &crate::Context
))]
pub(crate) fn sign(
    signer: &dyn CoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    tss: TimeStampStorage,
    context: &crate::Context,
) -> Result<Vec<u8>, CoseError> {
    if _sync {
        match tss {
            TimeStampStorage::V1_sigTst => sign_v1(signer, data, box_size, tss, context),
            TimeStampStorage::V2_sigTst2_CTT => sign_v2(signer, data, box_size, tss, context),
        }
    } else {
        match tss {
            TimeStampStorage::V1_sigTst => {
                sign_v1_async(signer, data, box_size, tss, context).await
            }
            TimeStampStorage::V2_sigTst2_CTT => {
                sign_v2_async(signer, data, box_size, tss, context).await
            }
        }
    }
}

#[async_generic(async_signature(
    signer: &dyn AsyncCoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    tss: TimeStampStorage,
    context: &crate::Context
))]
pub(crate) fn sign_v1(
    signer: &dyn CoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    tss: TimeStampStorage,
    context: &crate::Context,
) -> Result<Vec<u8>, CoseError> {
    if _sync {
        drive_signing(
            signer,
            data,
            box_size,
            CosePayload::Detached,
            None,
            tss,
            SigningOrder::TimestampBeforeSignature,
            context,
        )
    } else {
        drive_signing_async(
            signer,
            data,
            box_size,
            CosePayload::Detached,
            None,
            tss,
            SigningOrder::TimestampBeforeSignature,
            context,
        )
        .await
    }
}

#[async_generic(async_signature(
    signer: &dyn AsyncCoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    tss: TimeStampStorage,
    context: &crate::Context
))]
pub(crate) fn sign_v2(
    signer: &dyn CoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    tss: TimeStampStorage,
    context: &crate::Context,
) -> Result<Vec<u8>, CoseError> {
    if _sync {
        sign_v2_embedded(
            signer,
            data,
            box_size,
            CosePayload::Detached,
            None,
            tss,
            context,
        )
    } else {
        sign_v2_embedded_async(
            signer,
            data,
            box_size,
            CosePayload::Detached,
            None,
            tss,
            context,
        )
        .await
    }
}

/// Configure whether the COSE payload is embedded or detached.
///
/// In C2PA usage, the payload is always detached; in other usages, it may be
/// embedded.
///
/// This SDK configuration type is being retired, not relocated into `c2pa::pki`.
/// Use [`crate::Builder`] for C2PA signing; it selects detached payloads.
/// Independent COSE applications can use `contentauth_pki::cose::PayloadStorage`
/// with explicit host policy and reporting, but it is not a drop-in replacement.
///
/// The legacy public path emits a deprecation diagnostic:
///
/// ```compile_fail
/// #![deny(deprecated)]
/// use c2pa::crypto::cose::CosePayload;
/// ```
#[deprecated(
    since = "0.93.0",
    note = "This low-level SDK COSE configuration type is being retired. Use c2pa::Builder for C2PA signing; independent COSE applications can use contentauth_pki::cose::PayloadStorage with explicit host policy/reporting (not a drop-in replacement). Will be removed in 0.94.0 (scheduled for mid-March 2027)."
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CosePayload {
    /// Remove the payload from the signature body because it is available
    /// elsewhere.
    Detached,

    /// Include the payload in the signature body because it is not available
    /// elsewhere.
    Embedded,
}

/// Given an arbitrary block of data and a [`CoseSigner`] or [`AsyncCoseSigner`]
/// instance, generate a COSE signature for that block of data.
///
/// The `payload` flag allows you to configure whether the payload is detached
/// (default ofor C2PA use cases) or embedded (may be useful in other
/// applications).
///
/// Returns a byte vector that is a `Cose_Sign1` data structure.
///
/// From [§14.5, X.509 Certificates] of the C2PA Technical Specification:
///
/// > X.509 Certificates are stored as defined by [RFC 9360] (CBOR Object
/// > Signing and Encryption (COSE): Header Parameters for Carrying and
/// > Referencing X.509 Certificates). For convenience, the definition of
/// > `x5chain` is copied below.
/// >
/// > ...
/// >
/// > `x5chain`: This header parameter contains an ordered array of X.509
/// > certificates. The certificates are to be ordered starting with the
/// > certificate containing the end-entity key followed by the certificate that
/// > signed it, and so on. There is no requirement for the entire chain to be
/// > present in the element if there is reason to believe that the relying
/// > party already has, or can locate, the missing certificates. This means
/// > that the relying party is still required to do path building but that a
/// > candidate path is proposed in this header parameter.
/// >
/// > The trust mechanism MUST process any certificates in this parameter as
/// > untrusted input. The presence of a self-signed certificate in the
/// > parameter MUST NOT cause the update of the set of trust anchors without
/// > some out-of-band confirmation. As the contents of this header parameter
/// > are untrusted input, the header parameter can be in either the protected
/// > or unprotected header bucket. Sending the header parameter in the
/// > unprotected header bucket allows an intermediary to remove or add
/// > certificates.
/// >
/// > The end-entity certificate MUST be integrity protected by COSE. This can,
/// > for example, be done by sending the header parameter in the protected
/// > header, sending an `x5chain` in the unprotected header combined with an
/// > `x5t` in the protected header, or including the end-entity certificate in
/// > the `external_aad`.
/// >
/// > This header parameter allows for a single X.509 certificate or a chain of
/// > X.509 certificates to be carried in the message.
/// >
/// > * If a single certificate is conveyed, it is placed in a CBOR byte string.
/// > * If multiple certificates are conveyed, a CBOR array of byte strings is
/// > used, with each certificate being in its own byte string.
///
/// [§14.5, X.509 Certificates]: https://spec.c2pa.org/specifications/specifications/2.3/specs/C2PA_Specification.html#x509_certificates
/// [RFC 9360]: https://datatracker.ietf.org/doc/html/rfc9360
// Retained for embedded-payload COSE signing; not currently exercised by the
// C2PA (detached-payload) flows.
#[allow(dead_code)]
#[async_generic(async_signature(
    signer: &dyn AsyncCoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    payload: CosePayload,
    content_type: Option<ContentType>,
    tss: TimeStampStorage,
    context: &crate::Context
))]
pub(crate) fn sign_v2_embedded(
    signer: &dyn CoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    payload: CosePayload,
    content_type: Option<ContentType>,
    tss: TimeStampStorage,
    context: &crate::Context,
) -> Result<Vec<u8>, CoseError> {
    if _sync {
        drive_signing(
            signer,
            data,
            box_size,
            payload,
            content_type,
            tss,
            SigningOrder::SignatureBeforeTimestamp,
            context,
        )
    } else {
        drive_signing_async(
            signer,
            data,
            box_size,
            payload,
            content_type,
            tss,
            SigningOrder::SignatureBeforeTimestamp,
            context,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
#[async_generic(async_signature(
    signer: &dyn AsyncCoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    payload: CosePayload,
    content_type: Option<ContentType>,
    tss: TimeStampStorage,
    order: SigningOrder,
    context: &crate::Context,
))]
fn drive_signing(
    signer: &dyn CoseSigner,
    data: &[u8],
    box_size: Option<usize>,
    payload: CosePayload,
    content_type: Option<ContentType>,
    tss: TimeStampStorage,
    order: SigningOrder,
    context: &crate::Context,
) -> Result<Vec<u8>, CoseError> {
    let content_type = match content_type {
        Some(RegisteredLabel::Assigned(number)) => Some(SigningContentType::Coap(
            number
                .to_i64()
                .try_into()
                .map_err(|error: std::num::TryFromIntError| {
                    CoseError::CborGenerationError(error.to_string())
                })?,
        )),

        Some(RegisteredLabel::Text(text)) => Some(SigningContentType::Text(text)),
        None => None,
    };

    let envelope = SigningEnvelope::new(data.to_vec(), vec![], order);
    let mut workflow = workflow::sign(signer.alg(), content_type, envelope);

    loop {
        match workflow.advance().map_err(signing_workflow_error)? {
            Step::Complete => break,
            Step::AwaitHost => {}
            _ => {
                return Err(CoseError::InternalError(
                    "unexpected signing workflow step".into(),
                ))
            }
        }

        let operation = workflow.outstanding_requests().first().ok_or_else(|| {
            CoseError::InternalError("signing workflow has no provider operation".into())
        })?;

        let id = operation.id;
        let reply = match &operation.kind {
            SigningOperation::Certificates => SigningReply::Certificates(signer.cert_chain()?),
            SigningOperation::Sign(input) => {
                let signature = if _sync {
                    signer.sign(input.as_bytes())?
                } else {
                    signer.sign(input.as_bytes().to_vec()).await?
                };

                SigningReply::Signature(signature)
            }

            SigningOperation::Timestamp(message) => {
                let timestamp = if _sync {
                    request_signing_timestamp(signer, message.as_bytes(), tss, context)?
                } else {
                    request_signing_timestamp_async(signer, message.as_bytes(), tss, context)
                        .await?
                };

                SigningReply::Timestamp(timestamp.map(|container| match tss {
                    TimeStampStorage::V1_sigTst => TimestampMetadata::SigTst(container),
                    TimeStampStorage::V2_sigTst2_CTT => TimestampMetadata::SigTst2(container),
                }))
            }

            SigningOperation::Ocsp => {
                let responses = if _sync {
                    signer.ocsp_responses()
                } else {
                    signer.ocsp_responses().await?
                };

                SigningReply::Ocsp(responses)
            }
        };

        workflow
            .fulfill(id, reply)
            .map_err(signing_workflow_error)?;
    }

    let output = workflow.finish().map_err(signing_workflow_error)?;
    let signature = output.signature();
    let mut unprotected = Header::from_slice(&output.unprotected_header().to_cbor()?)
        .map_err(|error| CoseError::CborGenerationError(error.to_string()))?;

    let payload = match payload {
        CosePayload::Detached => PayloadStorage::Detached,
        CosePayload::Embedded => PayloadStorage::Embedded,
    };

    pad_cose_sig(&signature, payload, &mut unprotected, box_size)
}

fn signing_workflow_error(error: SigningWorkflowError) -> CoseError {
    match error {
        SigningWorkflowError::Signing(error) => error.into(),
        SigningWorkflowError::HeaderCodec(error) => {
            CoseError::CborGenerationError(error.to_string())
        }
        other => CoseError::InternalError(other.to_string()),
    }
}

const PAD: &str = "pad";
const PAD2: &str = "pad2";
const PAD_OFFSET: usize = 7;

/// Compute the number of bytes to reserve for a `c2pa.signature` JUMBF box that
/// wraps a COSE `Sign1`.
///
/// A [`RawSigner`](crate::RawSigner) reports only the size of its raw
/// signature; the surrounding COSE framing, certificate chain, optional RFC 3161
/// time stamp, and optional OCSP response are this crate's responsibility, so we
/// account for them here.
pub(crate) fn cose_reserve_size(
    raw_signature_size: usize,
    certs: &[Vec<u8>],
    has_time_stamp: bool,
    ocsp_response: Option<&[u8]>,
) -> usize {
    /// COSE/JUMBF framing overhead beyond the items accounted for explicitly.
    const COSE_OVERHEAD: usize = 1024;

    /// Reserve for an RFC 3161 time stamp token in the COSE unprotected header.
    const TIME_STAMP_RESERVE: usize = 10000;

    let cert_chain_len: usize = certs.iter().map(Vec::len).sum();

    raw_signature_size
        + cert_chain_len
        + COSE_OVERHEAD
        + if has_time_stamp {
            TIME_STAMP_RESERVE
        } else {
            0
        }
        + ocsp_response.map_or(0, <[u8]>::len)
}

/// Pad the CoseSign1 structure with zeroes to match the reserved box size. There
/// are some values lengths that are impossible to hit with a single padding so
/// when that happens a second padding is added to change the remaining needed
/// padding. The default initial guess works for almost all sizes, without the
/// need for additional loops.
fn pad_cose_sig(
    signature: &PreparedSignature<'_>,
    payload: PayloadStorage,
    unprotected: &mut Header,
    end_size: Option<usize>,
) -> Result<Vec<u8>, CoseError> {
    let serialize = |header: Header| -> Result<Vec<u8>, CoseError> {
        let header = header
            .to_vec()
            .map_err(|error| CoseError::CborGenerationError(error.to_string()))?;

        let header = UnprotectedHeader::from_cbor(&header)?;

        Ok(signature.to_tagged_vec(&header, payload)?)
    };

    let cur_vec = serialize(unprotected.clone())?;
    let Some(end_size) = end_size else {
        return Ok(cur_vec);
    };

    let cur_size = cur_vec.len();
    if cur_size == end_size {
        return Ok(cur_vec);
    }

    // Check for box too small and matched size.
    if cur_size + PAD_OFFSET > end_size {
        return Err(CoseError::BoxSizeTooSmall);
    }

    // Start close to desired end size, accounting for label.
    let mut padding_found = false;
    let mut last_pad = 0;
    let mut target_guess = end_size - cur_size - PAD_OFFSET;

    loop {
        let mut header = unprotected.clone();

        // Replace padding with new estimate.
        for header_pair in &mut header.rest {
            if header_pair.0 == Label::Text("pad".to_string()) {
                if let Value::Bytes(b) = &header_pair.1 {
                    last_pad = b.len();
                }
                header_pair.1 = Value::Bytes(vec![0u8; target_guess]);
                padding_found = true;
                break;
            }
        }

        // If there was no padding, add it and try again.
        if !padding_found {
            header.rest.push((
                Label::Text(PAD.to_string()),
                Value::Bytes(vec![0u8; target_guess]),
            ));
            return pad_cose_sig(signature, payload, &mut header, Some(end_size));
        }

        // Get current CBOR vec to see if we reached target size.
        let new_cbor = serialize(header)?;

        match new_cbor.len() < end_size {
            true => target_guess += 1,
            false if new_cbor.len() == end_size => return Ok(new_cbor),
            false => break,
            // ^^ We could not match end_size in a single pad so break and add a second.
        }
    }

    // If we reach here, we need a new second padding object to hit exact size.
    unprotected.rest.push((
        Label::Text(PAD2.to_string()),
        Value::Bytes(vec![0u8; last_pad - 10]),
    ));

    pad_cose_sig(signature, payload, unprotected, Some(end_size))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::panic)]
    #![allow(
        deprecated,
        reason = "Verify signatures with the retained SDK verifier."
    )]

    use c2pa_raw_crypto::SigningAlg;
    use contentauth_pki::cose::SigningHeader;
    use coset::{iana, CoseSign1, ProtectedHeader, TaggedCborSerializable};
    use serde_bytes::ByteBuf;
    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use super::*;
    use crate::{
        crypto::cose::{
            certificate_chain_from_sign1_for_sdk, signing_algorithm_from_sign1_for_sdk, Verifier,
        },
        pki::{
            cose::TestSigner,
            time_stamp::{AsyncTimeStampProvider, TimeStampError, TimeStampProvider},
        },
        status_tracker::StatusTracker,
    };

    const DATA: &[u8] = b"COSE extraction characterization";

    struct RecordingSigner {
        inner: TestSigner,
        calls: std::sync::Mutex<Vec<(&'static str, Vec<u8>)>>,
        fail_timestamp: bool,
    }

    impl CoseSigner for RecordingSigner {
        fn sign(&self, data: &[u8]) -> Result<Vec<u8>, c2pa_raw_crypto::RawSignerError> {
            self.calls.lock().unwrap().push(("sign", data.to_vec()));
            CoseSigner::sign(&self.inner, data)
        }

        fn alg(&self) -> SigningAlg {
            self.inner.alg
        }

        fn cert_chain(&self) -> Result<Vec<Vec<u8>>, c2pa_raw_crypto::RawSignerError> {
            self.calls.lock().unwrap().push(("certs", vec![]));
            CoseSigner::cert_chain(&self.inner)
        }

        fn ocsp_responses(&self) -> Vec<Vec<u8>> {
            self.calls.lock().unwrap().push(("ocsp", vec![]));
            CoseSigner::ocsp_responses(&self.inner)
        }
    }

    impl TimeStampProvider for RecordingSigner {
        fn send_time_stamp_request(
            &self,
            message: &[u8],
            _context: &crate::Context,
        ) -> Option<Result<Vec<u8>, TimeStampError>> {
            self.calls
                .lock()
                .unwrap()
                .push(("timestamp", message.to_vec()));

            self.fail_timestamp
                .then(|| Err(TimeStampError::InternalError("timestamp failed".into())))
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    impl AsyncCoseSigner for RecordingSigner {
        async fn sign(&self, data: Vec<u8>) -> Result<Vec<u8>, c2pa_raw_crypto::RawSignerError> {
            CoseSigner::sign(self, &data)
        }

        fn alg(&self) -> SigningAlg {
            CoseSigner::alg(self)
        }

        fn cert_chain(&self) -> Result<Vec<Vec<u8>>, c2pa_raw_crypto::RawSignerError> {
            CoseSigner::cert_chain(self)
        }

        fn reserve_size(&self) -> usize {
            AsyncCoseSigner::reserve_size(&self.inner)
        }

        async fn ocsp_responses(&self) -> Result<Vec<Vec<u8>>, c2pa_raw_crypto::RawSignerError> {
            Ok(CoseSigner::ocsp_responses(self))
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
    #[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
    impl AsyncTimeStampProvider for RecordingSigner {
        async fn send_time_stamp_request(
            &self,
            message: &[u8],
            context: &crate::Context,
        ) -> Option<Result<Vec<u8>, TimeStampError>> {
            TimeStampProvider::send_time_stamp_request(self, message, context)
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn host_effect_order_and_timestamp_inputs_are_preserved() {
        for storage in [
            TimeStampStorage::V1_sigTst,
            TimeStampStorage::V2_sigTst2_CTT,
        ] {
            for bad_certificate in [false, true] {
                for asynchronous in [false, true] {
                    let mut inner = TestSigner::new(SigningAlg::Es256);
                    inner.signature = Some(vec![0x30, 6, 2, 1, 1, 2, 1, 2]);

                    if bad_certificate {
                        inner.certs = vec![vec![0]];
                    }

                    let signer = RecordingSigner {
                        inner,
                        calls: Default::default(),
                        fail_timestamp: false,
                    };

                    let context = crate::Context::new();
                    let result = if asynchronous {
                        sign_async(&signer, DATA, None, storage, &context).await
                    } else {
                        sign(&signer, DATA, None, storage, &context)
                    };

                    let calls = signer.calls.lock().unwrap();
                    let names: Vec<_> = calls.iter().map(|(name, _)| *name).collect();
                    let expected = match (storage, bad_certificate) {
                        (TimeStampStorage::V1_sigTst, _) => {
                            vec!["certs", "timestamp", "ocsp", "sign"]
                        }

                        (TimeStampStorage::V2_sigTst2_CTT, false) => {
                            vec!["certs", "sign", "timestamp", "ocsp"]
                        }

                        (TimeStampStorage::V2_sigTst2_CTT, true) => vec!["certs", "sign"],
                    };

                    assert_eq!(names, expected);

                    if bad_certificate {
                        assert!(matches!(
                            result,
                            Err(CoseError::CborGenerationError(message))
                                if message == "incorrect EC signature format"
                        ));
                        continue;
                    }

                    let mut sign1 = CoseSign1::from_tagged_slice(&result.unwrap()).unwrap();
                    sign1.payload = Some(DATA.to_vec());

                    let (_, signed) = calls.iter().find(|(name, _)| *name == "sign").unwrap();
                    assert_eq!(signed, &sign1.tbs_data(b""));

                    let timestamp_payload = match storage {
                        TimeStampStorage::V1_sigTst => DATA.to_vec(),
                        TimeStampStorage::V2_sigTst2_CTT => {
                            let mut bytes = vec![];
                            coset::cbor::into_writer(
                                &ByteBuf::from(sign1.signature.clone()),
                                &mut bytes,
                            )
                            .unwrap();
                            bytes
                        }
                    };

                    let (_, timestamped) =
                        calls.iter().find(|(name, _)| *name == "timestamp").unwrap();

                    assert_eq!(
                        timestamped,
                        &contentauth_pki::sdk_compat::cose::countersignature_input(
                            &sign1.protected,
                            &timestamp_payload,
                        )
                    );
                }
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn timestamp_failure_keeps_original_error_and_stops_provider_effects() {
        for storage in [
            TimeStampStorage::V1_sigTst,
            TimeStampStorage::V2_sigTst2_CTT,
        ] {
            for asynchronous in [false, true] {
                let signer = RecordingSigner {
                    inner: TestSigner::new(SigningAlg::Ed25519),
                    calls: Default::default(),
                    fail_timestamp: true,
                };

                let context = crate::Context::new();
                let result = if asynchronous {
                    sign_async(&signer, DATA, None, storage, &context).await
                } else {
                    sign(&signer, DATA, None, storage, &context)
                };

                assert!(matches!(
                    result,
                    Err(CoseError::TimeStampError(TimeStampError::InternalError(message)))
                        if message == "timestamp failed"
                ));

                let calls = signer.calls.lock().unwrap();
                let names: Vec<_> = calls.iter().map(|(name, _)| *name).collect();

                assert_eq!(
                    names,
                    match storage {
                        TimeStampStorage::V1_sigTst => vec!["certs", "timestamp"],
                        TimeStampStorage::V2_sigTst2_CTT => vec!["certs", "sign", "timestamp"],
                    }
                );
            }
        }
    }

    fn assert_signature(encoded: &[u8], alg: SigningAlg, certs: &[Vec<u8>], embedded: bool) {
        let sign1 = CoseSign1::from_tagged_slice(encoded).unwrap();
        assert_eq!(signing_algorithm_from_sign1_for_sdk(&sign1).unwrap(), alg);
        assert_eq!(certificate_chain_from_sign1_for_sdk(&sign1).unwrap(), certs);
        assert_eq!(sign1.payload.as_deref(), embedded.then_some(DATA));
        let verified = Verifier::IgnoreProfileAndTrustPolicy
            .verify_signature(encoded, DATA, b"", None, &mut StatusTracker::default())
            .unwrap();
        assert!(verified.validated);
        assert_eq!(verified.alg, Some(alg));
        assert!(Verifier::IgnoreProfileAndTrustPolicy
            .verify_signature(
                encoded,
                b"tampered",
                b"",
                None,
                &mut StatusTracker::default()
            )
            .is_err());
    }

    #[c2pa_macros::c2pa_test_async]
    async fn all_algorithms_round_trip_both_versions_and_apis() {
        use crate::crypto::cose::TimeStampStorage;

        for alg in [
            SigningAlg::Es256,
            SigningAlg::Es384,
            SigningAlg::Es512,
            SigningAlg::Ps256,
            SigningAlg::Ps384,
            SigningAlg::Ps512,
            SigningAlg::Ed25519,
        ] {
            let signer = TestSigner::new(alg);
            for storage in [
                TimeStampStorage::V1_sigTst,
                TimeStampStorage::V2_sigTst2_CTT,
            ] {
                let sync = sign(&signer, DATA, None, storage, &crate::Context::new()).unwrap();
                let asynchronous = sign_async(&signer, DATA, None, storage, &crate::Context::new())
                    .await
                    .unwrap();
                assert_signature(&sync, alg, &signer.certs, false);
                assert_signature(&asynchronous, alg, &signer.certs, false);
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn public_payload_modes_content_types_and_stapled_ocsp() {
        use crate::crypto::cose::{CosePayload, TimeStampStorage};

        let mut signer = TestSigner::new(SigningAlg::Ed25519);
        signer.certs.truncate(1);
        signer.ocsp = Some(vec![1, 2, 3]);
        for content_type in [
            None,
            Some(RegisteredLabel::Text("application/cbor".into())),
            Some(RegisteredLabel::Assigned(iana::CoapContentFormat::Cbor)),
        ] {
            for payload in [CosePayload::Detached, CosePayload::Embedded] {
                let embedded = match payload {
                    CosePayload::Detached => false,
                    CosePayload::Embedded => true,
                };
                let sync = sign_v2_embedded(
                    &signer,
                    DATA,
                    None,
                    payload.clone(),
                    content_type.clone(),
                    TimeStampStorage::V2_sigTst2_CTT,
                    &crate::Context::new(),
                )
                .unwrap();
                let asynchronous = sign_v2_embedded_async(
                    &signer,
                    DATA,
                    None,
                    payload,
                    content_type.clone(),
                    TimeStampStorage::V2_sigTst2_CTT,
                    &crate::Context::new(),
                )
                .await
                .unwrap();
                for encoded in [sync, asynchronous] {
                    assert_signature(&encoded, signer.alg, &signer.certs, embedded);
                    let sign1 = CoseSign1::from_tagged_slice(&encoded).unwrap();
                    assert_eq!(sign1.protected.header.content_type, content_type);
                    assert_eq!(
                        contentauth_pki::sdk_compat::cose::ocsp_response(&sign1),
                        signer.ocsp.as_deref()
                    );
                    assert!(matches!(sign1.protected.header.rest[0].1, Value::Bytes(_)));
                }
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn der_ecdsa_signatures_are_normalized_before_storage() {
        for (alg, size) in [
            (SigningAlg::Es256, 64),
            (SigningAlg::Es384, 96),
            (SigningAlg::Es512, 132),
        ] {
            let mut signer = TestSigner::new(alg);
            signer.signature = Some(vec![0x30, 6, 2, 1, 1, 2, 1, 2]);
            for storage in [
                TimeStampStorage::V1_sigTst,
                TimeStampStorage::V2_sigTst2_CTT,
            ] {
                let sync = sign(&signer, DATA, None, storage, &crate::Context::new()).unwrap();
                let asynchronous = sign_async(&signer, DATA, None, storage, &crate::Context::new())
                    .await
                    .unwrap();
                for encoded in [sync, asynchronous] {
                    let signature = CoseSign1::from_tagged_slice(&encoded).unwrap().signature;
                    let mut expected = vec![0; size];
                    expected[size / 2 - 1] = 1;
                    expected[size - 1] = 2;
                    assert_eq!(signature, expected);
                }
            }
        }
    }

    #[c2pa_macros::c2pa_test_async]
    async fn signer_and_certificate_errors_propagate_without_a_signature() {
        for storage in [
            TimeStampStorage::V1_sigTst,
            TimeStampStorage::V2_sigTst2_CTT,
        ] {
            for fail_certs in [false, true] {
                let mut signer = TestSigner::new(SigningAlg::Ed25519);
                signer.fail_certs = fail_certs;
                signer.fail_sign = !fail_certs;
                assert!(matches!(
                    sign(&signer, DATA, None, storage, &crate::Context::new()),
                    Err(CoseError::RawSignerError(_))
                ));
                assert!(matches!(
                    sign_async(&signer, DATA, None, storage, &crate::Context::new()).await,
                    Err(CoseError::RawSignerError(_))
                ));
            }

            let mut signer = TestSigner::new(SigningAlg::Es256);
            signer.signature = Some(vec![0x30, 6, 2, 1, 1, 2, 1, 2]);
            for certs in [
                vec![],
                vec![vec![0]],
                TestSigner::new(SigningAlg::Ed25519).certs,
            ] {
                signer.certs = certs;
                assert!(sign(&signer, DATA, None, storage, &crate::Context::new()).is_err());
                assert!(
                    sign_async(&signer, DATA, None, storage, &crate::Context::new())
                        .await
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn padding_hits_exact_sizes_across_cbor_length_boundaries() {
        let protected = SigningHeader::new(SigningAlg::Es256, vec![], None).unwrap();
        let original = CoseSign1 {
            protected: ProtectedHeader {
                original_data: None,
                header: Header::from_slice(&protected.protected_header_bytes().unwrap()).unwrap(),
            },
            signature: vec![1; 64],
            ..Default::default()
        };

        let pad = |sign1: &mut CoseSign1, size| {
            let signature = protected
                .prepare(b"", b"")
                .with_signature(sign1.signature.clone())
                .unwrap();

            pad_cose_sig(
                &signature,
                PayloadStorage::Detached,
                &mut sign1.unprotected,
                size,
            )
        };

        let unpadded = original.clone().to_tagged_vec().unwrap();
        assert_eq!(pad(&mut original.clone(), None).unwrap(), unpadded);
        assert_eq!(
            pad(&mut original.clone(), Some(unpadded.len())).unwrap(),
            unpadded
        );
        // The existing implementation cannot fill the short-padding interval:
        // adding the first pad leaves too little space for its recursive check.
        for size in 0..unpadded.len() + PAD_OFFSET + 256 {
            if size != unpadded.len() {
                assert!(matches!(
                    pad(&mut original.clone(), Some(size)),
                    Err(CoseError::BoxSizeTooSmall)
                ));
            }
        }

        let mut saw_second_pad = false;
        for size in (unpadded.len() + PAD_OFFSET + 256..unpadded.len() + 600)
            .chain(unpadded.len() + 65520..unpadded.len() + 65570)
        {
            let mut input = original.clone();
            // Exercise re-padding separately from adding the initial pad. The
            // latter currently rejects a first guess above the 16-bit boundary.
            if size >= unpadded.len() + PAD_OFFSET + 65536 {
                assert!(matches!(
                    pad(&mut input, Some(size)),
                    Err(CoseError::BoxSizeTooSmall)
                ));
                input
                    .unprotected
                    .rest
                    .push((Label::Text(PAD.into()), Value::Bytes(vec![0; 20])));
            }

            let encoded = pad(&mut input, Some(size))
                .unwrap_or_else(|error| panic!("padding size {size}: {error}"));
            assert_eq!(encoded.len(), size);
            let decoded = CoseSign1::from_tagged_slice(&encoded).unwrap();
            assert_eq!(decoded.signature, original.signature);
            assert_eq!(decoded.payload, original.payload);
            for (label, value) in decoded.unprotected.rest {
                assert!(label == Label::Text(PAD.into()) || label == Label::Text(PAD2.into()));
                saw_second_pad |= label == Label::Text(PAD2.into());
                let Value::Bytes(bytes) = value else {
                    panic!("padding must be bytes")
                };

                assert!(bytes.iter().all(|&byte| byte == 0));
            }
        }

        assert!(
            saw_second_pad,
            "must exercise the CBOR length discontinuity"
        );
    }

    #[test]
    fn reserve_size_accounts_for_each_optional_component() {
        let certs = vec![vec![0; 23], vec![0; 47]];
        assert_eq!(cose_reserve_size(64, &[], false, None), 1088);
        assert_eq!(cose_reserve_size(64, &certs, false, None), 1158);
        assert_eq!(cose_reserve_size(64, &certs, true, Some(&[0; 19])), 11177);
    }
}
