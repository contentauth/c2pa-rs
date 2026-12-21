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

//! Host-driven certificate-backed signing, without an executor or trust policy.
//!
//! Advance the workflow, answer its outstanding operation, and advance again.
//! Hosts may suspend between any two steps, including while a remote signer is
//! working. Timestamp operations carry the exact CounterSignature input, not an
//! RFC 3161 request body: provider customization, acquisition, acceptance, and
//! reporting remain host responsibilities. No output establishes signature
//! validity, timestamp validity, certificate validity, or trust.

use std::fmt;

use c2pa_raw_crypto::SigningAlg;
use contentauth_sans_io_core::{CoroutineWorkflow, Host, ProtocolError, Request};
use coset::{cbor::value::Value, Label};
use thiserror::Error;

use crate::cose::{
    headers::{ocsp_header, HeaderCodecError, ProtectedHeaderBytes, TimestampContainer},
    signing::algorithm_label,
    ContentType, PreparedSignature, SigningError, SigningHeader, UnprotectedHeader,
};

/// Ordering of the signing and evidence-provider operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigningOrder {
    /// Timestamp the payload, collect OCSP responses, and then sign (sigTst).
    TimestampBeforeSignature,

    /// Sign and normalize, timestamp the CBOR-encoded signature, and collect OCSP
    /// responses (sigTst2).
    SignatureBeforeTimestamp,
}

/// Owned payload, external AAD, and evidence ordering for one signing workflow.
///
/// Payload embedding remains a separate choice when serializing the result.
pub struct SigningEnvelope {
    payload: Vec<u8>,
    external_aad: Vec<u8>,
    order: SigningOrder,
}

impl SigningEnvelope {
    /// Retain the exact payload and AAD together with the host's ordering choice.
    pub fn new(payload: Vec<u8>, external_aad: Vec<u8>, order: SigningOrder) -> Self {
        Self {
            payload,
            external_aad,
            order,
        }
    }
}

/// Workflow-generated Sign1 Sig_structure bytes for a signature provider.
///
/// Construction is private; timestamp inputs cannot be substituted:
/// ```compile_fail
/// use contentauth_pki::cose::signing::workflow::{SignatureInput, TimestampInput};
/// fn sign(_: &SignatureInput) {}
/// fn timestamp_cannot_be_signed(input: &TimestampInput) {
///     sign(input);
/// }
/// ```
pub struct SignatureInput(Vec<u8>);

impl SignatureInput {
    /// Borrow the exact Sign1 signing input without re-encoding it.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Workflow-generated CounterSignature bytes for a timestamp provider.
///
/// These are not an RFC 3161 request body; the host retains request customization.
pub struct TimestampInput(Vec<u8>);

impl TimestampInput {
    /// Borrow the exact CounterSignature input without re-encoding it.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Structurally typed timestamp metadata, without validity or trust guarantees.
///
/// The host chooses response versus token storage after applying its acceptance
/// policy. Only timestamp containers can be supplied, never arbitrary COSE
/// headers or revocation values:
/// ```compile_fail
/// use contentauth_pki::cose::{UnprotectedHeader, signing::workflow::SigningReply};
/// let reply = SigningReply::Timestamp(Some(UnprotectedHeader::new()));
/// ```
pub enum TimestampMetadata {
    /// Store a host-selected response container under `sigTst`.
    SigTst(TimestampContainer),

    /// Store a host-selected token container under `sigTst2`.
    SigTst2(TimestampContainer),
}

/// A provider operation. Debug output deliberately omits input bytes.
pub enum SigningOperation {
    /// Obtain the certificate chain, retaining its original order and encoding.
    Certificates,

    /// Sign these exact Sign1 Sig_structure bytes.
    Sign(SignatureInput),

    /// Obtain optional timestamp metadata for these exact CounterSignature bytes.
    ///
    /// The host applies its chosen timestamp format and acceptance policy before
    /// returning a structurally typed container. Returning `None` means
    /// that timestamping is unavailable, not that it failed.
    Timestamp(TimestampInput),

    /// Collect optional opaque OCSP responses from the signing provider.
    Ocsp,
}

impl fmt::Debug for SigningOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.expected_reply())
    }
}

/// Provider replies, with no cryptographic or policy guarantees.
pub enum SigningReply {
    /// Certificate bytes in provider order.
    Certificates(Vec<Vec<u8>>),

    /// Raw signature bytes, normalized by the workflow before further operations.
    Signature(Vec<u8>),

    /// Host-selected timestamp metadata, or `None` when unavailable.
    Timestamp(Option<TimestampMetadata>),

    /// Opaque OCSP responses, which may be empty.
    Ocsp(Vec<Vec<u8>>),

    /// A provider failed. Hosts retaining richer errors may instead stop driving
    /// and drop the workflow, returning their original error to their caller.
    Failed(String),
}

impl fmt::Debug for SigningReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Certificates(_) => "Certificates { .. }",
            Self::Signature(_) => "Signature { .. }",
            Self::Timestamp(_) => "Timestamp { .. }",
            Self::Ocsp(_) => "Ocsp { .. }",
            Self::Failed(_) => "ProviderFailure { .. }",
        })
    }
}

impl Request for SigningOperation {
    type Reply = SigningReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::Certificates => "Certificates",
            Self::Sign(_) => "Signature",
            Self::Timestamp(_) => "Timestamp",
            Self::Ocsp => "Ocsp",
        }
    }

    fn accepts(&self, reply: &SigningReply) -> bool {
        matches!(
            (self, reply),
            (_, SigningReply::Failed(_))
                | (Self::Certificates, SigningReply::Certificates(_))
                | (Self::Sign(_), SigningReply::Signature(_))
                | (Self::Timestamp(_), SigningReply::Timestamp(_))
                | (Self::Ocsp, SigningReply::Ocsp(_))
        )
    }
}

/// A deterministic signing, provider, or workflow-protocol failure.
#[derive(Debug, Error)]
pub enum SigningWorkflowError {
    /// Deterministic header or signature preparation failed.
    #[error(transparent)]
    Signing(#[from] SigningError),

    /// Timestamp metadata could not be encoded.
    #[error(transparent)]
    HeaderCodec(#[from] HeaderCodecError),

    /// The host did not follow the workflow protocol.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    /// The provider failed; diagnostics must be sanitized by the host.
    #[error("signing provider failed: {0}")]
    Provider(String),

    /// A reply did not match the requested operation.
    #[error("unexpected signing provider reply")]
    UnexpectedReply,
}

/// Owned signing state, not a proof of signature or evidence validity.
///
/// The host controls payload embedding, padding, and reservation after completion.
pub struct SigningOutput {
    header: SigningHeader,
    envelope: SigningEnvelope,
    signature: Vec<u8>,
    unprotected: UnprotectedHeader,
}

impl SigningOutput {
    /// Build a context-bound envelope encoder without normalizing bytes again.
    pub fn signature(&self) -> PreparedSignature<'_> {
        PreparedSignature {
            request: self
                .header
                .prepare(&self.envelope.payload, &self.envelope.external_aad),
            signature: self.signature.clone(),
        }
    }

    /// Borrow the unverified, host-selected evidence metadata.
    pub fn unprotected_header(&self) -> &UnprotectedHeader {
        &self.unprotected
    }
}

/// Signing state advanced solely by host replies.
pub type SigningWorkflow = CoroutineWorkflow<SigningOperation, SigningOutput, SigningWorkflowError>;

/// Start signing with host-selected algorithm, content type, payload, and AAD.
///
/// Inputs are owned so the host may suspend without retaining caller borrows.
/// Unsupported algorithms fail before requesting certificates. Certificates are
/// otherwise interpreted lazily, preserving signature-normalization ordering.
///
/// ```
/// use c2pa_raw_crypto::SigningAlg;
/// use contentauth_pki::cose::signing::workflow::{
///     sign, SigningEnvelope, SigningOperation, SigningOrder,
/// };
/// use contentauth_sans_io_core::{Step, Workflow};
///
/// let envelope = SigningEnvelope::new(
///     b"payload".to_vec(),
///     b"external AAD".to_vec(),
///     SigningOrder::SignatureBeforeTimestamp,
/// );
/// let mut workflow = sign(SigningAlg::Ed25519, None, envelope);
/// assert_eq!(workflow.advance()?, Step::AwaitHost);
/// assert!(matches!(
///     workflow.outstanding_requests()[0].kind,
///     SigningOperation::Certificates
/// ));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn sign(
    algorithm: SigningAlg,
    content_type: Option<ContentType>,
    envelope: SigningEnvelope,
) -> SigningWorkflow {
    CoroutineWorkflow::new(move |host| async move {
        host.set_phase("PreparingSigningHeader");
        algorithm_label(algorithm)?;

        let certificates = match reply(&host, SigningOperation::Certificates).await? {
            SigningReply::Certificates(certificates) => certificates,
            _ => return Err(SigningWorkflowError::UnexpectedReply),
        };

        let header = SigningHeader::new(algorithm, certificates, content_type)?;
        let request = header.prepare(&envelope.payload, &envelope.external_aad);

        let before = if envelope.order == SigningOrder::TimestampBeforeSignature {
            Some(evidence(&host, &header, &envelope.payload).await?)
        } else {
            None
        };

        host.set_phase("Signing");

        let input = SignatureInput(request.as_bytes().to_vec());
        let raw = match reply(&host, SigningOperation::Sign(input)).await? {
            SigningReply::Signature(signature) => signature,
            _ => return Err(SigningWorkflowError::UnexpectedReply),
        };

        host.set_phase("NormalizingSignature");
        let signature = request.with_signature(raw)?.signature;

        let unprotected = match before {
            Some(header) => header,
            None => {
                let mut encoded = vec![];
                coset::cbor::into_writer(&Value::Bytes(signature.clone()), &mut encoded)
                    .map_err(|error| SigningError::CborGenerationError(error.to_string()))?;

                evidence(&host, &header, &encoded).await?
            }
        };

        Ok(SigningOutput {
            header,
            envelope,
            signature,
            unprotected,
        })
    })
}

async fn reply(
    host: &Host<SigningOperation>,
    operation: SigningOperation,
) -> Result<SigningReply, SigningWorkflowError> {
    host.ask(operation, |_, reply| match reply {
        SigningReply::Failed(message) => Err(SigningWorkflowError::Provider(message)),
        reply => Ok(reply),
    })
    .await
}

async fn evidence(
    host: &Host<SigningOperation>,
    header: &SigningHeader,
    data: &[u8],
) -> Result<UnprotectedHeader, SigningWorkflowError> {
    host.set_phase("RequestingTimestamp");
    let protected = header.protected_header_bytes()?;
    let message =
        TimestampInput(ProtectedHeaderBytes::new(&protected).countersignature_input(data));

    let timestamp = match reply(host, SigningOperation::Timestamp(message)).await? {
        SigningReply::Timestamp(timestamp) => timestamp,
        _ => return Err(SigningWorkflowError::UnexpectedReply),
    };

    let mut unprotected = UnprotectedHeader::new();

    if let Some(timestamp) = timestamp {
        let (label, container) = match timestamp {
            TimestampMetadata::SigTst(container) => ("sigTst", container),
            TimestampMetadata::SigTst2(container) => ("sigTst2", container),
        };

        let bytes = container.to_cbor()?;
        let value = coset::cbor::from_reader(bytes.as_slice())
            .map_err(|error| SigningError::CborGenerationError(error.to_string()))?;

        unprotected
            .header
            .rest
            .push((Label::Text(label.into()), value));
    }

    host.set_phase("CollectingOcsp");

    let responses = match reply(host, SigningOperation::Ocsp).await? {
        SigningReply::Ocsp(responses) => responses,
        _ => return Err(SigningWorkflowError::UnexpectedReply),
    };

    if !responses.is_empty() {
        unprotected
            .header
            .rest
            .push((Label::Text("rVals".into()), ocsp_header(responses)));
    }

    Ok(unprotected)
}

#[cfg(test)]
mod tests {
    use contentauth_sans_io_core::{Step, Workflow};
    use coset::{CborSerializable, CoseSign1, Header, ProtectedHeader, TaggedCborSerializable};

    use super::*;
    use crate::cose::PayloadStorage;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const ORDERS: [SigningOrder; 2] = [
        SigningOrder::TimestampBeforeSignature,
        SigningOrder::SignatureBeforeTimestamp,
    ];

    fn workflow(order: SigningOrder) -> SigningWorkflow {
        sign(
            SigningAlg::Ed25519,
            Some(ContentType::Text("application/cbor".into())),
            SigningEnvelope::new(b"payload".to_vec(), b"aad".to_vec(), order),
        )
    }

    fn fulfill(workflow: &mut SigningWorkflow, reply: SigningReply) -> TestResult {
        workflow.fulfill(workflow.outstanding_requests()[0].id, reply)?;
        Ok(())
    }

    fn empty_reply(operation: &SigningOperation) -> SigningReply {
        match operation {
            SigningOperation::Certificates => SigningReply::Certificates(vec![]),
            SigningOperation::Sign(_) => SigningReply::Signature(vec![7; 64]),
            SigningOperation::Timestamp(_) => SigningReply::Timestamp(None),
            SigningOperation::Ocsp => SigningReply::Ocsp(vec![]),
        }
    }

    #[test]
    fn diagnostics_never_expose_provider_inputs_or_replies() -> TestResult {
        let secret = b"private provider data".to_vec();
        let sensitive_timestamp = TimestampMetadata::SigTst(TimestampContainer::new(&secret));

        let operations = [
            SigningOperation::Certificates,
            SigningOperation::Sign(SignatureInput(secret.clone())),
            SigningOperation::Timestamp(TimestampInput(secret.clone())),
            SigningOperation::Ocsp,
        ];

        let replies = [
            SigningReply::Certificates(vec![secret.clone()]),
            SigningReply::Signature(secret.clone()),
            SigningReply::Timestamp(Some(sensitive_timestamp)),
            SigningReply::Ocsp(vec![secret.clone()]),
            SigningReply::Failed(String::from_utf8(secret.clone())?),
        ];

        for debug in operations
            .iter()
            .map(|operation| format!("{operation:?}"))
            .chain(replies.iter().map(|reply| format!("{reply:?}")))
        {
            assert!(!debug.contains("private"));
            assert!(!debug.contains(&format!("{secret:?}")));
        }

        // Protocol diagnostics must identify the operation without its data.
        let mut workflow = workflow(SigningOrder::SignatureBeforeTimestamp);
        assert_eq!(workflow.advance()?, Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;
        let error = workflow
            .fulfill(id, SigningReply::Signature(secret))
            .err()
            .ok_or("signature was accepted for a certificate request")?;

        let diagnostic = error.to_string();
        assert!(diagnostic.contains("Certificates"));
        assert!(!diagnostic.contains("private"));
        assert_eq!(workflow.outstanding_requests()[0].id, id);

        Ok(())
    }

    #[test]
    fn invalid_content_format_fails_after_certificates_before_other_providers() -> TestResult {
        for order in ORDERS {
            let mut workflow = sign(
                SigningAlg::Ed25519,
                Some(ContentType::Coap(u16::MAX)),
                SigningEnvelope::new(vec![], vec![], order),
            );

            assert_eq!(workflow.advance()?, Step::AwaitHost);
            assert!(matches!(
                workflow.outstanding_requests()[0].kind,
                SigningOperation::Certificates
            ));

            fulfill(&mut workflow, SigningReply::Certificates(vec![]))?;

            assert!(matches!(
                workflow.advance(),
                Err(SigningWorkflowError::Signing(
                    SigningError::UnsupportedContentFormat(u16::MAX)
                ))
            ));

            assert_eq!(workflow.phase(), "PreparingSigningHeader");
            assert!(workflow.outstanding_requests().is_empty());
            assert!(workflow.finish().is_err());
        }

        Ok(())
    }

    #[test]
    fn wrong_replies_are_rejected_at_every_stage_even_if_protocol_checks_are_bypassed() -> TestResult
    {
        for order in ORDERS {
            for target in ["Certificates", "Signature", "Timestamp", "Ocsp"] {
                let mut workflow = workflow(order);

                loop {
                    assert_eq!(workflow.advance()?, Step::AwaitHost);
                    let operation = &workflow.outstanding_requests()[0];

                    if operation.kind.expected_reply() != target {
                        let reply = empty_reply(&operation.kind);
                        fulfill(&mut workflow, reply)?;
                        continue;
                    }

                    let id = operation.id;
                    let phase = workflow.phase();
                    let wrong_reply = || match target {
                        "Certificates" => SigningReply::Signature(vec![]),
                        _ => SigningReply::Certificates(vec![]),
                    };

                    assert!(matches!(
                        workflow.fulfill(id, wrong_reply()),
                        Err(SigningWorkflowError::Protocol(ProtocolError::ReplyMismatch {
                            expected, ..
                        })) if expected == target
                    ));

                    assert_eq!(workflow.phase(), phase);
                    assert_eq!(workflow.outstanding_requests()[0].id, id);

                    // The core's test-only hook bypasses accepts(), exercising
                    // our own decoder rather than just the engine's check.
                    workflow.fulfill_unchecked(id, wrong_reply());

                    assert!(matches!(
                        workflow.advance(),
                        Err(SigningWorkflowError::UnexpectedReply)
                    ));

                    assert_eq!(workflow.phase(), phase);
                    assert!(workflow.outstanding_requests().is_empty());
                    assert!(workflow.advance().is_err());
                    assert!(workflow.finish().is_err());
                    break;
                }
            }
        }

        Ok(())
    }

    #[test]
    fn host_timestamp_metadata_survives_ocsp_collection_and_envelope_encoding() -> TestResult {
        for order in ORDERS {
            for with_ocsp in [false, true] {
                let timestamp_label = match order {
                    SigningOrder::TimestampBeforeSignature => "sigTst",
                    SigningOrder::SignatureBeforeTimestamp => "sigTst2",
                };

                let timestamp = Value::Map(vec![(
                    Value::Text("tstTokens".into()),
                    Value::Array(vec![Value::Map(vec![(
                        Value::Text("val".into()),
                        Value::Bytes(vec![1, 2, 3]),
                    )])]),
                )]);

                // Unknown container fields cannot inject a second rVals into
                // the outer header; OCSP comes only from the OCSP interaction.
                let mut supplied = timestamp.clone();

                if let Value::Map(fields) = &mut supplied {
                    fields.push((Value::Text("rVals".into()), ocsp_header(vec![vec![99]])));
                }

                let mut timestamp_bytes = vec![];
                coset::cbor::into_writer(&supplied, &mut timestamp_bytes)?;

                let mut workflow = workflow(order);
                let mut last_id = None;

                loop {
                    match workflow.advance()? {
                        Step::Complete => break,
                        Step::AwaitHost => {}
                        other => return Err(format!("unexpected step: {other:?}").into()),
                    }

                    let operation = &workflow.outstanding_requests()[0];
                    last_id = Some(operation.id);

                    let reply = match &operation.kind {
                        SigningOperation::Timestamp(_) => {
                            let container = TimestampContainer::from_cbor(&timestamp_bytes)?;
                            let metadata = match order {
                                SigningOrder::TimestampBeforeSignature => {
                                    TimestampMetadata::SigTst(container)
                                }
                                SigningOrder::SignatureBeforeTimestamp => {
                                    TimestampMetadata::SigTst2(container)
                                }
                            };

                            SigningReply::Timestamp(Some(metadata))
                        }

                        SigningOperation::Ocsp if with_ocsp => SigningReply::Ocsp(vec![vec![4, 5]]),

                        operation => empty_reply(operation),
                    };

                    fulfill(&mut workflow, reply)?;
                }

                assert!(matches!(
                    workflow.fulfill(
                        last_id.ok_or("no provider request was issued")?,
                        SigningReply::Ocsp(vec![])
                    ),
                    Err(SigningWorkflowError::Protocol(
                        ProtocolError::WorkflowComplete
                    ))
                ));

                let output = workflow.finish()?;

                for storage in [PayloadStorage::Detached, PayloadStorage::Embedded] {
                    let encoded = output
                        .signature()
                        .to_tagged_vec(output.unprotected_header(), storage)?;

                    let sign1 = CoseSign1::from_tagged_slice(&encoded)?;
                    let mut expected =
                        vec![(Label::Text(timestamp_label.into()), timestamp.clone())];

                    if with_ocsp {
                        expected.push((Label::Text("rVals".into()), ocsp_header(vec![vec![4, 5]])));
                    }

                    assert_eq!(sign1.unprotected.rest, expected);
                    assert_eq!(
                        sign1
                            .unprotected
                            .rest
                            .iter()
                            .filter(|(label, _)| *label == Label::Text("rVals".into()))
                            .count(),
                        usize::from(with_ocsp),
                    );
                }
            }
        }

        Ok(())
    }

    #[test]
    fn host_suspension_order_and_exact_inputs() -> TestResult {
        for order in ORDERS {
            let mut workflow = workflow(order);
            assert!(workflow.outstanding_requests().is_empty());
            assert_eq!(workflow.advance()?, Step::AwaitHost);

            let id = workflow.outstanding_requests()[0].id;
            assert_eq!(workflow.advance()?, Step::AwaitHost);
            assert_eq!(workflow.outstanding_requests()[0].id, id);

            fulfill(&mut workflow, SigningReply::Certificates(vec![vec![1, 2]]))?;

            let expected_header = SigningHeader::new(
                SigningAlg::Ed25519,
                vec![vec![1, 2]],
                Some(ContentType::Text("application/cbor".into())),
            )?;

            let signature = vec![7; 64];
            let expected_tbs = expected_header.prepare(b"payload", b"aad");
            let protected = ProtectedHeader {
                original_data: None,
                header: Header::from_slice(&expected_header.protected_header_bytes()?)?,
            };

            let timestamp_data = match order {
                SigningOrder::TimestampBeforeSignature => b"payload".to_vec(),
                SigningOrder::SignatureBeforeTimestamp => {
                    let mut data = vec![];
                    coset::cbor::into_writer(&Value::Bytes(signature.clone()), &mut data)?;
                    data
                }
            };

            let expected_timestamp = coset::sig_structure_data(
                coset::SignatureContext::CounterSignature,
                protected,
                None,
                b"",
                &timestamp_data,
            );

            let mut operations = vec![];

            loop {
                match workflow.advance()? {
                    Step::Complete => break,
                    Step::AwaitHost => {}
                    other => return Err(format!("unexpected step: {other:?}").into()),
                }

                let id = workflow.outstanding_requests()[0].id;
                assert_eq!(workflow.advance()?, Step::AwaitHost);
                assert_eq!(workflow.outstanding_requests().len(), 1);
                assert_eq!(workflow.outstanding_requests()[0].id, id);

                let reply = match &workflow.outstanding_requests()[0].kind {
                    SigningOperation::Sign(input) => {
                        assert_eq!(input.as_bytes(), expected_tbs.as_bytes());
                        operations.push("sign");
                        SigningReply::Signature(signature.clone())
                    }

                    SigningOperation::Timestamp(message) => {
                        assert_eq!(message.as_bytes(), expected_timestamp);
                        operations.push("timestamp");
                        SigningReply::Timestamp(None)
                    }

                    SigningOperation::Ocsp => {
                        operations.push("ocsp");
                        SigningReply::Ocsp(vec![vec![], vec![9], vec![9]])
                    }

                    other => return Err(format!("unexpected operation: {other:?}").into()),
                };

                fulfill(&mut workflow, reply)?;
            }

            assert_eq!(
                operations,
                match order {
                    SigningOrder::TimestampBeforeSignature => vec!["timestamp", "ocsp", "sign"],
                    SigningOrder::SignatureBeforeTimestamp => vec!["sign", "timestamp", "ocsp"],
                }
            );

            let output = workflow.finish()?;

            for storage in [PayloadStorage::Detached, PayloadStorage::Embedded] {
                let encoded = output
                    .signature()
                    .to_tagged_vec(output.unprotected_header(), storage)?;

                let sign1 = CoseSign1::from_tagged_slice(&encoded)?;
                assert_eq!(sign1.signature, signature);
                assert_eq!(
                    sign1.payload.as_deref(),
                    (storage == PayloadStorage::Embedded).then_some(b"payload".as_slice())
                );

                assert_eq!(
                    sign1.unprotected.rest,
                    vec![(
                        Label::Text("rVals".into()),
                        ocsp_header(vec![vec![], vec![9], vec![9]])
                    )]
                );

                let mut attached = sign1;
                attached.payload = Some(b"payload".to_vec());
                assert_eq!(attached.tbs_data(b"aad"), expected_tbs.as_bytes());
            }
        }

        Ok(())
    }

    #[test]
    fn provider_failure_at_every_stage_stops_later_effects() -> TestResult {
        for order in ORDERS {
            for failed in ["Certificates", "Signature", "Timestamp", "Ocsp"] {
                let mut workflow = workflow(order);

                loop {
                    assert_eq!(workflow.advance()?, Step::AwaitHost);
                    let request = &workflow.outstanding_requests()[0].kind;

                    if request.expected_reply() == failed {
                        fulfill(
                            &mut workflow,
                            SigningReply::Failed("provider unavailable".into()),
                        )?;

                        assert!(matches!(
                            workflow.advance(),
                            Err(SigningWorkflowError::Provider(message))
                                if message == "provider unavailable"
                        ));

                        assert!(workflow.outstanding_requests().is_empty());
                        assert!(workflow.advance().is_err());
                        assert!(workflow.finish().is_err());
                        break;
                    }

                    let reply = empty_reply(request);

                    fulfill(&mut workflow, reply)?;
                }
            }
        }

        Ok(())
    }

    #[test]
    fn normalization_failure_respects_evidence_order() -> TestResult {
        for order in ORDERS {
            let mut workflow = sign(
                SigningAlg::Es256,
                None,
                SigningEnvelope::new(vec![], vec![], order),
            );
            assert_eq!(workflow.advance()?, Step::AwaitHost);
            fulfill(&mut workflow, SigningReply::Certificates(vec![vec![0]]))?;
            let mut operations = vec![];

            loop {
                match workflow.advance() {
                    Err(SigningWorkflowError::Signing(SigningError::InvalidEcSignatureFormat)) => {
                        break
                    }
                    Ok(Step::AwaitHost) => {}
                    other => return Err(format!("unexpected result: {other:?}").into()),
                }

                let reply = match &workflow.outstanding_requests()[0].kind {
                    SigningOperation::Sign(_) => {
                        operations.push("sign");
                        SigningReply::Signature(vec![0x30, 6, 2, 1, 1, 2, 1, 2])
                    }

                    SigningOperation::Timestamp(_) => {
                        operations.push("timestamp");
                        SigningReply::Timestamp(None)
                    }

                    SigningOperation::Ocsp => {
                        operations.push("ocsp");
                        SigningReply::Ocsp(vec![])
                    }

                    other => return Err(format!("unexpected operation: {other:?}").into()),
                };

                fulfill(&mut workflow, reply)?;
            }

            assert_eq!(
                operations,
                match order {
                    SigningOrder::TimestampBeforeSignature => vec!["timestamp", "ocsp", "sign"],
                    SigningOrder::SignatureBeforeTimestamp => vec!["sign"],
                }
            );

            assert_eq!(workflow.phase(), "NormalizingSignature");
            assert!(workflow.outstanding_requests().is_empty());
        }

        Ok(())
    }

    #[test]
    fn normalized_signature_is_timestamped_and_never_normalized_twice() -> TestResult {
        let certificate = pem::parse(include_bytes!(
            "../../../../sdk/tests/fixtures/crypto/raw_signature/es256.pub"
        ))?
        .into_contents();

        // This P1363 signature also happens to be a valid DER signature. A
        // second normalization would silently change its bytes.
        let mut normalized = vec![0x30, 0x3e, 0x02, 0x1e];
        normalized.extend([1; 30]);
        normalized.extend([0x02, 0x1c]);
        normalized.extend([1; 28]);
        let mut der = vec![0x30, 0x44, 0x02, 0x20];
        der.extend_from_slice(&normalized[..32]);
        der.extend([0x02, 0x20]);
        der.extend_from_slice(&normalized[32..]);

        for order in ORDERS {
            let mut workflow = sign(
                SigningAlg::Es256,
                None,
                SigningEnvelope::new(vec![], vec![], order),
            );

            loop {
                match workflow.advance()? {
                    Step::Complete => break,
                    Step::AwaitHost => {}
                    other => return Err(format!("unexpected step: {other:?}").into()),
                }

                let reply = match &workflow.outstanding_requests()[0].kind {
                    SigningOperation::Certificates => {
                        SigningReply::Certificates(vec![certificate.clone()])
                    }

                    SigningOperation::Sign(_) => SigningReply::Signature(der.clone()),
                    SigningOperation::Timestamp(message) => {
                        if order == SigningOrder::SignatureBeforeTimestamp {
                            let header = SigningHeader::new(
                                SigningAlg::Es256,
                                vec![certificate.clone()],
                                None,
                            )?;

                            let mut encoded = vec![];
                            coset::cbor::into_writer(
                                &Value::Bytes(normalized.clone()),
                                &mut encoded,
                            )?;

                            assert_eq!(
                                message.as_bytes(),
                                ProtectedHeaderBytes::new(&header.protected_header_bytes()?)
                                    .countersignature_input(&encoded)
                            );
                        }

                        SigningReply::Timestamp(None)
                    }

                    SigningOperation::Ocsp => SigningReply::Ocsp(vec![]),
                };

                fulfill(&mut workflow, reply)?;
            }

            let output = workflow.finish()?;
            assert_eq!(output.signature().signature_bytes(), normalized);

            let encoded = output
                .signature()
                .to_tagged_vec(output.unprotected_header(), PayloadStorage::Embedded)?;

            let sign1 = CoseSign1::from_tagged_slice(&encoded)?;
            assert_eq!(sign1.signature, normalized);
            assert_eq!(sign1.payload, Some(vec![]));
            assert!(sign1.unprotected.is_empty());
        }

        Ok(())
    }

    #[test]
    fn mismatched_duplicate_and_incomplete_replies_are_not_success() -> TestResult {
        let incomplete = workflow(SigningOrder::SignatureBeforeTimestamp);
        assert!(incomplete.finish().is_err());

        let mut workflow = workflow(SigningOrder::SignatureBeforeTimestamp);
        assert_eq!(workflow.advance()?, Step::AwaitHost);
        let id = workflow.outstanding_requests()[0].id;

        assert!(matches!(
            workflow.fulfill(id, SigningReply::Signature(vec![])),
            Err(SigningWorkflowError::Protocol(
                ProtocolError::ReplyMismatch { .. }
            ))
        ));

        assert_eq!(workflow.outstanding_requests().len(), 1);
        workflow.fulfill(id, SigningReply::Certificates(vec![]))?;
        assert!(workflow
            .fulfill(id, SigningReply::Certificates(vec![]))
            .is_err());
        assert_eq!(workflow.advance()?, Step::AwaitHost);

        Ok(())
    }
}
