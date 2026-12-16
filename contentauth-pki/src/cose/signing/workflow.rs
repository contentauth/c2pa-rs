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
    headers::{ocsp_header, ProtectedHeaderBytes},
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

/// A provider operation. Debug output deliberately omits input bytes.
pub enum SigningOperation {
    /// Obtain the certificate chain, retaining its original order and encoding.
    Certificates,

    /// Sign these exact Sign1 Sig_structure bytes.
    Sign(Vec<u8>),

    /// Obtain optional timestamp metadata for these exact CounterSignature bytes.
    ///
    /// The host applies its chosen timestamp format and acceptance policy before
    /// returning a structurally decoded header. Returning an empty header means
    /// that timestamping is unavailable, not that it failed.
    Timestamp(Vec<u8>),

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

    /// Host-selected timestamp metadata, which may be empty.
    Timestamp(UnprotectedHeader),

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
    payload: Vec<u8>,
    external_aad: Vec<u8>,
    signature: Vec<u8>,
    unprotected: UnprotectedHeader,
}

impl SigningOutput {
    /// Build a context-bound envelope encoder without normalizing bytes again.
    pub fn signature(&self) -> PreparedSignature<'_> {
        PreparedSignature {
            request: self.header.prepare(&self.payload, &self.external_aad),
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
pub fn sign(
    algorithm: SigningAlg,
    content_type: Option<ContentType>,
    payload: Vec<u8>,
    external_aad: Vec<u8>,
    order: SigningOrder,
) -> SigningWorkflow {
    CoroutineWorkflow::new(move |host| async move {
        host.set_phase("PreparingSigningHeader");
        algorithm_label(algorithm)?;

        let certificates = match reply(&host, SigningOperation::Certificates).await? {
            SigningReply::Certificates(certificates) => certificates,
            _ => return Err(SigningWorkflowError::UnexpectedReply),
        };

        let header = SigningHeader::new(algorithm, certificates, content_type)?;
        let request = header.prepare(&payload, &external_aad);

        let before = if order == SigningOrder::TimestampBeforeSignature {
            Some(evidence(&host, &header, &payload).await?)
        } else {
            None
        };

        host.set_phase("Signing");

        let raw = match reply(&host, SigningOperation::Sign(request.as_bytes().to_vec())).await? {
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
            payload,
            external_aad,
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
    let message = ProtectedHeaderBytes::new(&protected).countersignature_input(data);

    let mut unprotected = match reply(host, SigningOperation::Timestamp(message)).await? {
        SigningReply::Timestamp(header) => header,
        _ => return Err(SigningWorkflowError::UnexpectedReply),
    };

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
            b"payload".to_vec(),
            b"aad".to_vec(),
            order,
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
            SigningOperation::Timestamp(_) => SigningReply::Timestamp(UnprotectedHeader::new()),
            SigningOperation::Ocsp => SigningReply::Ocsp(vec![]),
        }
    }

    #[test]
    fn diagnostics_never_expose_provider_inputs_or_replies() -> TestResult {
        let secret = b"private provider data".to_vec();
        let sensitive_header = UnprotectedHeader::from_cbor(
            &coset::HeaderBuilder::new()
                .text_value("private".into(), Value::Bytes(secret.clone()))
                .build()
                .to_vec()?,
        )?;

        let operations = [
            SigningOperation::Certificates,
            SigningOperation::Sign(secret.clone()),
            SigningOperation::Timestamp(secret.clone()),
            SigningOperation::Ocsp,
        ];

        let replies = [
            SigningReply::Certificates(vec![secret.clone()]),
            SigningReply::Signature(secret.clone()),
            SigningReply::Timestamp(sensitive_header),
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
                vec![],
                vec![],
                order,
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
                    Value::Array(vec![Value::Bytes(vec![1, 2, 3])]),
                )]);

                // Structural metadata is intentionally not required to be a
                // trusted or even valid RFC 3161 token.
                let timestamp_header = coset::HeaderBuilder::new()
                    .text_value(timestamp_label.into(), timestamp.clone())
                    .build()
                    .to_vec()?;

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
                        SigningOperation::Timestamp(_) => SigningReply::Timestamp(
                            UnprotectedHeader::from_cbor(&timestamp_header)?,
                        ),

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
                        assert_eq!(input, expected_tbs.as_bytes());
                        operations.push("sign");
                        SigningReply::Signature(signature.clone())
                    }

                    SigningOperation::Timestamp(message) => {
                        assert_eq!(message, &expected_timestamp);
                        operations.push("timestamp");
                        SigningReply::Timestamp(UnprotectedHeader::new())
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
            let mut workflow = sign(SigningAlg::Es256, None, vec![], vec![], order);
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
                        SigningReply::Timestamp(UnprotectedHeader::new())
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
            let mut workflow = sign(SigningAlg::Es256, None, vec![], vec![], order);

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
                                message,
                                &ProtectedHeaderBytes::new(&header.protected_header_bytes()?)
                                    .countersignature_input(&encoded)
                            );
                        }

                        SigningReply::Timestamp(UnprotectedHeader::new())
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
