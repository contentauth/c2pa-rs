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

//! Resumable issuer-before-leaf acquisition and checking.
//!
//! The host drives [`crate::ocsp::acquisition`] for each fetch, then applies its
//! existing cryptographic, profile, trust, time, and reporting rules to each
//! response. This workflow sequences those operations; it grants no authority
//! to an acquired response and makes no independent acceptance decision.

use std::fmt;

use contentauth_sans_io_core::{CoroutineWorkflow, ProtocolError, Request};

/// An operation delegated to the host.
#[derive(Clone)]
pub enum CheckingRequest {
    /// Acquire bytes for `chain[subject_index]` using its following issuer.
    ///
    /// The final certificate has no in-chain issuer and is not fetched.
    Fetch {
        /// Subject position in the host's original chain.
        subject_index: usize,
    },

    /// Check acquired bytes against the corresponding subject chain.
    Check {
        /// Subject position; zero identifies the leaf.
        subject_index: usize,

        /// Original, unverified bytes. Do not commit diagnostics before acceptance.
        response: Vec<u8>,
    },
}

impl fmt::Debug for CheckingRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch { subject_index } => formatter
                .debug_struct("Fetch")
                .field("subject_index", subject_index)
                .finish(),
            Self::Check {
                subject_index,
                response,
            } => formatter
                .debug_struct("Check")
                .field("subject_index", subject_index)
                .field("body_len", &response.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Host results. A checked response's revocation flag must reflect accepted
/// evidence only, not untrusted parsed status claims.
#[derive(Clone)]
pub enum CheckingReply {
    /// Original bytes, or no response (including cancelled acquisition).
    Fetched(Option<Vec<u8>>),

    /// Whether the host's accepted evidence identifies this subject as revoked.
    Checked {
        /// An accepted revocation verdict, not merely a parsed status.
        revoked: bool,
    },
}

impl fmt::Debug for CheckingReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetched(response) => formatter
                .debug_struct("Fetched")
                .field("body_len", &response.as_ref().map(Vec::len))
                .finish_non_exhaustive(),
            Self::Checked { revoked } => formatter
                .debug_struct("Checked")
                .field("revoked", revoked)
                .finish(),
        }
    }
}

impl Request for CheckingRequest {
    type Reply = CheckingReply;

    fn expected_reply(&self) -> &'static str {
        match self {
            Self::Fetch { .. } => "acquired bytes or no response",
            Self::Check { .. } => "host-accepted revocation verdict",
        }
    }

    fn accepts(&self, reply: &Self::Reply) -> bool {
        matches!(
            (self, reply),
            (Self::Fetch { .. }, CheckingReply::Fetched(_))
                | (Self::Check { .. }, CheckingReply::Checked { .. })
        )
    }
}

/// Sequencing result, not a cryptographic or trust guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckingOutcome {
    /// Leaf acquisition produced no response.
    LeafUnavailable,

    /// The host checked the leaf; its result and diagnostics remain host-owned.
    LeafChecked,

    /// The host accepted an issuer revocation; no later fetch was requested.
    IssuerRevoked {
        /// Revoked issuer's position in the original chain.
        subject_index: usize,
    },
}

/// Resumable sequencing, driven with the same core protocol as acquisition.
pub type CheckingWorkflow = CoroutineWorkflow<CheckingRequest, CheckingOutcome, ProtocolError>;

/// Check each issuing CA in chain order, then the leaf.
///
/// The host has already selected the chain and opted into this order. A missing
/// issuer response is informational and continues; an accepted issuer revocation
/// stops before leaf acquisition. Cancellation of one acquisition is represented
/// as no response, not cancellation of the entire chain workflow.
pub fn check_chain(certificate_count: usize) -> CheckingWorkflow {
    CoroutineWorkflow::new(move |host| async move {
        for subject_index in (1..certificate_count.saturating_sub(1)).chain(std::iter::once(0)) {
            host.set_phase("FetchingOCSP");

            let response = host
                .ask(CheckingRequest::Fetch { subject_index }, |id, reply| {
                    let CheckingReply::Fetched(response) = reply else {
                        return Err(ProtocolError::ReplyMismatch {
                            id,
                            expected: "acquired bytes or no response",
                        });
                    };

                    Ok(response)
                })
                .await?;

            let Some(response) = response else {
                if subject_index == 0 {
                    return Ok(CheckingOutcome::LeafUnavailable);
                }

                continue;
            };

            host.set_phase("CheckingOCSP");

            let revoked = host
                .ask(
                    CheckingRequest::Check {
                        subject_index,
                        response,
                    },
                    |id, reply| {
                        let CheckingReply::Checked { revoked } = reply else {
                            return Err(ProtocolError::ReplyMismatch {
                                id,
                                expected: "host-accepted revocation verdict",
                            });
                        };

                        Ok(revoked)
                    },
                )
                .await?;

            if subject_index != 0 && revoked {
                return Ok(CheckingOutcome::IssuerRevoked { subject_index });
            }
        }

        Ok(CheckingOutcome::LeafChecked)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use contentauth_sans_io_core::{Step, Workflow};

    use super::*;

    #[test]
    fn wrong_replies_preserve_requests_and_fail_if_host_checks_are_bypassed() {
        for check_stage in [false, true] {
            let mut workflow = check_chain(3);

            if check_stage {
                fetch(&mut workflow, 1, Some(vec![1, 2, 3]));
            }

            assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
            let operation = &workflow.outstanding_requests()[0];
            let id = operation.id;
            let expected = operation.kind.expected_reply();
            let wrong_reply = || {
                if check_stage {
                    CheckingReply::Fetched(None)
                } else {
                    CheckingReply::Checked { revoked: false }
                }
            };

            assert!(matches!(
                workflow.fulfill(id, wrong_reply()),
                Err(ProtocolError::ReplyMismatch { .. })
            ));
            assert_eq!(workflow.outstanding_requests()[0].id, id);
            workflow.fulfill_unchecked(id, wrong_reply());
            assert!(matches!(
                workflow.advance(),
                Err(ProtocolError::ReplyMismatch { expected: actual, .. }) if actual == expected
            ));
            assert!(workflow.outstanding_requests().is_empty());
            assert!(workflow.finish().is_err());
        }
    }

    #[test]
    fn checking_diagnostics_retain_subject_but_never_expose_response_contents() {
        let secret = b"private-ocsp-response";
        let requests = [
            CheckingRequest::Fetch { subject_index: 1 },
            CheckingRequest::Check {
                subject_index: 1,
                response: secret.to_vec(),
            },
        ];

        for request in requests {
            let diagnostic = format!("{request:?}");
            assert!(diagnostic.contains("subject_index: 1"));
            assert!(!diagnostic.contains("private"));
            assert!(!diagnostic.contains(&format!("{secret:?}")));
        }

        for reply in [
            CheckingReply::Fetched(Some(secret.to_vec())),
            CheckingReply::Fetched(None),
            CheckingReply::Checked { revoked: true },
        ] {
            let diagnostic = format!("{reply:?}");
            assert!(!diagnostic.contains("private"));
            assert!(!diagnostic.contains(&format!("{secret:?}")));
        }
    }

    fn fetch(workflow: &mut CheckingWorkflow, index: usize, response: Option<Vec<u8>>) {
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let operation = &workflow.outstanding_requests()[0];
        assert!(matches!(
            operation.kind,
            CheckingRequest::Fetch { subject_index } if subject_index == index
        ));
        let id = operation.id;
        workflow
            .fulfill(id, CheckingReply::Fetched(response))
            .unwrap();
    }

    fn check(workflow: &mut CheckingWorkflow, index: usize, revoked: bool) {
        assert_eq!(workflow.advance().unwrap(), Step::AwaitHost);
        let operation = &workflow.outstanding_requests()[0];
        let CheckingRequest::Check {
            subject_index,
            response,
        } = &operation.kind
        else {
            unreachable!()
        };
        assert_eq!(*subject_index, index);
        assert_eq!(response, &[1, 2, 3]);
        let id = operation.id;
        workflow
            .fulfill(id, CheckingReply::Checked { revoked })
            .unwrap();
    }

    #[test]
    fn missing_issuer_continues_and_leaf_is_checked_last() {
        let mut workflow = check_chain(4);
        fetch(&mut workflow, 1, None);
        fetch(&mut workflow, 2, Some(vec![1, 2, 3]));
        check(&mut workflow, 2, false);
        fetch(&mut workflow, 0, Some(vec![1, 2, 3]));
        check(&mut workflow, 0, true);
        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert_eq!(workflow.finish().unwrap(), CheckingOutcome::LeafChecked);
    }

    #[test]
    fn revoked_issuer_stops_before_later_issuers_and_leaf() {
        let mut workflow = check_chain(4);
        fetch(&mut workflow, 1, Some(vec![1, 2, 3]));
        check(&mut workflow, 1, true);
        assert_eq!(workflow.advance().unwrap(), Step::Complete);
        assert_eq!(
            workflow.finish().unwrap(),
            CheckingOutcome::IssuerRevoked { subject_index: 1 }
        );
    }

    #[test]
    fn short_chains_still_attempt_leaf_and_report_absence() {
        for length in 0..=2 {
            let mut workflow = check_chain(length);
            fetch(&mut workflow, 0, None);
            assert_eq!(workflow.advance().unwrap(), Step::Complete);
            assert_eq!(workflow.finish().unwrap(), CheckingOutcome::LeafUnavailable);
        }
    }
}
