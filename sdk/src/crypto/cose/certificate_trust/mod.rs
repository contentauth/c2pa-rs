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

//! SDK trust selection and association; deterministic mechanics live in contentauth-pki.

use contentauth_pki::x509::chain::{AnchorList, ChainError, ParsedChain};
use web_time::{SystemTime, UNIX_EPOCH};

use crate::crypto::cose::{CertificateTrustError, CertificateTrustPolicy, TrustAnchorType};

impl CertificateTrustPolicy {
    pub(super) fn check_chain_trust(
        &self,
        anchor_type: Option<TrustAnchorType>,
        chain_der: &[Vec<u8>],
        cert_der: &[u8],
        signing_time_epoch: Option<i64>,
    ) -> Result<(TrustAnchorType, String), CertificateTrustError> {
        if self.anchor_sets_of_type(anchor_type).next().is_none() {
            return Err(CertificateTrustError::CertificateNotTrusted);
        }

        let certificate = contentauth_pki::sdk_compat::parse_certificate(cert_der)
            .map_err(|_| CertificateTrustError::InvalidCertificate)?;

        let anchors = self.anchor_sets_for_certificate(anchor_type, &certificate)?;

        let time = match signing_time_epoch {
            Some(time) => time,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| CertificateTrustError::InternalError("system time invalid".into()))?
                .as_secs() as i64,
        };

        let mut ca_outside_validity = false;
        let mut context = None;

        for anchor in anchors {
            let context = match &context {
                Some(context) => context,
                None => context.insert(
                    ParsedChain::from_leaf(certificate.clone(), chain_der)
                        .map_err(|error| CertificateTrustError::from(error.kind))?,
                ),
            };

            let anchor_list = AnchorList::from_der(&anchor.trust_anchor_ders);

            let result = match time::OffsetDateTime::from_unix_timestamp(time) {
                Ok(time) => context
                    .validate_chain_to_anchors(&anchor_list, time)
                    .map(|_| ()),
                Err(_) => contentauth_pki::sdk_compat::check_chain_at_legacy_time(
                    context,
                    &anchor_list,
                    time,
                ),
            };

            match result {
                Ok(_) => return Ok((anchor.trust_anchor_type, anchor.trust_anchor_uri.clone())),
                Err(error) => match error.kind {
                    ChainError::NoAnchorAssociation => {}
                    ChainError::CaCertificateOutsideValidity => ca_outside_validity = true,
                    error => return Err(error.into()),
                },
            }
        }

        if ca_outside_validity {
            return Err(CertificateTrustError::CaCertificateOutsideValidity);
        }

        Err(CertificateTrustError::CertificateNotTrusted)
    }
}

impl From<ChainError> for CertificateTrustError {
    fn from(error: ChainError) -> Self {
        match error {
            ChainError::NoAnchorAssociation | ChainError::SignatureMismatch => {
                Self::CertificateNotTrusted
            }

            ChainError::CaCertificateOutsideValidity => Self::CaCertificateOutsideValidity,
            ChainError::InvalidCertificate => Self::InvalidCertificate,
            ChainError::CryptoLibraryError(error) => Self::CryptoLibraryError(error),
            ChainError::InternalError(error) => Self::InternalError(error),
            error => Self::InternalError(format!("unrecognized X.509 chain error: {error}")),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use c2pa_raw_crypto::SigningAlg;
    use x509_cert::{
        der::{
            asn1::{ObjectIdentifier, OctetString},
            Decode as DerDecode, Encode as DerEncode,
        },
        Certificate,
    };

    use super::*;
    use crate::{
        crypto::cert_chain_pem_to_der, utils::test_signer::cert_chain_and_private_key_for_alg,
    };

    fn oid(value: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(
            &value
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join("."),
        )
        .unwrap()
    }

    fn certificate() -> Certificate {
        let (pem, _) = cert_chain_and_private_key_for_alg(SigningAlg::Ed25519);

        DerDecode::from_der(&cert_chain_pem_to_der(pem).unwrap()[0]).unwrap()
    }

    #[test]
    fn leaf_eku_failures_are_distinct_from_untrusted_chain() {
        let mut policy = CertificateTrustPolicy::new();
        policy
            .add_trust_anchors(
                include_bytes!(
                    "../../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
                ),
                "urn:test:roots",
                TrustAnchorType::Manifest,
                None,
            )
            .unwrap();

        for mode in ["unconfigured", "missing", "empty", "malformed", "duplicate"] {
            let mut cert = certificate();
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();

            if mode == "missing" {
                extensions.retain(|ext| ext.extn_id != oid(&[2, 5, 29, 37]));
            } else {
                let index = extensions
                    .iter()
                    .position(|ext| ext.extn_id == oid(&[2, 5, 29, 37]))
                    .unwrap();

                match mode {
                    "empty" => extensions[index].extn_value = OctetString::new([0x30, 0]).unwrap(),
                    "malformed" => {
                        extensions[index].extn_value = OctetString::new([0x05, 0]).unwrap()
                    }
                    "duplicate" => extensions.push(extensions[index].clone()),
                    _ => {
                        extensions[index].extn_value =
                            OctetString::new(DerEncode::to_der(&vec![oid(&[1, 2, 3, 4])]).unwrap())
                                .unwrap()
                    }
                }
            }

            assert_eq!(
                policy.check_chain_trust(None, &[], &DerEncode::to_der(&cert).unwrap(), None),
                Err(CertificateTrustError::InvalidEku),
                "{mode}"
            );
        }

        assert_eq!(
            policy.check_chain_trust(None, &[], &[0], None),
            Err(CertificateTrustError::InvalidCertificate)
        );

        assert_eq!(
            CertificateTrustPolicy::new().check_chain_trust(None, &[], &[0], None),
            Err(CertificateTrustError::CertificateNotTrusted)
        );
    }

    #[test]
    fn anchor_configuration_remains_additive_and_list_specific() {
        let mut policy = CertificateTrustPolicy::new();
        let root = include_bytes!(
            "../../../../tests/fixtures/crypto/raw_signature/test_cert_root_bundle.pem"
        );

        for (uri, config) in [
            ("urn:fallback", None),
            ("urn:custom", Some("1.2.3.4".into())),
            ("urn:spelling", Some("1.3.6.1.5.5.7.3.04".into())),
        ] {
            policy
                .add_trust_anchors(root, uri, TrustAnchorType::Manifest, config)
                .unwrap();
        }

        let cert = DerEncode::to_der(&certificate()).unwrap();
        let parsed = contentauth_pki::sdk_compat::parse_certificate(&cert).unwrap();
        let selected = policy.anchor_sets_for_certificate(None, &parsed).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].trust_anchor_uri, "urn:fallback");

        policy.add_valid_ekus(b"1.3.6.1.5.5.7.3.4");
        assert_eq!(
            policy
                .anchor_sets_for_certificate(None, &parsed)
                .unwrap()
                .len(),
            3
        );
    }
}
