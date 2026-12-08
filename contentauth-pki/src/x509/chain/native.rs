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

use asn1_rs::FromDer;
use x509_parser::certificate::X509Certificate;

use crate::x509::{
    certificate::{
        cert_signing_alg_with_compat, check_ca_authorization, verify_data_with_certificate,
    },
    chain::{AnchorList, ChainError, ParsedChain},
};

impl ParsedChain<'_> {
    pub(super) fn check_backend_anchor_association(
        &self,
        anchors: &AnchorList<'_>,
        validation_time: i64,
    ) -> Result<(), ChainError> {
        // Make sure chain is in the correct order, cryptographically valid, and
        // every issuer is authorized to act as a CA.
        let chain_length = self.certificates().count();

        for depth in 0..chain_length - 1 {
            let certificate = self
                .parsed_certificate(depth)
                .map_err(|error| error.kind)?
                .parsed();

            let issuer = self
                .parsed_certificate(depth + 1)
                .map_err(|error| error.kind)?
                .parsed();

            // The SDK bridge retains its existing signature/CA-only linkage rule.
            if !self.leaf.is_legacy() && certificate.issuer() != issuer.subject() {
                return Err(ChainError::NoAnchorAssociation);
            }

            if !verify_data_with_certificate(
                issuer,
                cert_signing_alg_with_compat(certificate, self.leaf.is_legacy()),
                certificate.signature_value.as_ref(),
                certificate.tbs_certificate.as_ref(),
            )? {
                return Err(ChainError::NoAnchorAssociation);
            }

            check_ca_authorization(&issuer.tbs_certificate, depth as u32)?;
        }

        // Make sure every cert in the chain was valid at signing time - as its
        // own pass over the whole chain, independent of where a trust anchor
        // match is found below. The trust-anchor search returns as soon as it
        // finds a match, so a check placed inside that loop would only ever run
        // for the certs from the anchor match onward, silently skipping every
        // cert between that match and the leaf.
        let check_time = validation_time;

        let check_time = x509_parser::time::ASN1Time::from_timestamp(check_time)
            .map_err(|_| ChainError::NoAnchorAssociation)?;

        // The end-entity certificate's validity is reported by the certificate
        // profile check. A CA certificate outside its validity is reported as such
        // only if the chain otherwise reaches a trust anchor, as OpenSSL does;
        // otherwise the chain is simply not trusted.
        let mut ca_outside_validity = false;

        for depth in 0..chain_length {
            let chain_cert = self
                .parsed_certificate(depth)
                .map_err(|error| error.kind)?
                .parsed();

            if !chain_cert.validity().is_valid_at(check_time) {
                if depth == 0 {
                    return Err(ChainError::NoAnchorAssociation);
                }

                ca_outside_validity = true;
            }
        }

        // Build anchors and check against trust anchors.
        let anchor_certificates = anchors.certificates.get_or_init(|| {
            anchors
                .ders
                .iter()
                .filter_map(|der| X509Certificate::from_der(der).ok().map(|(_, cert)| cert))
                .collect()
        });

        // Work back from last cert in chain against the trust anchors.
        for depth in (0..chain_length).rev() {
            let chain_cert = self
                .parsed_certificate(depth)
                .map_err(|error| error.kind)?
                .parsed();

            // Check against trust anchors.
            for anchor_cert in anchor_certificates {
                if chain_cert.issuer() == anchor_cert.subject() {
                    let data = chain_cert.tbs_certificate.as_ref();
                    let sig = chain_cert.signature_value.as_ref();

                    let sig_alg = cert_signing_alg_with_compat(chain_cert, self.leaf.is_legacy());

                    let result = verify_data_with_certificate(anchor_cert, sig_alg, sig, data);

                    match result {
                        Ok(b) => {
                            if b {
                                if ca_outside_validity {
                                    return Err(ChainError::CaCertificateOutsideValidity);
                                }

                                return Ok(());
                            }
                        }

                        Err(_) => continue,
                    }
                }
            }
        }

        Err(ChainError::NoAnchorAssociation)
    }
}
