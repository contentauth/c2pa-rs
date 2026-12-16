// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.
//
// Unless required by applicable law or agreed to in writing,
// this software is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR REPRESENTATIONS OF ANY KIND, either express or
// implied. See the LICENSE-MIT and LICENSE-APACHE files for the
// specific language governing permissions and limitations under
// each license.

//! Structural PEM conversion without certificate validation or host policy.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use thiserror::Error;

/// A malformed PEM block, retaining the structural decoder's diagnostic.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct PemError(String);

/// Certificate DER bytes decoded from a PEM block.
///
/// This identifies the intended encoding, not a parsed or validated certificate.
/// The structural decoder deliberately accepts arbitrary labels and contents.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateDer(Vec<u8>);

impl CertificateDer {
    /// Take the decoded bytes without copying or validating them.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for CertificateDer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A PEM-encoded sequence of certificate blocks in supplied order.
///
/// The sequence may be empty; its contents have not been parsed or validated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateChainPem(Vec<u8>);

impl CertificateChainPem {
    /// Take the PEM bytes without copying.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl AsRef<[u8]> for CertificateChainPem {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Decode successive PEM blocks without validating labels or certificate DER.
///
/// Preamble and text between blocks are tolerated. Errors are yielded lazily,
/// preserving preceding blocks. JSON escapes are not interpreted here.
pub fn certificate_ders(
    input: &[u8],
) -> impl Iterator<Item = Result<CertificateDer, PemError>> + '_ {
    x509_parser::pem::Pem::iter_from_buffer(input).map(|pem| {
        pem.map(|pem| CertificateDer(pem.contents))
            .map_err(|error| PemError(error.to_string()))
    })
}

/// Encode certificates in supplied order, including duplicates and empty DER.
///
/// Uses padded standard Base64, 64-column lines, LF line endings, and a final
/// newline per block. This does not parse or validate the supplied encodings.
pub fn certificate_chain<'a>(
    certificates: impl IntoIterator<Item = &'a [u8]>,
) -> CertificateChainPem {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----\n";
    const END: &[u8] = b"-----END CERTIFICATE-----\n";
    const LINE_LENGTH: usize = 64;

    let mut output = Vec::new();

    for certificate in certificates {
        output.extend_from_slice(BEGIN);

        for line in STANDARD.encode(certificate).as_bytes().chunks(LINE_LENGTH) {
            output.extend_from_slice(line);
            output.push(b'\n');
        }

        output.extend_from_slice(END);
    }

    CertificateChainPem(output)
}

#[cfg(test)]
mod tests {
    use crate::x509::pem::{certificate_chain, certificate_ders};

    #[test]
    fn encoding_preserves_empty_blocks_padding_wrapping_and_order() {
        let long = vec![0; 49];
        let encoded = certificate_chain([&b"x"[..], &long, &[], &b"x"[..]]);
        let expected = format!(
            "-----BEGIN CERTIFICATE-----\neA==\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\n{}\nAA==\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\neA==\n-----END CERTIFICATE-----\n",
            "A".repeat(64),
        );

        assert_eq!(encoded.as_ref(), expected.as_bytes());
        assert!(certificate_chain([]).as_ref().is_empty());
    }

    #[test]
    fn decoding_is_structural_tolerant_and_incremental() -> Result<(), Box<dyn std::error::Error>> {
        let input = b"ignored text\r\n-----BEGIN OTHER-----\r\neA==\r\n-----END OTHER-----\r\n\
                      between blocks\n-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n";
        let mut blocks = certificate_ders(input);

        assert_eq!(blocks.next().ok_or("missing first block")??.as_ref(), b"x");
        assert!(blocks.next().ok_or("missing malformed block")?.is_err());
        assert!(certificate_ders(b"no PEM here").next().is_none());
        assert!(certificate_ders(b"-----BEGIN CERTIFICATE-----\neA==")
            .next()
            .is_some_and(|p| p.is_err()));

        Ok(())
    }
}
