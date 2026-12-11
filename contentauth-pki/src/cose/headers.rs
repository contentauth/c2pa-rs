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

//! Deterministic timestamp and revocation header wire formats, without acceptance policy.

use coset::{cbor::value::Value, CoseSign1, ProtectedHeader};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A COSE timestamp or revocation-header encoding or decoding failure.
#[derive(Debug, Error)]
pub enum HeaderCodecError {
    /// The timestamp container could not be decoded.
    #[error("{0}")]
    Decode(String),

    /// The timestamp container could not be encoded.
    #[error("{0}")]
    Encode(String),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct TstToken {
    #[serde(with = "serde_bytes")]
    val: Vec<u8>,
}

/// Unverified raw timestamp tokens in a COSE `tstContainer`.
///
/// Decoding does not enforce a token count, parse DER, distinguish `sigTst` from
/// `sigTst2`, or establish authenticity. Those decisions belong to the host.
#[derive(Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct TimestampContainer {
    #[serde(rename = "tstTokens")]
    tst_tokens: Vec<TstToken>,
}

impl TimestampContainer {
    /// Wrap one host-selected token or response without interpreting its bytes.
    pub fn new(token: &[u8]) -> Self {
        Self {
            tst_tokens: vec![TstToken {
                val: token.to_vec(),
            }],
        }
    }

    /// Decode the legacy serde container shape, including its unknown-field rules.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, HeaderCodecError> {
        coset::cbor::from_reader(bytes).map_err(|error| HeaderCodecError::Decode(error.to_string()))
    }

    /// Encode the container with byte-string token values.
    pub fn to_cbor(&self) -> Result<Vec<u8>, HeaderCodecError> {
        let mut bytes = Vec::new();
        coset::cbor::into_writer(self, &mut bytes)
            .map_err(|error| HeaderCodecError::Encode(error.to_string()))?;

        Ok(bytes)
    }

    /// Borrow raw tokens in wire order, retaining duplicates and empty values.
    pub fn tokens(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.tst_tokens.iter().map(|token| token.val.as_slice())
    }
}

/// Encode a CounterSignature Sig_structure using the exact protected map bytes.
///
/// `data` is encoded as a byte string, not interpreted as CBOR. External AAD is
/// empty. Hosts choose whether data is the payload or an encoded signature.
pub fn countersignature_input(protected_header: &[u8], data: &[u8]) -> Vec<u8> {
    countersignature_input_for_header(
        &ProtectedHeader {
            original_data: Some(protected_header.to_vec()),
            ..Default::default()
        },
        data,
    )
}

/// Encode an `rVals` map, retaining response order, duplicates, and empty values.
///
/// The host decides whether to insert it, including when the response list is
/// empty. Responses are opaque bytes, not parsed or authenticated OCSP.
pub fn encode_ocsp_responses(responses: Vec<Vec<u8>>) -> Result<Vec<u8>, HeaderCodecError> {
    let mut bytes = Vec::new();
    coset::cbor::into_writer(&ocsp_header(responses), &mut bytes)
        .map_err(|error| HeaderCodecError::Encode(error.to_string()))?;

    Ok(bytes)
}

pub(crate) fn countersignature_input_for_header(
    protected: &ProtectedHeader,
    data: &[u8],
) -> Vec<u8> {
    coset::sig_structure_data(
        coset::SignatureContext::CounterSignature,
        protected.clone(),
        None,
        &[],
        data,
    )
}

pub(crate) fn ocsp_response(sign1: &CoseSign1) -> Option<&[u8]> {
    let value = sign1
        .unprotected
        .rest
        .iter()
        .find(|(label, _)| *label == coset::Label::Text("rVals".into()))?;

    let Value::Map(values) = &value.1 else {
        return None;
    };

    values.iter().find_map(|(key, value)| {
        if *key == Value::Text("ocspVals".into()) {
            value
                .as_array()
                .and_then(|values| values.first())
                .and_then(Value::as_bytes)
                .map(Vec::as_slice)
        } else {
            None
        }
    })
}

pub(crate) fn ocsp_header(responses: Vec<Vec<u8>>) -> Value {
    Value::Map(vec![(
        Value::Text("ocspVals".into()),
        Value::Array(responses.into_iter().map(Value::Bytes).collect()),
    )])
}

#[cfg(test)]
mod tests {
    use coset::{Header, Label};

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn timestamp_container_golden_and_legacy_serde_acceptance() -> TestResult {
        let encoded = TimestampContainer::new(&[1, 2]).to_cbor()?;
        assert_eq!(
            hex::encode(&encoded),
            "a169747374546f6b656e7381a16376616c420102"
        );
        assert_eq!(
            TimestampContainer::from_cbor(&encoded)?.tokens().next(),
            Some(&[1, 2][..])
        );

        // Legacy serde accepts byte arrays and ignores unknown map fields.
        let legacy =
            hex::decode("a269747374546f6b656e7382a26376616c8201026178f6a16376616c406178f6")?;
        let container = TimestampContainer::from_cbor(&legacy)?;
        assert_eq!(
            container.tokens().collect::<Vec<_>>(),
            vec![&[1, 2][..], &[]]
        );
        assert_eq!(
            TimestampContainer::from_cbor(&hex::decode("a169747374546f6b656e7380")?)?
                .tokens()
                .len(),
            0
        );

        for malformed in [
            vec![0xf6],
            vec![0xa0],
            vec![0x81, 0x80],
            hex::decode("a269747374546f6b656e738069747374546f6b656e7380")?,
            hex::decode("a169747374546f6b656e7381a0")?,
            hex::decode("a169747374546f6b656e7381a26376616c406376616c40")?,
        ] {
            assert!(TimestampContainer::from_cbor(&malformed).is_err());
        }

        Ok(())
    }

    #[test]
    fn countersignature_golden_preserves_original_and_mutable_headers() {
        let original = [0xbf, 1, 0x26, 0xff];
        assert_eq!(
            hex::encode(countersignature_input(&original, &[0x41, 7])),
            "8470436f756e7465725369676e617475726544bf0126ff40424107"
        );

        let mut protected = ProtectedHeader {
            original_data: Some(original.to_vec()),
            ..Default::default()
        };
        protected.header = coset::HeaderBuilder::new()
            .algorithm(coset::iana::Algorithm::EdDSA)
            .build();
        assert_eq!(
            countersignature_input_for_header(&protected, b"data"),
            countersignature_input(&original, b"data")
        );
        protected.original_data = None;
        assert_eq!(
            countersignature_input_for_header(&protected, b"data"),
            countersignature_input(&[0xa1, 1, 0x27], b"data")
        );
        assert_eq!(
            countersignature_input_for_header(&ProtectedHeader::default(), b""),
            countersignature_input(&[], b"")
        );
    }

    #[test]
    fn ocsp_order_duplicates_and_malformed_shadowing() -> TestResult {
        let responses = vec![vec![2], vec![], vec![2], vec![1]];
        let encoded = encode_ocsp_responses(responses.clone())?;
        assert_eq!(
            hex::encode(&encoded),
            "a1686f63737056616c738441024041024101"
        );
        let decoded: Value = coset::cbor::from_reader(encoded.as_slice())?;
        assert_eq!(decoded, ocsp_header(responses));
        let label = Label::Text("rVals".into());
        let mut sign1 = CoseSign1 {
            unprotected: Header {
                rest: vec![
                    (label.clone(), Value::Null),
                    (label.clone(), decoded.clone()),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(ocsp_response(&sign1).is_none());
        sign1.unprotected.rest.remove(0);
        assert_eq!(ocsp_response(&sign1), Some(&[2][..]));
        sign1.unprotected.rest[0].1 = Value::Map(vec![
            (
                Value::Text("ocspVals".into()),
                Value::Array(vec![Value::Null, Value::Bytes(vec![9])]),
            ),
            (
                Value::Text("ocspVals".into()),
                Value::Array(vec![Value::Bytes(vec![])]),
            ),
        ]);
        assert_eq!(ocsp_response(&sign1), Some(&[][..]));
        sign1.unprotected.rest.push((label, decoded));
        sign1.unprotected.rest[0].1 = ocsp_header(vec![]);
        assert!(ocsp_response(&sign1).is_none());

        Ok(())
    }
}
