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
    ///
    /// The legacy decoder is retained because `c2pa_cbor` differs on sequence
    /// shapes, text token values, trailing data, and diagnostic strings.
    /// Encoding uses `c2pa_cbor`.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, HeaderCodecError> {
        // c2pa_cbor rejects tolerated trailing bytes and accepts sequence-shaped
        // structs and text tokens that legacy rejects, changing SDK acceptance.
        // See c2pa_decoder_differences_require_legacy_timestamp_decoding.
        coset::cbor::from_reader(bytes).map_err(|error| HeaderCodecError::Decode(error.to_string()))
    }

    /// Encode the container with byte-string token values.
    pub fn to_cbor(&self) -> Result<Vec<u8>, HeaderCodecError> {
        c2pa_cbor::to_vec(self).map_err(|error| HeaderCodecError::Encode(error.to_string()))
    }

    /// Borrow raw tokens in wire order, retaining duplicates and empty values.
    pub fn tokens(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.tst_tokens.iter().map(|token| token.val.as_slice())
    }
}

/// Borrowed encoded protected-header bytes, without parsing or authentication.
///
/// Keeping the header on the receiver prevents interchanging header and data
/// arguments when constructing a CounterSignature input.
pub struct ProtectedHeaderBytes<'a> {
    bytes: &'a [u8],
}

impl<'a> ProtectedHeaderBytes<'a> {
    /// Borrow the exact protected map encoding, excluding its CBOR byte-string wrapper.
    ///
    /// An empty slice represents an absent protected map. Bytes are not decoded,
    /// canonicalized, or validated; noncanonical encodings are preserved.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Encode a CounterSignature Sig_structure using this header's exact bytes.
    ///
    /// `data` is encoded as a byte string, not interpreted as CBOR. External AAD
    /// is empty. Hosts choose whether data is a payload or an encoded signature.
    /// This does not sign, verify, or prepare a Sign1 signature.
    ///
    /// Header and message roles are not interchangeable:
    /// ```compile_fail
    /// use contentauth_pki::cose::headers::ProtectedHeaderBytes;
    /// let header = ProtectedHeaderBytes::new(&[0xa0]);
    /// b"payload".countersignature_input(header);
    /// ```
    pub fn countersignature_input(&self, data: &[u8]) -> Vec<u8> {
        countersignature_input_for_header(
            &ProtectedHeader {
                original_data: Some(self.bytes.to_vec()),
                ..Default::default()
            },
            data,
        )
    }
}

/// Encode an `rVals` map, retaining response order, duplicates, and empty values.
///
/// The host decides whether to insert it, including when the response list is
/// empty. Responses are opaque bytes, not parsed or authenticated OCSP.
pub fn encode_ocsp_responses(responses: Vec<Vec<u8>>) -> Result<Vec<u8>, HeaderCodecError> {
    c2pa_cbor::to_vec(&ocsp_header(responses))
        .map_err(|error| HeaderCodecError::Encode(error.to_string()))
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
    fn plain_cbor_encoding_matches_legacy_across_length_boundaries() -> TestResult {
        for length in [0, 1, 23, 24, 255, 256, 65535, 65536] {
            let token: Vec<u8> = (0..length).map(|index| index as u8).collect();
            let container = TimestampContainer::new(&token);
            let mut legacy = Vec::new();
            coset::cbor::into_writer(&container, &mut legacy)?;
            assert_eq!(container.to_cbor()?, legacy, "token length {length}");
            let decoded = TimestampContainer::from_cbor(&legacy)?;
            assert_eq!(decoded, container);
            assert_eq!(
                c2pa_cbor::from_slice::<TimestampContainer>(&legacy)?,
                container
            );

            for responses in [
                vec![],
                vec![token.clone()],
                vec![token.clone(), vec![], token.clone()],
            ] {
                legacy.clear();
                coset::cbor::into_writer(&ocsp_header(responses.clone()), &mut legacy)?;
                assert_eq!(
                    encode_ocsp_responses(responses)?,
                    legacy,
                    "OCSP length {length}"
                );
            }
        }

        Ok(())
    }

    #[test]
    fn c2pa_decoder_matches_common_legacy_shapes() -> TestResult {
        for encoded in [
            "a169747374546f6b656e7380",
            "a169747374546f6b656e7381a16376616c420102",
            "a169747374546f6b656e7381a16376616c820102",
            "a269747374546f6b656e7382a26376616c8201026178f6a16376616c406178f6",
            "bf69747374546f6b656e739fa16376616c5f41014102ffff",
            "d864a169747374546f6b656e7380",
            "f6",
            "a0",
            "a269747374546f6b656e738069747374546f6b656e7380",
            "a169747374546f6b656e7381a0",
            "a169747374546f6b656e7381a26376616c406376616c40",
            "a169747374546f6b656e7381a16376616c8219010001",
        ] {
            let bytes = hex::decode(encoded)?;
            let legacy: Result<TimestampContainer, _> = coset::cbor::from_reader(bytes.as_slice());
            let current = c2pa_cbor::from_slice::<TimestampContainer>(&bytes);
            assert_eq!(
                current.is_ok(),
                legacy.is_ok(),
                "{encoded}: {current:?} vs {legacy:?}"
            );
            if let (Ok(current), Ok(legacy)) = (current, legacy) {
                assert_eq!(current, legacy, "{encoded}");
            }
        }

        Ok(())
    }

    #[test]
    fn c2pa_decoder_differences_require_legacy_timestamp_decoding() -> TestResult {
        let mut trailing = TimestampContainer::new(b"token").to_cbor()?;
        trailing.push(0xf6);
        assert!(TimestampContainer::from_cbor(&trailing).is_ok());
        assert!(c2pa_cbor::from_slice::<TimestampContainer>(&trailing).is_err());

        let sequence = [0x81, 0x80];
        assert!(TimestampContainer::from_cbor(&sequence).is_err());
        assert!(c2pa_cbor::from_slice::<TimestampContainer>(&sequence).is_ok());

        let text_token = hex::decode("a169747374546f6b656e7381a16376616c6161")?;
        assert!(TimestampContainer::from_cbor(&text_token).is_err());
        let candidate = c2pa_cbor::from_slice::<TimestampContainer>(&text_token)?;
        assert_eq!(candidate.tokens().next(), Some(b"a".as_slice()));

        let missing_field = [0xa0];
        let legacy = TimestampContainer::from_cbor(&missing_field)
            .err()
            .ok_or("legacy decoder must reject missing tstTokens")?
            .to_string();
        let candidate = c2pa_cbor::from_slice::<TimestampContainer>(&missing_field)
            .err()
            .ok_or("candidate decoder must reject missing tstTokens")?
            .to_string();
        assert_ne!(legacy, candidate);

        Ok(())
    }

    #[test]
    fn container_and_ocsp_array_lengths_match_legacy() -> TestResult {
        for count in [0, 1, 2, 23, 24, 255, 256] {
            let tokens = vec![TstToken { val: vec![0, 255] }; count];
            let container = TimestampContainer { tst_tokens: tokens };
            let mut legacy = Vec::new();
            coset::cbor::into_writer(&container, &mut legacy)?;
            assert_eq!(container.to_cbor()?, legacy, "token count {count}");
            assert_eq!(
                c2pa_cbor::from_slice::<TimestampContainer>(&legacy)?,
                container
            );
            legacy.clear();
            let responses = vec![vec![0, 255]; count];
            coset::cbor::into_writer(&ocsp_header(responses.clone()), &mut legacy)?;
            assert_eq!(
                encode_ocsp_responses(responses)?,
                legacy,
                "response count {count}"
            );
        }

        Ok(())
    }

    #[cfg(feature = "sdk-compat")]
    #[test]
    fn legacy_value_bridge_matches_old_token_extraction() -> TestResult {
        for encoded in [
            "a169747374546f6b656e7380",
            "a169747374546f6b656e7381a16376616c4200ff",
            "a169747374546f6b656e7382a16376616c820001a16376616c40",
            "a269747374546f6b656e7381a16376616c406178f90000",
            "a169747374546f6b656e7382a16376616c40f6",
            "a169747374546f6b656e7381a26376616c406376616c40",
            "a0",
            "8180",
            "f6",
        ] {
            let bytes = hex::decode(encoded)?;
            let value: Value = coset::cbor::from_reader(bytes.as_slice())?;
            let mut old_bytes = Vec::new();
            coset::cbor::into_writer(&value, &mut old_bytes)?;
            let legacy: Option<TimestampContainer> =
                coset::cbor::from_reader(old_bytes.as_slice()).ok();
            let expected = legacy
                .and_then(|container| container.tst_tokens.first().map(|token| token.val.clone()));
            assert_eq!(
                crate::sdk_compat::cose::timestamp_token(&value),
                expected,
                "{encoded}"
            );
        }

        Ok(())
    }

    #[cfg(feature = "sdk-compat")]
    #[test]
    fn timestamp_tokens_survive_container_header_and_bridge_roundtrips() -> TestResult {
        use coset::TaggedCborSerializable;

        let binary: Vec<u8> = (0..=255).cycle().take(65536).collect();
        for token in [
            include_bytes!("../../tests/fixtures/time_stamp/ps256.tst").as_slice(),
            include_bytes!("../../tests/fixtures/time_stamp/unsorted_signed_attrs.tst").as_slice(),
            binary.as_slice(),
            &[],
        ] {
            for label in ["sigTst", "sigTst2"] {
                let container = TimestampContainer::new(token).to_cbor()?;
                let value: Value = coset::cbor::from_reader(container.as_slice())?;
                let sign1 = CoseSign1 {
                    unprotected: Header {
                        rest: vec![(Label::Text(label.into()), value)],
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let envelope = sign1.to_tagged_vec()?;
                let decoded = CoseSign1::from_tagged_slice(&envelope)?;
                let value = &decoded.unprotected.rest[0].1;
                let extracted = crate::sdk_compat::cose::timestamp_token(value)
                    .ok_or("timestamp lost in bridge")?;
                assert_eq!(extracted, token, "{label}");

                let reencoded = TimestampContainer::new(&extracted).to_cbor()?;
                assert_eq!(reencoded, container, "{label}");
            }
        }

        Ok(())
    }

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
            hex::encode(ProtectedHeaderBytes::new(&original).countersignature_input(&[0x41, 7])),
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
            ProtectedHeaderBytes::new(&original).countersignature_input(b"data")
        );
        protected.original_data = None;
        assert_eq!(
            countersignature_input_for_header(&protected, b"data"),
            ProtectedHeaderBytes::new(&[0xa1, 1, 0x27]).countersignature_input(b"data")
        );
        assert_eq!(
            countersignature_input_for_header(&ProtectedHeader::default(), b""),
            ProtectedHeaderBytes::new(&[]).countersignature_input(b"")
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
            (Value::Text("other".into()), Value::Bytes(vec![9])),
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
