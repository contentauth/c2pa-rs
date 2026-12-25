// Derived from
// https://github.com/spruceid/ssi/blob/ssi/v0.9.0/crates/jwk/src/lib.rs
// which was published under an Apache 2.0 license.

// Subsequent modifications are subject to license from Adobe
// as follows:

// Copyright 2024 Adobe. All rights reserved.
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

use std::{
    convert::TryFrom, fmt, num::ParseIntError, result::Result, str::FromStr, string::FromUtf8Error,
};

use base64::{DecodeError as Base64Error, Engine};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq)]
pub(crate) struct Jwk {
    #[serde(rename = "use")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key_use: Option<String>,

    #[serde(rename = "key_ops")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_operations: Option<Vec<String>>,

    #[serde(rename = "alg")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<Algorithm>,

    #[serde(rename = "kid")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,

    #[serde(rename = "x5u")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_url: Option<String>,

    #[serde(rename = "x5c")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_certificate_chain: Option<Vec<String>>,

    #[serde(rename = "x5t")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_thumbprint_sha1: Option<Base64urlUInt>,

    #[serde(rename = "x5t#S256")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x509_thumbprint_sha256: Option<Base64urlUInt>,

    #[serde(flatten)]
    pub params: Params,
}

impl FromStr for Jwk {
    type Err = serde_json::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        serde_json::from_str(s)
    }
}

impl TryFrom<&[u8]> for Jwk {
    type Error = serde_json::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        serde_json::from_slice(bytes)
    }
}

impl TryFrom<serde_json::Value> for Jwk {
    type Error = serde_json::Error;

    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        serde_json::from_value(value)
    }
}

impl fmt::Display for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let json =
            serde_json::to_string_pretty(self).unwrap_or_else(|_| "unable to serialize".to_owned());
        f.write_str(&json)
    }
}

impl From<Params> for Jwk {
    fn from(params: Params) -> Self {
        Self {
            params,
            public_key_use: None,
            key_operations: None,
            algorithm: None,
            key_id: None,
            x509_url: None,
            x509_certificate_chain: None,
            x509_thumbprint_sha1: None,
            x509_thumbprint_sha256: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
#[serde(tag = "kty")]
pub enum Params {
    // TEMPORARY: Only supporting Ed25519 and P-256 for now
    #[serde(rename = "EC")]
    Ec(EcParams),
    // RSA(RSAParams),
    // #[serde(rename = "oct")]
    // Symmetric(SymmetricParams),
    #[serde(rename = "OKP")]
    Okp(OctetParams),
}

impl Params {
    /// Strip private key material
    #[cfg(test)] // So far, only used in test code
    pub fn to_public(&self) -> Self {
        match self {
            Self::Ec(params) => Self::Ec(params.to_public()),
            // Self::RSA(params) => Self::RSA(params.to_public()),
            // Self::Symmetric(params) => Self::Symmetric(params.to_public()),
            Self::Okp(params) => Self::Okp(params.to_public()),
        }
    }
}

impl Drop for EcParams {
    fn drop(&mut self) {
        // Zeroize private key
        if let Some(ref mut d) = self.ecc_private_key {
            d.zeroize();
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
pub struct EcParams {
    // Parameters for Elliptic Curve Public Keys
    #[serde(rename = "crv")]
    pub curve: String,

    #[serde(rename = "x")]
    pub x_coordinate: Base64urlUInt,

    #[serde(rename = "y")]
    pub y_coordinate: Base64urlUInt,

    // Parameters for Elliptic Curve Private Keys
    #[serde(rename = "d")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecc_private_key: Option<Base64urlUInt>,
}

impl EcParams {
    pub fn to_public(&self) -> Self {
        Self {
            curve: self.curve.clone(),
            x_coordinate: self.x_coordinate.clone(),
            y_coordinate: self.y_coordinate.clone(),
            ecc_private_key: None,
        }
    }

    /// Returns the DER-encoded `SubjectPublicKeyInfo` ([RFC 5480]) for a
    /// P-256 public key, which is the form signature validators accept.
    ///
    /// The coordinates must be exactly 32 bytes each, as [RFC 7518 §6.2.1.2]
    /// requires. This does not check that the point is on the curve; the
    /// signature validator rejects a key whose point is not.
    ///
    /// [RFC 5480]: https://www.rfc-editor.org/rfc/rfc5480
    /// [RFC 7518 §6.2.1.2]: https://www.rfc-editor.org/rfc/rfc7518#section-6.2.1.2
    pub fn to_p256_public_key_der(&self) -> Result<Vec<u8>, JwkError> {
        if self.curve != "P-256" {
            return Err(JwkError::CurveNotImplemented(self.curve.to_string()));
        }

        let x = &self.x_coordinate.0;
        let y = &self.y_coordinate.0;
        if x.len() != P256_COORDINATE_LEN || y.len() != P256_COORDINATE_LEN {
            return Err(JwkError::InvalidCoordinates);
        }

        let mut der = Vec::with_capacity(P256_SPKI_DER_PREFIX.len() + 2 * P256_COORDINATE_LEN);
        der.extend_from_slice(&P256_SPKI_DER_PREFIX);
        der.extend_from_slice(x);
        der.extend_from_slice(y);
        Ok(der)
    }
}

/// Length in bytes of each P-256 point coordinate.
const P256_COORDINATE_LEN: usize = 32;

/// DER prefix of a `SubjectPublicKeyInfo` that holds an uncompressed P-256
/// point. The 64 bytes `x || y` follow it.
#[rustfmt::skip]
const P256_SPKI_DER_PREFIX: [u8; 27] = [
    // SEQUENCE (89 bytes)
    0x30, 0x59,
    // SEQUENCE (19 bytes): AlgorithmIdentifier
    0x30, 0x13,
    // OBJECT IDENTIFIER 1.2.840.10045.2.1 (id-ecPublicKey)
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    // OBJECT IDENTIFIER 1.2.840.10045.3.1.7 (P-256)
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    // BIT STRING (66 bytes, no unused bits)
    0x03, 0x42, 0x00,
    // Uncompressed point
    0x04,
];

impl Drop for OctetParams {
    fn drop(&mut self) {
        // Zeroize private key
        if let Some(ref mut d) = self.private_key {
            d.zeroize();
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
pub struct OctetParams {
    // Parameters for Octet Key Pair Public Keys
    #[serde(rename = "crv")]
    pub curve: String,

    #[serde(rename = "x")]
    pub public_key: Base64urlUInt,

    // Parameters for Octet Key Pair Private Keys
    #[serde(rename = "d")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<Base64urlUInt>,
}

impl OctetParams {
    pub fn to_public(&self) -> Self {
        Self {
            curve: self.curve.clone(),
            public_key: self.public_key.clone(),
            private_key: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Hash, Eq, Zeroize)]
#[serde(try_from = "String")]
#[serde(into = "Base64urlUIntString")]
pub struct Base64urlUInt(pub Vec<u8>);
type Base64urlUIntString = String;

impl Jwk {
    #[cfg(test)]
    pub fn generate_ed25519() -> Result<Jwk, JwkError> {
        let secret = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let public = secret.verifying_key();
        Ok(Jwk::from(Params::Okp(OctetParams {
            curve: "Ed25519".to_string(),
            public_key: Base64urlUInt(public.as_ref().to_vec()),
            private_key: Some(Base64urlUInt(secret.to_bytes().to_vec())),
        })))
    }

    #[cfg(test)]
    pub fn get_algorithm(&self) -> Option<Algorithm> {
        if let Some(algorithm) = self.algorithm {
            return Some(algorithm);
        }
        match &self.params {
            Params::Ec(ec_params) if ec_params.curve == "P-256" => {
                return Some(Algorithm::Es256);
            }
            Params::Okp(okp_params) if okp_params.curve == "Ed25519" => {
                return Some(Algorithm::EdDsa);
            }
            _ => {}
        };
        None
    }

    /// Strip private key material
    #[cfg(test)]
    pub fn to_public(&self) -> Self {
        let mut key = self.clone();
        key.params = key.params.to_public();
        key
    }
}

impl TryFrom<&OctetParams> for ed25519_dalek::VerifyingKey {
    type Error = JwkError;

    fn try_from(params: &OctetParams) -> Result<Self, Self::Error> {
        if params.curve != *"Ed25519" {
            return Err(JwkError::CurveNotImplemented(params.curve.to_string()));
        }
        Ok(params.public_key.0.as_slice().try_into()?)
    }
}

impl TryFrom<&OctetParams> for ed25519_dalek::SigningKey {
    type Error = JwkError;

    fn try_from(params: &OctetParams) -> Result<Self, Self::Error> {
        if params.curve != *"Ed25519" {
            return Err(JwkError::CurveNotImplemented(params.curve.to_string()));
        }

        let private_key = params
            .private_key
            .as_ref()
            .ok_or(JwkError::MissingPrivateKey)?;

        Ok(private_key.0.as_slice().try_into()?)
    }
}

impl From<ed25519_dalek::VerifyingKey> for Jwk {
    fn from(value: ed25519_dalek::VerifyingKey) -> Self {
        Jwk::from(Params::Okp(OctetParams {
            curve: "Ed25519".to_string(),
            public_key: Base64urlUInt(value.to_bytes().to_vec()),
            private_key: None,
        }))
    }
}

/// URL-safe base64 that decodes input with or without `=` padding.
pub(crate) const BASE64_URL_SAFE_INDIFFERENT_PAD: base64::engine::GeneralPurpose =
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );

impl TryFrom<String> for Base64urlUInt {
    type Error = base64::DecodeError;

    fn try_from(data: String) -> Result<Self, Self::Error> {
        Ok(Base64urlUInt(BASE64_URL_SAFE_INDIFFERENT_PAD.decode(data)?))
    }
}

impl From<&Base64urlUInt> for String {
    fn from(data: &Base64urlUInt) -> String {
        base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(&data.0)
    }
}

impl From<Base64urlUInt> for Base64urlUIntString {
    fn from(data: Base64urlUInt) -> Base64urlUIntString {
        String::from(&data)
    }
}

/// Signature algorithm.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Hash, Eq)]
pub enum Algorithm {
    // TEMPORARY: Only supporting Ed25519 and ES256 for now.
    #[serde(rename = "EdDSA")]
    EdDsa,

    #[serde(rename = "ES256")]
    Es256,

    #[serde(alias = "None")]
    None,
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JwkError {
    /// Missing curve in JWK
    #[error("Missing curve in JWK")]
    MissingCurve,

    /// Missing elliptic curve point in JWK
    #[error("Missing elliptic curve point in JWK")]
    MissingPoint,

    /// Missing key value for symmetric key
    #[error("Missing key value for symmetric key")]
    MissingKeyValue,

    /// Key type is not supported
    #[error("Key type not supported")]
    UnsupportedKeyType,

    /// Key type not implemented
    #[error("Key type {0} not implemented")]
    KeyTypeNotImplemented(String),

    /// Curve not implemented
    #[error("Curve not implemented: '{0}'")]
    CurveNotImplemented(String),

    /// Missing private key parameter in JWK
    #[error("Missing private key parameter in JWK")]
    MissingPrivateKey,

    /// Invalid key length
    #[error("Invalid key length: {0}")]
    InvalidKeyLength(usize),

    /// Error parsing a UTF-8 string
    #[error(transparent)]
    FromUtf8(#[from] FromUtf8Error),

    /// Error decoding Base64
    #[error(transparent)]
    Base64(#[from] Base64Error),

    /// Error parsing integer
    #[error(transparent)]
    ParseInt(#[from] ParseIntError),

    /// Expected 64 byte uncompressed key or 33 bytes compressed key
    #[error("Expected 64 byte uncompressed key or 33 bytes compressed key but found length: {0}")]
    P256KeyLength(usize),

    /// Expected 96 byte uncompressed key or 49 bytes compressed key (P-384)
    #[error("Expected 96 byte uncompressed key or 49 bytes compressed key but found length: {0}")]
    P384KeyLength(usize),

    /// Unable to decompress elliptic curve
    #[error("Unable to decompress elliptic curve")]
    ECDecompress,

    #[error(transparent)]
    CryptoErr(#[from] ed25519_dalek::ed25519::Error),

    /// Unexpected length for publicKeyMultibase
    #[error("Unexpected length for publicKeyMultibase")]
    MultibaseKeyLength(usize, usize),

    #[error("Invalid coordinates")]
    InvalidCoordinates,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
    use wasm_bindgen_test::wasm_bindgen_test;

    use crate::identity::claim_aggregation::w3c_vc::jwk::*;

    const ED25519_JSON: &str = r#"{"kty":"OKP","crv":"Ed25519","x":"G80iskrv_nE69qbGLSpeOHJgmV4MKIzsy5l5iT6pCww","d":"39Ev8-k-jkKunJyFWog3k0OwgPjnKv_qwLhfqXdAXTY"}
"#;

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn ed25519_from_str() {
        let _jwk: Jwk = serde_json::from_str(ED25519_JSON).unwrap();
    }

    #[test]
    #[cfg_attr(
        all(target_arch = "wasm32", not(target_os = "wasi")),
        wasm_bindgen_test
    )]
    fn generate_ed25519() {
        let _key = Jwk::generate_ed25519().unwrap();
    }

    mod p256 {
        #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
        use wasm_bindgen_test::wasm_bindgen_test;
        use x509_parser::prelude::{FromDer, X509Certificate};

        use crate::identity::claim_aggregation::w3c_vc::jwk::*;

        /// The DER `SubjectPublicKeyInfo` of the P-256 test signing certificate.
        fn test_cert_public_key_der() -> Vec<u8> {
            let chain = include_bytes!("../../../../tests/fixtures/certs/es256.pub");
            let chain = crate::crypto::cert_chain_pem_to_der(chain).unwrap();
            let (_, cert) = X509Certificate::from_der(&chain[0]).unwrap();
            cert.public_key().raw.to_vec()
        }

        /// An EC JWK for the P-256 test signing certificate's public key.
        fn test_cert_jwk_params() -> EcParams {
            let spki = test_cert_public_key_der();
            let (_, cert_spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&spki).unwrap();
            let point = &cert_spki.subject_public_key.data;
            assert_eq!(point.len(), 65);
            assert_eq!(point[0], 0x04);

            EcParams {
                curve: "P-256".to_string(),
                x_coordinate: Base64urlUInt(point[1..33].to_vec()),
                y_coordinate: Base64urlUInt(point[33..65].to_vec()),
                ecc_private_key: None,
            }
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn from_str() {
            let params = test_cert_jwk_params();
            let json = format!(
                r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}"#,
                String::from(&params.x_coordinate),
                String::from(&params.y_coordinate)
            );

            let jwk: Jwk = serde_json::from_str(&json).unwrap();
            assert_eq!(jwk.params, Params::Ec(params));
            assert_eq!(jwk.get_algorithm(), Some(Algorithm::Es256));
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn missing_y_coordinate() {
            let params = test_cert_jwk_params();
            let json = format!(
                r#"{{"kty":"EC","crv":"P-256","x":"{}"}}"#,
                String::from(&params.x_coordinate)
            );

            assert!(serde_json::from_str::<Jwk>(&json).is_err());
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn malformed_coordinate() {
            let params = test_cert_jwk_params();
            let json = format!(
                r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"not base64url!"}}"#,
                String::from(&params.x_coordinate)
            );

            assert!(serde_json::from_str::<Jwk>(&json).is_err());
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn public_key_der_matches_certificate() {
            let params = test_cert_jwk_params();

            assert_eq!(
                params.to_p256_public_key_der().unwrap(),
                test_cert_public_key_der()
            );
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn public_key_der_rejects_other_curves() {
            let mut params = test_cert_jwk_params();
            params.curve = "P-384".to_string();

            assert!(matches!(
                params.to_p256_public_key_der(),
                Err(JwkError::CurveNotImplemented(crv)) if crv == "P-384"
            ));
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn public_key_der_rejects_wrong_coordinate_length() {
            let mut short_x = test_cert_jwk_params();
            short_x.x_coordinate = Base64urlUInt(vec![1; 31]);

            assert!(matches!(
                short_x.to_p256_public_key_der(),
                Err(JwkError::InvalidCoordinates)
            ));

            let mut long_y = test_cert_jwk_params();
            long_y.y_coordinate = Base64urlUInt(vec![1; 33]);

            assert!(matches!(
                long_y.to_p256_public_key_der(),
                Err(JwkError::InvalidCoordinates)
            ));
        }

        #[test]
        #[cfg_attr(
            all(target_arch = "wasm32", not(target_os = "wasi")),
            wasm_bindgen_test
        )]
        fn to_public_strips_private_key() {
            let mut params = test_cert_jwk_params();
            params.ecc_private_key = Some(Base64urlUInt(vec![1; 32]));

            assert_eq!(params.to_public(), test_cert_jwk_params());
        }
    }
}
