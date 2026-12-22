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

//! External timestamp namespace compatibility.

#![deny(unfulfilled_lint_expectations)]

#[test]
#[allow(
    deprecated,
    reason = "Verify identity of retained public timestamp aliases."
)]
fn legacy_paths_reexport_the_canonical_items() {
    use std::any::TypeId;

    use c2pa::{crypto::time_stamp as legacy, pki::time_stamp};

    assert_eq!(
        TypeId::of::<legacy::TimeStampError>(),
        TypeId::of::<time_stamp::TimeStampError>()
    );
    assert_eq!(
        TypeId::of::<dyn legacy::TimeStampProvider>(),
        TypeId::of::<dyn time_stamp::TimeStampProvider>()
    );
    assert_eq!(
        TypeId::of::<dyn legacy::AsyncTimeStampProvider>(),
        TypeId::of::<dyn time_stamp::AsyncTimeStampProvider>()
    );

    assert_eq!(
        legacy::default_rfc3161_request as *const (),
        time_stamp::default_rfc3161_request as *const ()
    );
    assert_eq!(
        legacy::default_rfc3161_request_async as *const (),
        time_stamp::default_rfc3161_request_async as *const ()
    );
    assert_eq!(
        legacy::verify_time_stamp as *const (),
        time_stamp::verify_time_stamp as *const ()
    );
    assert_eq!(
        legacy::verify_time_stamp_async as *const (),
        time_stamp::verify_time_stamp_async as *const ()
    );

    let error = legacy::TimeStampError::from(std::io::Error::other("timestamp"));
    let canonical: time_stamp::TimeStampError = error;
    let sdk: c2pa::Error = canonical.into();
    assert!(matches!(sdk, c2pa::Error::TimeStampError(_)));
}

#[test]
fn legacy_request_message_preserves_signature_and_request_fields() {
    use bcder::decode::Constructed;
    #[allow(
        deprecated,
        reason = "Check the function's own deprecation separately."
    )]
    use c2pa::crypto::time_stamp as legacy;
    use contentauth_pki::sdk_compat::rfc3161::TimeStampReq;
    use sha2::{Digest, Sha256};

    #[expect(
        deprecated,
        reason = "Verify the original request-message path still works and warns."
    )]
    let request_body: fn(&[u8]) -> Result<Vec<u8>, c2pa::pki::time_stamp::TimeStampError> =
        legacy::default_rfc3161_message;

    for data in [b"".as_slice(), b"payload"] {
        let encoded = request_body(data).unwrap();
        let request = Constructed::decode(
            encoded.as_slice(),
            bcder::Mode::Der,
            TimeStampReq::take_from,
        )
        .unwrap();

        assert_eq!(request.version, bcder::Integer::from(1));
        assert_eq!(
            request.message_imprint.hash_algorithm.algorithm.to_string(),
            "2.16.840.1.101.3.4.2.1"
        );
        assert_eq!(
            request.message_imprint.hashed_message.to_bytes().as_ref(),
            Sha256::digest(data).as_slice()
        );
        assert!(request.nonce.is_some());
        assert_eq!(request.cert_req, Some(true));
    }
}

#[test]
fn legacy_certificate_lookup_preserves_signature_and_results() {
    #[allow(
        deprecated,
        reason = "Check the function's own deprecation separately."
    )]
    use c2pa::crypto::time_stamp as legacy;

    type Lookup = fn(&[u8]) -> Result<Option<Vec<u8>>, c2pa::pki::time_stamp::TimeStampError>;

    #[expect(
        deprecated,
        reason = "Verify the original certificate-lookup path still works and warns."
    )]
    let lookup: Lookup = legacy::tsa_signer_cert_der_from_token;
    let token = include_bytes!("fixtures/crypto/time_stamp/ps256.tst");

    let expected =
        contentauth_pki::timestamp::verification::signer_certificate_from_token(token).unwrap();
    assert!(expected.is_some());
    assert_eq!(lookup(token).unwrap(), expected);
    assert!(lookup(b"not DER").unwrap().is_none());
    assert!(matches!(
        lookup(&[0x30, 0x01, 0xff]),
        Err(c2pa::pki::time_stamp::TimeStampError::DecodeError(_))
    ));
}
