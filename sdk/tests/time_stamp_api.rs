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
        legacy::default_rfc3161_message as *const (),
        time_stamp::default_rfc3161_message as *const ()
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
        legacy::tsa_signer_cert_der_from_token as *const (),
        time_stamp::tsa_signer_cert_der_from_token as *const ()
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
