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

//! `verify.validation_time`: validating at a given time instead of now.
//!
//! The test signer (Ed25519, certificate valid 2022-06-10 to 2030-08-26) signs
//! without a time-stamp, so the certificate's validity is judged at the time of
//! validation.

use std::io::Cursor;

use c2pa::{Builder, Context, Error, Reader, Result};

mod common;
use common::{test_settings, test_signer};

const EXPIRED: &str = "signingCredential.expired";

/// A JPEG signed now by the test signer, with no time-stamp.
fn signed_jpeg() -> Result<Vec<u8>> {
    let context = Context::new().with_settings(test_settings())?.into_shared();
    let mut builder = Builder::from_shared_context(&context);
    let mut source = Cursor::new(include_bytes!("fixtures/earth_apollo17.jpg"));
    let mut dest = Cursor::new(Vec::new());
    builder.sign(&test_signer(), "image/jpeg", &mut source, &mut dest)?;
    Ok(dest.into_inner())
}

fn read_at(asset: &[u8], validation_time: Option<&str>) -> Result<Reader> {
    let mut settings = test_settings();
    if let Some(t) = validation_time {
        settings = settings.with_value("verify.validation_time", t)?;
    }
    let context = Context::new().with_settings(settings)?;
    Reader::from_context(context).with_stream("image/jpeg", Cursor::new(asset))
}

fn codes(reader: &Reader) -> Vec<String> {
    reader
        .validation_status()
        .unwrap_or_default()
        .iter()
        .map(|s| s.code().to_string())
        .collect()
}

#[test]
fn certificate_validity_is_judged_at_the_validation_time() -> Result<()> {
    let asset = signed_jpeg()?;

    // Now, and at a time inside the certificate's validity: not expired.
    for at in [None, Some("2026-06-01T00:00:00Z")] {
        let reader = read_at(&asset, at)?;
        assert!(
            !codes(&reader).iter().any(|c| c == EXPIRED),
            "unexpected {EXPIRED} at {at:?}: {:?}",
            codes(&reader)
        );
    }

    // After the certificate's notAfter, and before its notBefore: expired.
    for at in ["2031-01-01T00:00:00Z", "2021-01-01T00:00:00Z"] {
        let reader = read_at(&asset, Some(at))?;
        assert!(
            codes(&reader).iter().any(|c| c == EXPIRED),
            "expected {EXPIRED} at {at}: {:?}",
            codes(&reader)
        );
    }
    Ok(())
}

#[test]
fn the_validation_time_is_reported() -> Result<()> {
    let asset = signed_jpeg()?;
    let reader = read_at(&asset, Some("2026-06-01T12:30:00+02:00"))?;

    let results = reader.validation_results().expect("validation results");
    assert_eq!(results.validation_time(), Some("2026-06-01T10:30:00+00:00"));

    let crjson = reader.to_crjson_value()?;
    let text = crjson.to_string();
    assert!(
        text.contains("\"validationTime\":\"2026-06-01T10:30:00+00:00\""),
        "crJSON should carry the configured validation time: {text}"
    );
    Ok(())
}

#[test]
fn an_invalid_validation_time_is_refused() {
    let settings = test_settings().with_value("verify.validation_time", "yesterday");
    let refused = match settings {
        Err(_) => true,
        Ok(s) => Context::new().with_settings(s).is_err(),
    };
    assert!(
        refused,
        "a validation time that is not RFC 3339 must be refused"
    );
}

#[test]
fn signing_is_refused_while_a_validation_time_is_set() -> Result<()> {
    let settings = test_settings().with_value("verify.validation_time", "2026-06-01T00:00:00Z")?;
    let context = Context::new().with_settings(settings)?.into_shared();
    let mut builder = Builder::from_shared_context(&context);
    let mut source = Cursor::new(include_bytes!("fixtures/earth_apollo17.jpg"));
    let mut dest = Cursor::new(Vec::new());
    let result = builder.sign(&test_signer(), "image/jpeg", &mut source, &mut dest);
    assert!(
        matches!(result, Err(Error::BadParam(ref m)) if m.contains("verify.validation_time")),
        "expected signing to be refused, got {result:?}"
    );
    Ok(())
}
