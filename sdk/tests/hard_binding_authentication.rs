use std::io::Cursor;

use c2pa::Reader;

mod common;
use common::{
    signed_asset::{replace_in_manifest, signed_jpeg},
    test_context,
};

fn read(asset: Vec<u8>) -> serde_json::Value {
    Reader::from_context(test_context())
        .with_stream("image/jpeg", Cursor::new(asset))
        .unwrap()
        .to_crjson_value()
        .unwrap()
}

fn has_code(json: &serde_json::Value, kind: &str, code: &str) -> bool {
    json["manifests"][0]["validationResults"][kind]
        .as_array()
        .is_some_and(|statuses| statuses.iter().any(|status| status["code"] == code))
}

#[test]
fn rejected_assertion_cannot_validate_asset_binding() {
    // Change only the data hash assertion's name. The asset hash it holds would
    // still match, but the assertion no longer matches the claim's reference.
    let json = read(replace_in_manifest(
        &signed_jpeg(),
        b"jumbf manifest",
        b"jumbf Manifest",
    ));
    assert!(
        has_code(&json, "failure", "assertion.hashedURI.mismatch"),
        "{json}"
    );
    assert!(
        !has_code(&json, "success", "assertion.dataHash.match"),
        "{json}"
    );
}

#[test]
fn authenticated_assertion_still_validates_asset_binding() {
    let json = read(signed_jpeg());
    assert!(
        has_code(&json, "success", "assertion.dataHash.match"),
        "{json}"
    );
    assert!(
        !has_code(&json, "failure", "assertion.hashedURI.mismatch"),
        "{json}"
    );
}
