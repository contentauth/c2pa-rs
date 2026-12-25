use std::io::Cursor;

use c2pa::Reader;
use c2pa_cbor::Value;
#[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
use wasm_bindgen_test::wasm_bindgen_test;

mod common;
use common::{
    signed_asset::{edit_claim, field, replace_in_manifest, signed_jpeg},
    test_context,
};

fn has_code(json: &serde_json::Value, kind: &str, code: &str) -> bool {
    json["manifests"][0]["validationResults"][kind]
        .as_array()
        .is_some_and(|statuses| statuses.iter().any(|status| status["code"] == code))
}

/// A valid signature in a box with the wrong label.
fn mislabeled_signature_box() -> Vec<u8> {
    replace_in_manifest(&signed_jpeg(), b"c2pa.signature\0", b"c2pa.signaturX\0")
}

/// A validly signed claim that refers to a signature box that doesn't exist.
fn invalid_signature_reference() -> Vec<u8> {
    edit_claim(&signed_jpeg(), |claim| {
        let Value::Text(uri) = field(claim, "signature") else {
            panic!("signature must be a URI");
        };
        assert!(uri.ends_with("c2pa.signature"));
        uri.pop();
        uri.push('X');
    })
}

fn assert_missing(json: &serde_json::Value) {
    assert!(
        has_code(json, "failure", "claimSignature.missing"),
        "{json}"
    );
    for code in ["claimSignature.validated", "claimSignature.insideValidity"] {
        assert!(!has_code(json, "success", code), "{json}");
    }
    assert!(
        !has_code(json, "failure", "claimSignature.mismatch"),
        "{json}"
    );
}

fn assert_resolved(json: &serde_json::Value) {
    assert!(
        has_code(json, "success", "claimSignature.validated"),
        "{json}"
    );
    for code in ["claimSignature.missing", "claimSignature.mismatch"] {
        assert!(!has_code(json, "failure", code), "{json}");
    }
}

fn read(asset: Vec<u8>) -> serde_json::Value {
    Reader::from_context(test_context())
        .with_stream("image/jpeg", Cursor::new(asset))
        .unwrap()
        .to_crjson_value()
        .unwrap()
}

async fn read_async(asset: Vec<u8>) -> serde_json::Value {
    Reader::from_context(test_context())
        .with_stream_async("image/jpeg", Cursor::new(asset))
        .await
        .unwrap()
        .to_crjson_value()
        .unwrap()
}

#[test]
fn missing_signature_box_or_reference_cannot_validate() {
    assert_missing(&read(mislabeled_signature_box()));
    assert_missing(&read(invalid_signature_reference()));
}

#[test]
fn correctly_labeled_signature_still_resolves() {
    assert_resolved(&read(signed_jpeg()));
    // Signing an unedited claim again must not affect the result.
    assert_resolved(&read(edit_claim(&signed_jpeg(), |_| {})));
}

#[c2pa_macros::c2pa_test_async]
async fn signature_label_resolution_async() {
    assert_missing(&read_async(mislabeled_signature_box()).await);
    assert_missing(&read_async(invalid_signature_reference()).await);
    assert_resolved(&read_async(signed_jpeg()).await);
}
