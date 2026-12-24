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

fn read(asset: Vec<u8>) -> serde_json::Value {
    Reader::from_context(test_context())
        .with_stream("image/jpeg", Cursor::new(asset))
        .unwrap()
        .to_crjson_value()
        .unwrap()
}

/// Signs a claim whose data hash reference names an algorithm C2PA doesn't allow.
fn unsupported_algorithm_jpeg() -> Vec<u8> {
    edit_claim(&signed_jpeg(), |claim| {
        let Value::Array(references) = field(claim, "created_assertions") else {
            panic!("created_assertions must be an array");
        };
        let reference = references
            .iter_mut()
            .find_map(|reference| {
                let is_data_hash = matches!(
                    field(reference, "url"),
                    Value::Text(url) if url.ends_with("/c2pa.hash.data")
                );
                match reference {
                    Value::Map(map) if is_data_hash => Some(map),
                    _ => None,
                }
            })
            .unwrap();
        reference.insert(Value::Text("alg".into()), Value::Text("sha1".into()));
    })
}

fn assert_unsupported(json: &serde_json::Value) {
    assert!(
        has_code(json, "success", "claimSignature.validated"),
        "{json}"
    );
    assert!(has_code(json, "failure", "algorithm.unsupported"), "{json}");
    assert!(
        !has_code(json, "success", "assertion.dataHash.match"),
        "{json}"
    );
    for code in ["hashedURI.mismatch", "assertion.hashedURI.mismatch"] {
        assert!(!has_code(json, "failure", code), "{json}");
    }
}

#[test]
fn unsupported_algorithm_is_not_a_hash_mismatch() {
    assert_unsupported(&read(unsupported_algorithm_jpeg()));
}

#[test]
fn supported_algorithms_preserve_match_and_mismatch_results() {
    let intact = signed_jpeg();
    let tampered = replace_in_manifest(&intact, b"jumbf manifest", b"jumbf Manifest");
    for (asset, tampered) in [(tampered, true), (intact, false)] {
        let json = read(asset);
        assert!(
            !has_code(&json, "failure", "algorithm.unsupported"),
            "{json}"
        );
        assert_eq!(
            has_code(&json, "failure", "assertion.hashedURI.mismatch"),
            tampered,
            "{json}"
        );
        if !tampered {
            assert!(
                has_code(&json, "success", "assertion.hashedURI.match"),
                "{json}"
            );
        }
    }
}

#[c2pa_macros::c2pa_test_async]
async fn unsupported_algorithm_is_classified_async() {
    let reader = Reader::from_context(test_context())
        .with_stream_async("image/jpeg", Cursor::new(unsupported_algorithm_jpeg()))
        .await
        .unwrap();
    assert_unsupported(&reader.to_crjson_value().unwrap());
}
