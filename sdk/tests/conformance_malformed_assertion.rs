use std::io::Cursor;

use c2pa::{
    validation_status::{ASSERTION_ACTION_MALFORMED, ASSERTION_CBOR_INVALID},
    Reader, ValidationState,
};

/// An actions assertion that is not well-formed CBOR is reported as
/// assertion.cbor.invalid in the validation results, instead of making the
/// reader fail.
#[test]
fn malformed_actions_assertion_is_reported_as_cbor_invalid() {
    let reader = Reader::default()
        .with_stream(
            "image/jpeg",
            Cursor::new(include_bytes!(
                "fixtures/conformance/malformed_assertion.jpg"
            )),
        )
        .unwrap();

    let failures = reader
        .validation_results()
        .expect("the read should return validation results")
        .active_manifest()
        .expect("the active manifest should have validation results")
        .failure();

    assert_eq!(reader.validation_state(), ValidationState::Invalid);

    let invalid_cbor: Vec<_> = failures
        .iter()
        .filter(|status| status.code() == ASSERTION_CBOR_INVALID)
        .collect();

    assert_eq!(invalid_cbor.len(), 1, "{failures:?}");
    assert_eq!(invalid_cbor[0].url(), Some("c2pa.actions.v2"));

    assert!(
        !failures
            .iter()
            .any(|status| status.code() == ASSERTION_ACTION_MALFORMED),
        "{failures:?}"
    );
}
