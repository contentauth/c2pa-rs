use std::io::Cursor;

use c2pa::{
    jumbf_io::save_jumbf_to_memory,
    validation_status::{
        ASSERTION_ACTION_MALFORMED, ASSERTION_CBOR_INVALID, ASSERTION_HASHEDURI_MISMATCH,
    },
    Builder, BuilderIntent, DigitalSourceType, Reader, ValidationState,
};

mod common;

// Walk only the generated JUMBF boxes, never search arbitrary image or signature bytes.
fn corrupt_actions_cbor(mut boxes: &mut [u8]) -> usize {
    let mut actions = false;
    let mut corrupted = 0;

    while !boxes.is_empty() {
        assert!(boxes.len() >= 8, "truncated generated box header");

        let size = u32::from_be_bytes(boxes[..4].try_into().unwrap()) as usize;

        assert!(
            (8..=boxes.len()).contains(&size),
            "invalid generated box length"
        );

        let (current, remaining) = boxes.split_at_mut(size);
        let (header, payload) = current.split_at_mut(8);

        match &header[4..8] {
            b"jumb" => corrupted += corrupt_actions_cbor(payload),
            b"jumd" => {
                // Description payload: 16-byte content UUID, toggles, then label.
                assert!(payload.len() >= 17, "truncated generated description");
                assert_ne!(payload[16] & 2, 0, "generated description has no label");
                actions = payload[17..].starts_with(b"c2pa.actions.v2\0");
            }
            b"cbor" if actions => {
                assert!(!payload.is_empty(), "empty generated actions CBOR");
                payload[0] = 0xff;
                corrupted += 1;
            }
            _ => {}
        }

        boxes = remaining;
    }

    corrupted
}

/// An actions assertion that is not well-formed CBOR is reported as
/// assertion.cbor.invalid in the validation results, instead of making the
/// reader fail.
#[test]
fn malformed_actions_assertion_is_reported_as_cbor_invalid() {
    let context = common::test_context().into_shared();
    let mut source = Cursor::new(Vec::new());

    image::DynamicImage::new_rgb8(8, 8)
        .write_to(&mut source, image::ImageFormat::Jpeg)
        .unwrap();
    source.set_position(0);

    let mut builder = Builder::from_shared_context(&context);
    builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

    let mut signed = Cursor::new(Vec::new());
    let mut manifest = builder
        .sign(
            &common::test_signer(),
            "image/jpeg",
            &mut source,
            &mut signed,
        )
        .unwrap();
    signed.set_position(0);

    let valid = Reader::from_shared_context(&context)
        .with_stream("image/jpeg", &mut signed)
        .unwrap();

    assert_ne!(valid.validation_state(), ValidationState::Invalid);
    assert_eq!(corrupt_actions_cbor(&mut manifest), 1);

    let malformed = save_jumbf_to_memory("image/jpeg", signed.get_ref(), &manifest).unwrap();
    let reader = Reader::from_shared_context(&context)
        .with_stream("image/jpeg", Cursor::new(malformed))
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

    // Corruption after signing also invalidates the assertion's hashed reference.
    assert!(
        failures
            .iter()
            .any(|status| status.code() == ASSERTION_HASHEDURI_MISMATCH),
        "{failures:?}"
    );
}
