//! Builds small signed JPEGs for tests, and edits their manifests without
//! changing any lengths, so offsets covered by the data hash stay valid.

use std::{io::Cursor, ops::Range};

use c2pa::{
    cose_sign::sign_claim,
    jumbf_io::{load_jumbf_from_memory, save_jumbf_to_memory},
    Builder, BuilderIntent, DigitalSourceType,
};
use c2pa_cbor::Value;

use super::{test_context, test_signer};

const FORMAT: &str = "image/jpeg";
const CLAIM: &str = "c2pa.claim.v2";
const SIGNATURE: &str = "c2pa.signature";
const TITLE: &str = "dc:title";

/// Signs a blank JPEG with the test signer.
pub fn signed_jpeg() -> Vec<u8> {
    let mut source = Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(8, 8)
        .write_to(&mut source, image::ImageFormat::Jpeg)
        .unwrap();
    source.set_position(0);

    // `edit_claim` shortens this title to make room for what it adds.
    let mut builder = Builder::from_context(test_context())
        .with_definition(serde_json::json!({ "title": "t".repeat(100) }))
        .unwrap();
    builder.set_intent(BuilderIntent::Create(DigitalSourceType::Empty));

    let mut signed = Cursor::new(Vec::new());
    builder
        .sign(&test_signer(), FORMAT, &mut source, &mut signed)
        .unwrap();
    signed.into_inner()
}

/// Replaces the only occurrence of `from` in the asset's manifest store.
pub fn replace_in_manifest(asset: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let mut manifest = load_jumbf_from_memory(FORMAT, asset).unwrap();
    let found: Vec<_> = (0..=manifest.len() - from.len())
        .filter(|&i| manifest[i..].starts_with(from))
        .collect();
    assert_eq!(found.len(), 1, "expected one match in the manifest store");
    manifest[found[0]..found[0] + to.len()].copy_from_slice(to);
    save_jumbf_to_memory(FORMAT, asset, &manifest).unwrap()
}

/// Applies `edit` to the claim, then signs it again, so that the edit is the
/// only thing wrong with the asset.
pub fn edit_claim(asset: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut manifest = load_jumbf_from_memory(FORMAT, asset).unwrap();
    let claim_range = content_range(&manifest, 0, CLAIM).unwrap();
    let signature_range = content_range(&manifest, 0, SIGNATURE).unwrap();

    let mut claim: Value = c2pa_cbor::from_slice(&manifest[claim_range.clone()]).unwrap();
    edit(&mut claim);

    let added = c2pa_cbor::to_vec(&claim).unwrap().len() - claim_range.len();
    match field(&mut claim, TITLE) {
        Value::Text(title) => title.truncate(title.len() - added),
        other => panic!("unexpected title: {other:?}"),
    }

    let claim = c2pa_cbor::to_vec(&claim).unwrap();
    let signature = sign_claim(
        &claim,
        &test_signer(),
        signature_range.len(),
        &test_context(),
    )
    .unwrap();

    // Panics unless both lengths are unchanged.
    manifest[claim_range].copy_from_slice(&claim);
    manifest[signature_range].copy_from_slice(&signature);
    save_jumbf_to_memory(FORMAT, asset, &manifest).unwrap()
}

/// Returns the value of `name` in a CBOR map.
pub fn field<'a>(value: &'a mut Value, name: &str) -> &'a mut Value {
    match value {
        Value::Map(map) => map.get_mut(&Value::Text(name.to_owned())).unwrap(),
        other => panic!("not a CBOR map: {other:?}"),
    }
}

/// Finds the payload of the content box in the superbox labeled `label`.
fn content_range(jumbf: &[u8], mut start: usize, label: &str) -> Option<Range<usize>> {
    const HEADER: usize = 8;
    // Description payload: 16-byte content UUID, toggles, then label.
    const LABEL: usize = HEADER + 17;

    let size_at = |at: usize| u32::from_be_bytes(jumbf[at..at + 4].try_into().unwrap()) as usize;

    while start + HEADER <= jumbf.len() {
        let end = start + size_at(start);
        if &jumbf[start + 4..start + HEADER] == b"jumb" {
            let description = start + HEADER;
            let content = description + size_at(description);
            if jumbf[description + LABEL..content].starts_with(format!("{label}\0").as_bytes()) {
                return Some(content + HEADER..content + size_at(content));
            }
            if let Some(range) = content_range(&jumbf[..end], content, label) {
                return Some(range);
            }
        }
        start = end;
    }
    None
}
