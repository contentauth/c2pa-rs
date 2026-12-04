// Paste into `mod tests` in sdk/src/builder.rs, next to the PR's
// `test_action_ingredient_references_check_hashes`.
//
// Not compiled or run: written against builder.rs/reader.rs on `main` by reading the source.
// Run on the PR #3073 branch. There the new check makes `sign()` return
// Err(InvalidManifest) (assertion.action.ingredientMismatch, "hash mismatch") when an action's
// ingredient reference carries a stale hash. On `main` the validator does not check, so these
// tests pass vacuously; the post-sign Reader check below does not help there either.
//
// To answer "do new-style archives leave stale action hashes?":
//   - `ingredient_archive` fails        -> write/add_ingredient_from_archive path is affected
//   - `builder_archive` fails           -> to_archive/with_archive path is affected
//   - `reader_into_builder` fails only
//     with the reader.rs hunk reverted  -> that hunk is what keeps this path correct

use std::{
    io::{Cursor, Seek},
    sync::Arc,
};

use c2pa::{
    assertions::{c2pa_action, Action},
    validation_status::ASSERTION_ACTION_INGREDIENT_MISMATCH,
    Builder, Context, Reader, Result,
};
use serde_json::json;

mod common;
use common::test_context;

const TEST_IMAGE_CLEAN: &[u8] = include_bytes!("fixtures/IMG_0003.jpg");

fn opened_by_id(id: &str) -> Action {
    Action::new(c2pa_action::OPENED)
        .set_parameter("ingredientIds", vec![id])
        .unwrap()
}

// Sign, then re-read and fail on any ingredientMismatch. On the PR branch sign() itself fails.
fn sign_and_check(context: &Arc<Context>, mut builder: Builder) -> Result<Vec<u8>> {
    let mut dest = Cursor::new(Vec::new());
    builder.save_to_stream("image/jpeg", &mut Cursor::new(TEST_IMAGE_CLEAN), &mut dest)?;
    dest.rewind()?;
    let reader = Reader::from_shared_context(context).with_stream("image/jpeg", &mut dest)?;
    let mismatches: Vec<_> = reader
        .validation_status()
        .unwrap_or_default()
        .iter()
        .filter(|s| s.code() == ASSERTION_ACTION_INGREDIENT_MISMATCH)
        .collect();
    assert!(mismatches.is_empty(), "ingredientMismatch: {mismatches:?}");
    Ok(dest.into_inner())
}

fn parent_ingredient_json() -> String {
    json!({ "title": "ingredient", "relationship": "parentOf", "label": "i" }).to_string()
}

// 1. Ingredient archive: write_ingredient_archive -> add_ingredient_from_archive -> sign with
//    an `opened` action that names the restored ingredient by id.
#[test]
fn test_action_hashes_after_ingredient_archive_roundtrip() -> Result<()> {
    let context = test_context().into_shared();

    let mut producer = Builder::from_shared_context(&context);
    producer.add_ingredient_from_stream(
        parent_ingredient_json(),
        "image/jpeg",
        &mut Cursor::new(TEST_IMAGE_CLEAN),
    )?;
    let mut archive = Cursor::new(Vec::new());
    producer.write_ingredient_archive("i", &mut archive)?;

    let mut builder = Builder::from_shared_context(&context);
    builder.add_ingredient_from_archive(&mut Cursor::new(archive.into_inner()))?;
    builder.add_action(opened_by_id("i"))?;

    sign_and_check(&context, builder)?;
    Ok(())
}

// 2. Full builder archive: the action is authored before archiving, so the archived claim
//    already holds a hashed-URI reference, which must survive the restore.
#[test]
fn test_action_hashes_after_builder_archive_roundtrip() -> Result<()> {
    let context = test_context().into_shared();

    let mut builder = Builder::from_shared_context(&context);
    builder.add_ingredient_from_stream(
        parent_ingredient_json(),
        "image/jpeg",
        &mut Cursor::new(TEST_IMAGE_CLEAN),
    )?;
    builder.add_action(opened_by_id("i"))?;

    let mut archive = Cursor::new(Vec::new());
    builder.to_archive(&mut archive)?;
    archive.rewind()?;

    let restored = Builder::from_shared_context(&context).with_archive(archive)?;
    sign_and_check(&context, restored)?;
    Ok(())
}

// 3. Signed asset -> Reader -> into_builder -> sign again. This is the path the PR's
//    reader.rs hunk rewrites. Run once as is and once with that hunk reverted.
#[test]
fn test_action_hashes_after_reader_into_builder() -> Result<()> {
    let context = test_context().into_shared();

    let mut builder = Builder::from_shared_context(&context);
    builder.add_ingredient_from_stream(
        parent_ingredient_json(),
        "image/jpeg",
        &mut Cursor::new(TEST_IMAGE_CLEAN),
    )?;
    builder.add_action(opened_by_id("i"))?;
    let first = sign_and_check(&context, builder)?;

    let rebuilt = Reader::from_shared_context(&context)
        .with_stream("image/jpeg", Cursor::new(first))?
        .into_builder()?;
    sign_and_check(&context, rebuilt)?;
    Ok(())
}
