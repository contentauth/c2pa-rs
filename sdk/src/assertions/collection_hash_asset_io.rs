// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License,
// Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
// or the MIT license (http://opensource.org/licenses/MIT),
// at your option.

//! ZIP collection bindings over asset-io's member and central-directory ranges.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use ::asset_io::{containers::zip, ByteRange, Structure};

use super::{CollectionHash, UriHashedDataMap};
use crate::{
    assertion::{Assertion, AssertionBase},
    assertions::asset_binding::{
        asset_io_error, hash_structure, is_computed, AssetBinding, BindingKind, HashSpan,
        MaybeBinding, PlannedAsset, SuppliedBinding,
    },
    asset_io::{ReadSeek, ReadWriteSeek},
    claim::{Claim, RemoteManifest},
    context::Context,
    utils::{
        hash_utils::{hash_size_by_alg, vec_compare},
        mime,
    },
    validation_status::{
        ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT, ASSERTION_COLLECTIONHASH_MALFORMED,
    },
    Error, Result,
};

fn central_directory_span(structure: &Structure, alg: &str) -> Result<HashSpan> {
    let ranges = zip::central_directory_ranges(structure).map_err(asset_io_error)?;
    let first = ranges.first().ok_or(Error::EmbeddingError)?;
    let last = ranges.last().ok_or(Error::EmbeddingError)?;
    let range =
        ByteRange::new(first.offset(), last.end() - first.offset()).map_err(asset_io_error)?;
    let exclusions = ranges
        .windows(2)
        .map(|pair| {
            ByteRange::new(pair[0].end(), pair[1].offset() - pair[0].end()).map_err(asset_io_error)
        })
        .collect::<Result<Vec<_>>>()?;
    HashSpan::new(range, alg).excluding(exclusions)
}

impl CollectionHash {
    pub(crate) const BINDING: BindingKind = BindingKind {
        from_claim,
        default_for,
        prepare_asset: Some(prepare_asset),
    };

    fn member_spans(&self, structure: &Structure, alg: &str) -> Result<Vec<HashSpan>> {
        let members: HashMap<_, _> = zip::entry_ranges(structure)
            .map_err(asset_io_error)?
            .map(|(path, range)| (PathBuf::from(path), range))
            .collect();
        self.uris
            .iter()
            .map(|entry| {
                let uri = Self::path_to_uri(Path::new(&entry.uri))?;
                Self::validate_uri(Path::new(&uri))?;
                let range = members.get(Path::new(&uri)).ok_or_else(|| {
                    Error::C2PAValidation(ASSERTION_COLLECTIONHASH_INCORRECT_FILE_COUNT.to_owned())
                })?;
                Ok(HashSpan::new(*range, alg))
            })
            .collect()
    }

    pub(crate) fn verify_zip_structure_hash(
        &self,
        input: &mut dyn ReadSeek,
        structure: &Structure,
        alg: Option<&str>,
        context: &Context,
    ) -> Result<()> {
        if self.uris.is_empty() || self.zip_central_directory_hash.is_none() {
            return Err(Error::C2PAValidation(
                ASSERTION_COLLECTIONHASH_MALFORMED.to_owned(),
            ));
        }
        let alg = alg.unwrap_or(&self.alg);
        let mut spans = vec![central_directory_span(structure, alg)?];
        spans.extend(self.member_spans(structure, alg)?);
        let mut expected = vec![self
            .zip_central_directory_hash
            .as_deref()
            .ok_or_else(|| Error::C2PAValidation(ASSERTION_COLLECTIONHASH_MALFORMED.to_owned()))?];
        for entry in &self.uris {
            expected.push(entry.hash.as_deref().ok_or_else(|| {
                Error::C2PAValidation(ASSERTION_COLLECTIONHASH_MALFORMED.to_owned())
            })?);
        }
        let digests = hash_structure(structure, input, spans, context)?;
        for (index, (expected, actual)) in expected.iter().zip(&digests).enumerate() {
            if !vec_compare(expected, actual) {
                let name = if index == 0 {
                    "ZIP central directory"
                } else {
                    &self.uris[index - 1].uri
                };
                return Err(Error::HashMismatch(format!(
                    "hash for {name} does not match"
                )));
            }
        }
        Ok(())
    }
}

fn prepare_asset(
    structure: &Structure,
    input: &mut dyn ReadSeek,
    claim: &Claim,
    context: &Context,
) -> Result<Option<Box<dyn ReadWriteSeek>>> {
    if structure.container_id() != zip::ID {
        return Ok(None);
    }
    if claim.update_manifest() {
        return Err(Error::BadParam(
            "update manifests are not supported for ZIP-based assets".to_owned(),
        ));
    }
    let embed = matches!(
        claim.remote_manifest(),
        RemoteManifest::NoRemote | RemoteManifest::EmbedWithRemote(_)
    );
    if !embed || !claim.collection_hash_assertions().is_empty() {
        return Ok(None);
    }
    if !zip::entry_ranges(structure)
        .map_err(asset_io_error)?
        .any(|(path, _)| path == "[Content_Types].xml")
    {
        return Ok(None);
    }

    // OPC content types change the member geometry, so finalize them before
    // planning the collection's hashes.
    let threshold = context.settings().core.backing_store_memory_threshold_in_mb;
    let mut prepared =
        crate::utils::io_utils::stream_with_fs_fallback(threshold, structure.total_size())?;
    input.rewind()?;
    let mut archive =
        ::zip::ZipArchive::new(input).map_err(|err| Error::InvalidAsset(err.to_string()))?;
    if crate::asset_handlers::zip_io::opc::add_c2pa_content_type(
        &mut archive,
        &mut prepared,
        threshold,
    )? {
        Ok(Some(Box::new(prepared)))
    } else {
        Ok(None)
    }
}

fn from_claim(claim: &Claim) -> MaybeBinding {
    let assertions = claim.collection_hash_assertions();
    let Some(assertion) = assertions.first() else {
        return Ok(None);
    };
    let hash = CollectionHash::from_assertion(assertion.assertion())?;
    if !hash.uris.is_empty()
        && hash
            .uris
            .iter()
            .all(|entry| entry.hash.as_deref().is_some_and(is_computed))
        && hash
            .zip_central_directory_hash
            .as_deref()
            .is_some_and(is_computed)
    {
        return Ok(Some(Box::new(SuppliedBinding::new(
            assertion.assertion().clone(),
            true,
        ))));
    }
    Ok(Some(Box::new(hash)))
}

fn default_for(
    structure: &Structure,
    _context: &Context,
    _claim: &Claim,
    alg: &str,
) -> MaybeBinding {
    Ok((structure.container_id() == zip::ID)
        .then(|| Box::new(CollectionHash::new(alg.to_owned())) as Box<dyn AssetBinding>))
}

impl AssetBinding for CollectionHash {
    fn assertion(&self) -> Result<Assertion> {
        self.to_assertion()
    }

    fn check_structure(&self, structure: &Structure) -> Result<()> {
        if structure.container_id() == zip::ID {
            Ok(())
        } else {
            Err(Error::NotImplemented(
                "a ZIP collection binding requires a ZIP container".to_owned(),
            ))
        }
    }

    fn plan_hashes(
        &mut self,
        asset: &mut PlannedAsset<'_, '_>,
        _default_alg: &str,
    ) -> Result<Vec<HashSpan>> {
        let structure = asset.structure();
        let hash_size = hash_size_by_alg(&self.alg)?;
        if self.uris.is_empty() {
            for (path, range) in zip::entry_ranges(structure).map_err(asset_io_error)? {
                self.uris.push(UriHashedDataMap {
                    uri: Self::path_to_uri(Path::new(path))?,
                    hash: None,
                    size: Some(range.len()),
                    dc_format: mime::mime_from_path(Path::new(path)),
                    data_types: None,
                });
            }
            self.uris.sort_by(|a, b| a.uri.cmp(&b.uri));
        }
        if self.uris.is_empty() {
            return Err(Error::C2PAValidation(
                ASSERTION_COLLECTIONHASH_MALFORMED.to_owned(),
            ));
        }
        let mut spans = vec![central_directory_span(structure, &self.alg)?];
        let member_spans = self.member_spans(structure, &self.alg)?;
        for (entry, span) in self.uris.iter_mut().zip(&member_spans) {
            entry.hash = Some(vec![0; hash_size]);
            entry.size = Some(span.range.len());
        }
        self.zip_central_directory_hash = Some(vec![0; hash_size]);
        spans.extend(member_spans);
        Ok(spans)
    }

    fn set_hashes(&mut self, digests: Vec<Vec<u8>>) {
        let mut digests = digests.into_iter();
        self.zip_central_directory_hash = digests.next();
        for (entry, digest) in self.uris.iter_mut().zip(digests) {
            entry.hash = Some(digest);
        }
    }
}
