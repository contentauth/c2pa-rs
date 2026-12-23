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

//! Fallback validation for byte-range multipart assets (C2PA 15.12.4).
//!
//! Data-hash parts are supported here; other part bindings and BMFF box locators
//! fail closed. This does not add multipart authoring or change successful
//! whole-asset validation.

use std::io::{self, Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};

use crate::{
    assertion::{Assertion, AssertionBase, AssertionCbor, AssertionData},
    assertions::{labels, DataHash},
    claim::{
        claim_verify::data_hash_exclusions_match_manifest, Claim, ClaimAssertionType,
        ClaimAssetData,
    },
    context::{Context, ProgressPhase},
    error::{Error, Result},
    hashed_uri::HashedUri,
    jumbf::labels::to_absolute_uri,
    log_item,
    read_seek::ReadSeek,
    status_tracker::StatusTracker,
    store::StoreValidationInfo,
    utils::{
        hash_utils::{vec_compare, HashRange},
        io_utils::stream_len,
    },
    validation_status::{
        ASSERTION_MULTI_ASSET_HASH_MALFORMED, ASSERTION_MULTI_ASSET_HASH_MATCH,
        ASSERTION_MULTI_ASSET_HASH_MISMATCH, ASSERTION_MULTI_ASSET_HASH_MISSING_PART,
    },
};

#[derive(Deserialize, Serialize)]
struct MultiAssetHash {
    parts: Vec<Part>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Part {
    location: ByteRange,
    hash_assertion: HashedUri,
    #[serde(default)]
    optional: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ByteRange {
    byte_offset: u64,
    length: u64,
}

fn malformed() -> Error {
    Error::C2PAValidation(ASSERTION_MULTI_ASSET_HASH_MALFORMED.to_owned())
}

fn mismatch() -> Error {
    Error::C2PAValidation(ASSERTION_MULTI_ASSET_HASH_MISMATCH.to_owned())
}

impl AssertionCbor for MultiAssetHash {}

impl AssertionBase for MultiAssetHash {
    const LABEL: &'static str = labels::MULTI_ASSET_HASH;

    fn to_assertion(&self) -> Result<Assertion> {
        Self::to_cbor_assertion(self)
    }

    fn from_assertion(assertion: &Assertion) -> Result<Self> {
        Self::from_cbor_assertion(assertion)
    }
}

impl Claim {
    /// Returns whether multipart validation handled the failed hard binding.
    pub(super) fn verify_multi_asset_hash(
        claim: &Claim,
        asset_data: &mut ClaimAssetData<'_>,
        svi: &StoreValidationInfo,
        validation_log: &mut StatusTracker,
        context: &Context,
    ) -> Result<bool> {
        let prototype = Assertion::new(
            labels::MULTI_ASSET_HASH,
            None,
            AssertionData::Cbor(Vec::new()),
        );
        let assertion_type = (claim.version() >= 2).then_some(ClaimAssertionType::Created);
        let assertions = claim.assertions_by_type(&prototype, assertion_type);

        if assertions.is_empty() {
            return Ok(false);
        }

        let result = if assertions.len() != 1 {
            Err(malformed())
        } else {
            let assertion = assertions[0];
            MultiAssetHash::from_assertion(assertion.assertion())
                .map_err(|_| malformed())
                .and_then(|multipart| match asset_data {
                    #[cfg(feature = "file_io")]
                    ClaimAssetData::Path(path) => multipart.verify_stream(
                        &mut std::fs::File::open(path)?,
                        claim,
                        svi,
                        context,
                    ),
                    ClaimAssetData::Bytes(bytes, _) => {
                        multipart.verify_stream(&mut io::Cursor::new(*bytes), claim, svi, context)
                    }
                    ClaimAssetData::Stream(stream, _) => {
                        multipart.verify_stream(*stream, claim, svi, context)
                    }
                    _ => Err(Error::UnsupportedType),
                })
        };

        match result {
            Ok(()) => {
                log_item!(
                    claim.assertion_uri(labels::MULTI_ASSET_HASH),
                    "multi-asset hash valid",
                    "verify_multi_asset_hash"
                )
                .validation_status(ASSERTION_MULTI_ASSET_HASH_MATCH)
                .success(validation_log);
            }
            Err(Error::OperationCancelled) => return Err(Error::OperationCancelled),
            Err(Error::UnsupportedType) | Err(Error::IoError(_)) => return Ok(false),
            Err(error) => {
                let code = match &error {
                    Error::C2PAValidation(code) if code == ASSERTION_MULTI_ASSET_HASH_MALFORMED => {
                        ASSERTION_MULTI_ASSET_HASH_MALFORMED
                    }
                    Error::C2PAValidation(code)
                        if code == ASSERTION_MULTI_ASSET_HASH_MISSING_PART =>
                    {
                        ASSERTION_MULTI_ASSET_HASH_MISSING_PART
                    }
                    _ => ASSERTION_MULTI_ASSET_HASH_MISMATCH,
                };

                log_item!(
                    claim.assertion_uri(labels::MULTI_ASSET_HASH),
                    format!("multi-asset hash error: {error}"),
                    "verify_multi_asset_hash"
                )
                .validation_status(code)
                .failure(validation_log, error)?;
            }
        }

        Ok(true)
    }
}

impl MultiAssetHash {
    fn verify_stream(
        &self,
        stream: &mut dyn ReadSeek,
        claim: &Claim,
        svi: &StoreValidationInfo,
        context: &Context,
    ) -> Result<()> {
        if self.parts.is_empty() {
            return Err(malformed());
        }

        // C2PA 18.9 requires the `parts` array to be listed in file order, with each part
        // starting where the previous one ends. Check every location before hashing any part,
        // so a gap or overlap is reported as malformed even when an earlier part's bytes no
        // longer match.
        let mut declared_end: u64 = 0;
        for part in &self.parts {
            if part.location.byte_offset != declared_end {
                return Err(malformed());
            }
            declared_end = declared_end
                .checked_add(part.location.length)
                .ok_or_else(malformed)?;
        }

        let asset_length = stream_len(stream)?;
        let mut covered_end = 0;

        for part in &self.parts {
            let start = part.location.byte_offset;
            let end = start + part.location.length;

            let uri = part.hash_assertion.url();
            let (label, instance) = Claim::assertion_label_from_link(&uri);
            let assertion = claim
                .get_claim_assertion(&label, instance)
                .ok_or_else(malformed)?;

            if label != format!("{}{}", DataHash::LABEL, labels::PART)
                || to_absolute_uri(claim.label(), &uri) != claim.assertion_uri(&assertion.label())
            {
                return Err(malformed());
            }

            let alg = part
                .hash_assertion
                .alg()
                .filter(|alg| !alg.is_empty())
                .unwrap_or_else(|| claim.alg().to_owned());
            let assertion_hash = Claim::calc_assertion_box_hash(
                &assertion.label(),
                assertion.assertion(),
                assertion.salt().clone(),
                &alg,
            )?;

            if !vec_compare(&part.hash_assertion.hash(), &assertion_hash) {
                return Err(mismatch());
            }

            if start >= asset_length && part.location.length != 0 {
                if part.optional {
                    continue;
                }

                return Err(Error::C2PAValidation(
                    ASSERTION_MULTI_ASSET_HASH_MISSING_PART.to_owned(),
                ));
            }

            // If part bytes start before EOF but do not reach `length`, this is truncated
            // content, which maps to `assertion.multiAssetHash.mismatch` per C2PA 15.12.4.
            if end > asset_length {
                return Err(mismatch());
            }

            if start != covered_end {
                return Err(malformed());
            }

            let hash = DataHash::from_assertion(assertion.assertion())?;
            let manifest_range = svi.manifest_store_range.as_ref().and_then(|range| {
                let manifest_end = range.start().checked_add(range.length())?;
                (range.start() >= start && manifest_end <= end)
                    .then(|| HashRange::new(range.start() - start, range.length()))
            });

            if hash.exclusions.as_ref().is_some_and(|exclusions| {
                !data_hash_exclusions_match_manifest(exclusions, manifest_range.as_ref())
                    || exclusions.iter().any(|range| {
                        range
                            .start()
                            .checked_add(range.length())
                            .is_none_or(|end| end > part.location.length)
                    })
            }) {
                return Err(mismatch());
            }

            let mut reader = PartReader::new(stream, start, part.location.length)?;
            hash.verify_stream_hash_with_progress(&mut reader, Some(claim.alg()), &mut |s, t| {
                context.check_progress(ProgressPhase::VerifyingAssetHash, s, t)
            })?;
            covered_end = end;
        }

        if covered_end != asset_length {
            return Err(malformed());
        }

        Ok(())
    }
}

/// A bounded, part-relative view, without allocating from untrusted part lengths.
struct PartReader<'a> {
    stream: &'a mut dyn ReadSeek,
    start: u64,
    length: u64,
    position: u64,
}

impl<'a> PartReader<'a> {
    fn new(stream: &'a mut dyn ReadSeek, start: u64, length: u64) -> io::Result<Self> {
        stream.seek(SeekFrom::Start(start))?;

        Ok(Self {
            stream,
            start,
            length,
            position: 0,
        })
    }
}

impl Read for PartReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = (self.length - self.position).min(buffer.len() as u64) as usize;
        let read = self.stream.read(&mut buffer[..length])?;
        self.position += read as u64;
        Ok(read)
    }
}

impl Seek for PartReader<'_> {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(position) => i128::from(position),
            SeekFrom::Current(delta) => i128::from(self.position) + i128::from(delta),
            SeekFrom::End(delta) => i128::from(self.length) + i128::from(delta),
        };

        if position < 0 || position > i128::from(self.length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek outside multipart hash range",
            ));
        }

        let position = position as u64;
        let absolute = self.start.checked_add(position).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "multipart hash range overflow")
        })?;
        self.stream.seek(SeekFrom::Start(absolute))?;
        self.position = position;
        Ok(position)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::{
        status_tracker::ErrorBehavior,
        utils::hash_utils::hash_by_alg,
        validation_status::{ASSERTION_DATAHASH_MATCH, ASSERTION_DATAHASH_MISMATCH},
    };

    const ASSET: &[u8] = b"requiredoptionalvideo";

    #[derive(Deserialize, Serialize)]
    #[serde(transparent)]
    struct PartHash(DataHash);

    impl AssertionCbor for PartHash {}

    impl AssertionBase for PartHash {
        const LABEL: &'static str = "c2pa.hash.data.part";

        fn to_assertion(&self) -> Result<Assertion> {
            Self::to_cbor_assertion(self)
        }

        fn from_assertion(assertion: &Assertion) -> Result<Self> {
            Self::from_cbor_assertion(assertion)
        }
    }

    fn multipart_claim() -> (Claim, MultiAssetHash) {
        let mut claim = Claim::new("multipart test", None, 2);
        let mut whole = DataHash::new("whole asset", "sha256");
        whole.set_hash(hash_by_alg("sha256", ASSET, None));
        claim.add_created_assertion(&whole).unwrap();

        let mut parts = Vec::new();

        for (start, length, optional) in [(0, 8, false), (8, 8, true), (16, 5, true)] {
            let mut hash = DataHash::new("part", "sha256");
            hash.set_hash(hash_by_alg("sha256", &ASSET[start..start + length], None));
            let hash_assertion = claim.add_created_assertion(&PartHash(hash)).unwrap();
            parts.push(Part {
                location: ByteRange {
                    byte_offset: start as u64,
                    length: length as u64,
                },
                hash_assertion,
                optional,
            });
        }

        (claim, MultiAssetHash { parts })
    }

    fn verify(claim: &Claim, asset: &[u8]) -> StatusTracker {
        let svi = StoreValidationInfo {
            binding_claim: claim.label().to_owned(),
            ..Default::default()
        };
        verify_with_svi(claim, asset, svi)
    }

    fn verify_with_svi(claim: &Claim, asset: &[u8], svi: StoreValidationInfo) -> StatusTracker {
        let mut log = StatusTracker::with_error_behavior(ErrorBehavior::ContinueWhenPossible);
        Claim::verify_hash_binding(
            claim,
            &mut ClaimAssetData::Bytes(asset, "image/jpeg"),
            &svi,
            &mut log,
            &Context::new(),
        )
        .unwrap();
        log
    }

    fn assert_fallback_failure(mutate: impl FnOnce(&mut MultiAssetHash), asset: &[u8], code: &str) {
        let (mut claim, mut multipart) = multipart_claim();
        mutate(&mut multipart);
        claim.add_created_assertion(&multipart).unwrap();
        let log = verify(&claim, asset);
        assert!(log.has_status(code), "{log:?}");
        assert!(!log.has_status(ASSERTION_MULTI_ASSET_HASH_MATCH));
    }

    #[test]
    fn multipart_optional_tails_validate_without_whole_asset_mismatch() {
        let (mut claim, multipart) = multipart_claim();
        claim.add_created_assertion(&multipart).unwrap();

        for end in [8, 16, ASSET.len()] {
            let log = verify(&claim, &ASSET[..end]);
            assert!(!log.has_any_error(), "{log:?}");
            assert!(!log.has_status(ASSERTION_DATAHASH_MISMATCH));
            let expected = if end == ASSET.len() {
                ASSERTION_DATAHASH_MATCH
            } else {
                ASSERTION_MULTI_ASSET_HASH_MATCH
            };
            assert!(log.has_status(expected), "{log:?}");
        }
    }

    #[test]
    fn multipart_checks_present_optional_parts_and_required_content() {
        for offset in [0, 8, 16] {
            let mut tampered = ASSET.to_vec();
            tampered[offset] ^= 1;
            assert_fallback_failure(|_| {}, &tampered, ASSERTION_MULTI_ASSET_HASH_MISMATCH);
        }

        assert_fallback_failure(|_| {}, &ASSET[..20], ASSERTION_MULTI_ASSET_HASH_MISMATCH);
        assert_fallback_failure(
            |multipart| multipart.parts[2].optional = false,
            &ASSET[..16],
            ASSERTION_MULTI_ASSET_HASH_MISSING_PART,
        );
    }

    #[test]
    fn multipart_rejects_empty_duplicate_and_invalid_ranges() {
        for offset in [7, 9, u64::MAX] {
            assert_fallback_failure(
                |multipart| multipart.parts[1].location.byte_offset = offset,
                &ASSET[..16],
                ASSERTION_MULTI_ASSET_HASH_MALFORMED,
            );
        }

        assert_fallback_failure(
            |multipart| multipart.parts.clear(),
            &ASSET[..16],
            ASSERTION_MULTI_ASSET_HASH_MALFORMED,
        );
        assert_fallback_failure(
            |multipart| {
                multipart.parts[2].location.length = u64::MAX;
            },
            &ASSET[..16],
            ASSERTION_MULTI_ASSET_HASH_MALFORMED,
        );
        assert_fallback_failure(
            |multipart| {
                multipart.parts.pop();
            },
            &ASSET[..17],
            ASSERTION_MULTI_ASSET_HASH_MALFORMED,
        );

        let (mut claim, multipart) = multipart_claim();
        claim.add_created_assertion(&multipart).unwrap();
        claim.add_created_assertion(&multipart).unwrap();
        assert!(verify(&claim, &ASSET[..16]).has_status(ASSERTION_MULTI_ASSET_HASH_MALFORMED));
    }

    #[test]
    fn multipart_reports_gap_as_malformed_before_hashing_parts() {
        // A gap between the second and third parts, with the first part's bytes also changed:
        // the layout is checked before any part is hashed, so this is malformed, not a mismatch.
        let mut tampered = ASSET.to_vec();
        tampered[0] ^= 1;
        assert_fallback_failure(
            |multipart| multipart.parts[2].location.byte_offset = 17,
            &tampered,
            ASSERTION_MULTI_ASSET_HASH_MALFORMED,
        );
    }

    #[test]
    fn multipart_validates_references_even_for_absent_optional_parts() {
        assert_fallback_failure(
            |multipart| multipart.parts[2].hash_assertion.update_hash(vec![0; 32]),
            &ASSET[..16],
            ASSERTION_MULTI_ASSET_HASH_MISMATCH,
        );
        assert_fallback_failure(
            |multipart| {
                multipart.parts[0].hash_assertion = HashedUri::new(
                    "self#jumbf=/c2pa/another-manifest/c2pa.assertions/c2pa.hash.data.part".into(),
                    None,
                    &multipart.parts[0].hash_assertion.hash(),
                );
            },
            &ASSET[..16],
            ASSERTION_MULTI_ASSET_HASH_MALFORMED,
        );
        assert_fallback_failure(
            |multipart| {
                multipart.parts[2].hash_assertion =
                    HashedUri::new("self#jumbf=c2pa.assertions/missing.part".into(), None, &[]);
            },
            &ASSET[..16],
            ASSERTION_MULTI_ASSET_HASH_MALFORMED,
        );
    }

    #[test]
    fn multipart_does_not_replace_successful_or_missing_standard_bindings() {
        let (mut claim, _) = multipart_claim();
        claim
            .add_assertion(&MultiAssetHash { parts: Vec::new() })
            .unwrap();
        let log = verify(&claim, ASSET);
        assert!(log.has_status(ASSERTION_DATAHASH_MATCH));
        assert!(!log.has_any_error(), "{log:?}");

        let (claim, _) = multipart_claim();
        let log = verify(&claim, &ASSET[..16]);
        assert!(log.has_status(ASSERTION_DATAHASH_MISMATCH));
        assert!(!log.has_status(ASSERTION_MULTI_ASSET_HASH_MATCH));

        let (_, multipart) = multipart_claim();
        let mut claim = Claim::new("multipart test", None, 2);
        claim.add_created_assertion(&multipart).unwrap();
        let log = verify(&claim, &ASSET[..16]);
        assert!(log.has_status(crate::validation_status::HARD_BINDINGS_MISSING));
        assert!(!log.has_status(ASSERTION_MULTI_ASSET_HASH_MATCH));
    }

    #[test]
    fn multipart_part_exclusions_are_relative_and_cannot_hide_unlocated_content() {
        let (mut claim, mut multipart) = multipart_claim();
        let exclusions = vec![HashRange::new(0, 2)];
        let mut hash = DataHash::new("part with manifest", "sha256");
        hash.set_hash(hash_by_alg(
            "sha256",
            &ASSET[8..16],
            Some(exclusions.clone()),
        ));
        hash.exclusions = Some(exclusions);
        multipart.parts[1].hash_assertion = claim.add_created_assertion(&PartHash(hash)).unwrap();
        claim.add_created_assertion(&multipart).unwrap();

        let context = Context::new();
        let mut log = StatusTracker::with_error_behavior(ErrorBehavior::StopOnFirstError);
        let mut svi = StoreValidationInfo {
            binding_claim: claim.label().to_owned(),
            manifest_store_range: Some(HashRange::new(8, 2)),
            ..Default::default()
        };
        let mut stream = io::Cursor::new(&ASSET[..16]);
        Claim::verify_hash_binding(
            &claim,
            &mut ClaimAssetData::Stream(&mut stream, "image/jpeg"),
            &svi,
            &mut log,
            &context,
        )
        .unwrap();
        assert!(log.has_status(ASSERTION_MULTI_ASSET_HASH_MATCH));
        assert!(!log.has_status(ASSERTION_DATAHASH_MISMATCH));

        svi.manifest_store_range = None;
        assert!(multipart
            .verify_stream(&mut io::Cursor::new(&ASSET[..16]), &claim, &svi, &context)
            .is_err());
    }

    #[test]
    fn multipart_honors_reference_digest_algorithms_and_cancellation() {
        let (mut claim, mut multipart) = multipart_claim();
        let reference = &multipart.parts[0].hash_assertion;
        let (label, instance) = Claim::assertion_label_from_link(&reference.url());
        let assertion = claim.get_claim_assertion(&label, instance).unwrap();
        let digest = Claim::calc_assertion_box_hash(
            &assertion.label(),
            assertion.assertion(),
            assertion.salt().clone(),
            "sha384",
        )
        .unwrap();
        multipart.parts[0].hash_assertion =
            HashedUri::new(reference.url(), Some("sha384".into()), &digest);
        claim.add_created_assertion(&multipart).unwrap();
        assert!(verify(&claim, &ASSET[..16]).has_status(ASSERTION_MULTI_ASSET_HASH_MATCH));

        let context = Context::new();
        context.cancel();
        let result = Claim::verify_multi_asset_hash(
            &claim,
            &mut ClaimAssetData::Bytes(&ASSET[..16], "image/jpeg"),
            &StoreValidationInfo::default(),
            &mut StatusTracker::with_error_behavior(ErrorBehavior::ContinueWhenPossible),
            &context,
        );
        assert!(matches!(result, Err(Error::OperationCancelled)));
    }

    #[test]
    fn multipart_ignores_gathered_assertions_for_v2_claims() {
        let (mut claim, multipart) = multipart_claim();
        claim.add_assertion(&multipart).unwrap();
        let log = verify(&claim, &ASSET[..16]);
        assert!(log.has_status(ASSERTION_DATAHASH_MISMATCH), "{log:?}");
        assert!(!log.has_status(ASSERTION_MULTI_ASSET_HASH_MATCH), "{log:?}");
    }

    #[test]
    fn multipart_success_suppresses_prehash_hard_binding_failures() {
        let (mut claim, multipart) = multipart_claim();
        claim.add_created_assertion(&multipart).unwrap();
        let log = verify_with_svi(
            &claim,
            &ASSET[..16],
            StoreValidationInfo {
                binding_claim: claim.label().to_owned(),
                manifest_store_range: Some(HashRange::new(0, 1)),
                ..Default::default()
            },
        );
        assert!(log.has_status(ASSERTION_MULTI_ASSET_HASH_MATCH), "{log:?}");
        assert!(!log.has_status(ASSERTION_DATAHASH_MISMATCH), "{log:?}");
    }

    #[test]
    fn multipart_rejects_ambiguous_locators_and_missing_fields() {
        for value in [
            serde_json::json!({}),
            serde_json::json!({"parts": [{}]}),
            serde_json::json!({
                "parts": [{
                    "location": {"byteOffset": -1, "length": 8},
                    "hashAssertion": {"url": "self#jumbf=missing", "hash": []}
                }]
            }),
            serde_json::json!({
                "parts": [{
                    "location": {"byteOffset": 0, "length": 8, "bmffBox": "/mpvd"},
                    "hashAssertion": {"url": "self#jumbf=missing", "hash": []}
                }]
            }),
        ] {
            let data = c2pa_cbor::to_vec(&value).unwrap();
            let assertion = Assertion::from_data_cbor(labels::MULTI_ASSET_HASH, &data);
            assert!(MultiAssetHash::from_assertion(&assertion).is_err());
        }
    }
}
