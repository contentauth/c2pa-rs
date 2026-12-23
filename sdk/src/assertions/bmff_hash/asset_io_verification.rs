// Copyright 2026 Adobe. All rights reserved.
// This file is licensed to you under the Apache License, Version 2.0
// (http://www.apache.org/licenses/LICENSE-2.0).

//! Verification plans for one asset-io read, including all Merkle leaves.

use std::collections::BTreeMap;

use ::asset_io::{ByteRange, Structure};

use super::{
    asset_io_parser, BmffHash, BmffMerkleMap, BmffSampleReader, MerkleMap, MAX_MERKLE_LEAVES_SIZE,
};
use crate::{
    assertions::asset_binding::{asset_io_error, hash_structure, HashSpan},
    asset_io::ReadSeek,
    context::Context,
    error::{Error, Result},
    utils::hash_utils::{hash_size_by_alg, vec_compare},
};

enum Check<'a> {
    Digest(usize, &'a [u8]),
    Proof(usize, &'a MerkleMap, &'a BmffMerkleMap, &'a str),
}

// Unlike the legacy sequential verifier, this plan retains all maps at once.
// Charge conservatively for vector growth, spans, digests, range/index tables,
// check records and short algorithm allocations, not just digest bytes.
const MAX_VERIFICATION_PLAN_SIZE: u64 = MAX_MERKLE_LEAVES_SIZE;
const PLAN_ENTRY_SIZE: u64 = 1024;
const CHUNK_ENTRY_SIZE: u64 = 256;

#[derive(Default)]
struct PlanBudget {
    used: u64,
}

impl PlanBudget {
    fn reserve(&mut self, count: u64, entry_size: u64) -> Result<()> {
        self.used = count
            .checked_mul(entry_size)
            .and_then(|bytes| self.used.checked_add(bytes))
            .filter(|&bytes| bytes <= MAX_VERIFICATION_PLAN_SIZE)
            .ok_or_else(|| {
                Error::InvalidAsset("BMFF verification plan memory exceeds maximum".into())
            })?;
        Ok(())
    }

    fn reserve_spans(&mut self, count: usize) -> Result<()> {
        self.reserve(count as u64, PLAN_ENTRY_SIZE)
    }
}

fn normalize_excluded(
    mut excluded: asset_io_parser::Excluded,
    range: ByteRange,
    budget: &mut PlanBudget,
) -> Result<asset_io_parser::Excluded> {
    budget.reserve(excluded.ranges.len() as u64, 64)?;
    budget.reserve(excluded.offsets.len() as u64, 32)?;
    excluded.ranges = HashSpan::new(range, "sha256")
        .excluding(excluded.ranges)?
        .exclusions;
    excluded.offsets.sort_unstable();
    Ok(excluded)
}

/// Keep the legacy subset-offset semantics: an offset excluded by a subset is
/// still injected when it lies strictly between retained bytes.
fn excluded_span(
    range: ByteRange,
    excluded: &asset_io_parser::Excluded,
    alg: &str,
    budget: &mut PlanBudget,
) -> Result<HashSpan> {
    hash_size_by_alg(alg)?;
    if range.is_empty() {
        return Ok(HashSpan::new(range, alg));
    }
    let first_exclusion = excluded
        .ranges
        .partition_point(|r| r.end() <= range.offset());
    let last_exclusion = excluded
        .ranges
        .partition_point(|r| r.offset() < range.end());
    let exclusions = &excluded.ranges[first_exclusion..last_exclusion.max(first_exclusion)];
    budget.reserve(exclusions.len() as u64, 64)?;
    let mut span = HashSpan::new(range, alg);
    // Intersecting sorted, disjoint ranges preserves their normalization.
    span.exclusions = exclusions
        .iter()
        .map(|r| {
            let start = r.offset().max(range.offset());
            byte_range(start, r.end().min(range.end()) - start)
        })
        .collect::<Result<_>>()?;
    let mut at = range.offset();
    let mut first = None;
    let mut last = None;
    for exclusion in &span.exclusions {
        let start = exclusion.offset().max(range.offset()).min(range.end());
        let end = exclusion.end().min(range.end());
        if at < start {
            first.get_or_insert(at);
            last = Some(start - 1);
        }
        at = at.max(end);
    }
    if at < range.end() {
        first.get_or_insert(at);
        last = Some(range.end() - 1);
    }
    let offsets = match (first, last) {
        (Some(first), Some(last)) => {
            let start = excluded.offsets.partition_point(|&offset| offset < first);
            let end = excluded.offsets.partition_point(|&offset| offset <= last);
            budget.reserve((end - start) as u64, 32)?;
            excluded.offsets[start..end].to_vec()
        }
        _ => Vec::new(),
    };
    Ok(span.with_offsets(offsets))
}

fn byte_range(offset: u64, len: u64) -> Result<ByteRange> {
    ByteRange::new(offset, len).map_err(asset_io_error)
}

impl BmffHash {
    pub(crate) fn verify_structure_hash(
        &self,
        reader: &mut dyn ReadSeek,
        structure: &Structure,
        alg: Option<&str>,
        context: &Context,
    ) -> Result<()> {
        self.verify_self()?;
        let size = structure.total_size();
        let full_range = byte_range(0, size)?;
        let curr_alg = self.alg().map(String::as_str).or(alg).unwrap_or("sha256");
        let mut budget = PlanBudget::default();
        if let Some(maps) = self.merkle() {
            budget.reserve(maps.len() as u64, CHUNK_ENTRY_SIZE)?;
        }
        let excluded =
            asset_io_parser::excluded(structure, reader, &self.exclusions, self.bmff_version > 1)?;
        let excluded = normalize_excluded(excluded, full_range, &mut budget)?;
        let mut spans = Vec::new();
        let mut checks = Vec::new();
        if let Some(hash) = self.hash() {
            budget.reserve_spans(1)?;
            checks.push(Check::Digest(spans.len(), hash));
            spans.push(excluded_span(full_range, &excluded, curr_alg, &mut budget)?);
        }

        let layout = self
            .merkle()
            .map(|_| asset_io_parser::layout_from_structure(structure, reader))
            .transpose()?;
        let mut mdat_ranges = None;
        let mut mdat_indices = BTreeMap::new();
        if let (Some(maps), Some(layout)) = (self.merkle(), layout.as_ref()) {
            let first_moof = layout.box_infos.iter().find(|b| b.path == "moof");
            for mm in maps {
                let alg = mm
                    .alg
                    .as_deref()
                    .or(self.alg().map(String::as_str))
                    .ok_or_else(|| Error::HashMismatch("no algorithm found".into()))?;
                if let Some(hash) = &mm.init_hash {
                    let moof = first_moof.ok_or_else(|| {
                        Error::HashMismatch(
                            "BMFF inithash must not be present for non-fragmented media".into(),
                        )
                    })?;
                    budget.reserve_spans(1)?;
                    checks.push(Check::Digest(spans.len(), hash));
                    spans.push(excluded_span(
                        byte_range(0, moof.offset)?,
                        &excluded,
                        alg,
                        &mut budget,
                    )?);
                }
            }

            if first_moof.is_some() {
                budget.reserve(layout.box_infos.len() as u64, CHUNK_ENTRY_SIZE)?;
                let chunks = Self::split_fragment_boxes(&layout.box_infos);
                for mm in maps {
                    let alg = mm
                        .alg
                        .as_deref()
                        .or(self.alg().map(String::as_str))
                        .ok_or_else(|| Error::HashMismatch("no algorithm found".into()))?;
                    if chunks.len() != mm.count || layout.bmff_merkle.len() != mm.count {
                        return Err(Error::HashMismatch(
                            "Incorrect number of fragments hashes".into(),
                        ));
                    }
                    self.check_merkle_leaf_memory(chunks.len() as u64, mm)?;
                    budget.reserve_spans(chunks.len())?;
                    Self::verify_sequential_merkle_locations(
                        &layout.bmff_merkle,
                        &layout.bmff_merkle_box_infos,
                    )?;
                    for (boxes, proof) in chunks.iter().zip(&layout.bmff_merkle) {
                        let start = boxes.first().map_or(0, |b| b.offset);
                        let end = boxes
                            .last()
                            .map(|b| b.offset.checked_add(b.size))
                            .unwrap_or(Some(0))
                            .filter(|&end| end <= size && end >= start)
                            .ok_or_else(|| Error::InvalidAsset("Bad BMFF fragment range".into()))?;
                        checks.push(Check::Proof(spans.len(), mm, proof, alg));
                        spans.push(excluded_span(
                            byte_range(start, end - start)?,
                            &excluded,
                            alg,
                            &mut budget,
                        )?);
                    }
                }
            } else if maps
                .iter()
                .all(|mm| mm.fixed_block_size.is_some() || mm.variable_block_sizes.is_some())
                || !layout.box_infos.iter().any(|b| b.path == "moov")
                || layout.bmff_merkle.is_empty()
            {
                let ranges = self.mdat_hash_ranges_with_limit(layout, |count| {
                    budget.reserve(count, PLAN_ENTRY_SIZE)
                })?;
                for (mm, ranges) in maps.iter().zip(&ranges) {
                    let alg = mm
                        .alg
                        .as_deref()
                        .or(self.alg().map(String::as_str))
                        .ok_or_else(|| Error::HashMismatch("alg is required".into()))?;
                    hash_size_by_alg(alg)?;
                    for range in ranges {
                        mdat_indices
                            .insert((alg.to_owned(), range.start(), range.length()), spans.len());
                        spans.push(HashSpan::new(
                            byte_range(range.start(), range.length())?,
                            alg,
                        ));
                    }
                }
                mdat_ranges = Some(ranges);
            } else {
                let groups =
                    self.merkle_groups(&layout.bmff_merkle, &layout.bmff_merkle_box_infos)?;
                reader.rewind()?;
                let media =
                    BmffSampleReader::from_stream(&mut std::io::BufReader::new(&mut *reader))
                        .map_err(|_| Error::InvalidAsset("Could not parse BMFF".into()))?;
                for mm in maps {
                    let alg = mm
                        .alg
                        .as_deref()
                        .or(self.alg().map(String::as_str))
                        .ok_or_else(|| Error::HashMismatch("no algorithm found".into()))?;
                    if media.tracks().is_empty() {
                        return Err(Error::HashMismatch(
                            "BMFF has no tracks for timed-media Merkle verification".into(),
                        ));
                    }
                    let track = media
                        .tracks()
                        .get(&(mm.local_id as u32))
                        .ok_or_else(|| Error::HashMismatch("Merkle location not found".into()))?;
                    if track.sample_count() == 0 {
                        return Err(Error::InvalidAsset("No samples".into()));
                    }
                    if !matches!(alg, "sha256" | "sha384" | "sha512") {
                        return Err(Error::HashMismatch("no algorithm found".into()));
                    }
                    let (proofs, infos) = groups
                        .get(&mm.local_id)
                        .ok_or_else(|| Error::HashMismatch("Merkle location not found".into()))?;
                    self.check_merkle_leaf_memory(proofs.len() as u64, mm)?;
                    budget.reserve_spans(proofs.len())?;
                    Self::verify_sequential_merkle_locations(proofs, infos)?;
                    let max_chunks = ((MAX_VERIFICATION_PLAN_SIZE - budget.used) / CHUNK_ENTRY_SIZE)
                        .min(MAX_MERKLE_LEAVES_SIZE / hash_size_by_alg(alg)? as u64)
                        as usize;
                    let chunks = track.chunk_ranges(size, max_chunks).map_err(|e| match e {
                        Error::HashMismatch(_) => e,
                        _ => Error::InvalidAsset(format!("BMFF sample read failed: {e}")),
                    })?;
                    budget.reserve(chunks.len() as u64, CHUNK_ENTRY_SIZE)?;
                    for proof in *proofs {
                        let chunk = u32::try_from(proof.location)
                            .ok()
                            .and_then(|location| location.checked_add(1))
                            .and_then(|chunk| chunks.get(&chunk))
                            .ok_or_else(|| Error::HashMismatch("Could not generate hash".into()))?;
                        if proof.location >= proofs.len() {
                            return Err(Error::HashMismatch(
                                "BmffMerkleMap location exceeds leaf hash count".into(),
                            ));
                        }
                        checks.push(Check::Proof(spans.len(), mm, proof, alg));
                        spans.push(HashSpan::new(byte_range(chunk.0, chunk.1)?, alg));
                    }
                }
            }
        }

        let digests = hash_structure(structure, reader, spans, context)?;
        for check in checks {
            match check {
                Check::Digest(index, expected) => {
                    if !vec_compare(expected, &digests[index]) {
                        return Err(Error::HashMismatch("BMFF file level hash mismatch".into()));
                    }
                }
                Check::Proof(index, map, proof, alg) => {
                    if !map.check_merkle_tree(alg, &digests[index], proof.location, &proof.hashes) {
                        return Err(Error::HashMismatch("Fragment not valid".into()));
                    }
                }
            }
        }
        if let (Some(layout), Some(ranges)) = (layout.as_ref(), mdat_ranges.as_ref()) {
            self.validate_mdat_hashes(layout, ranges, |alg, range| {
                let index = mdat_indices
                    .get(&(alg.to_owned(), range.start(), range.length()))
                    .ok_or_else(|| Error::HashMismatch("Could not generate hash".into()))?;
                Ok(digests[*index].clone())
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn clipped_spans_keep_only_intersecting_normalized_exclusions_and_offsets() {
        let mut budget = PlanBudget::default();
        let excluded = normalize_excluded(
            asset_io_parser::Excluded {
                ranges: vec![
                    byte_range(200, 20).unwrap(),
                    byte_range(110, 5).unwrap(),
                    byte_range(119, 11).unwrap(),
                    byte_range(0, 10).unwrap(),
                    byte_range(90, 12).unwrap(),
                    byte_range(100, 5).unwrap(),
                ],
                offsets: vec![200, 119, 110, 100, 0],
            },
            byte_range(0, 220).unwrap(),
            &mut budget,
        )
        .unwrap();
        let span = excluded_span(
            byte_range(100, 20).unwrap(),
            &excluded,
            "sha256",
            &mut budget,
        )
        .unwrap();
        assert_eq!(
            span.exclusions,
            vec![
                byte_range(100, 5).unwrap(),
                byte_range(110, 5).unwrap(),
                byte_range(119, 1).unwrap()
            ]
        );
        assert_eq!(span.offsets, vec![110]);
    }
}
