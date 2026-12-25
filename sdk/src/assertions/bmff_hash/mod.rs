// Copyright 2022 Adobe. All rights reserved.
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

use std::{
    collections::{hash_map::Entry::Vacant, BTreeMap, HashMap},
    fmt,
    io::{BufReader, Cursor, Read, Seek},
    ops::Deref,
};

use serde::{
    de::{SeqAccess, Visitor},
    ser::SerializeSeq,
    Deserialize, Deserializer, Serialize, Serializer,
};
use serde_bytes::ByteBuf;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// Maximum number of mdat boxes supported in the Merkle placeholder.
/// Practical BMFF files rarely have more than 4 mdat boxes.
const MAX_MDAT_BOXES: usize = 4;

/// Maximum total memory (in bytes) that a single BmffHash Merkle leaf vector
/// may consume. Prevents resource exhaustion when an attacker sets
/// `fixed_block_size` to a tiny value or embeds a huge `variable_block_sizes`
/// list in a BmffHash assertion.
///
/// Expressed as memory rather than leaf count because the per-leaf footprint
/// depends on the hash algorithm (SHA-256: 32 B, SHA-384: 48 B, SHA-512: 64 B).
/// 32 MB matches the cap at SHA-512 worst case and supports
/// a 50 GB mdat with 100 KB blocks at SHA-256 — sufficient for all practical
/// scenarios
const MAX_MERKLE_LEAVES_SIZE: u64 = 32 * 1024 * 1024;

use crate::{
    assertion::{Assertion, AssertionBase, AssertionCbor},
    assertions::labels,
    // Transitional: timed-media sample tables are read by the legacy parser
    // until asset-io exposes them.
    asset_handlers::bmff_io::BmffSampleReader,
    asset_io::ReadSeek,
    cbor_types::UriT,
    settings::Settings,
    utils::{
        hash_utils::{
            concat_and_hash, hash_by_alg, hash_size_by_alg, hash_stream_by_alg,
            hash_stream_by_alg_with_progress, vec_compare, verify_stream_by_alg, HashRange, Hasher,
        },
        io_utils::stream_len,
        merkle::{C2PAMerkleTree, MerkleAccumulator, MerkleNode},
    },
    validation_status::ASSERTION_BMFFHASH_MALFORMED,
    Error,
};

const ASSERTION_CREATION_VERSION: usize = 3;

// Where boxes are found. Hashing and Merkle algorithms below are shared; only
// the parser differs. The legacy one stays available to tests as an oracle.
#[cfg(feature = "unstable_asset_io")]
mod asset_io_parser;
#[cfg(any(not(feature = "unstable_asset_io"), test))]
mod legacy_parser;
#[cfg(all(test, feature = "unstable_asset_io"))]
mod parser_parity_tests;
#[cfg(test)]
#[path = "../single_file_bmff_tests.rs"]
mod single_file_bmff_tests;

#[cfg(feature = "unstable_asset_io")]
use asset_io_parser as parser;
#[cfg(not(feature = "unstable_asset_io"))]
use legacy_parser as parser;

/// A box of a BMFF asset: its type and where it is.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BoxInfoLite {
    pub path: String,
    pub offset: u64,
    pub size: u64,
}

impl BoxInfoLite {
    pub fn start(&self) -> u64 {
        self.offset
    }

    pub fn end(&self) -> u64 {
        self.offset + self.size
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// The boxes of a BMFF asset that BMFF hashing needs.
#[derive(Debug, PartialEq)]
pub(crate) struct BmffLayout {
    /// Top-level boxes, in file order.
    pub box_infos: Vec<BoxInfoLite>,
    /// The C2PA Merkle proof boxes' maps, in file order.
    pub bmff_merkle: Vec<BmffMerkleMap>,
    /// Where each of `bmff_merkle` is.
    pub bmff_merkle_box_infos: Vec<BoxInfoLite>,
}

// A group of `BmffMerkleMap` proof boxes for one MerkleMap, paired with the
// parallel box-info offsets `BmffHash::verify_sequential_merkle_locations`
// needs to derive their physical order.
type BmffMerkleGroup = (Vec<BmffMerkleMap>, Vec<BoxInfoLite>);
type BmffMerkleGroupRef<'a> = (&'a [BmffMerkleMap], &'a [BoxInfoLite]);

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct UserHashInfo {
    pub xpath: String, // path name of top level box, the path for the c2pa box should be "/c2pa".
    pub start: u64, // offset to start of the boxes hash (if 0 then it is the beginning of the box)
    pub end: u64,   // end of the boxes hash (if 0 hash until box end)
    pub need_box_loc_hash: bool, // if true you must has the file offset of the box, the position should be a big-endian 64 bit number
    pub excluded: bool,          // the box should not be hashed
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct ExclusionsMap {
    pub xpath: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Vec<DataMap>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subset: Option<Vec<SubsetMap>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<ByteBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact: Option<bool>,
}

impl ExclusionsMap {
    pub fn new(xpath: String) -> Self {
        ExclusionsMap {
            xpath,
            length: None,
            data: None,
            subset: None,
            version: None,
            flags: None,
            exact: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VecByteBuf(pub Vec<ByteBuf>);

impl Deref for VecByteBuf {
    type Target = Vec<ByteBuf>;

    fn deref(&self) -> &Vec<ByteBuf> {
        &self.0
    }
}

impl Serialize for VecByteBuf {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for e in &self.0 {
            seq.serialize_element(e)?;
        }
        seq.end()
    }
}

struct VecByteBufVisitor;

impl<'de> Visitor<'de> for VecByteBufVisitor {
    type Value = VecByteBuf;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("Vec<ByteBuf>")
    }

    fn visit_seq<V>(self, mut visitor: V) -> std::result::Result<Self::Value, V::Error>
    where
        V: SeqAccess<'de>,
    {
        let len = std::cmp::min(visitor.size_hint().unwrap_or(0), 4096);
        let mut byte_bufs: Vec<ByteBuf> = Vec::with_capacity(len);

        while let Some(b) = visitor.next_element()? {
            byte_bufs.push(b);
        }

        Ok(VecByteBuf(byte_bufs))
    }
}

impl<'de> Deserialize<'de> for VecByteBuf {
    fn deserialize<D>(deserializer: D) -> std::result::Result<VecByteBuf, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_seq(VecByteBufVisitor {})
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct MerkleMap {
    #[serde(rename = "uniqueId")]
    pub unique_id: usize,

    #[serde(rename = "localId")]
    pub local_id: usize,

    pub count: usize,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,

    #[serde(rename = "initHash", skip_serializing_if = "Option::is_none")]
    pub init_hash: Option<ByteBuf>,

    pub hashes: VecByteBuf,

    // V3 additions
    #[serde(rename = "fixedBlockSize", skip_serializing_if = "Option::is_none")]
    pub fixed_block_size: Option<u64>,

    #[serde(rename = "variableBlockSizes", skip_serializing_if = "Option::is_none")]
    pub variable_block_sizes: Option<Vec<u64>>,
}

impl MerkleMap {
    pub fn hash_check(&self, indx: usize, merkle_hash: &[u8]) -> bool {
        if let Some(h) = self.hashes.get(indx) {
            vec_compare(h, merkle_hash)
        } else {
            false
        }
    }

    pub fn check_merkle_tree(
        &self,
        alg: &str,
        hash: &[u8],
        location: usize,
        proof: &Option<VecByteBuf>,
    ) -> bool {
        if location >= self.count {
            return false;
        }

        let mut index = location;
        let mut hash = hash.to_vec();
        let layers = C2PAMerkleTree::to_layout(self.count);

        if let Some(hashes) = proof {
            // playback proof
            let mut proof_index = 0;
            for layer in layers {
                let is_right = index % 2 == 1;

                if layer == self.hashes.len() {
                    break;
                }

                if is_right {
                    if index - 1 < layer {
                        // make sure proof structure is valid
                        if let Some(proof_hash) = hashes.get(proof_index) {
                            hash = concat_and_hash(alg, proof_hash, Some(&hash));
                            proof_index += 1;
                        } else {
                            return false;
                        }
                    }
                } else if index + 1 < layer {
                    // make sure proof structure is valid
                    if let Some(proof_hash) = hashes.get(proof_index) {
                        hash = concat_and_hash(alg, &hash, Some(proof_hash));
                        proof_index += 1;
                    } else {
                        return false;
                    }
                }

                index /= 2;
            }
        } else {
            //empty proof playback
            for layer in layers {
                if layer == self.hashes.len() {
                    break;
                }
                index /= 2;
            }
        }

        self.hash_check(index, &hash)
    }

    // Creates the MerklMap array from as set of mdats and their corresponding leaf hashes.
    // The leaf hashes are expected to be in order and the caller is responsible for hashing
    // the mdat boxes into the leaf hashes based on the desired chunk size.  The fixed_block_size field
    // is set if a fixed chunk size was used for hashing, otherwise the variable_block_sizes
    //field is set with the size of each leaf hash.
    pub(crate) fn create_mms_from_mdat_leaves(
        alg: &str,
        merkle_leaves: &BTreeMap<usize, Vec<(u64, Vec<u8>)>>,
        fixed_block_size: Option<usize>,
    ) -> crate::Result<Vec<MerkleMap>> {
        let mut output = Vec::new();

        for (mdat_indx, leaf_hashes) in merkle_leaves.iter() {
            let mut leaf_sizes = Vec::new();
            let mut leaves = Vec::new();

            for (leaf_len, leaf_hash) in leaf_hashes {
                leaf_sizes.push(*leaf_len);
                leaves.push(MerkleNode(leaf_hash.clone()));
            }

            // build Merkle tree
            let m_tree = C2PAMerkleTree::from_leaves(leaves, alg, false);

            // get the leaf hashes
            // for now only support the leaf row and not any arbitrary row
            // since that will require the caller to handle inserting UUID "merkle" boxes
            // to carry the proof
            let hashes = VecByteBuf(m_tree.leaves_bytebufs());

            let mm = if let Some(fixed_block_size) = fixed_block_size {
                if fixed_block_size == 0 {
                    return Err(Error::BadParam("Fixed block size cannot be 0".to_string()));
                }

                let leaf_len: u64 = leaf_sizes.iter().sum();

                MerkleMap {
                    unique_id: *mdat_indx,
                    local_id: *mdat_indx,
                    count: leaf_hashes.len(),
                    alg: Some(alg.to_owned()),
                    init_hash: None,
                    hashes,
                    fixed_block_size: Some(std::cmp::min(leaf_len, fixed_block_size as u64)),
                    variable_block_sizes: None,
                }
            } else {
                MerkleMap {
                    unique_id: *mdat_indx,
                    local_id: *mdat_indx,
                    count: leaf_hashes.len(),
                    alg: Some(alg.to_owned()),
                    init_hash: None,
                    hashes,
                    fixed_block_size: None,
                    variable_block_sizes: Some(leaf_sizes),
                }
            };

            output.push(mm);
        }

        Ok(output)
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct BmffMerkleMap {
    #[serde(rename = "uniqueId")]
    pub unique_id: usize,

    #[serde(rename = "localId")]
    pub local_id: usize,

    pub location: usize,

    pub hashes: Option<VecByteBuf>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct DataMap {
    pub offset: u64,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct SubsetMap {
    pub offset: u64,
    pub length: u64,
}

/// Merkle UUID proof boxes that [`BmffHash::add_merkle_map_for_mdats`] says
/// need to be spliced into the asset, and where. See
/// [`BmffHash::merkle_uuid_boxes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleUuidBoxes<'a> {
    /// The flattened UUID box bytes to insert.
    pub bytes: &'a [u8],
    /// Byte offset in the asset to insert `bytes` at — immediately after the
    /// last mdat box.
    pub insertion_point: u64,
    /// Length, in bytes, of a pre-existing set of Merkle UUID boxes at
    /// `insertion_point` that should be overwritten rather than inserted
    /// after — nonzero only when resigning an asset that already has them.
    pub replacement_range: u64,
}

/// Helper class to create BmffHash assertion. (These are auto-generated by the SDK.)
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct BmffHash {
    exclusions: Vec<ExclusionsMap>,

    #[serde(skip_serializing_if = "Option::is_none")]
    alg: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    hash: Option<ByteBuf>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) merkle: Option<Vec<MerkleMap>>,

    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,

    #[serde(skip_serializing)]
    url: Option<UriT>, // deprecated in V2 and not to be used

    #[serde(skip)]
    pub(crate) merkle_uuid_boxes: Option<Vec<u8>>, // flattened list of UUID boxes

    #[serde(skip)]
    pub(crate) merkle_uuid_boxes_insertion_point: u64, // holds location to insert UUID boxes

    #[serde(skip)]
    pub(crate) merkle_replacement_range: u64, // length of existing UUID boxes to be replaced

    #[serde(skip)]
    bmff_version: usize,
}

impl BmffHash {
    pub const LABEL: &'static str = labels::BMFF_HASH;

    pub fn new(name: &str, alg: &str, url: Option<UriT>) -> Self {
        BmffHash {
            exclusions: Vec::new(),
            alg: Some(alg.to_string()),
            hash: None,
            merkle: None,
            name: Some(name.to_string()),
            url,
            merkle_uuid_boxes: None,
            merkle_uuid_boxes_insertion_point: 0,
            merkle_replacement_range: 0,
            bmff_version: ASSERTION_CREATION_VERSION,
        }
    }

    pub fn add_merkle_map_for_mdats(
        &mut self,
        asset_stream: &mut dyn ReadSeek,
        merkle_chunk_size: usize,
        max_proofs: usize,
    ) -> crate::error::Result<()> {
        // enable flat flat files with Merkle trees if desired
        // we do this here because the UUID boxes must be in place
        // for the later hash generation
        // mdat boxes are excluded when using Merkle hashing
        let mut mdat = ExclusionsMap::new("/mdat".to_owned());
        let subset_mdat = SubsetMap {
            offset: 16,
            length: 0,
        };
        let subset_mdat_vec = vec![subset_mdat];
        mdat.subset = Some(subset_mdat_vec);
        self.exclusions.push(mdat);

        // get the merkle hashes for the mdat boxes
        let boxes = parser::layout(asset_stream)?;
        let mut mdat_boxes = boxes.box_infos.clone();
        mdat_boxes.retain(|b| b.path == "mdat");

        let mut merkle_maps = Vec::new();
        let mut uuid_boxes = Vec::new();

        for (index, mdat_box) in mdat_boxes.iter().enumerate() {
            let fixed_block_size = if merkle_chunk_size > 0 {
                Some(1024 * merkle_chunk_size as u64)
            } else {
                None
            };

            let mut merkle_map = MerkleMap {
                unique_id: 0,
                local_id: index,
                count: 0,
                alg: self.alg.clone(),
                init_hash: None,
                hashes: VecByteBuf(Vec::new()),
                fixed_block_size,
                variable_block_sizes: None,
            };

            // build list of ordered UUID merkle boxes
            let mut current_uuid_boxes = self.create_merkle_map_for_mdat_box(
                asset_stream,
                mdat_box,
                &mut merkle_map,
                max_proofs,
            )?;
            uuid_boxes.append(&mut current_uuid_boxes);

            merkle_maps.push(merkle_map);
        }

        if merkle_maps.is_empty() {
            return Ok(());
        }

        self.merkle = Some(merkle_maps);
        if !uuid_boxes.is_empty() {
            self.merkle_uuid_boxes = Some(uuid_boxes.into_iter().flatten().collect::<Vec<u8>>());

            // calculate the insertion point for the UUID boxes after the last mdat box
            let last_mdat_box = mdat_boxes
                .last()
                .ok_or(Error::BadParam("No mdat boxes found".to_string()))?;
            self.merkle_uuid_boxes_insertion_point = last_mdat_box.end();

            // if there are existing Merkle UUID boxes we want to overwrite those
            if let Some(last_uuid_box) = boxes.bmff_merkle_box_infos.last() {
                self.merkle_replacement_range = last_mdat_box.end() - last_uuid_box.end();
            }
        }
        Ok(())
    }

    /// Pre-sizes the placeholder BmffHash with dummy Merkle maps for up to 4 mdat boxes.
    ///
    /// Call this before [`BmffHash::add_place_holder_hash`] (and therefore before
    /// `Builder::placeholder`) so the placeholder reserves enough JUMBF space for
    /// the real Merkle maps filled in at signing time by [`BmffHash::add_mdat_leaf_hashes`].
    ///
    /// Only the Merkle **root** is stored (one hash per mdat box), so no UUID proof
    /// boxes are needed and the API stays simple.  A large sentinel value is used for
    /// `count` so that the placeholder CBOR is always at least as large as the real
    /// value; any remaining gap is zero-padded at signing time.
    ///
    /// The `/mdat` exclusion is also added here.
    ///
    /// # Arguments
    /// * `chunk_size_kb` - Fixed chunk size in KB (from `core.merkle_tree_chunk_size_in_kb`)
    pub fn add_merkle_placeholder(&mut self, chunk_size_kb: usize) -> crate::Result<()> {
        if !self.exclusions.iter().any(|e| e.xpath == "/mdat") {
            let mut mdat = ExclusionsMap::new("/mdat".to_owned());
            mdat.subset = Some(vec![SubsetMap {
                offset: 16,
                length: 0,
            }]);
            self.exclusions.push(mdat);
        }

        let alg = self.alg.clone().unwrap_or_else(|| "sha256".to_string());
        let hash_len = hash_size_by_alg(&alg)?;
        let fixed_block_size = if chunk_size_kb > 0 {
            Some(1024 * chunk_size_kb as u64)
        } else {
            None
        };

        // Pre-allocate up to MAX_MDAT_BOXES slots.  A u32::MAX sentinel is used for
        // `count` so the placeholder CBOR (5 bytes) is never smaller than the real
        // value.  Only one root hash (fixed size) is reserved per map.
        let merkle_maps: Vec<MerkleMap> = (0..MAX_MDAT_BOXES)
            .map(|index| MerkleMap {
                unique_id: 0,
                local_id: index,
                count: u32::MAX as usize,
                alg: self.alg.clone(),
                init_hash: None,
                hashes: VecByteBuf(vec![ByteBuf::from(vec![0u8; hash_len])]),
                fixed_block_size,
                variable_block_sizes: None,
            })
            .collect();

        self.merkle = Some(merkle_maps);
        Ok(())
    }

    /// Fills in real Merkle maps from client-supplied mdat leaf hashes.
    ///
    /// The client hashes each fixed-size chunk of every mdat box while writing the
    /// asset (so no second read of the data is ever needed) and passes those hashes
    /// here.  Only the Merkle **root** is stored — one hash per mdat box — so no
    /// UUID proof boxes are generated.  The BMFF file stays unchanged; there is
    /// nothing extra for the client to append.
    ///
    /// The `/mdat` exclusion is ensured present so mdat content is excluded from
    /// the flat hash (it is covered by the Merkle trees instead).
    ///
    /// # Arguments
    /// * `leaf_hashes`   - Per-mdat leaf hashes: `leaf_hashes[mdat][chunk] = hash_bytes`
    /// * `chunk_size_kb` - Fixed chunk size in KB (from `core.merkle_tree_chunk_size_in_kb`)
    pub fn add_mdat_leaf_hashes(
        &mut self,
        leaf_hashes: Vec<Vec<Vec<u8>>>,
        chunk_size_kb: usize,
    ) -> crate::Result<()> {
        if !self.exclusions.iter().any(|e| e.xpath == "/mdat") {
            let mut mdat = ExclusionsMap::new("/mdat".to_owned());
            mdat.subset = Some(vec![SubsetMap {
                offset: 16,
                length: 0,
            }]);
            self.exclusions.push(mdat);
        }

        let alg = self.alg.clone().unwrap_or_else(|| "sha256".to_string());
        let fixed_block_size = if chunk_size_kb > 0 {
            Some(1024 * chunk_size_kb as u64)
        } else {
            None
        };

        let mut merkle_maps = Vec::new();

        for (index, mdat_leaves) in leaf_hashes.into_iter().enumerate() {
            let leaves: Vec<MerkleNode> = mdat_leaves.into_iter().map(MerkleNode).collect();
            let m_tree = C2PAMerkleTree::from_leaves(leaves, &alg, false);
            let num_leaves = m_tree.leaves.len();

            // Always store only the Merkle root (last layer, single hash).
            // No UUID proof boxes are needed or generated.
            let root = m_tree
                .layers
                .last()
                .and_then(|l| l.first())
                .ok_or_else(|| Error::BadParam("empty Merkle tree".to_string()))?;

            merkle_maps.push(MerkleMap {
                unique_id: 0,
                local_id: index,
                count: num_leaves,
                alg: self.alg.clone(),
                init_hash: None,
                hashes: VecByteBuf(vec![ByteBuf::from(root.0.clone())]),
                fixed_block_size,
                variable_block_sizes: None,
            });
        }

        if !merkle_maps.is_empty() {
            self.merkle = Some(merkle_maps);
        }

        Ok(())
    }

    /// Fills in real Merkle maps from an accumulator that collected leaf
    /// hashes
    ///
    /// Any pending fixed-size remainder (a partially filled last leaf) is
    /// folded in first. Unlike [`add_mdat_leaf_hashes`](Self::add_mdat_leaf_hashes),
    /// this supports proof rows (not just the Merkle root), since the
    /// accumulator's leaves retain their per-leaf lengths needed to rebuild
    /// the tree shape.
    ///
    /// The `/mdat` exclusion is added so mdat content is excluded from the
    /// flat hash (it is covered by the Merkle trees instead). No-op if the
    /// accumulator has no leaves (i.e. `add_merkle_leaf` was never called).
    pub fn add_merkle_maps_from_accumulator(
        &mut self,
        accumulator: &mut MerkleAccumulator,
    ) -> crate::Result<()> {
        for (mdat_id, remainder) in &accumulator.fixed_size_remainder {
            let fragment_hash = hash_by_alg(accumulator.alg.as_str(), remainder, None);

            accumulator
                .merkle_leaves
                .entry(*mdat_id)
                .and_modify(|leaves| leaves.push((remainder.len() as u64, fragment_hash.clone())))
                .or_insert(vec![(remainder.len() as u64, fragment_hash)]);
        }
        accumulator.fixed_size_remainder.clear();

        if accumulator.merkle_leaves.is_empty() {
            return Ok(());
        }

        let merkle_maps = MerkleMap::create_mms_from_mdat_leaves(
            &accumulator.alg,
            &accumulator.merkle_leaves,
            accumulator.fixed_size,
        )?;

        let mut mdat = ExclusionsMap::new("/mdat".to_owned());
        mdat.subset = Some(vec![SubsetMap {
            offset: 16,
            length: 0,
        }]);
        self.add_exclusions(&mut vec![mdat]);
        self.set_merkle(merkle_maps);

        accumulator.merkle_leaves.clear();
        Ok(())
    }

    // Extra BMFF exclusion ranges can be added as needed, the exclusions Vec will be updated
    // to only contain unique exclusions that were added
    pub fn add_exclusions(&mut self, exclusions: &mut Vec<ExclusionsMap>) {
        exclusions.retain(|e| !self.exclusions().contains(e));
        self.exclusions.append(exclusions);

        exclusions.clear();

        // update the exclusions
        exclusions.clone_from(&self.exclusions().to_vec());
    }

    // Adds default exclusion ranges for BMFF hashes.  Add as needed.
    pub fn set_default_exclusions(&mut self) -> &[ExclusionsMap] {
        self.set_default_exclusions_with_options(&Settings::default())
    }

    /// Like [`set_default_exclusions`](Self::set_default_exclusions), but takes
    /// the full [`Settings`] so new BMFF-hash-related options can be added
    /// without another signature change. Currently only
    /// [`BuilderSettings::bmff_hash_exclude_free_and_skip_boxes`](crate::settings::builder::BuilderSettings::bmff_hash_exclude_free_and_skip_boxes)
    /// is consulted.
    pub fn set_default_exclusions_with_options(&mut self, settings: &Settings) -> &[ExclusionsMap] {
        let exclusions = &mut self.exclusions;

        let cp2a_id: [u8; 16] = [
            216, 254, 195, 214, 27, 14, 72, 60, 146, 151, 88, 40, 135, 126, 196, 129,
        ];

        // jumbf exclusion
        if !exclusions.iter().any(|e| match &e.data {
            Some(d) => d.iter().any(|data_map| data_map.value == cp2a_id.to_vec()),
            None => false,
        }) {
            let mut uuid = ExclusionsMap::new("/uuid".to_owned());
            let data = DataMap {
                offset: 8,
                value: cp2a_id.to_vec(), // C2PA identifier
            };
            let data_vec = vec![data];
            uuid.data = Some(data_vec);
            exclusions.push(uuid);
        }

        // /ftyp exclusion
        if !exclusions.iter().any(|e| e.xpath == "/ftyp") {
            let ftyp = ExclusionsMap::new("/ftyp".to_owned());
            exclusions.push(ftyp);
        }

        // /mfra exclusion
        if !exclusions.iter().any(|e| e.xpath == "/mfra") {
            let mfra = ExclusionsMap::new("/mfra".to_owned());
            exclusions.push(mfra);
        }

        if settings.builder.bmff_hash_exclude_free_and_skip_boxes {
            // /free exclusion
            if !exclusions.iter().any(|e| e.xpath == "/free") {
                let free = ExclusionsMap::new("/free".to_owned());
                exclusions.push(free);
            }

            // /skip exclusion
            if !exclusions.iter().any(|e| e.xpath == "/skip") {
                let skip = ExclusionsMap::new("/skip".to_owned());
                exclusions.push(skip);
            }
        }

        /*  no longer mandatory
        // meta/iloc exclusion
        let iloc = ExclusionsMap::new("/meta/iloc".to_owned());
        exclusions.push(iloc);

        // /mfra/tfra exclusion
        let tfra = ExclusionsMap::new("/mfra/tfra".to_owned());
        exclusions.push(tfra);

        // /moov/trak/mdia/minf/stbl/stco exclusion
        let mut stco = ExclusionsMap::new("/moov/trak/mdia/minf/stbl/stco".to_owned());
        let subset_stco = SubsetMap {
            offset: 16,
            length: 0,
        };
        let subset_stco_vec = vec![subset_stco];
        stco.subset = Some(subset_stco_vec);
        exclusions.push(stco);

        // /moov/trak/mdia/minf/stbl/co64 exclusion
        let mut co64 = ExclusionsMap::new("/moov/trak/mdia/minf/stbl/co64".to_owned());
        let subset_co64 = SubsetMap {
            offset: 16,
            length: 0,
        };
        let subset_co64_vec = vec![subset_co64];
        co64.subset = Some(subset_co64_vec);
        exclusions.push(co64);

        // /moof/traf/tfhd exclusion
        let mut tfhd = ExclusionsMap::new("/moof/traf/tfhd".to_owned());
        let subset_tfhd = SubsetMap {
            offset: 16,
            length: 8,
        };
        let subset_tfhd_vec = vec![subset_tfhd];
        tfhd.subset = Some(subset_tfhd_vec);
        tfhd.flags = Some(ByteBuf::from([1, 0, 0]));
        exclusions.push(tfhd);

        // /moof/traf/trun exclusion
        let mut trun = ExclusionsMap::new("/moof/traf/trun".to_owned());
        let subset_trun = SubsetMap {
            offset: 16,
            length: 4,
        };
        let subset_trun_vec = vec![subset_trun];
        trun.subset = Some(subset_trun_vec);
        trun.flags = Some(ByteBuf::from([1, 0, 0]));
        exclusions.push(trun);
        */

        &self.exclusions
    }

    pub fn add_place_holder_hash(&mut self) -> crate::error::Result<()> {
        // make sure hash space is reserved
        if let Some(alg) = &self.alg {
            self.set_hash(vec![0u8; hash_size_by_alg(alg)?]);
        }
        Ok(())
    }

    // get regions to hash based on the list of top level boxes in file order
    pub fn box_list_to_user_exclusions(
        &self,
        _box_paths: &[String],
    ) -> crate::Result<Vec<UserHashInfo>> {
        let uhis = Vec::new();

        Ok(uhis)

        /*
        for box_path in box_paths {
            // c2pa exclusion
            if box_path == "/c2pa" {
                uhis.push(UserHashInfo {
                    xpath: "/c2pa".to_string(),
                    start: 0,
                    end: 0,
                    need_box_loc_hash: false,
                    excluded: true,
                });

                continue;
            }

            if let Some(exclusion) = self.exclusions.iter().find(|e| {
                &e.xpath == box_path
            }) {
                for box_token in box_token_list {
                    let box_info = &bmff_tree[*box_token].data;

                    let box_start = box_info.offset;
                    let box_length = box_info.size;

                    let exclusion_start = box_start;
                    let exclusion_length = box_length;

                    // adjust exclusion bounds as needed

                    // check the length
                    if let Some(desired_length) = bmff_exclusion.length {
                        if desired_length != box_length {
                            continue;
                        }
                    }

                    // check the version
                    if let Some(desired_version) = bmff_exclusion.version {
                        if let Some(box_version) = box_info.version {
                            if desired_version != box_version {
                                continue;
                            }
                        }
                    }

                    // check the flags
                    if let Some(desired_flag_bytes) = &bmff_exclusion.flags {
                        let mut temp_bytes = [0u8; 4];
                        if desired_flag_bytes.len() >= 3 {
                            temp_bytes[0] = desired_flag_bytes[0];
                            temp_bytes[1] = desired_flag_bytes[1];
                            temp_bytes[2] = desired_flag_bytes[2];
                        }
                        let desired_flags = u32::from_be_bytes(temp_bytes);

                        if let Some(box_flags) = box_info.flags {
                            let exact = bmff_exclusion.exact.unwrap_or(true);

                            if exact {
                                if desired_flags != box_flags {
                                    continue;
                                }
                            } else {
                                // bitwise match
                                if (desired_flags | box_flags) != desired_flags {
                                    continue;
                                }
                            }
                        }
                    }

                    // check data match
                    if let Some(data_map_vec) = &bmff_exclusion.data {
                        let mut should_add = true;

                        for data_map in data_map_vec {
                            // move to the start of exclusion
                            skip_bytes_to(reader, box_start + data_map.offset)?;

                            // match the data
                            let buf = reader.read_to_vec(data_map.value.len() as u64)?;

                            // does not match so skip
                            if !vec_compare(&data_map.value, &buf) {
                                should_add = false;
                                break;
                            }
                        }
                        if !should_add {
                            continue;
                        }
                    }

                    // reduce range if desired
                    if let Some(subset_vec) = &bmff_exclusion.subset {
                        for subset in subset_vec {
                            // if the subset offset is past the end of the box, skip
                            if subset.offset > exclusion_length {
                                continue;
                            }

                            let new_start = exclusion_start + subset.offset;
                            let new_length = if subset.length == 0 {
                                exclusion_length - subset.offset
                            } else {
                                min(subset.length, exclusion_length - subset.offset)
                            };

                            let exclusion = HashRange::new(new_start, new_length);

                            exclusions.push(exclusion);
                        }
                    } else {
                        // exclude box in its entirty
                        let exclusion = HashRange::new(exclusion_start, exclusion_length);

                        exclusions.push(exclusion);

                        // for BMFF V2 hashes we do not add hash offsets for top level boxes
                        // that are completely excluded, so remove from BMFF V2 hash offset calc
                        if let Some(pos) = tl_offsets.iter().position(|x| *x == exclusion_start) {
                            tl_offsets.remove(pos);
                        }
                    }
                }
            }
        }

        // add remaining top level offsets to be included when generating BMFF V2 hashes
        // note: this is technically not an exclusion but a replacement with a new range of bytes to be hashed
        if bmff_v2 {
            for tl_start in tl_offsets {
                let mut exclusion = HashRange::new(tl_start, 1u64);
                exclusion.set_bmff_offset(tl_start);

                exclusions.push(exclusion);
            }
        }

        Ok(uhi)
        */
    }

    pub fn exclusions(&self) -> &[ExclusionsMap] {
        self.exclusions.as_ref()
    }

    pub fn exclusions_mut(&mut self) -> &mut Vec<ExclusionsMap> {
        &mut self.exclusions
    }

    pub fn alg(&self) -> Option<&String> {
        self.alg.as_ref()
    }

    pub fn hash(&self) -> Option<&Vec<u8>> {
        self.hash.as_deref()
    }

    pub fn merkle(&self) -> Option<&Vec<MerkleMap>> {
        self.merkle.as_ref()
    }

    /// Merkle UUID proof boxes that need to be spliced into the asset,
    /// computed by [`add_merkle_map_for_mdats`](Self::add_merkle_map_for_mdats)
    /// when `max_proofs` calls for storing a proof row rather than just the
    /// Merkle root. `None` if no boxes are needed (e.g. a single-leaf tree,
    /// or `max_proofs == 0`) — nothing to insert.
    pub fn merkle_uuid_boxes(&self) -> Option<MerkleUuidBoxes<'_>> {
        self.merkle_uuid_boxes
            .as_deref()
            .map(|bytes| MerkleUuidBoxes {
                bytes,
                insertion_point: self.merkle_uuid_boxes_insertion_point,
                replacement_range: self.merkle_replacement_range,
            })
    }

    pub fn set_hash(&mut self, hash: Vec<u8>) {
        self.hash = Some(ByteBuf::from(hash));
    }

    pub fn clear_hash(&mut self) {
        self.hash = None;
    }

    pub fn name(&self) -> Option<&String> {
        self.name.as_ref()
    }

    pub fn url(&self) -> Option<&UriT> {
        self.url.as_ref()
    }

    pub fn bmff_version(&self) -> usize {
        self.bmff_version
    }

    pub fn set_bmff_version(&mut self, version: usize) {
        self.bmff_version = version;
    }

    /// Returns `true` if this is a remote hash.
    pub fn is_remote_hash(&self) -> bool {
        self.url.is_some()
    }

    pub fn set_merkle(&mut self, merkle: Vec<MerkleMap>) {
        self.merkle = Some(merkle);
    }

    /// Generate the hash value for the asset using the range from the BmffHash.
    #[cfg(feature = "file_io")]
    pub fn gen_hash(&mut self, asset_path: &std::path::Path) -> crate::error::Result<()> {
        let mut file = std::fs::File::open(asset_path)?;
        self.hash = Some(ByteBuf::from(
            self.hash_from_stream(&mut file, &mut |_, _| Ok(()))?,
        ));
        Ok(())
    }

    /// Generate the hash value for the asset using the range from the BmffHash.
    pub fn gen_hash_from_stream<R>(&mut self, asset_stream: &mut R) -> crate::error::Result<()>
    where
        R: Read + Seek + ?Sized,
    {
        self.hash = Some(ByteBuf::from(
            self.hash_from_stream(asset_stream, &mut |_, _| Ok(()))?,
        ));
        Ok(())
    }

    /// Like [`gen_hash_from_stream`] but fires `progress(step, total)` once per
    /// hash range so callers with a [`Context`] can report `ProgressPhase::Hashing`
    /// ticks and support cancellation.
    pub(crate) fn gen_hash_from_stream_with_progress<R, F>(
        &mut self,
        asset_stream: &mut R,
        progress: &mut F,
    ) -> crate::error::Result<()>
    where
        R: Read + Seek + ?Sized,
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        self.hash = Some(ByteBuf::from(
            self.hash_from_stream(asset_stream, progress)?,
        ));
        Ok(())
    }

    /// Generate the asset hash from a file asset using the constructed
    /// start and length values.
    fn hash_from_stream<R, F>(
        &mut self,
        asset_stream: &mut R,
        progress: &mut F,
    ) -> crate::error::Result<Vec<u8>>
    where
        R: Read + Seek + ?Sized,
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        self.verify_self()?;

        let alg = match self.alg {
            Some(ref a) => a.clone(),
            None => "sha256".to_string(),
        };

        let bmff_exclusions = &self.exclusions;

        // convert BMFF exclusion map to flat exclusion list
        let exclusions = parser::exclusions(asset_stream, bmff_exclusions, self.bmff_version > 1)?;

        let hash = crate::utils::hash_utils::hash_stream_by_alg_with_progress(
            &alg,
            asset_stream,
            Some(exclusions),
            true,
            progress,
        )?;

        if hash.is_empty() {
            Err(Error::BadParam("could not generate data hash".to_string()))
        } else {
            Ok(hash)
        }
    }

    #[cfg(feature = "file_io")]
    pub fn update_fragmented_inithash(
        &mut self,
        unique_id: usize,
        local_id: usize,
        asset_path: &std::path::Path,
    ) -> crate::error::Result<()> {
        if let Some(mm) = &mut self.merkle {
            let mut init_stream = std::fs::File::open(asset_path)?;
            let mpd_mm = mm
                .iter_mut()
                .find(|m| m.unique_id == unique_id && m.local_id == local_id)
                .ok_or(Error::NotFound)?;

            let curr_alg = match &mpd_mm.alg {
                Some(a) => a.clone(),
                None => match &self.alg {
                    Some(a) => a.to_owned(),
                    None => "sha256".to_string(),
                },
            };

            let exclusions =
                parser::exclusions(&mut init_stream, &self.exclusions, self.bmff_version > 1)?;

            init_stream.rewind()?;
            let hash = hash_stream_by_alg(&curr_alg, &mut init_stream, Some(exclusions), true)?;

            mpd_mm.init_hash = Some(ByteBuf::from(hash));

            Ok(())
        } else {
            Err(Error::BadParam("expected MerkleMap object".to_string()))
        }
    }

    pub fn verify_in_memory_hash(
        &self,
        data: &[u8],
        alg: Option<&str>,
    ) -> crate::error::Result<()> {
        self.verify_in_memory_hash_with_progress(data, alg, &mut |_, _| Ok(()))
    }

    pub(crate) fn verify_in_memory_hash_with_progress<F>(
        &self,
        data: &[u8],
        alg: Option<&str>,
        progress: &mut F,
    ) -> crate::error::Result<()>
    where
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        let mut reader = Cursor::new(data);
        self.verify_stream_hash_with_progress(&mut reader, alg, progress)
    }

    // The BMFFMerklMaps are stored contiguous in the file.  Break this Vec (and its
    // parallel box-info offsets, needed to derive physical order for
    // `verify_sequential_merkle_locations`) into groups based on the MerkleMap it matches.
    fn split_bmff_merkle_map(
        &self,
        bmff_merkle_map: Vec<BmffMerkleMap>,
        bmff_merkle_box_infos: Vec<BoxInfoLite>,
    ) -> crate::Result<HashMap<usize, BmffMerkleGroup>> {
        Ok(self
            .merkle_groups(&bmff_merkle_map, &bmff_merkle_box_infos)?
            .into_iter()
            .map(|(id, (maps, infos))| (id, (maps.to_vec(), infos.to_vec())))
            .collect())
    }

    fn merkle_groups<'a>(
        &self,
        bmff_merkle_map: &'a [BmffMerkleMap],
        bmff_merkle_box_infos: &'a [BoxInfoLite],
    ) -> crate::Result<HashMap<usize, BmffMerkleGroupRef<'a>>> {
        if bmff_merkle_map.len() != bmff_merkle_box_infos.len() {
            return Err(Error::HashMismatch(
                "MerkleMap and MerkleBoxInfo count mismatch".to_string(),
            ));
        }

        let mut current = bmff_merkle_map;
        let mut current_infos = bmff_merkle_box_infos;
        let mut output = HashMap::new();
        if let Some(mm) = self.merkle() {
            for m in mm {
                if m.count > current.len() {
                    return Err(Error::HashMismatch("MerkleMap count incorrect".to_string()));
                }
                let (group, rest) = current.split_at(m.count);
                let (group_infos, rest_infos) = current_infos.split_at(m.count);
                output.insert(m.local_id, (group, group_infos));
                current = rest;
                current_infos = rest_infos;
            }
        } else {
            output.insert(0, (current, current_infos));
        }
        Ok(output)
    }

    // Breaks box runs at fragment boundaries (moof boxes)
    fn split_fragment_boxes(boxes: &[BoxInfoLite]) -> Vec<Vec<BoxInfoLite>> {
        let mut moof_list = Vec::new();

        // start from 1st moof
        if let Some(pos) = boxes.iter().position(|b| b.path == "moof") {
            let mut box_list = vec![boxes[pos].clone()];

            if pos == 0 {
                return moof_list; // this does not contain fragmented content
            }

            for b in boxes[pos + 1..].iter() {
                if b.path == "moof" {
                    moof_list.push(box_list); // save box list
                    box_list = Vec::new(); // start new box list
                }
                box_list.push(b.clone());
            }
            moof_list.push(box_list); // save last list
        }
        moof_list
    }

    /// Reserve a leaf-row Merkle map and one UUID per fragment. Hashes must be
    /// filled only after the manifest and all UUIDs have their final positions:
    /// v3 hashes include absolute root-box offsets, not segment-relative offsets.
    pub(crate) fn prepare_single_file_merkle(
        &mut self,
        reader: &mut dyn ReadSeek,
        max_leaves: usize,
    ) -> crate::Result<Option<Vec<Vec<u8>>>> {
        let boxes = parser::layout(reader)?;
        if !boxes.box_infos.iter().any(|b| b.path == "moov")
            || !boxes.box_infos.iter().any(|b| b.path == "moof")
        {
            return Ok(None);
        }
        if !boxes.bmff_merkle.is_empty() {
            return Err(Error::BadParam(
                "re-signing single-file fragmented BMFF with existing Merkle boxes is unsupported; use an update manifest".into(),
            ));
        }
        let fragments = Self::split_fragment_boxes(&boxes.box_infos);
        if fragments.len() > max_leaves {
            return Err(Error::BadParam(
                "single-file fragment count exceeds core.merkle_tree_max_leaves".into(),
            ));
        }
        if fragments.is_empty()
            || fragments
                .iter()
                .any(|run| !run.iter().any(|b| b.path == "mdat"))
        {
            return Err(Error::BadParam(
                "single-file BMFF requires mdat in every fragment".into(),
            ));
        }
        let local_id = crate::asset_handlers::bmff_io::single_file_fragment_track_id(reader)?;
        let alg = self.alg.as_deref().ok_or(Error::UnsupportedType)?;
        let hash_size = hash_size_by_alg(alg)?;
        if (fragments.len() as u64).saturating_mul(hash_size as u64) > MAX_MERKLE_LEAVES_SIZE {
            return Err(Error::BadParam(
                "single-file fragment Merkle map exceeds memory limit".into(),
            ));
        }
        // A leaf row (zero proofs) avoids variable-size proof rewrites. The UUID
        // still identifies each fragment's leaf, as required by A.5.4.1.2.
        let mut uuids = Vec::with_capacity(fragments.len());
        let largest_map = BmffMerkleMap {
            unique_id: 0,
            local_id,
            location: fragments.len() - 1,
            hashes: None,
        };
        let map_size = c2pa_cbor::to_vec(&largest_map)
            .map_err(|e| Error::AssertionEncoding(e.to_string()))?
            .len();
        for location in 0..fragments.len() {
            let map = BmffMerkleMap {
                unique_id: 0,
                local_id,
                location,
                hashes: None,
            };
            let mut cbor =
                c2pa_cbor::to_vec(&map).map_err(|e| Error::AssertionEncoding(e.to_string()))?;
            // All UUID boxes in a tree have the same size, including across
            // CBOR integer-width boundaries at locations 24 and 256.
            cbor.resize(map_size, 0);
            let mut uuid = Vec::new();
            crate::asset_handlers::bmff_io::write_c2pa_box(
                &mut uuid,
                &[],
                crate::asset_handlers::bmff_io::MERKLE,
                &cbor,
                0,
            )?;
            uuids.push(uuid);
        }
        let placeholder = ByteBuf::from(vec![0; hash_size]);
        self.hash = None;
        self.bmff_version = 3;
        self.merkle = Some(vec![MerkleMap {
            unique_id: 0,
            local_id,
            count: fragments.len(),
            alg: Some(alg.to_owned()),
            init_hash: Some(placeholder.clone()),
            hashes: VecByteBuf(vec![placeholder; fragments.len()]),
            fixed_block_size: None,
            variable_block_sizes: None,
        }]);
        Ok(Some(uuids))
    }

    pub(crate) fn finalize_single_file_merkle<F>(
        &mut self,
        reader: &mut dyn ReadSeek,
        progress: &mut F,
    ) -> crate::Result<()>
    where
        F: FnMut(u32, u32) -> crate::Result<()>,
    {
        let boxes = parser::layout(reader)?;
        let fragments = Self::split_fragment_boxes(&boxes.box_infos);
        let size = stream_len(reader)?;
        let exclusions = parser::exclusions(reader, &self.exclusions, true)?;
        let map = self
            .merkle
            .as_mut()
            .and_then(|maps| maps.first_mut())
            .ok_or_else(|| Error::BadParam("missing fragment Merkle map".into()))?;
        if fragments.len() != map.count || boxes.bmff_merkle.len() != map.count {
            return Err(Error::BadParam(
                "fragment count changed during signing".into(),
            ));
        }
        let alg = map.alg.as_deref().ok_or(Error::UnsupportedType)?;
        let mut init_exclusions = exclusions.clone();
        let first = fragments[0][0].offset;
        init_exclusions.push(HashRange::new(first, size - first));
        map.init_hash = Some(ByteBuf::from(hash_stream_by_alg_with_progress(
            alg,
            reader,
            Some(init_exclusions),
            true,
            progress,
        )?));
        for (index, run) in fragments.iter().enumerate() {
            let start = run[0].offset;
            let last = &run[run.len() - 1];
            let end = if index + 1 == fragments.len() {
                size
            } else {
                last.offset + last.size
            };
            let mut ranges = exclusions.clone();
            ranges.push(HashRange::new(0, start));
            ranges.push(HashRange::new(end, size - end));
            map.hashes.0[index] = ByteBuf::from(hash_stream_by_alg_with_progress(
                alg,
                reader,
                Some(ranges),
                true,
                progress,
            )?);
        }
        Ok(())
    }

    #[cfg(feature = "file_io")]
    pub fn verify_hash(
        &self,
        asset_path: &std::path::Path,
        alg: Option<&str>,
    ) -> crate::error::Result<()> {
        self.verify_hash_with_progress(asset_path, alg, &mut |_, _| Ok(()))
    }

    #[cfg(feature = "file_io")]
    pub(crate) fn verify_hash_with_progress<F>(
        &self,
        asset_path: &std::path::Path,
        alg: Option<&str>,
        progress: &mut F,
    ) -> crate::error::Result<()>
    where
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        let mut data = std::fs::File::open(asset_path)?;
        self.verify_stream_hash_with_progress(&mut data, alg, progress)
    }

    /// Advance `step` and fire `progress(step, 0)`.
    /// Returns early with a cancellation error if the callback returns `Err`.
    #[inline]
    fn progress_tick<F>(step: &mut u32, progress: &mut F) -> crate::error::Result<()>
    where
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        *step += 1;
        progress(*step, 0)
    }

    fn verify_self(&self) -> crate::error::Result<()> {
        if self.is_remote_hash() {
            return Err(Error::BadParam(
                "BMFF hash remote has been deprecated".to_owned(),
            ));
        }

        // verify the structure of the BmffHash
        // BMFF must have exclusions
        if self.exclusions.is_empty() {
            return Err(Error::C2PAValidation(
                ASSERTION_BMFFHASH_MALFORMED.to_string(),
            ));
        }

        // BMFF exclusion subsets must be ordered by offset and not overlap
        for exclusion in &self.exclusions {
            if let Some(subsets) = &exclusion.subset {
                if subsets.len() > 1 {
                    // check that the subsets are ordered by offset
                    let mut sorted_subsets = subsets.clone();
                    sorted_subsets.sort_by_key(|s| s.offset);
                    if &sorted_subsets != subsets {
                        return Err(Error::C2PAValidation(
                            ASSERTION_BMFFHASH_MALFORMED.to_string(),
                        ));
                    }
                    // check that the subsets do not overlap
                    for i in 0..subsets.len() - 1 {
                        // `offset` and `length` are attacker-controlled u64s from
                        // CBOR; a sum that overflows u64 cannot fit the addressing
                        // space, so treat it as malformed rather than panicking on
                        // the add (overflow-checked builds abort otherwise).
                        let subset_end = subsets[i]
                            .offset
                            .checked_add(subsets[i].length)
                            .ok_or_else(|| {
                                Error::C2PAValidation(ASSERTION_BMFFHASH_MALFORMED.to_string())
                            })?;
                        if subset_end > subsets[i + 1].offset {
                            return Err(Error::C2PAValidation(
                                ASSERTION_BMFFHASH_MALFORMED.to_string(),
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /* Verifies BMFF hashes from a single file asset.  The following variants are handled
        A single BMFF asset with only a file hash
        A single BMMF asset with Merkle tree hash
            Timed media (Merkle hashes over track chunks)
        A single BMFF asset containing all fragments (Merkle hashes over mdat box).
        A single BMFF asset with a fixed block size (Merkle hashes over fixed block ranges over mdat box)
    */
    pub fn verify_stream_hash(
        &self,
        reader: &mut dyn ReadSeek,
        alg: Option<&str>,
    ) -> crate::error::Result<()> {
        self.verify_stream_hash_with_progress(reader, alg, &mut |_, _| Ok(()))
    }

    /// Like [`verify_stream_hash`] but fires `progress(step, total)` at each expensive hash
    /// boundary so callers with a [`Context`] can report `ProgressPhase::VerifyingAssetHash`
    /// ticks and support cancellation.
    ///
    /// For the file-level hash path the callback is forwarded into
    /// [`hash_stream_by_alg_with_progress`] so it fires once per 256 MB range, giving
    /// sub-pass granularity for large files.  For Merkle paths it fires once per hash operation.
    /// `total` is always `0` (indeterminate) from this layer because the pass count is not
    /// known until the file structure is parsed.
    pub(crate) fn verify_stream_hash_with_progress<F>(
        &self,
        reader: &mut dyn ReadSeek,
        alg: Option<&str>,
        progress: &mut F,
    ) -> crate::error::Result<()>
    where
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        self.verify_stream_hash_impl(reader, alg, progress)
    }

    fn verify_stream_hash_impl<F>(
        &self,
        reader: &mut dyn ReadSeek,
        alg: Option<&str>,
        progress: &mut F,
    ) -> crate::error::Result<()>
    where
        F: FnMut(u32, u32) -> crate::error::Result<()>,
    {
        self.verify_self()?;

        // start the verification
        reader.rewind()?;
        let size = stream_len(reader)?;
        let curr_alg = match &self.alg {
            Some(a) => a.clone(),
            None => match alg {
                Some(a) => a.to_owned(),
                None => "sha256".to_string(),
            },
        };

        // convert BMFF exclusion map to flat exclusion list
        let exclusions = parser::exclusions(reader, &self.exclusions, self.bmff_version > 1)?;

        let mut step = 0u32;

        // handle file level hashing — pass progress through so callers get per-range ticks
        // (one tick per ≤256 MB read range) instead of a single pre-hash tick.
        if let Some(hash) = self.hash() {
            let computed = hash_stream_by_alg_with_progress(
                &curr_alg,
                reader,
                Some(exclusions.clone()),
                true,
                progress,
            )?;
            if !vec_compare(hash, &computed) {
                return Err(Error::HashMismatch(
                    "BMFF file level hash mismatch".to_string(),
                ));
            }
        }

        // merkle hashed BMFF
        if let Some(mm_vec) = self.merkle() {
            // get merkle boxes from asset
            let c2pa_boxes = parser::layout(reader)?;
            let bmff_merkle = &c2pa_boxes.bmff_merkle;
            let bmff_merkle_box_infos = &c2pa_boxes.bmff_merkle_box_infos;
            let box_infos = &c2pa_boxes.box_infos;

            let first_moof = box_infos.iter().find(|b| b.path == "moof");
            let is_fragmented = first_moof.is_some();

            // check initialization segments (must do here in separate loop since MP4 will consume the reader)
            for mm in mm_vec {
                let alg = match &mm.alg {
                    Some(a) => a,
                    None => self
                        .alg()
                        .ok_or(Error::HashMismatch("no algorithm found".to_string()))?,
                };

                if let Some(init_hash) = &mm.init_hash {
                    if let Some(moof_box) = first_moof {
                        // add the moof to end exclusion
                        let moof_exclusion =
                            HashRange::new(moof_box.offset, size - moof_box.offset);

                        let mut mm_exclusions = exclusions.clone();
                        mm_exclusions.push(moof_exclusion);

                        Self::progress_tick(&mut step, progress)?;
                        if !verify_stream_by_alg(alg, init_hash, reader, Some(mm_exclusions), true)
                        {
                            return Err(Error::HashMismatch(
                                "BMFF file level hash mismatch".to_string(),
                            ));
                        }
                    } else {
                        return Err(Error::HashMismatch(
                            "BMFF inithash must not be present for non-fragmented media".to_owned(),
                        ));
                    }
                }
            }

            // is this a fragmented BMFF
            if is_fragmented {
                for mm in mm_vec {
                    let alg = match &mm.alg {
                        Some(a) => a,
                        None => self
                            .alg()
                            .ok_or(Error::HashMismatch("no algorithm found".to_string()))?,
                    };

                    let moof_chunks = BmffHash::split_fragment_boxes(box_infos);

                    // make sure there is a 1-1 mapping of moof chunks and Merkle values
                    if moof_chunks.len() != mm.count || bmff_merkle.len() != mm.count {
                        return Err(Error::HashMismatch(
                            "Incorrect number of fragments hashes".to_owned(),
                        ));
                    }

                    // reject fragments whose auxiliary proof boxes have been
                    // reordered relative to their declared Merkle leaf location
                    Self::verify_sequential_merkle_locations(bmff_merkle, bmff_merkle_box_infos)?;

                    // build Merkle tree for the moof chucks minus the excluded ranges
                    for (index, boxes) in moof_chunks.iter().enumerate() {
                        // include just the range of this chunk so exclude boxes before and after
                        let mut curr_exclusions = exclusions.clone();

                        // before box exclusion starts at beginning of file until the start of this chunk
                        let before_box_start = 0u64;
                        let before_box_len = match boxes.first() {
                            Some(first) => first.offset,
                            None => 0,
                        };
                        let before_box_exclusion = HashRange::new(before_box_start, before_box_len);
                        curr_exclusions.push(before_box_exclusion);

                        // after box exclusion continues to the end of the file
                        // The final fragment extends through EOF, including any
                        // short suffix that is not itself a parsed root box.
                        let after_box_start = match boxes.last() {
                            _ if index + 1 == moof_chunks.len() => size,
                            Some(last) => last.offset + last.size,
                            None => 0,
                        };
                        let after_box_len = size - after_box_start;
                        let after_box_exclusion = HashRange::new(after_box_start, after_box_len);
                        curr_exclusions.push(after_box_exclusion);

                        Self::progress_tick(&mut step, progress)?;

                        // hash the specified range
                        let hash = hash_stream_by_alg(alg, reader, Some(curr_exclusions), true)?;

                        let bmff_mm = &bmff_merkle[index];

                        // check MerkleMap for the hash
                        if !mm.check_merkle_tree(alg, &hash, bmff_mm.location, &bmff_mm.hashes) {
                            return Err(Error::HashMismatch("Fragment not valid".to_string()));
                        }
                    }
                }
                return Ok(());
            } else if mm_vec
                .iter()
                .all(|mm| mm.fixed_block_size.is_some() || mm.variable_block_sizes.is_some())
            {
                Self::progress_tick(&mut step, progress)?;
                self.validate_merkle_maps_mdat_boxes(reader, &c2pa_boxes)?;
            } else if box_infos.iter().any(|b| b.path == "moov") && !bmff_merkle.is_empty() {
                // timed media case

                let track_to_bmff_merkle_map =
                    self.split_bmff_merkle_map(bmff_merkle.clone(), bmff_merkle_box_infos.clone())?;

                reader.rewind()?;
                // Buffer the reader so the many small header/table reads during
                // parsing (and the per-sample reads below) don't each hit the
                // underlying stream, matching the previous reader's behavior.
                let mut buf_reader = BufReader::new(reader);
                let media = BmffSampleReader::from_stream(&mut buf_reader)
                    .map_err(|_e| Error::InvalidAsset("Could not parse BMFF".to_string()))?;
                let track_count = media.tracks().len();

                for mm in mm_vec {
                    let alg = match &mm.alg {
                        Some(a) => a,
                        None => self
                            .alg()
                            .ok_or(Error::HashMismatch("no algorithm found".to_string()))?,
                    };

                    if track_count > 0 {
                        // timed media case
                        let track = media
                            .tracks()
                            .get(&(mm.local_id as u32))
                            .ok_or(Error::HashMismatch("Merkle location not found".to_owned()))?;

                        let sample_cnt = track.sample_count();
                        if sample_cnt == 0 {
                            return Err(Error::InvalidAsset("No samples".to_string()));
                        }

                        let track_id = track.track_id();

                        Self::progress_tick(&mut step, progress)?;

                        // create sample to chunk mapping
                        // create the Merkle tree per samples in a chunk
                        let mut chunk_hash_map: HashMap<u32, Hasher> = HashMap::new();
                        let stsc = track.stsc_runs();
                        for sample_id in 1..=sample_cnt {
                            let stsc_idx = track.stsc_index(sample_id)?;

                            let stsc_entry = &stsc[stsc_idx];

                            let first_chunk = stsc_entry.first_chunk;
                            let first_sample = stsc_entry.first_sample;
                            let samples_per_chunk = stsc_entry.samples_per_chunk;

                            if samples_per_chunk == 0 {
                                return Err(Error::InvalidAsset(
                                    "stsc samples_per_chunk must be non-zero".to_string(),
                                ));
                            }

                            let chunk_id =
                                first_chunk + (sample_id - first_sample) / samples_per_chunk;

                            // add chunk Hasher if needed
                            if let Vacant(e) = chunk_hash_map.entry(chunk_id) {
                                // get hasher for algorithm
                                let hasher_enum = match alg.as_str() {
                                    "sha256" => Hasher::SHA256(Sha256::new()),
                                    "sha384" => Hasher::SHA384(Sha384::new()),
                                    "sha512" => Hasher::SHA512(Sha512::new()),
                                    _ => {
                                        return Err(Error::HashMismatch(
                                            "no algorithm found".to_string(),
                                        ))
                                    }
                                };

                                e.insert(hasher_enum);
                            }

                            match media.read_sample(&mut buf_reader, track_id, sample_id) {
                                Ok(Some(sample)) => {
                                    let h = chunk_hash_map.get_mut(&chunk_id).ok_or(
                                        Error::HashMismatch(
                                            "Bad Merkle tree sample mapping".to_string(),
                                        ),
                                    )?;
                                    // add sample data to hash
                                    h.update(&sample);
                                }
                                // The sample's tables place it outside the asset:
                                // a genuine Merkle location miss.
                                Ok(None) => {
                                    return Err(Error::HashMismatch(
                                        "Merkle location not found".to_owned(),
                                    ));
                                }
                                // A read/parse failure is distinct from a missing
                                // sample and is reported as a malformed asset rather
                                // than masqueraded as a location miss.
                                Err(e) => {
                                    return Err(Error::InvalidAsset(format!(
                                        "BMFF sample read failed: {e}"
                                    )));
                                }
                            }
                        }

                        // Look up by `mm.local_id`, the key this group was actually
                        // inserted under in `split_bmff_merkle_map` (not `track_id`,
                        // which only coincidentally matches it).
                        let (chunk_bmff_mms, chunk_bmff_mm_infos) = track_to_bmff_merkle_map
                            .get(&mm.local_id)
                            .ok_or(Error::HashMismatch("Merkle location not found".to_owned()))?;

                        // reject chunks whose auxiliary proof boxes have been
                        // reordered relative to their declared Merkle leaf location
                        Self::verify_sequential_merkle_locations(
                            chunk_bmff_mms,
                            chunk_bmff_mm_infos,
                        )?;

                        // finalize leaf hashes
                        let mut leaf_hashes = Vec::new();
                        for chunk_bmff_mm in chunk_bmff_mms {
                            // `location` is attacker-controlled (deserialized from the
                            // file's uuid merkle box), so both the u32 conversion and the
                            // +1 must be checked rather than wrapping/panicking.
                            let chunk_id = u32::try_from(chunk_bmff_mm.location)
                                .ok()
                                .and_then(|loc| loc.checked_add(1));

                            match chunk_id.and_then(|id| chunk_hash_map.remove(&id)) {
                                Some(h) => {
                                    let h = Hasher::finalize(h);
                                    leaf_hashes.push(h);
                                }
                                None => {
                                    return Err(Error::HashMismatch(
                                        "Could not generate hash".to_owned(),
                                    ))
                                }
                            }
                        }

                        for chunk_bmff_mm in chunk_bmff_mms {
                            if chunk_bmff_mm.location >= leaf_hashes.len() {
                                return Err(Error::HashMismatch(
                                    "BmffMerkleMap location exceeds leaf hash count".to_string(),
                                ));
                            }
                            let hash = &leaf_hashes[chunk_bmff_mm.location];

                            // check MerkleMap for the hash
                            if !mm.check_merkle_tree(
                                alg,
                                hash,
                                chunk_bmff_mm.location,
                                &chunk_bmff_mm.hashes,
                            ) {
                                return Err(Error::HashMismatch("Fragment not valid".to_string()));
                            }
                        }
                    } else {
                        // A timed-media Merkle map can only be verified against a
                        // track. A moov that carries Merkle boxes but exposes no
                        // readable track must fail rather than silently pass.
                        return Err(Error::HashMismatch(
                            "BMFF has no tracks for timed-media Merkle verification".to_owned(),
                        ));
                    }
                }
            } else {
                // try the no boxes defined fallback
                Self::progress_tick(&mut step, progress)?;
                self.validate_merkle_maps_mdat_boxes(reader, &c2pa_boxes)?;
            }
        }

        Ok(())
    }

    #[cfg(feature = "file_io")]
    pub fn verify_stream_segments(
        &self,
        init_stream: &mut dyn ReadSeek,
        fragment_paths: &Vec<std::path::PathBuf>,
        alg: Option<&str>,
    ) -> crate::Result<()> {
        self.verify_stream_segments_with_progress(init_stream, fragment_paths, alg, &mut |_, _| {
            Ok(())
        })
    }

    #[cfg(feature = "file_io")]
    pub(crate) fn verify_stream_segments_with_progress<F>(
        &self,
        init_stream: &mut dyn ReadSeek,
        fragment_paths: &Vec<std::path::PathBuf>,
        alg: Option<&str>,
        progress: &mut F,
    ) -> crate::Result<()>
    where
        F: FnMut(u32, u32) -> crate::Result<()>,
    {
        self.verify_self()?;

        let curr_alg = match &self.alg {
            Some(a) => a.clone(),
            None => match alg {
                Some(a) => a.to_owned(),
                None => "sha256".to_string(),
            },
        };

        // handle file level hashing
        if self.hash().is_some() {
            return Err(Error::HashMismatch(
                "Hash value should not be present for a fragmented BMFF asset".to_string(),
            ));
        }

        // Merkle hashed BMFF
        if let Some(mm_vec) = self.merkle() {
            // inithash cache to prevent duplicate work.
            let mut init_hashes = std::collections::HashSet::new();

            if fragment_paths.is_empty() {
                return Err(Error::HashMismatch("No fragment specified".to_string()));
            }

            let mut step = 0u32;

            for fp in fragment_paths {
                let mut fragment_stream = std::fs::File::open(fp)?;

                // get merkle boxes from segment
                let c2pa_boxes = parser::layout(&mut fragment_stream)?;
                let bmff_merkle = c2pa_boxes.bmff_merkle;

                if bmff_merkle.is_empty() {
                    return Err(Error::HashMismatch("Fragment had no MerkleMap".to_string()));
                }

                for bmff_mm in bmff_merkle {
                    // find matching MerkleMap for this uniqueId & localId
                    if let Some(mm) = mm_vec.iter().find(|mm| {
                        mm.unique_id == bmff_mm.unique_id && mm.local_id == bmff_mm.local_id
                    }) {
                        let alg = match &mm.alg {
                            Some(a) => a,
                            None => &curr_alg,
                        };

                        // check the inithash (for fragmented MP4 with multiple files this is the hash of the init_segment minus any exclusions)
                        if let Some(init_hash) = &mm.init_hash {
                            let bmff_exclusions = &self.exclusions;

                            let init_hash_str = extfmt::Hexlify(init_hash).to_string();
                            if !init_hashes.contains(&init_hash_str) {
                                // convert BMFF exclusion map to flat exclusion list
                                init_stream.rewind()?;
                                let exclusions = parser::exclusions(
                                    init_stream,
                                    bmff_exclusions,
                                    self.bmff_version > 1,
                                )?;

                                Self::progress_tick(&mut step, progress)?;
                                if !verify_stream_by_alg(
                                    alg,
                                    init_hash,
                                    init_stream,
                                    Some(exclusions),
                                    true,
                                ) {
                                    return Err(Error::HashMismatch(
                                        "BMFF inithash mismatch".to_string(),
                                    ));
                                }

                                init_hashes.insert(init_hash_str);
                            }

                            // check the segments
                            fragment_stream.rewind()?;
                            let fragment_exclusions = parser::exclusions(
                                &mut fragment_stream,
                                bmff_exclusions,
                                self.bmff_version > 1,
                            )?;

                            Self::progress_tick(&mut step, progress)?;

                            // hash the entire fragment minus exclusions
                            let hash = hash_stream_by_alg(
                                alg,
                                &mut fragment_stream,
                                Some(fragment_exclusions),
                                true,
                            )?;

                            // check MerkleMap for the hash
                            if !mm.check_merkle_tree(alg, &hash, bmff_mm.location, &bmff_mm.hashes)
                            {
                                return Err(Error::HashMismatch("Fragment not valid".to_string()));
                            }
                        } else {
                            // A fragmented BMFF MerkleMap must carry an initHash; a
                            // missing required field is a malformed assertion.
                            return Err(Error::C2PAValidation(
                                ASSERTION_BMFFHASH_MALFORMED.to_string(),
                            ));
                        }
                    } else {
                        return Err(Error::HashMismatch("Fragment had no MerkleMap".to_string()));
                    }
                }
            }
        } else {
            return Err(Error::HashMismatch(
                "Merkle value must be present for a fragmented BMFF asset".to_string(),
            ));
        }

        Ok(())
    }

    // Used to verify fragmented BMFF assets spread across multiple file.
    pub fn verify_stream_segment(
        &self,
        init_stream: &mut dyn ReadSeek,
        fragment_stream: &mut dyn ReadSeek,
        alg: Option<&str>,
    ) -> crate::Result<()> {
        self.verify_stream_segment_with_progress(init_stream, fragment_stream, alg, &mut |_, _| {
            Ok(())
        })
    }

    pub(crate) fn verify_stream_segment_with_progress<F>(
        &self,
        init_stream: &mut dyn ReadSeek,
        fragment_stream: &mut dyn ReadSeek,
        alg: Option<&str>,
        progress: &mut F,
    ) -> crate::Result<()>
    where
        F: FnMut(u32, u32) -> crate::Result<()>,
    {
        self.verify_self()?;

        let curr_alg = match &self.alg {
            Some(a) => a.clone(),
            None => match alg {
                Some(a) => a.to_owned(),
                None => "sha256".to_string(),
            },
        };

        // handle file level hashing
        if self.hash().is_some() {
            return Err(Error::HashMismatch(
                "Hash value should not be present for a fragmented BMFF asset".to_string(),
            ));
        }

        let mut step = 0u32;

        // Merkle hashed BMFF
        if let Some(mm_vec) = self.merkle() {
            // get merkle boxes from segment
            let c2pa_boxes = parser::layout(fragment_stream)?;
            let bmff_merkle = c2pa_boxes.bmff_merkle;

            if bmff_merkle.is_empty() {
                return Err(Error::HashMismatch("Fragment had no MerkleMap".to_string()));
            }

            for bmff_mm in bmff_merkle {
                // find matching MerkleMap for this uniqueId & localId
                if let Some(mm) = mm_vec
                    .iter()
                    .find(|mm| mm.unique_id == bmff_mm.unique_id && mm.local_id == bmff_mm.local_id)
                {
                    let alg = match &mm.alg {
                        Some(a) => a,
                        None => &curr_alg,
                    };

                    // check the inithash (for fragmented MP4 with multiple files this is the hash of the init_segment minus any exclusions)
                    if let Some(init_hash) = &mm.init_hash {
                        let bmff_exclusions = &self.exclusions;

                        // convert BMFF exclusion map to flat exclusion list
                        init_stream.rewind()?;
                        let exclusions = parser::exclusions(
                            init_stream,
                            bmff_exclusions,
                            self.bmff_version > 1,
                        )?;

                        Self::progress_tick(&mut step, progress)?;
                        if !verify_stream_by_alg(
                            alg,
                            init_hash,
                            init_stream,
                            Some(exclusions),
                            true,
                        ) {
                            return Err(Error::HashMismatch("BMFF inithash mismatch".to_string()));
                        }

                        let fragment_exclusions = parser::exclusions(
                            fragment_stream,
                            bmff_exclusions,
                            self.bmff_version > 1,
                        )?;

                        Self::progress_tick(&mut step, progress)?;

                        // hash the entire fragment minus exclusions
                        let hash = hash_stream_by_alg(
                            alg,
                            fragment_stream,
                            Some(fragment_exclusions),
                            true,
                        )?;

                        // check MerkleMap for the hash
                        if !mm.check_merkle_tree(alg, &hash, bmff_mm.location, &bmff_mm.hashes) {
                            return Err(Error::HashMismatch("Fragment not valid".to_string()));
                        }
                    } else {
                        // A fragmented BMFF MerkleMap must carry an initHash; a
                        // missing required field is a malformed assertion.
                        return Err(Error::C2PAValidation(
                            ASSERTION_BMFFHASH_MALFORMED.to_string(),
                        ));
                    }
                } else {
                    return Err(Error::HashMismatch("Fragment had no MerkleMap".to_string()));
                }
            }
        } else {
            return Err(Error::HashMismatch(
                "Merkle value must be present for a fragmented BMFF asset".to_string(),
            ));
        }

        Ok(())
    }

    #[cfg(feature = "file_io")]
    #[allow(clippy::too_many_arguments)]
    pub fn add_merkle_for_fragmented(
        &mut self,
        max_proofs: usize,
        alg: &str,
        fragment_paths: &[std::path::PathBuf],
        output_dir: &std::path::Path,
        local_id: usize,
        unique_id: usize,
    ) -> crate::Result<()> {
        if !output_dir.exists() {
            std::fs::create_dir_all(output_dir)?;
        } else {
            // make sure it is a directory
            if !output_dir.is_dir() {
                return Err(Error::BadParam("output_dir is not a directory".to_string()));
            }
        }

        // create dummy tree to figure out the layout and proof size
        let dummy_tree = C2PAMerkleTree::dummy_tree(fragment_paths.len(), alg);

        let mut location_to_fragment_map: HashMap<usize, std::path::PathBuf> = HashMap::new();

        // copy fragment to destination and insert placeholder C2PA Merkle box
        for (location, seg) in (0_usize..).zip(fragment_paths.iter()) {
            let mut seg_reader = std::fs::File::open(seg)?;

            let c2pa_boxes = parser::layout(&mut seg_reader)?;
            let box_infos = &c2pa_boxes.box_infos;

            if box_infos.iter().filter(|b| b.path == "moof").count() != 1 {
                return Err(Error::BadParam("expected 1 moof in fragment".to_string()));
            }

            if box_infos.iter().filter(|b| b.path == "mdat").count() != 1 {
                return Err(Error::BadParam("expected 1 mdat in fragment".to_string()));
            }

            // we don't currently support adding to fragments with existing manifests
            if !c2pa_boxes.bmff_merkle.is_empty() {
                return Err(Error::BadParam(
                    "fragment already contains BmffMerkeMap".to_string(),
                ));
            }

            let mut mm = BmffMerkleMap {
                unique_id,
                local_id,
                location,
                hashes: None,
            };

            let proof = dummy_tree.get_proof_by_index(location, max_proofs)?;
            if !proof.is_empty() {
                let mut proof_vec = Vec::new();
                for v in proof {
                    let bb = ByteBuf::from(v);
                    proof_vec.push(bb);
                }
                mm.hashes = Some(VecByteBuf(proof_vec));
            }

            let mm_cbor =
                c2pa_cbor::to_vec(&mm).map_err(|err| Error::AssertionEncoding(err.to_string()))?;

            // generate the UUID box
            let mut uuid_box_data: Vec<u8> = Vec::with_capacity(mm_cbor.len() * 2);
            crate::asset_handlers::bmff_io::write_c2pa_box(
                &mut uuid_box_data,
                &[],
                crate::asset_handlers::bmff_io::MERKLE,
                &mm_cbor,
                0,
            )?;

            let first_moof = box_infos
                .iter()
                .find(|b| b.path == "moof")
                .ok_or(Error::BadParam("expected 1 moof in fragment".to_string()))?;

            let mut source = std::fs::File::open(seg)?;
            let output_filename = seg
                .file_name()
                .ok_or(Error::NotFound)?
                .to_string_lossy()
                .into_owned();
            let dest_path = output_dir.join(&output_filename);
            let mut dest = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&dest_path)?;

            // UUID to insert into output fragment with placeholder proof (will be replaced with real proof after hashing)
            crate::utils::io_utils::insert_data_at(
                &mut source,
                &mut dest,
                first_moof.offset,
                &uuid_box_data,
            )?;

            // save file path for each which location in Merkle tree
            location_to_fragment_map.insert(location, dest_path);
        }

        // fill in actual leaf hashes now that we have inserted the C2PA box.
        let bmff_exclusions = &self.exclusions;
        let mut leaves: Vec<crate::utils::merkle::MerkleNode> =
            Vec::with_capacity(fragment_paths.len());
        for i in 0..fragment_paths.len() {
            if let Some(path) = location_to_fragment_map.get(&i) {
                let mut fragment_stream = std::fs::File::open(path)?;

                let fragment_exclusions = parser::exclusions(
                    &mut fragment_stream,
                    bmff_exclusions,
                    self.bmff_version > 1,
                )?;

                // hash the entire fragment minus fragment exclusions
                let hash =
                    hash_stream_by_alg(alg, &mut fragment_stream, Some(fragment_exclusions), true)?;

                // add merkle leaf
                leaves.push(crate::utils::merkle::MerkleNode(hash));
            }
        }

        // gen final merkle tree
        let m_tree = C2PAMerkleTree::from_leaves(leaves, alg, false);
        for i in 0..fragment_paths.len() {
            if let Some(dest_path) = location_to_fragment_map.get(&i) {
                let mut fragment_stream = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(dest_path)?;

                let c2pa_boxes = parser::layout(&mut fragment_stream)?;
                let merkle_box_infos = &c2pa_boxes.bmff_merkle_box_infos;
                let merkle_boxes = &c2pa_boxes.bmff_merkle;

                if merkle_boxes.len() != 1 || merkle_box_infos.len() != 1 {
                    return Err(Error::InvalidAsset(
                        "mp4 fragment Merkle box count wrong".to_string(),
                    ));
                }

                let mut bmff_mm = merkle_boxes[0].clone();
                let bmff_mm_info = &merkle_box_infos[0];

                // get proof for this location and replace temp proof
                let proof = m_tree.get_proof_by_index(bmff_mm.location as usize, max_proofs)?;
                if !proof.is_empty() {
                    let mut proof_vec = Vec::new();
                    for v in proof {
                        let bb = ByteBuf::from(v);
                        proof_vec.push(bb);
                    }

                    bmff_mm.hashes = Some(VecByteBuf(proof_vec));
                }

                let mm_cbor = c2pa_cbor::to_vec(&bmff_mm)
                    .map_err(|err| Error::AssertionEncoding(err.to_string()))?;

                // generate the C2PA Merkle box with final hash
                let mut uuid_box_data: Vec<u8> = Vec::with_capacity(mm_cbor.len() * 2);
                crate::asset_handlers::bmff_io::write_c2pa_box(
                    &mut uuid_box_data,
                    &[],
                    crate::asset_handlers::bmff_io::MERKLE,
                    &mm_cbor,
                    0,
                )?;

                // replace temp C2PA Merkle box with final one containing the proof
                if uuid_box_data.len() == bmff_mm_info.size() as usize {
                    fragment_stream.seek(std::io::SeekFrom::Start(bmff_mm_info.start()))?;
                    std::io::Write::write_all(&mut fragment_stream, &uuid_box_data)?;
                } else {
                    return Err(Error::InvalidAsset(
                        "mp4 fragment Merkle box size does not match".to_string(),
                    ));
                }
            }
        }

        // save desired Merkle tree row
        let tree_row = std::cmp::min(max_proofs, m_tree.layers.len() - 1);
        let merkle_row = m_tree.layers[tree_row].clone();
        let mut hashes = Vec::new();
        for mn in merkle_row {
            let bb = ByteBuf::from(mn.0);
            hashes.push(bb);
        }

        let mm = MerkleMap {
            unique_id,
            local_id,
            count: fragment_paths.len(),
            alg: Some(alg.to_owned()),
            // placeholder init hash to be filled once manifest is inserted into init segment
            init_hash: Some(ByteBuf::from(vec![0u8; hash_size_by_alg(alg)?])),
            hashes: VecByteBuf(hashes),
            fixed_block_size: None,
            variable_block_sizes: None,
        };

        // add the MerkleMap to the merkle vector (create if needed)
        if let Some(mm_vec) = self.merkle.as_mut() {
            mm_vec.push(mm);
        } else {
            self.merkle = Some(vec![mm]);
        }

        Ok(())
    }

    /// Per the C2PA spec (validation of a BMFF Merkle tree requires that "the
    /// location values for a given Merkle tree start at zero and increments
    /// by one for each following chunk"), reject a group of `BmffMerkleMap`
    /// auxiliary proof boxes whose declared `location` values are not
    /// exactly `0..len` in the order the boxes physically appear in the
    /// asset.
    ///
    /// Without this, an attacker can swap two equal-sized chunks together
    /// with their own auxiliary Merkle-proof UUID boxes: each (bytes, proof)
    /// pair stays internally consistent against its untouched `location`,
    /// so the physical reordering goes undetected even though the Claim,
    /// signature, and Merkle root are unchanged.
    ///
    /// `bmff_mm` and `box_infos` must be parallel (the box info at index `i`
    /// is where `bmff_mm[i]` was physically read from). Physical order is
    /// derived from `box_infos[..].offset` rather than trusted from the
    /// order the caller happens to pass the boxes in, so this check keeps
    /// meaning what it claims even if a future parser refactor changes
    /// traversal order.
    fn verify_sequential_merkle_locations(
        bmff_mm: &[BmffMerkleMap],
        box_infos: &[BoxInfoLite],
    ) -> crate::Result<()> {
        if bmff_mm.len() != box_infos.len() {
            return Err(Error::HashMismatch(
                "MerkleMap and MerkleBoxInfo count mismatch".to_string(),
            ));
        }

        let mut by_offset: Vec<(u64, usize)> = bmff_mm
            .iter()
            .zip(box_infos)
            .map(|(mm, info)| (info.offset, mm.location))
            .collect();
        by_offset.sort_by_key(|(offset, _)| *offset);

        if by_offset
            .iter()
            .enumerate()
            .any(|(index, (_, location))| *location != index)
        {
            return Err(Error::HashMismatch(
                "MerkleMap and MerkleBoxInfo mismatch".to_string(),
            ));
        }
        Ok(())
    }

    /// Reject a Merkle tree whose leaf vector would exceed the
    /// `MAX_MERKLE_LEAVES_SIZE` memory budget for the resolved hash algorithm.
    /// Centralizes the budget check used by both Merkle-tree construction
    /// (`create_merkle_tree_for_merkle_map`) and validation
    /// (`validate_merkle_maps_mdat_boxes`).
    fn check_merkle_leaf_memory(
        &self,
        num_leaves: u64,
        merkle_map: &MerkleMap,
    ) -> crate::Result<()> {
        let alg = merkle_map
            .alg
            .as_ref()
            .or(self.alg.as_ref())
            .ok_or(Error::BadParam("alg is required".to_string()))?;
        let leaf_size = hash_size_by_alg(alg)? as u64;
        if num_leaves.saturating_mul(leaf_size) > MAX_MERKLE_LEAVES_SIZE {
            return Err(Error::InvalidAsset(format!(
                "Merkle tree leaf memory ({num_leaves} leaves × {leaf_size} B) exceeds maximum ({MAX_MERKLE_LEAVES_SIZE} bytes)"
            )));
        }
        Ok(())
    }

    // create Merkle tree for MerkleMap
    fn create_merkle_tree_for_merkle_map(
        &self,
        reader: &mut dyn ReadSeek,
        box_info: &BoxInfoLite,
        merkle_map: &mut MerkleMap,
    ) -> crate::Result<C2PAMerkleTree> {
        let alg = merkle_map
            .alg
            .as_ref()
            .or(self.alg.as_ref())
            .ok_or(Error::BadParam("alg is required".to_string()))?;

        // Per the C2PA spec exclusion list requirements, mdat boxes always exclude exactly 16
        // bytes from the start regardless of whether the box uses standard (8-byte) or
        // large-size (16-byte) encoding.  The spec fixes the exclusion at 16 so that a single
        // xpath expression can cover both encodings; for a standard-size mdat this means the
        // first 8 bytes of the mdat payload are also excluded.
        // saturating_sub guards against underflow when box_info.size() < MDAT_EXCLUSION_SIZE.
        const MDAT_EXCLUSION_SIZE: u64 = 16;

        // generate leaves in the Merkle tree based on the box length and fixed or variable block sizes
        let mut leaves = Vec::new();
        if let Some(fixed_block_size) = merkle_map.fixed_block_size {
            let mut block_start = box_info.start().saturating_add(MDAT_EXCLUSION_SIZE);
            let mut bytes_left = box_info.size().saturating_sub(MDAT_EXCLUSION_SIZE);

            // sanity check that fixed_block_size is greater than 0
            if fixed_block_size == 0 {
                return Err(Error::BadParam("fixed block size is 0".to_string()));
            }

            let num_leaves = bytes_left.div_ceil(fixed_block_size);
            self.check_merkle_leaf_memory(num_leaves, merkle_map)?;

            while bytes_left > 0 {
                let leaf_length = std::cmp::min(bytes_left, fixed_block_size);
                let hash_range = vec![HashRange::new(block_start, leaf_length)];
                let leaf_hash = hash_stream_by_alg(alg, reader, Some(hash_range), false)?;
                leaves.push(crate::utils::merkle::MerkleNode(leaf_hash));

                bytes_left -= leaf_length;
                block_start += leaf_length;
            }
        } else if let Some(variable_block_sizes) = &merkle_map.variable_block_sizes {
            let mut block_start = box_info.start().saturating_add(MDAT_EXCLUSION_SIZE);

            // make sure variable_block_sizes == length of the box
            if box_info.size().saturating_sub(MDAT_EXCLUSION_SIZE)
                != variable_block_sizes.iter().sum::<u64>()
            {
                return Err(Error::C2PAValidation(
                    "variable block sizes do not match box size".to_string(),
                ));
            }

            let num_leaves = variable_block_sizes.len() as u64;
            self.check_merkle_leaf_memory(num_leaves, merkle_map)?;

            for block_size in variable_block_sizes {
                let hash_range = vec![HashRange::new(block_start, *block_size)];
                let leaf_hash = hash_stream_by_alg(alg, reader, Some(hash_range), false)?;
                leaves.push(crate::utils::merkle::MerkleNode(leaf_hash));

                block_start += block_size;
            }
        } else {
            // only one leaf, so just hash the entire box
            let hash_range = vec![HashRange::new(
                box_info.start().saturating_add(MDAT_EXCLUSION_SIZE),
                box_info.size().saturating_sub(MDAT_EXCLUSION_SIZE),
            )];
            let leaf_hash = hash_stream_by_alg(alg, reader, Some(hash_range), false)?;
            leaves.push(crate::utils::merkle::MerkleNode(leaf_hash));
        }

        // build the Merkle tree
        Ok(C2PAMerkleTree::from_leaves(leaves, alg, false))
    }

    // save desired Merkle tree row
    // create a MerkleMap for a specific range of mdat box
    pub(crate) fn create_merkle_map_for_mdat_box(
        &self,
        reader: &mut dyn ReadSeek,
        box_info: &BoxInfoLite,
        merkle_map: &mut MerkleMap,
        max_proofs: usize,
    ) -> crate::Result<Vec<Vec<u8>>> {
        // build the Merkle tree
        let m_tree = self.create_merkle_tree_for_merkle_map(reader, box_info, merkle_map)?;
        let proofs = Self::merkle_map_from_tree(&m_tree, merkle_map, max_proofs)?;

        // convert the cbor Vecs to BMFF UUID boxes
        Ok(proofs
            .iter()
            .map(|cbor_data| {
                let mut uuid_box_data: Vec<u8> = Vec::with_capacity(cbor_data.len() + 32);
                crate::asset_handlers::bmff_io::write_c2pa_box(
                    &mut uuid_box_data,
                    &[],
                    crate::asset_handlers::bmff_io::MERKLE,
                    cbor_data,
                    0,
                )
                .unwrap_or_default(); // this cannot fail unless the vec allocation above fails
                uuid_box_data
            })
            .collect())
    }

    /// Fill `merkle_map` from `m_tree` with the stored tree row and the leaf count,
    /// and return the payload of each Merkle proof box, padded to one length. There
    /// are none when the leaves themselves are stored. A tree built from any leaves
    /// of the same number and hash length has the same shape, and so the same sizes.
    pub(crate) fn merkle_map_from_tree(
        m_tree: &C2PAMerkleTree,
        merkle_map: &mut MerkleMap,
        max_proofs: usize,
    ) -> crate::Result<Vec<Vec<u8>>> {
        let tree_row = Self::store_merkle_row(m_tree, merkle_map, max_proofs);

        // if we are storing the leaves there is no need to generate UUID boxes
        if tree_row == 0 {
            return Ok(Vec::new());
        }

        // the BmffMerkleMap of each leaf, with the proof hashes
        let mut uuid_boxes = Vec::new();
        for location in 0..m_tree.leaves.len() {
            uuid_boxes.push(Self::merkle_proof_payload(
                m_tree,
                merkle_map.unique_id,
                merkle_map.local_id,
                location,
                max_proofs,
            )?);
        }

        // pad the uuid boxes  with zeros to the same length as the longest box per the spec
        let max_length = uuid_boxes.iter().map(|b| b.len()).max().unwrap_or(0);
        for uuid_box in &mut uuid_boxes {
            if uuid_box.len() < max_length {
                uuid_box.resize(max_length, 0);
            }
        }

        Ok(uuid_boxes)
    }

    /// Store the tree row `max_proofs` rows above the leaves (or the root, if there
    /// are fewer) and the leaf count in `merkle_map`. Returns the row's index, which
    /// is 0 when the leaves themselves are stored.
    pub(crate) fn store_merkle_row(
        m_tree: &C2PAMerkleTree,
        merkle_map: &mut MerkleMap,
        max_proofs: usize,
    ) -> usize {
        let tree_row = std::cmp::min(max_proofs, m_tree.layers.len() - 1);
        merkle_map.hashes = VecByteBuf(
            m_tree.layers[tree_row]
                .iter()
                .map(|node| ByteBuf::from(node.0.clone()))
                .collect(),
        );
        merkle_map.count = m_tree.leaves.len(); // number of leaves
        tree_row
    }

    /// The payload of the Merkle proof box of leaf `location` of `m_tree`: its
    /// `BmffMerkleMap`, with the proof hashes unless there are none.
    pub(crate) fn merkle_proof_payload(
        m_tree: &C2PAMerkleTree,
        unique_id: usize,
        local_id: usize,
        location: usize,
        max_proofs: usize,
    ) -> crate::Result<Vec<u8>> {
        let proof = m_tree.get_proof_by_index(location, max_proofs)?;
        let bmff_mm = BmffMerkleMap {
            unique_id,
            local_id,
            location,
            hashes: (!proof.is_empty())
                .then(|| VecByteBuf(proof.into_iter().map(ByteBuf::from).collect())),
        };
        c2pa_cbor::to_vec(&bmff_mm).map_err(|err| Error::AssertionEncoding(err.to_string()))
    }

    // validate the MerkleMap for the mdat box
    pub(crate) fn validate_merkle_maps_mdat_boxes(
        &self,
        reader: &mut dyn ReadSeek,
        c2pa_boxes: &BmffLayout,
    ) -> crate::Result<()> {
        let ranges = self.mdat_hash_ranges(c2pa_boxes)?;
        self.validate_mdat_hashes(c2pa_boxes, &ranges, |alg, range| {
            hash_stream_by_alg(alg, reader, Some(vec![range.clone()]), false)
        })
    }

    fn mdat_hash_ranges(&self, c2pa_boxes: &BmffLayout) -> crate::Result<Vec<Vec<HashRange>>> {
        self.mdat_hash_ranges_with_limit(c2pa_boxes, |_| Ok(()))
    }

    fn mdat_hash_ranges_with_limit<F>(
        &self,
        c2pa_boxes: &BmffLayout,
        mut reserve_leaves: F,
    ) -> crate::Result<Vec<Vec<HashRange>>>
    where
        F: FnMut(u64) -> crate::Result<()>,
    {
        let mm_vec = self
            .merkle()
            .ok_or_else(|| Error::HashMismatch("merkle property is required".to_string()))?;

        // make sure there are not completing MerkleMap block types
        if mm_vec
            .iter()
            .any(|mm| mm.fixed_block_size.is_some() && mm.variable_block_sizes.is_some())
        {
            return Err(Error::C2PAValidation(
                "MerkleMap block type must be either fixed or variable or both none".to_string(),
            ));
        }

        // build map of uniqueId and localId to mdat hash ranges
        let mdats = || c2pa_boxes.box_infos.iter().filter(|bi| bi.path == "mdat");
        // Positional list: `mdat_ranges[i]` holds the hash ranges for the i-th
        // mdat box, paired with the i-th signed MerkleMap. This must stay an
        // ordered Vec, never a HashMap: driving the MerkleMap-to-mdat pairing
        // off unspecified HashMap iteration order let a keyless attacker swap
        // two equal-size mdat payloads and still validate as trusted.
        let mut mdat_ranges: Vec<Vec<HashRange>> = Vec::new();

        // there should be one MerkeMap per mdat
        if mdats().count() != mm_vec.len() {
            return Err(Error::HashMismatch(
                "number of MerkleMaps does not match number of mdat boxes".to_string(),
            ));
        }

        // Per the C2PA spec exclusion list requirements, mdat boxes always exclude exactly 16
        // bytes from the start regardless of whether the box uses standard (8-byte) or
        // large-size (16-byte) encoding.
        // saturating_sub guards against underflow when box_info.size() < MDAT_EXCLUSION_SIZE.
        const MDAT_EXCLUSION_SIZE: u64 = 16;

        // find the hash ranges for each mdat
        for (box_info, merkle_map) in mdats().zip(mm_vec) {
            if let Some(fixed_block_size) = merkle_map.fixed_block_size {
                let mut block_start = box_info.start().saturating_add(MDAT_EXCLUSION_SIZE);
                let mut bytes_left = box_info.size().saturating_sub(MDAT_EXCLUSION_SIZE);

                // sanity check that fixed_block_size is greater than 0
                if fixed_block_size <= 1 {
                    return Err(Error::HashMismatch(
                        "fixed block size must be positive integer".to_string(),
                    ));
                }

                let num_leaves = bytes_left.div_ceil(fixed_block_size);
                self.check_merkle_leaf_memory(num_leaves, merkle_map)?;
                reserve_leaves(num_leaves)?;

                let mut hash_ranges = Vec::new();
                while bytes_left > 0 {
                    let leaf_length = std::cmp::min(bytes_left, fixed_block_size);
                    hash_ranges.push(HashRange::new(block_start, leaf_length));

                    bytes_left -= leaf_length;
                    block_start += leaf_length;
                }
                mdat_ranges.push(hash_ranges);
            } else if let Some(variable_block_sizes) = &merkle_map.variable_block_sizes {
                let mut block_start = box_info.start().saturating_add(MDAT_EXCLUSION_SIZE);

                // make sure variable_block_sizes == length of the box
                if box_info.size().saturating_sub(MDAT_EXCLUSION_SIZE)
                    != variable_block_sizes
                        .iter()
                        .try_fold(0u64, |sum, size| sum.checked_add(*size))
                        .ok_or_else(|| {
                            Error::C2PAValidation(
                                "variable block sizes does not match mdat box size".to_string(),
                            )
                        })?
                {
                    return Err(Error::C2PAValidation(
                        "variable block sizes does not match mdat box size".to_string(),
                    ));
                }

                let num_leaves = variable_block_sizes.len() as u64;
                self.check_merkle_leaf_memory(num_leaves, merkle_map)?;
                reserve_leaves(num_leaves)?;

                let mut hash_ranges = Vec::new();
                for block_size in variable_block_sizes {
                    hash_ranges.push(HashRange::new(block_start, *block_size));
                    block_start += block_size;
                }
                mdat_ranges.push(hash_ranges);
            } else {
                // only one leaf, so just hash the entire box
                reserve_leaves(1)?;
                mdat_ranges.push(vec![HashRange::new(
                    box_info.start().saturating_add(MDAT_EXCLUSION_SIZE),
                    box_info.size().saturating_sub(MDAT_EXCLUSION_SIZE),
                )]);
            }
        }

        if mm_vec.len() != mdat_ranges.len() {
            return Err(Error::HashMismatch(
                "number of MerkleMaps does not match number of mdat boxes".to_string(),
            ));
        }

        Ok(mdat_ranges)
    }

    fn validate_mdat_hashes<F>(
        &self,
        c2pa_boxes: &BmffLayout,
        mdat_ranges: &[Vec<HashRange>],
        mut hash_range: F,
    ) -> crate::Result<()>
    where
        F: FnMut(&str, &HashRange) -> crate::Result<Vec<u8>>,
    {
        let mm_vec = self
            .merkle()
            .ok_or_else(|| Error::HashMismatch("merkle property is required".to_string()))?;

        // if no BmffMerkleMaps try to check directly against MerkleMap
        if c2pa_boxes.bmff_merkle.is_empty() {
            // Pair positionally: the i-th signed MerkleMap is checked against
            // the i-th mdat box's bytes. Zipping two ordered Vecs keeps this
            // deterministic (a prior HashMap `.values()` zip did not).
            for (mm, ranges) in mm_vec.iter().zip(mdat_ranges.iter()) {
                let alg = match &mm.alg {
                    Some(a) => a,
                    None => self
                        .alg()
                        .ok_or(Error::HashMismatch("alg is required".to_string()))?,
                };

                // the number of MM entries should match the number of ranges
                if ranges.len() != mm.count {
                    return Err(Error::C2PAValidation(
                        "number of leaves does not match the MerkleMap count".to_string(),
                    ));
                }

                // Root-only storage: mm.hashes contains exactly the Merkle root.
                // Re-build the tree from all chunk hashes and compare the root directly.
                if mm.hashes.len() == 1 && mm.count > 1 {
                    let leaves: Vec<MerkleNode> = ranges
                        .iter()
                        .map(|range| hash_range(alg, range).map(MerkleNode))
                        .collect::<crate::Result<Vec<_>>>()?;
                    let computed_tree = C2PAMerkleTree::from_leaves(leaves, alg, false);
                    let computed_root = computed_tree
                        .layers
                        .last()
                        .and_then(|l| l.first())
                        .map(|n| n.0.as_slice())
                        .ok_or_else(|| {
                            Error::HashMismatch("empty Merkle tree during verification".to_string())
                        })?;
                    if !mm.hash_check(0, computed_root) {
                        return Err(Error::HashMismatch(
                            "Merkle root hash did not match".to_string(),
                        ));
                    }
                } else {
                    for (range_index, range) in ranges.iter().enumerate() {
                        let hash = hash_range(alg, range)?;
                        if !mm.check_merkle_tree(alg, &hash, range_index, &None) {
                            return Err(Error::HashMismatch(
                                "chunk hash did not match".to_string(),
                            ));
                        }
                    }
                }
            }
        } else {
            // else case build the leaves from UUID boxes

            let bmff_merkle_maps =
                self.merkle_groups(&c2pa_boxes.bmff_merkle, &c2pa_boxes.bmff_merkle_box_infos)?;

            if mm_vec.len() != bmff_merkle_maps.len() {
                return Err(Error::HashMismatch(
                    "number of MerkleMaps does not match number of mdat boxes".to_string(),
                ));
            }

            // Validate each signed MerkleMap against the mdat box it covers.
            // The pairing is positional (the i-th MerkleMap covers the i-th
            // mdat box, i.e. `mdat_ranges[i]`) and the proof-box group is
            // looked up by the map's own `local_id`. Both associations must be
            // deterministic: driving them off HashMap iteration order let a
            // keyless attacker swap two equal-size mdat payloads (and their
            // proof boxes) and still validate as trusted.
            for (mm_index, current_mm) in mm_vec.iter().enumerate() {
                let ranges = &mdat_ranges[mm_index];
                let (bmff_mm, bmff_mm_infos) =
                    bmff_merkle_maps.get(&current_mm.local_id).ok_or_else(|| {
                        Error::HashMismatch(
                            "no Merkle proof boxes for MerkleMap local_id".to_string(),
                        )
                    })?;

                let alg = match &current_mm.alg {
                    Some(a) => a,
                    None => self
                        .alg()
                        .ok_or(Error::HashMismatch("alg is required".to_string()))?,
                };

                // the number of BmffMerkleMap entries must match the number of hash ranges
                if ranges.len() != bmff_mm.len() {
                    return Err(Error::HashMismatch(
                        "number of hash ranges does not match BmffMerkleMap count".to_string(),
                    ));
                }

                // reject mdat chunks whose auxiliary proof boxes have been
                // reordered relative to their declared Merkle leaf location
                Self::verify_sequential_merkle_locations(bmff_mm, bmff_mm_infos)?;

                // check all the ranges in this for this mdat
                for (range_index, range) in ranges.iter().enumerate() {
                    // hash the entire fragment minus exclusions
                    let hash = hash_range(alg, range)?;

                    // check MerkleMap for the hash
                    if !current_mm.check_merkle_tree(
                        alg,
                        &hash,
                        bmff_mm[range_index].location,
                        &bmff_mm[range_index].hashes,
                    ) {
                        return Err(Error::HashMismatch("chunk hash did not match".to_string()));
                    }
                }
            }
        }

        Ok(())
    }
}

impl AssertionCbor for BmffHash {}

//impl AssertionJson for BmffHash {}

impl AssertionBase for BmffHash {
    const LABEL: &'static str = Self::LABEL;
    const VERSION: Option<usize> = Some(ASSERTION_CREATION_VERSION);

    // adjust write version if this has version
    fn version(&self) -> Option<usize> {
        Some(self.bmff_version)
    }

    fn to_assertion(&self) -> crate::error::Result<Assertion> {
        // make sure there are no incompatible fields
        if let Some(merkle) = self.merkle() {
            for mm in merkle {
                if self.bmff_version < 3
                    && (mm.variable_block_sizes.is_some() || mm.fixed_block_size.is_some())
                {
                    return Err(Error::VersionCompatibility(
                        "Use feature that is too new for this version of BMFF Hash".to_string(),
                    ));
                }
            }
        }

        Self::to_cbor_assertion(self)
    }

    fn from_assertion(assertion: &Assertion) -> crate::error::Result<Self> {
        let mut bmff_hash = Self::from_cbor_assertion(assertion)?;
        bmff_hash.set_bmff_version(assertion.get_ver());

        Ok(bmff_hash)
    }
}

#[cfg(feature = "unstable_asset_io")]
mod asset_io_binding;

#[cfg(feature = "unstable_asset_io")]
mod asset_io_verification;

#[cfg(test)]
mod bmff_hash_tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::unwrap_used)]

    use std::io::Cursor;

    use super::*;

    /// `set_default_exclusions` (no args) must keep excluding `/free`/`/skip`,
    /// matching its existing, documented default behavior.
    #[test]
    fn set_default_exclusions_excludes_free_and_skip() {
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        let exclusions = bmff_hash.set_default_exclusions();
        assert!(exclusions.iter().any(|e| e.xpath == "/free"));
        assert!(exclusions.iter().any(|e| e.xpath == "/skip"));
    }

    /// `set_default_exclusions_with_options` with the setting off must omit
    /// `/free`/`/skip` from the exclusion list, so their content is folded
    /// into the hash.
    #[test]
    fn set_default_exclusions_with_options_false_keeps_free_and_skip_hashed() {
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        let mut settings = Settings::default();
        settings.builder.bmff_hash_exclude_free_and_skip_boxes = false;
        let exclusions = bmff_hash.set_default_exclusions_with_options(&settings);
        assert!(!exclusions.iter().any(|e| e.xpath == "/free"));
        assert!(!exclusions.iter().any(|e| e.xpath == "/skip"));
        // Other mandatory exclusions are unaffected.
        assert!(exclusions.iter().any(|e| e.xpath == "/ftyp"));
        assert!(exclusions.iter().any(|e| e.xpath == "/mfra"));
    }

    fn small_mdat_box_info() -> BoxInfoLite {
        // A standard BMFF mdat box with an 8-byte header and no payload (size = 8).
        // The C2PA spec exclusion always skips 16 bytes; saturating_sub handles the case
        // where size < 16 without integer underflow.
        BoxInfoLite {
            path: "mdat".to_string(),
            offset: 0,
            size: 8,
        }
    }

    fn minimal_merkle_map() -> MerkleMap {
        MerkleMap {
            alg: Some("sha256".to_string()),
            unique_id: 0,
            local_id: 0,
            count: 1,
            init_hash: None,
            hashes: VecByteBuf(vec![]),
            fixed_block_size: None,
            variable_block_sizes: None,
        }
    }

    /// Verifies that a small mdat box (size < 16) does not cause integer underflow.
    /// The function should return without panicking; the empty payload yields one leaf
    /// hashing zero bytes.
    #[test]
    fn test_create_merkle_tree_no_underflow_for_small_mdat_box() {
        let bmff_hash = BmffHash::new("test", "sha256", None);
        let box_info = small_mdat_box_info();
        let mut merkle_map = minimal_merkle_map();
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; 64]));

        // Must not panic or arithmetic-overflow regardless of the result.
        let _ = bmff_hash.create_merkle_tree_for_merkle_map(
            reader.as_mut(),
            &box_info,
            &mut merkle_map,
        );
    }

    fn bmff_hash_with_subsets(subsets: Vec<SubsetMap>) -> BmffHash {
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        let mut exclusion = ExclusionsMap::new("/mdat".to_owned());
        exclusion.subset = Some(subsets);
        bmff_hash.add_exclusions(&mut vec![exclusion]);
        bmff_hash
    }

    /// Regression: `offset` and `length` are attacker-controlled `u64`s from
    /// CBOR. When `offset + length` overflows `u64`, `verify_self` used to panic
    /// with "attempt to add with overflow" (process abort, exit 101) while
    /// validating a crafted BmffHash assertion — no valid signature required.
    /// It must now surface a validation error instead of crashing.
    #[test]
    fn verify_self_rejects_subset_offset_length_overflow() {
        let bmff_hash = bmff_hash_with_subsets(vec![
            // offset + length overflows u64
            SubsetMap {
                offset: 100,
                length: u64::MAX,
            },
            SubsetMap {
                offset: 200,
                length: 0,
            },
        ]);

        assert!(
            matches!(bmff_hash.verify_self(), Err(Error::C2PAValidation(_))),
            "overflowing subset must be rejected as malformed, not panic",
        );
    }

    /// A genuine (non-overflowing) overlap must still be rejected — the fix must
    /// not weaken the existing overlap check.
    #[test]
    fn verify_self_rejects_overlapping_subsets() {
        let bmff_hash = bmff_hash_with_subsets(vec![
            // ends at 30, past the next subset's offset (20) → overlap
            SubsetMap {
                offset: 0,
                length: 30,
            },
            SubsetMap {
                offset: 20,
                length: 5,
            },
        ]);

        assert!(matches!(
            bmff_hash.verify_self(),
            Err(Error::C2PAValidation(_))
        ));
    }

    /// Positive: valid ordered, non-overlapping subsets must still pass — the fix
    /// must not over-reject legitimate assertions.
    #[test]
    fn verify_self_accepts_valid_non_overlapping_subsets() {
        let bmff_hash = bmff_hash_with_subsets(vec![
            SubsetMap {
                offset: 0,
                length: 10,
            },
            SubsetMap {
                offset: 20,
                length: 5,
            },
        ]);

        bmff_hash
            .verify_self()
            .expect("valid non-overlapping subsets must pass verify_self");
    }

    fn make_bmff_merkle_entries(count: usize) -> Vec<BmffMerkleMap> {
        (0..count)
            .map(|i| BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: i,
                hashes: None,
            })
            .collect()
    }

    fn make_bmff_hash_with_count(count: usize) -> BmffHash {
        let mut merkle_map = minimal_merkle_map();
        merkle_map.count = count;
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        bmff_hash.set_merkle(vec![merkle_map]);
        bmff_hash
    }

    // Fabricates ascending-offset box infos, one per `BmffMerkleMap`, matching
    // the physical position the real parser would have recorded in
    // `bmff_merkle_box_infos` for boxes appearing in the given vec order.
    fn sequential_merkle_box_infos(len: usize) -> Vec<BoxInfoLite> {
        (0..len)
            .map(|i| BoxInfoLite {
                path: "uuid".to_string(),
                offset: i as u64 * 16,
                size: 16,
            })
            .collect()
    }

    fn make_c2pa_boxes(bmff_merkle: Vec<BmffMerkleMap>) -> BmffLayout {
        let bmff_merkle_box_infos = sequential_merkle_box_infos(bmff_merkle.len());
        BmffLayout {
            bmff_merkle,
            bmff_merkle_box_infos,
            box_infos: vec![small_mdat_box_info()],
        }
    }

    /// Verifies that a MerkleMap whose `count` exceeds the number of BmffMerkleMap entries
    /// returns a HashMismatch error instead of panicking via Vec::split_off.
    #[test]
    fn test_split_bmff_merkle_map_count_exceeds_entries_no_panic() {
        let bmff_hash = make_bmff_hash_with_count(2);
        let c2pa_boxes = make_c2pa_boxes(make_bmff_merkle_entries(1));
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; 64]));
        let result = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
        assert!(matches!(result, Err(Error::HashMismatch(_))));
    }

    /// Sanity check: count == number of BmffMerkleMap entries does not panic.
    #[test]
    fn test_split_bmff_merkle_map_count_equals_entries_no_panic() {
        let bmff_hash = make_bmff_hash_with_count(1);
        let c2pa_boxes = make_c2pa_boxes(make_bmff_merkle_entries(1));
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; 64]));
        // Result may be an error (hash mismatch on fake data) but must not panic.
        let _ = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
    }

    /// Sanity check: count < number of BmffMerkleMap entries does not panic.
    #[test]
    fn test_split_bmff_merkle_map_count_less_than_entries_no_panic() {
        let bmff_hash = make_bmff_hash_with_count(1);
        let c2pa_boxes = make_c2pa_boxes(make_bmff_merkle_entries(2));
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; 64]));
        // Result may be an error (hash mismatch on fake data) but must not panic.
        let _ = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
    }

    /// Builds a real (non-fabricated) two-leaf Merkle tree over two 8-byte
    /// mdat chunks, along with the honest `BmffHash` assertion and auxiliary
    /// `BmffMerkleMap` proof boxes a signer would produce for it, plus a
    /// reader over the physical asset bytes (16-byte mdat exclusion header,
    /// then chunk 0, then chunk 1).
    ///
    /// Returns `(bmff_hash, honest_bmff_merkle, honest_asset_bytes)`.
    fn bmff_merkle_reorder_fixture() -> (BmffHash, Vec<BmffMerkleMap>, Vec<u8>) {
        let alg = "sha256";
        let chunk0 = b"AAAAAAAA".to_vec();
        let chunk1 = b"BBBBBBBB".to_vec();

        let leaf0 = hash_by_alg(alg, &chunk0, None);
        let leaf1 = hash_by_alg(alg, &chunk1, None);

        let tree = C2PAMerkleTree::from_leaves(
            vec![MerkleNode(leaf0.clone()), MerkleNode(leaf1.clone())],
            alg,
            false,
        );
        let root = tree.get_root().expect("tree must have a root").clone();
        let proof0 = tree
            .get_proof_by_index(0, 10)
            .expect("proof for leaf 0 must exist");
        let proof1 = tree
            .get_proof_by_index(1, 10)
            .expect("proof for leaf 1 must exist");

        let merkle_map = MerkleMap {
            unique_id: 0,
            local_id: 0,
            count: 2,
            alg: Some(alg.to_string()),
            init_hash: None,
            hashes: VecByteBuf(vec![ByteBuf::from(root)]),
            fixed_block_size: Some(8),
            variable_block_sizes: None,
        };

        let mut bmff_hash = BmffHash::new("test", alg, None);
        bmff_hash.set_merkle(vec![merkle_map]);

        let honest_bmff_merkle = vec![
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 0,
                hashes: Some(VecByteBuf(proof0.into_iter().map(ByteBuf::from).collect())),
            },
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 1,
                hashes: Some(VecByteBuf(proof1.into_iter().map(ByteBuf::from).collect())),
            },
        ];

        // 16-byte mdat exclusion header (spec-mandated, unhashed) followed by
        // the two chunks in their honest, physical order.
        let mut honest_asset_bytes = vec![0u8; 16];
        honest_asset_bytes.extend_from_slice(&chunk0);
        honest_asset_bytes.extend_from_slice(&chunk1);

        (bmff_hash, honest_bmff_merkle, honest_asset_bytes)
    }

    fn bmff_merkle_reorder_c2pa_boxes(bmff_merkle: Vec<BmffMerkleMap>) -> BmffLayout {
        // These boxes' physical order (ascending offset) matches the order the
        // caller passes `bmff_merkle` in, exactly like the real parser records
        // `bmff_merkle_box_infos` in the order boxes are read from the file.
        let bmff_merkle_box_infos = sequential_merkle_box_infos(bmff_merkle.len());
        BmffLayout {
            bmff_merkle,
            bmff_merkle_box_infos,
            box_infos: vec![BoxInfoLite {
                path: "mdat".to_string(),
                offset: 0,
                size: 32,
            }],
        }
    }

    /// Sanity check for the fixture itself: the honest, untampered asset with
    /// its proof boxes in canonical (ascending-location) order must validate
    /// successfully. This proves the fixture is realistic, not just an
    /// artificial guard-clause trigger.
    #[test]
    fn test_validate_merkle_maps_mdat_boxes_accepts_honest_order() {
        let (bmff_hash, honest_bmff_merkle, honest_bytes) = bmff_merkle_reorder_fixture();
        let c2pa_boxes = bmff_merkle_reorder_c2pa_boxes(honest_bmff_merkle);
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(honest_bytes));

        bmff_hash
            .validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes)
            .expect("honest, untampered chunk order must validate");
    }

    /// A keyless attacker swaps two equal-sized mdat chunks together with
    /// their own auxiliary Merkle-proof UUID boxes. Each (bytes, proof) pair
    /// stays internally self-consistent — the proof still correctly
    /// reconstructs the unchanged Merkle root — so before the fix this
    /// validated as `Trusted` despite the physical byte order (and thus
    /// rendered media) having changed. The fix requires that a Merkle
    /// group's `location` values are exactly `0..len` in physical box order
    /// (per the C2PA spec's Merkle validation requirements), which this
    /// reordering violates.
    #[test]
    fn test_validate_merkle_maps_mdat_boxes_rejects_chunk_and_proof_reordering() {
        let (bmff_hash, mut honest_bmff_merkle, honest_bytes) = bmff_merkle_reorder_fixture();

        // Swap the physical byte order of the two chunks in the asset...
        let mut swapped_bytes = honest_bytes[..16].to_vec();
        swapped_bytes.extend_from_slice(&honest_bytes[24..32]); // chunk 1's bytes first
        swapped_bytes.extend_from_slice(&honest_bytes[16..24]); // then chunk 0's bytes

        // ...and move their corresponding proof boxes together with them,
        // leaving each box's own `location`/`hashes` untouched.
        honest_bmff_merkle.swap(0, 1);
        let swapped_bmff_merkle = honest_bmff_merkle;

        let c2pa_boxes = bmff_merkle_reorder_c2pa_boxes(swapped_bmff_merkle);
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(swapped_bytes));

        let result = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
        assert!(
            matches!(result, Err(Error::HashMismatch(_))),
            "chunk+proof reordering must be rejected, got {result:?}"
        );
    }

    // Two equal-size, single-leaf `mdat` boxes (scene A then scene B), each
    // with its own signed `MerkleMap` (`local_id` = positional index). The
    // Merkle root is stored directly in the map, so no auxiliary proof boxes
    // are needed and validation takes the `bmff_merkle.is_empty()` branch.
    // Returns the assertion and the honest, physically-ordered asset bytes:
    // `[16-byte mdat exclusion header][chunk_a][16-byte header][chunk_b]`.
    fn two_mdat_direct_fixture() -> (BmffHash, Vec<u8>) {
        let alg = "sha256";
        let chunk_a = b"AAAAAAAA".to_vec();
        let chunk_b = b"BBBBBBBB".to_vec();

        let mm_a = MerkleMap {
            unique_id: 0,
            local_id: 0,
            count: 1,
            alg: Some(alg.to_string()),
            init_hash: None,
            hashes: VecByteBuf(vec![ByteBuf::from(hash_by_alg(alg, &chunk_a, None))]),
            fixed_block_size: None,
            variable_block_sizes: None,
        };
        let mm_b = MerkleMap {
            unique_id: 1,
            local_id: 1,
            count: 1,
            alg: Some(alg.to_string()),
            init_hash: None,
            hashes: VecByteBuf(vec![ByteBuf::from(hash_by_alg(alg, &chunk_b, None))]),
            fixed_block_size: None,
            variable_block_sizes: None,
        };

        let mut bmff_hash = BmffHash::new("test", alg, None);
        bmff_hash.set_merkle(vec![mm_a, mm_b]);

        let mut asset = vec![0u8; 16];
        asset.extend_from_slice(&chunk_a);
        asset.extend_from_slice(&[0u8; 16]);
        asset.extend_from_slice(&chunk_b);

        (bmff_hash, asset)
    }

    fn two_mdat_c2pa_boxes() -> BmffLayout {
        BmffLayout {
            bmff_merkle: vec![],
            bmff_merkle_box_infos: vec![],
            box_infos: vec![
                BoxInfoLite {
                    path: "mdat".to_string(),
                    offset: 0,
                    size: 24,
                },
                BoxInfoLite {
                    path: "mdat".to_string(),
                    offset: 24,
                    size: 24,
                },
            ],
        }
    }

    /// Fixture sanity check: the two honest, physically-ordered mdat boxes
    /// must validate.
    #[test]
    fn test_validate_merkle_maps_two_mdat_boxes_accepts_honest_order() {
        let (bmff_hash, honest) = two_mdat_direct_fixture();
        let c2pa_boxes = two_mdat_c2pa_boxes();
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(honest));

        bmff_hash
            .validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes)
            .expect("two honest mdat boxes must validate");
    }

    /// A keyless attacker swaps the payload bodies of two equal-size `mdat`
    /// boxes, leaving every other byte -- the signed assertion included --
    /// bit-identical. Each signed `MerkleMap` is keyed to its mdat by
    /// positional index (`local_id`), so the i-th map must be checked against
    /// the i-th mdat's bytes. Before the fix the map-to-mdat pairing was
    /// driven by unspecified `HashMap` iteration order, so a reordering that
    /// re-united each signed root with its original bytes validated as
    /// trusted. The pairing is now deterministic, so the swap is always
    /// rejected.
    #[test]
    fn test_validate_merkle_maps_two_mdat_boxes_rejects_payload_swap() {
        let (bmff_hash, honest) = two_mdat_direct_fixture();

        // mdat0 payload is honest[16..24] (scene A), mdat1 payload is
        // honest[40..48] (scene B). Swap the two bodies in place.
        let mut swapped = honest.clone();
        swapped[16..24].copy_from_slice(&honest[40..48]);
        swapped[40..48].copy_from_slice(&honest[16..24]);

        let c2pa_boxes = two_mdat_c2pa_boxes();
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(swapped));

        let result = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
        assert!(
            matches!(result, Err(Error::HashMismatch(_))),
            "swapping two equal-size mdat payloads must be rejected, got {result:?}"
        );
    }

    // The same two-mdat scenario, but each mdat carries an auxiliary Merkle
    // proof UUID box, so validation takes the `bmff_merkle` (non-empty)
    // branch that looks the proof group up by `local_id`.
    fn two_mdat_proof_c2pa_boxes() -> BmffLayout {
        let mut boxes = two_mdat_c2pa_boxes();
        boxes.bmff_merkle = vec![
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 0,
                hashes: Some(VecByteBuf(vec![])),
            },
            BmffMerkleMap {
                unique_id: 1,
                local_id: 1,
                location: 0,
                hashes: Some(VecByteBuf(vec![])),
            },
        ];
        boxes.bmff_merkle_box_infos = sequential_merkle_box_infos(2);
        boxes
    }

    /// Fixture sanity check for the proof-box branch: honest order validates.
    #[test]
    fn test_validate_merkle_maps_two_mdat_boxes_with_proofs_accepts_honest_order() {
        let (bmff_hash, honest) = two_mdat_direct_fixture();
        let c2pa_boxes = two_mdat_proof_c2pa_boxes();
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(honest));

        bmff_hash
            .validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes)
            .expect("two honest mdat boxes with proof boxes must validate");
    }

    /// The payload swap on the `bmff_merkle` (proof-box) branch: the signed
    /// map's proof group is fetched by `local_id` and paired with the mdat
    /// bytes positionally, so the swap is rejected deterministically rather
    /// than depending on `HashMap` iteration order.
    #[test]
    fn test_validate_merkle_maps_two_mdat_boxes_with_proofs_rejects_payload_swap() {
        let (bmff_hash, honest) = two_mdat_direct_fixture();

        let mut swapped = honest.clone();
        swapped[16..24].copy_from_slice(&honest[40..48]);
        swapped[40..48].copy_from_slice(&honest[16..24]);

        let c2pa_boxes = two_mdat_proof_c2pa_boxes();
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(swapped));

        let result = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
        assert!(
            matches!(result, Err(Error::HashMismatch(_))),
            "swapping two equal-size mdat payloads must be rejected, got {result:?}"
        );
    }

    /// The fragmented (`moof`) call site passes the whole, unsplit `bmff_merkle`
    /// vec straight to `verify_sequential_merkle_locations` (unlike the
    /// `mdat`/timed-media call sites, which split it into per-group vectors
    /// first). This proves that calling convention is still accepted when the
    /// `BmffMerkleMap` vec itself is not in ascending-offset order but the
    /// physical box offsets (`bmff_merkle_box_infos`, as the real parser would
    /// record them) are honestly sequential -- i.e. that order is derived from
    /// `box_infos[i].offset`, not trusted from the caller's vec position. A
    /// pre-fix, index-based check (`mm.location != index`) would have
    /// incorrectly rejected this honest asset.
    #[test]
    fn verify_sequential_merkle_locations_moof_style_derives_order_from_offsets() {
        // Vec (traversal) order does not match physical (offset) order...
        let bmff_mm = vec![
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 1,
                hashes: None,
            },
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 0,
                hashes: None,
            },
        ];
        // ...but the `location: 0` box is genuinely first in the file.
        let box_infos = vec![
            BoxInfoLite {
                path: "uuid".to_string(),
                offset: 100,
                size: 16,
            },
            BoxInfoLite {
                path: "uuid".to_string(),
                offset: 0,
                size: 16,
            },
        ];

        BmffHash::verify_sequential_merkle_locations(&bmff_mm, &box_infos)
            .expect("honest physical order must be accepted regardless of vec position");
    }

    /// Companion to the above: when the boxes' true physical order (by
    /// offset) is non-sequential, it must be rejected even though nothing
    /// about the vec's own position looks wrong.
    #[test]
    fn verify_sequential_merkle_locations_moof_style_rejects_physical_reordering() {
        let bmff_mm = vec![
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 1,
                hashes: None,
            },
            BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 0,
                hashes: None,
            },
        ];
        // Physically, the `location: 1` box comes first (lower offset) and the
        // `location: 0` box comes second -- non-sequential in physical order.
        let box_infos = vec![
            BoxInfoLite {
                path: "uuid".to_string(),
                offset: 0,
                size: 16,
            },
            BoxInfoLite {
                path: "uuid".to_string(),
                offset: 100,
                size: 16,
            },
        ];

        let result = BmffHash::verify_sequential_merkle_locations(&bmff_mm, &box_infos);
        assert!(
            matches!(result, Err(Error::HashMismatch(_))),
            "non-sequential physical order must be rejected, got {result:?}"
        );
    }

    /// Verifies that a small mdat box (size < 16) does not cause integer underflow
    /// during validation.
    #[test]
    fn test_validate_merkle_maps_no_underflow_for_small_mdat_box() {
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        bmff_hash.set_merkle(vec![minimal_merkle_map()]);

        let c2pa_boxes = BmffLayout {
            bmff_merkle: Vec::new(),
            bmff_merkle_box_infos: Vec::new(),
            box_infos: vec![small_mdat_box_info()],
        };

        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; 64]));
        // Must not panic or arithmetic-overflow regardless of the result.
        let _ = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
    }

    /// Verifies that a BmffHash assertion with a CBOR-controlled MerkleMap.count smaller
    /// than the number of mdat hash ranges does not panic with an index-out-of-bounds.
    /// The function must return a HashMismatch error instead.
    #[test]
    fn test_bmff_merkle_map_count_smaller_than_ranges_no_oob_panic() {
        // MerkleMap.count=1 (attacker-controlled via CBOR) but mdat has 2 ranges
        // because fixed_block_size=32 and mdat payload = 80 - 16 exclusion = 64 bytes.
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        bmff_hash.set_merkle(vec![MerkleMap {
            alg: Some("sha256".to_string()),
            unique_id: 0,
            local_id: 0,
            count: 1,
            init_hash: None,
            hashes: VecByteBuf(vec![]),
            fixed_block_size: Some(32),
            variable_block_sizes: None,
        }]);

        let c2pa_boxes = BmffLayout {
            // Only 1 BmffMerkleMap entry (count=1), but mdat yields 2 hash ranges.
            bmff_merkle: vec![BmffMerkleMap {
                unique_id: 0,
                local_id: 0,
                location: 0,
                hashes: None,
            }],
            bmff_merkle_box_infos: sequential_merkle_box_infos(1),
            // mdat size=80: 16-byte exclusion + 64-byte payload → 2 blocks of 32 bytes each
            box_infos: vec![BoxInfoLite {
                path: "mdat".to_string(),
                offset: 0,
                size: 80,
            }],
        };

        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; 128]));
        // Must return HashMismatch rather than panic with index-out-of-bounds.
        let result = bmff_hash.validate_merkle_maps_mdat_boxes(reader.as_mut(), &c2pa_boxes);
        assert!(
            matches!(result, Err(Error::HashMismatch(_))),
            "expected HashMismatch error when BmffMerkleMap count < number of hash ranges, got {result:?}"
        );
    }

    /// Regression test: a tiny `fixed_block_size` produces enough leaves that
    /// `num_leaves * hash_size > MAX_MERKLE_LEAVES_SIZE` (32 MB). Both
    /// call sites reject with `InvalidAsset` before any hashing.
    ///
    /// SHA-512 (64 B/leaf) is used so the limit is hit at 524_289 leaves —
    /// keeping the test box size bounded at ~1 MiB instead of the
    /// ~32 MB needed at SHA-256.
    #[test]
    fn test_merkle_tree_fixed_block_size_too_small_rejected() {
        // 524_289 leaves × 64 B = 33_554_496 B > 33_554_432 B (32 MiB).
        const NUM_LEAVES: u64 = 524_289;

        // Site 1: create_merkle_tree_for_merkle_map (fixed_block_size = 1).
        let oversized_box = BoxInfoLite {
            path: "mdat".to_string(),
            offset: 0,
            size: NUM_LEAVES + 16,
        };
        let mut merkle_map = MerkleMap {
            alg: Some("sha512".to_string()),
            unique_id: 0,
            local_id: 0,
            count: 1,
            init_hash: None,
            hashes: VecByteBuf(vec![]),
            fixed_block_size: Some(1),
            variable_block_sizes: None,
        };
        let bmff_hash = BmffHash::new("test", "sha512", None);
        let mut reader: Box<dyn ReadSeek> =
            Box::new(Cursor::new(vec![0u8; (NUM_LEAVES + 16) as usize]));
        let result = bmff_hash.create_merkle_tree_for_merkle_map(
            reader.as_mut(),
            &oversized_box,
            &mut merkle_map,
        );
        assert!(
            matches!(result, Err(Error::InvalidAsset(_))),
            "expected Err(InvalidAsset) from create_merkle_tree_for_merkle_map"
        );

        // Site 2: validate_merkle_maps_mdat_boxes — guard rejects fixed_block_size <= 1
        // before reaching the memory check, so use fixed_block_size = 2 with
        // 2 * NUM_LEAVES bytes_left.
        let bytes_left = NUM_LEAVES * 2;
        let oversized_box2 = BoxInfoLite {
            path: "mdat".to_string(),
            offset: 0,
            size: bytes_left + 16,
        };
        let mut bmff_hash2 = BmffHash::new("test", "sha512", None);
        bmff_hash2.set_merkle(vec![MerkleMap {
            alg: Some("sha512".to_string()),
            unique_id: 0,
            local_id: 0,
            count: 1,
            init_hash: None,
            hashes: VecByteBuf(vec![]),
            fixed_block_size: Some(2),
            variable_block_sizes: None,
        }]);
        let c2pa_boxes2 = BmffLayout {
            bmff_merkle: Vec::new(),
            bmff_merkle_box_infos: Vec::new(),
            box_infos: vec![oversized_box2],
        };
        let mut reader2: Box<dyn ReadSeek> =
            Box::new(Cursor::new(vec![0u8; (bytes_left + 16) as usize]));
        let result2 = bmff_hash2.validate_merkle_maps_mdat_boxes(reader2.as_mut(), &c2pa_boxes2);
        assert!(
            matches!(result2, Err(Error::InvalidAsset(_))),
            "expected InvalidAsset from validate_merkle_maps_mdat_boxes, got {result2:?}"
        );
    }

    /// Regression test: a `variable_block_sizes` array large enough to push
    /// the leaf memory over the 32 MB cap is rejected with `InvalidAsset`
    /// before any hashing occurs. Uses SHA-512 (64 B/leaf), so 524_289 entries
    /// trip the limit (524_289 × 64 = 33_554_496 B > 33_554_432 B).
    #[test]
    fn test_merkle_tree_variable_block_sizes_too_many_rejected() {
        const NUM_BLOCKS: u64 = 524_289;
        let box_size = NUM_BLOCKS + 16;
        let oversized_box = BoxInfoLite {
            path: "mdat".to_string(),
            offset: 0,
            size: box_size,
        };
        let mut merkle_map = MerkleMap {
            alg: Some("sha512".to_string()),
            unique_id: 0,
            local_id: 0,
            count: 1,
            init_hash: None,
            hashes: VecByteBuf(vec![]),
            fixed_block_size: None,
            variable_block_sizes: Some(vec![1u64; NUM_BLOCKS as usize]),
        };

        let bmff_hash = BmffHash::new("test", "sha512", None);
        let mut reader: Box<dyn ReadSeek> = Box::new(Cursor::new(vec![0u8; box_size as usize]));
        let result = bmff_hash.create_merkle_tree_for_merkle_map(
            reader.as_mut(),
            &oversized_box,
            &mut merkle_map,
        );
        assert!(
            matches!(result, Err(Error::InvalidAsset(_))),
            "expected Err(InvalidAsset) for oversized variable_block_sizes in create_merkle_tree"
        );
    }

    // --- Lib-level coverage for the timed-media, track-based Merkle verify path.
    //
    // The integration suite in sdk/tests/bmff_timed_media_merkle.rs exercises
    // this end-to-end, but CI measures coverage with `cargo llvm-cov --lib`, so
    // these in-crate tests are what register the verify path. They drive
    // `verify_stream_hash` through the native sample reader with a compact
    // hand-built single-track, single-sample asset.

    fn tm_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let s = (8 + payload.len()) as u32;
        [&s.to_be_bytes()[..], fourcc.as_slice(), payload].concat()
    }

    fn tm_fullbox(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        // version 0, flags 0.
        let s = (12 + payload.len()) as u32;
        [&s.to_be_bytes()[..], fourcc.as_slice(), &[0u8; 4], payload].concat()
    }

    /// Builds a minimal single-track, single-sample timed-media MP4 and returns
    /// it with the SHA-256 root over the sample. With `with_track == false` the
    /// moov has no trak, exercising the no-tracks rejection.
    fn build_timed_media(sample: &[u8], with_track: bool) -> (Vec<u8>, Vec<u8>) {
        build_timed_media_samples(sample, with_track, &[sample.len() as u32], false)
    }

    fn build_timed_media_samples(
        sample: &[u8],
        with_track: bool,
        sizes: &[u32],
        fixed: bool,
    ) -> (Vec<u8>, Vec<u8>) {
        let ftyp = tm_box(b"ftyp", b"isom\x00\x00\x00\x00isom");

        // C2PA merkle uuid box: uuid(16) + version/flags(4) + "merkle\0" + CBOR
        // { uniqueId: 0, localId: 1, location: 0 }.
        const C2PA_UUID: [u8; 16] = [
            0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c, 0x92, 0x97, 0x58, 0x28, 0x87, 0x7e,
            0xc4, 0x81,
        ];
        let cbor: Vec<u8> = vec![
            0xa3, 0x68, b'u', b'n', b'i', b'q', b'u', b'e', b'I', b'd', 0x00, 0x67, b'l', b'o',
            b'c', b'a', b'l', b'I', b'd', 0x01, 0x68, b'l', b'o', b'c', b'a', b't', b'i', b'o',
            b'n', 0x00,
        ];
        let mut up = Vec::new();
        up.extend_from_slice(&C2PA_UUID);
        up.extend_from_slice(&[0u8; 4]);
        up.extend_from_slice(b"merkle\x00");
        up.extend_from_slice(&cbor);
        let uuid = tm_box(b"uuid", &up);

        let build_moov = |stco_offset: u32| -> Vec<u8> {
            let sample_entry = tm_box(b"c2pv", &[0u8; 8]);
            let mut stsd_p = 1u32.to_be_bytes().to_vec();
            stsd_p.extend_from_slice(&sample_entry);
            let stsd = tm_fullbox(b"stsd", &stsd_p);

            let mut stts_p = 1u32.to_be_bytes().to_vec();
            stts_p.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
            stts_p.extend_from_slice(&1000u32.to_be_bytes());
            let stts = tm_fullbox(b"stts", &stts_p);

            let mut stsc_p = 1u32.to_be_bytes().to_vec();
            stsc_p.extend_from_slice(&1u32.to_be_bytes()); // first_chunk
            stsc_p.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
            stsc_p.extend_from_slice(&1u32.to_be_bytes()); // sample_description_index
            let stsc = tm_fullbox(b"stsc", &stsc_p);

            let mut stsz_p = if fixed { sizes[0] } else { 0 }.to_be_bytes().to_vec();
            stsz_p.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
            if !fixed {
                for size in sizes {
                    stsz_p.extend_from_slice(&size.to_be_bytes());
                }
            }
            let stsz = tm_fullbox(b"stsz", &stsz_p);

            let mut stco_p = 1u32.to_be_bytes().to_vec();
            stco_p.extend_from_slice(&stco_offset.to_be_bytes());
            let stco = tm_fullbox(b"stco", &stco_p);

            let stbl = tm_box(b"stbl", &[stsd, stts, stsc, stsz, stco].concat());
            let vmhd = tm_fullbox(b"vmhd", &[0u8; 8]);
            let url = tm_fullbox(b"url ", &[]);
            let mut dref_p = 1u32.to_be_bytes().to_vec();
            dref_p.extend_from_slice(&url);
            let dref = tm_fullbox(b"dref", &dref_p);
            let dinf = tm_box(b"dinf", &dref);
            let minf = tm_box(b"minf", &[vmhd, dinf, stbl].concat());

            let mut mdhd_p = vec![0u8; 8];
            mdhd_p.extend_from_slice(&1000u32.to_be_bytes());
            mdhd_p.extend_from_slice(&0u32.to_be_bytes());
            mdhd_p.extend_from_slice(&0x55c4u16.to_be_bytes());
            mdhd_p.extend_from_slice(&0u16.to_be_bytes());
            let mdhd = tm_fullbox(b"mdhd", &mdhd_p);

            let mut hdlr_p = vec![0u8; 4];
            hdlr_p.extend_from_slice(b"vide");
            hdlr_p.extend_from_slice(&[0u8; 13]);
            let hdlr = tm_fullbox(b"hdlr", &hdlr_p);

            let mdia = tm_box(b"mdia", &[mdhd, hdlr, minf].concat());

            let mut tkhd_p = vec![0u8; 8];
            tkhd_p.extend_from_slice(&1u32.to_be_bytes()); // track_id
            tkhd_p.extend_from_slice(&[0u8; 60]);
            let tkhd = tm_fullbox(b"tkhd", &tkhd_p);

            let mvhd = tm_fullbox(b"mvhd", &[0u8; 96]);
            if with_track {
                let trak = tm_box(b"trak", &[tkhd, mdia].concat());
                tm_box(b"moov", &[mvhd, trak].concat())
            } else {
                tm_box(b"moov", &mvhd)
            }
        };

        // Two-pass: learn moov length (stco width is fixed), then set the real
        // sample offset.
        let moov_len = build_moov(0).len();
        let sample_offset = (ftyp.len() + uuid.len() + moov_len + 8) as u32;
        let moov = build_moov(sample_offset);

        let mut file = Vec::new();
        file.extend_from_slice(&ftyp);
        file.extend_from_slice(&uuid);
        file.extend_from_slice(&moov);
        file.extend_from_slice(&tm_box(b"mdat", sample));

        let root = {
            let mut h = Sha256::new();
            h.update(sample);
            h.finalize().to_vec()
        };
        (file, root)
    }

    fn tm_assertion(root: Vec<u8>, local_id: usize) -> BmffHash {
        let mut bmff_hash = BmffHash::new("test", "sha256", None);
        bmff_hash.add_exclusions(&mut vec![ExclusionsMap::new("/uuid".to_owned())]);
        bmff_hash.set_merkle(vec![MerkleMap {
            unique_id: 0,
            local_id,
            count: 1,
            alg: Some("sha256".into()),
            init_hash: None,
            hashes: VecByteBuf(vec![ByteBuf::from(root)]),
            fixed_block_size: None,
            variable_block_sizes: None,
        }]);
        bmff_hash
    }

    #[cfg(feature = "unstable_asset_io")]
    fn verify_direct(bmff_hash: &BmffHash, file: &[u8]) -> crate::Result<()> {
        let mut reader = Cursor::new(file);
        let structure = ::asset_io::containers::bmff::handler()
            .parse(&mut reader)
            .expect("parse fixture");
        bmff_hash.verify_structure_hash(
            &mut reader,
            &structure,
            Some("sha256"),
            &crate::Context::default(),
        )
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_timed_media_verifies_and_rejects_bad_samples_or_missing_tracks() {
        let (mut file, root) = build_timed_media(b"hello sample data", true);
        let hash = tm_assertion(root, 1);
        verify_direct(&hash, &file).expect("verify sample ranges through sink");
        *file.last_mut().expect("sample") ^= 1;
        assert!(matches!(
            verify_direct(&hash, &file),
            Err(Error::HashMismatch(_))
        ));
        let (file, root) = build_timed_media(b"hello sample data", false);
        assert!(matches!(
            verify_direct(&tm_assertion(root, 1), &file),
            Err(Error::HashMismatch(_))
        ));
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_timed_media_hashes_fixed_and_variable_samples_in_chunk_order() {
        for (sample, sizes, fixed) in [
            (&b"hello sample data"[..], vec![5, 0, 12], false),
            (&b"0123456789abcdef"[..], vec![4; 4], true),
        ] {
            let (file, root) = build_timed_media_samples(sample, true, &sizes, fixed);
            verify_direct(&tm_assertion(root, 1), &file)
                .expect("hash concatenated samples without reading payloads separately");
        }
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_mdat_fixed_and_variable_blocks_verify_root_and_payload_order() {
        let (mut hash, _, bytes) = bmff_merkle_reorder_fixture();
        hash.add_exclusions(&mut vec![ExclusionsMap::new("/uuid".into())]);
        let mut payload = vec![0; 8];
        payload.extend_from_slice(&bytes[16..]);
        let mut file = tm_box(b"ftyp", b"isom\x00\x00\x00\x00isom");
        file.extend_from_slice(&tm_box(b"mdat", &payload));
        verify_direct(&hash, &file).expect("fixed-block root");
        let maps = hash.merkle.as_mut().expect("maps");
        maps[0].fixed_block_size = None;
        maps[0].variable_block_sizes = Some(vec![8, 8]);
        verify_direct(&hash, &file).expect("variable-block root");
        let len = file.len();
        file[len - 16..].rotate_left(8);
        assert!(matches!(
            verify_direct(&hash, &file),
            Err(Error::HashMismatch(_))
        ));
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_mdat_rejects_aggregate_plan_before_expanding_all_leaf_ranges() {
        let mut hash = BmffHash::new("test", "sha256", None);
        hash.add_exclusions(&mut vec![ExclusionsMap::new("/uuid".into())]);
        hash.set_merkle(
            (0..2)
                .map(|local_id| MerkleMap {
                    unique_id: local_id,
                    local_id,
                    count: 20_000,
                    alg: Some("sha256".into()),
                    init_hash: None,
                    hashes: VecByteBuf(vec![ByteBuf::from(vec![0; 32])]),
                    fixed_block_size: Some(2),
                    variable_block_sizes: None,
                })
                .collect(),
        );
        // Each map is well below the existing per-map digest limit. Their
        // simultaneous range/span/index tables exceed the aggregate plan limit.
        let payload = vec![0; 40_008];
        let file = [
            tm_box(b"ftyp", b"isom\x00\x00\x00\x00isom"),
            tm_box(b"mdat", &payload),
            tm_box(b"mdat", &payload),
        ]
        .concat();
        let result = verify_direct(&hash, &file);
        assert!(
            matches!(result, Err(Error::InvalidAsset(ref message)) if message.contains("verification plan memory")),
            "expected aggregate plan rejection before hashing: {result:?}"
        );
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_file_hash_preserves_indexed_subset_offset_semantics() {
        let file = [
            tm_box(b"ftyp", b"isom\x00\x00\x00\x00isom"),
            tm_box(b"free", &[1; 16]),
            tm_box(b"free", &[2; 16]),
            tm_box(b"mdat", &[3; 16]),
        ]
        .concat();
        let mut hash = BmffHash::new("test", "sha256", None);
        let mut exclusion = ExclusionsMap::new("/free[2]".into());
        exclusion.subset = Some(vec![SubsetMap {
            offset: 0,
            length: 8,
        }]);
        hash.add_exclusions(&mut vec![exclusion]);
        hash.gen_hash_from_stream(&mut Cursor::new(&file))
            .expect("legacy subset hash");
        verify_direct(&hash, &file).expect("direct subset hash matches legacy offsets");
    }

    #[cfg(feature = "unstable_asset_io")]
    fn direct_proof_box(proof: &BmffMerkleMap) -> Vec<u8> {
        let mut bytes = Vec::new();
        crate::asset_handlers::bmff_io::write_c2pa_box(
            &mut bytes,
            &[],
            crate::asset_handlers::bmff_io::MERKLE,
            &c2pa_cbor::to_vec(proof).expect("proof CBOR"),
            0,
        )
        .expect("proof box");
        bytes
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_mdat_rejects_reordered_proof_boxes() {
        let (mut hash, proofs, bytes) = bmff_merkle_reorder_fixture();
        hash.add_exclusions(&mut vec![ExclusionsMap::new("/uuid".into())]);
        let mut payload = vec![0; 8];
        payload.extend_from_slice(&bytes[16..]);
        let prefix = [
            tm_box(b"ftyp", b"isom\x00\x00\x00\x00isom"),
            tm_box(b"mdat", &payload),
        ]
        .concat();
        let boxes: Vec<_> = proofs.iter().map(direct_proof_box).collect();
        let honest = [prefix.clone(), boxes[0].clone(), boxes[1].clone()].concat();
        verify_direct(&hash, &honest).expect("ordered proofs");
        let reordered = [prefix, boxes[1].clone(), boxes[0].clone()].concat();
        assert!(matches!(
            verify_direct(&hash, &reordered),
            Err(Error::HashMismatch(_))
        ));
    }

    #[cfg(feature = "unstable_asset_io")]
    #[test]
    fn direct_fragmented_flat_file_verifies_initialization_and_fragment() {
        let proof = BmffMerkleMap {
            unique_id: 0,
            local_id: 0,
            location: 0,
            hashes: None,
        };
        let prefix = [
            tm_box(b"ftyp", b"isom\x00\x00\x00\x00isom"),
            direct_proof_box(&proof),
        ]
        .concat();
        let start = prefix.len() as u64;
        let mut file = [
            prefix,
            tm_box(b"moof", &[]),
            tm_box(b"mdat", b"fragment payload"),
        ]
        .concat();
        let mut hash = BmffHash::new("test", "sha256", None);
        hash.add_exclusions(&mut vec![ExclusionsMap::new("/uuid".into())]);
        let exclusions = parser::exclusions(&mut Cursor::new(&file), &hash.exclusions, true)
            .expect("fragment exclusions");
        let mut init_exclusions = exclusions.clone();
        init_exclusions.push(HashRange::new(start, file.len() as u64 - start));
        let init_hash = hash_stream_by_alg(
            "sha256",
            &mut Cursor::new(&file),
            Some(init_exclusions),
            true,
        )
        .expect("initialization hash");
        let mut fragment_exclusions = exclusions;
        fragment_exclusions.push(HashRange::new(0, start));
        let fragment_hash = hash_stream_by_alg(
            "sha256",
            &mut Cursor::new(&file),
            Some(fragment_exclusions),
            true,
        )
        .expect("fragment hash");
        hash.set_merkle(vec![MerkleMap {
            unique_id: 0,
            local_id: 0,
            count: 1,
            alg: Some("sha256".into()),
            init_hash: Some(ByteBuf::from(init_hash)),
            hashes: VecByteBuf(vec![ByteBuf::from(fragment_hash)]),
            fixed_block_size: None,
            variable_block_sizes: None,
        }]);
        hash.verify_stream_hash(&mut Cursor::new(&file), None)
            .expect("legacy fragmented verification");
        verify_direct(&hash, &file).expect("direct initialization and fragment");
        *file.last_mut().expect("fragment byte") ^= 1;
        assert!(matches!(
            verify_direct(&hash, &file),
            Err(Error::HashMismatch(_))
        ));
    }

    #[test]
    fn timed_media_track_merkle_verifies() {
        let (file, root) = build_timed_media(b"hello sample data", true);
        let bmff_hash = tm_assertion(root, 1);
        let mut reader = Cursor::new(file);
        bmff_hash
            .verify_stream_hash(&mut reader, Some("sha256"))
            .expect("valid timed-media asset should verify");
    }

    #[test]
    fn timed_media_no_tracks_rejected() {
        let (file, root) = build_timed_media(b"hello sample data", false);
        let bmff_hash = tm_assertion(root, 1);
        let mut reader = Cursor::new(file);
        let err = bmff_hash
            .verify_stream_hash(&mut reader, Some("sha256"))
            .expect_err("a Merkle map with no readable track must not pass");
        assert!(
            matches!(err, Error::HashMismatch(ref m) if m == "BMFF has no tracks for timed-media Merkle verification"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn timed_media_hash_mismatch_rejected() {
        let (mut file, root) = build_timed_media(b"hello sample data", true);
        // Tamper the last sample byte after computing the root.
        *file.last_mut().unwrap() ^= 0xff;
        let bmff_hash = tm_assertion(root, 1);
        let mut reader = Cursor::new(file);
        let err = bmff_hash
            .verify_stream_hash(&mut reader, Some("sha256"))
            .expect_err("a tampered sample must not verify");
        assert!(
            matches!(err, Error::HashMismatch(_)),
            "unexpected error: {err:?}"
        );
    }

    /// A `local_id` that exceeds `u32::MAX` but truncates to a real track id
    /// (here, track 1) must not panic. Before the fix, the group built by
    /// `split_bmff_merkle_map` was keyed by the full `local_id`, while the
    /// verify loop looked it back up by the real track's `u32` id widened to
    /// `usize` - those never match once `local_id > u32::MAX`, so the
    /// panicking `HashMap` index crashed here. The data is otherwise
    /// legitimate (the sample truly hashes to `root`), so once the lookup
    /// uses the same key it was inserted under, verification just succeeds.
    ///
    /// Gated to 64-bit targets: on a 32-bit `usize` (wasm32, wasi), a value
    /// "exceeding `u32::MAX`" can't exist, and the shift below is a
    /// compile-time overflow rather than a runtime scenario to test.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn timed_media_oversized_local_id_matching_real_track_does_not_panic() {
        let (file, root) = build_timed_media(b"hello sample data", true);
        let oversized_local_id = (1usize << 32) | 1; // truncates to the real track id, 1
        let bmff_hash = tm_assertion(root, oversized_local_id);
        let mut reader = Cursor::new(file);
        bmff_hash
            .verify_stream_hash(&mut reader, Some("sha256"))
            .expect("oversized-but-consistent local_id should verify, not panic");
    }

    /// Demonstrates that a caller outside this crate's own `Store`/`Builder`
    /// orchestration can construct a fully correct BMFF hard binding using
    /// only `BmffHash`'s own public API: build the assertion, compute its
    /// Merkle tree directly from a stream, splice the resulting Merkle UUID
    /// proof boxes into the asset using the public
    /// [`BmffHash::merkle_uuid_boxes`] accessor (mirroring exactly what
    /// `Store::generate_bmff_mdat_hashes` does internally), then hash the
    /// patched asset and verify the result round-trips.
    ///
    /// This assumes the fixture's last mdat box is also the last box in the
    /// file (a common "streaming-friendly" `ftyp, moov, mdat` layout), so
    /// splicing after it doesn't shift or invalidate any later structure. A
    /// fixture with trailing boxes after the last mdat (e.g. `mfra`) would
    /// need those adjusted too — same as `Store`'s own `insert_data_at` usage.
    #[test]
    fn test_build_hard_binding_externally_with_merkle_proof_boxes() {
        use std::io::{Read, Write};

        use crate::utils::test::fixture_path;

        let path = fixture_path("video1_no_manifest.mp4");
        let mut source = std::fs::File::open(path).unwrap();

        let mut bmff_hash = BmffHash::new("jumbf manifest", "sha256", None);
        bmff_hash.set_default_exclusions();

        // Small chunk size on a real, several-hundred-KB video forces a Merkle
        // tree deep enough that, combined with the default-sized max_proofs,
        // a proof row (not just the root) must be stored as UUID boxes.
        let max_proofs = 5;
        bmff_hash
            .add_merkle_map_for_mdats(&mut source, 16, max_proofs)
            .unwrap();
        assert!(
            bmff_hash.merkle().is_some(),
            "Merkle tree should be computed"
        );

        let uuid_boxes = bmff_hash
            .merkle_uuid_boxes()
            .expect("a multi-chunk file with max_proofs > 0 should need UUID proof boxes");
        assert!(!uuid_boxes.bytes.is_empty());
        assert!(uuid_boxes.insertion_point > 0);
        // Fresh asset, no pre-existing Merkle UUID boxes to overwrite.
        assert_eq!(uuid_boxes.replacement_range, 0);

        // Verify the insertion point really is the end of the file for this
        // fixture, so splicing there doesn't shift/invalidate anything after.
        let source_len = source.metadata().unwrap().len();
        assert_eq!(
            uuid_boxes.insertion_point, source_len,
            "test fixture assumption: last mdat box must be the last box in the file"
        );

        // Splice the boxes into the asset ourselves, using only the exposed
        // getters — no crate-internal helper (e.g. `insert_data_at`) needed.
        source.rewind().unwrap();
        let mut before = vec![0u8; uuid_boxes.insertion_point as usize];
        source.read_exact(&mut before).unwrap();

        let mut patched = Cursor::new(Vec::new());
        patched.write_all(&before).unwrap();
        patched.write_all(uuid_boxes.bytes).unwrap();
        patched.rewind().unwrap();

        // Compute the flat hash over the patched asset (mdat is covered by
        // the Merkle trees, so it's excluded here via the assertion's own
        // exclusion list).
        bmff_hash.gen_hash_from_stream(&mut patched).unwrap();
        assert!(bmff_hash.hash().is_some());

        patched.rewind().unwrap();
        bmff_hash
            .verify_stream_hash(&mut patched, Some("sha256"))
            .expect("hard binding constructed via the public API should verify");
    }
}

/* we need shippable examples
#[cfg(test)]
pub mod tests {
    #![allow(clippy::expect_used)]
    #![allow(clippy::panic)]
    #![allow(clippy::unwrap_used)]

    //use tempfile::tempdir;

    //use super::*;
    use crate::utils::test::fixture_path;

    #[test]
    fn test_fragemented_mp4() {
        use crate::{
            assertions::BmffHash, asset_handlers::bmff_io::BmffIO, asset_io::AssetIO,
            status_tracker::DetailedStatusTracker, store::Store, AssertionBase,
        };

        let init_stream_path = fixture_path("dashinit.mp4");
        let segment_stream_path = fixture_path("dash1.m4s");
        let segment_stream_path10 = fixture_path("dash10.m4s");
        let segment_stream_path11 = fixture_path("dash11.m4s");


        let mut init_stream = std::fs::File::open(init_stream_path).unwrap();
        let mut segment_stream = std::fs::File::open(segment_stream_path).unwrap();
        let mut segment_stream10 = std::fs::File::open(segment_stream_path10).unwrap();
        let mut segment_stream11 = std::fs::File::open(segment_stream_path11).unwrap();


        let mut log = ();

        let bmff_io = BmffIO::new("mp4");
        let bmff_handler = bmff_io.get_reader();

        let manifest_bytes = bmff_handler.read_cai(&mut init_stream).unwrap();
        let store = Store::from_jumbf(&manifest_bytes, &mut log).unwrap();

        // get the bmff hashes
        let claim = store.provenance_claim().unwrap();
        for dh_assertion in claim.hash_assertions() {
            if dh_assertion.label_root() == BmffHash::LABEL {
                let bmff_hash = BmffHash::from_assertion(dh_assertion).unwrap();

                bmff_hash
                    .verify_stream_segment(&mut init_stream, &mut segment_stream, None)
                    .unwrap();

                bmff_hash
                    .verify_stream_segment(&mut init_stream, &mut segment_stream10, None)
                    .unwrap();

                bmff_hash
                    .verify_stream_segment(&mut init_stream, &mut segment_stream11, None)
                    .unwrap();
            }
        }
    }
}
*/
