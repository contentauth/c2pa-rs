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

//! Hard bindings over an asset-io structure or write plan.
//!
//! Each hard-binding assertion builds itself from the planned output's structure
//! ([`AssetBinding::plan_hashes`]) and reduces to a list of [`HashSpan`]s. One
//! [`SpanHasher`] sink hashes every span while the plan is executed, so the asset
//! is written and hashed in a single pass, and the digests go back to the
//! assertion ([`AssetBinding::set_hashes`]).
//! Read verification plans the same spans over a parsed structure and hashes them
//! together through [`hash_structure`], without writing or re-reading payloads.
//!
//! Nothing here names a binding. Each assertion registers a [`BindingKind`] in its
//! own module; [`BINDINGS`] only lists them in the order a default is chosen.

use ::asset_io::{
    plan::{PlanReader, WritePlan},
    ByteRange, Chunk, Item, Role, Segment, Sink, Structure,
};

use crate::{
    assertion::{Assertion, AssertionBase},
    asset_io::ReadSeek,
    claim::Claim,
    context::{Context, ProgressPhase},
    error::{Error, Result},
    maybe_send_sync::MaybeSend,
    utils::hash_utils::Hasher,
};

/// Bytes of the output to hash into one digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HashSpan {
    /// The bytes to hash.
    pub range: ByteRange,
    /// Bytes inside `range` left out of the hash: sorted, disjoint and nonadjacent.
    pub exclusions: Vec<ByteRange>,
    /// Offsets inside `range` whose big-endian 8-byte value is hashed just before
    /// the byte there (BMFF hash v2 hashes each top-level box's offset).
    pub offsets: Vec<u64>,
    /// The hash algorithm.
    pub alg: String,
}

impl HashSpan {
    /// A span hashing all of `range` with `alg`.
    pub fn new(range: ByteRange, alg: &str) -> Self {
        Self {
            range,
            exclusions: Vec::new(),
            offsets: Vec::new(),
            alg: alg.to_owned(),
        }
    }

    /// Leave `exclusions` out of the hash; they are sorted and merged.
    pub fn excluding(mut self, mut exclusions: Vec<ByteRange>) -> Result<Self> {
        normalize_ranges(&mut exclusions)?;
        self.exclusions = exclusions;
        Ok(self)
    }

    /// Hash each of `offsets` before the byte there.
    pub fn with_offsets(mut self, mut offsets: Vec<u64>) -> Self {
        offsets.sort_unstable();
        self.offsets = offsets;
        self
    }
}

/// The planned output of a write, as a binding sees it: its structure, its
/// manifest store, and its bytes, read without writing anything.
pub(crate) struct PlannedAsset<'p, 'a> {
    plan: &'p WritePlan<'a>,
    store: Option<&'p Item>,
    reader: PlanReader<'p, 'a, &'p mut dyn ReadSeek>,
}

impl<'p, 'a> PlannedAsset<'p, 'a> {
    /// The output of `plan`, whose source is `input`.
    pub fn new(plan: &'p WritePlan<'a>, input: &'p mut dyn ReadSeek) -> Result<Self> {
        Ok(Self {
            store: plan
                .structure()
                .c2pa_item()
                .map_err(crate::asset_handlers::asset_io_adapter::store_err)?,
            reader: plan.reader(input),
            plan,
        })
    }

    /// The structure of the output.
    pub fn structure(&self) -> &'p Structure {
        self.plan.structure()
    }

    /// The C2PA manifest store the output holds, if it embeds one.
    pub fn store(&self) -> Option<&'p Item> {
        self.store
    }

    /// The output's bytes. Only what is read is fetched from the source.
    pub fn reader(&mut self) -> &mut PlanReader<'p, 'a, &'p mut dyn ReadSeek> {
        &mut self.reader
    }

    /// The whole output.
    pub fn full_range(&self) -> Result<ByteRange> {
        ByteRange::new(0, self.structure().total_size()).map_err(asset_io_error)
    }
}

/// A hard-binding assertion that can bind an asset-io planned output. It is
/// held across the async signing await, so it must be `Send` where futures are.
pub(crate) trait AssetBinding: MaybeSend {
    /// The assertion as it now stands.
    fn assertion(&self) -> Result<Assertion>;

    /// Fails if this binding cannot bind an asset of this structure. Checked
    /// before anything is planned or written.
    fn check_structure(&self, structure: &Structure) -> Result<()>;

    /// Fill in the ranges this binding records for `asset`, with placeholder
    /// hashes of the final size, and return the spans to hash, in the order
    /// [`set_hashes`](Self::set_hashes) takes their digests.
    fn plan_hashes(
        &mut self,
        asset: &mut PlannedAsset<'_, '_>,
        default_alg: &str,
    ) -> Result<Vec<HashSpan>>;

    /// Store the digests of the spans [`plan_hashes`](Self::plan_hashes) returned.
    fn set_hashes(&mut self, digests: Vec<Vec<u8>>);

    /// Make the assertion exactly `len` bytes, the size it had when the store's
    /// size was fixed. A binding whose size never changes only checks it.
    fn fit_to_size(&mut self, len: usize) -> Result<()> {
        if self.assertion()?.data().len() == len {
            Ok(())
        } else {
            Err(Error::JumbfCreationError)
        }
    }

    /// Whether the hashes depend on where the manifest store is and how large it
    /// is. A binding that does not can be signed with a store of any size, such as
    /// a compressed one, without settling the store's size first.
    fn depends_on_store_size(&self) -> bool {
        true
    }

    /// The Merkle proofs, one box payload each, that belong after the last media
    /// box of the output (ISO BMFF). They have their final size from the start, as
    /// zeros, so the output can be planned. [`set_leaves`](Self::set_leaves) fills
    /// them in, and the caller patches them into the written output. `Some` even
    /// when empty, to replace the proofs the asset already has.
    fn merkle_proofs(&self) -> Option<&[Vec<u8>]> {
        None
    }

    /// The regions of `asset`, the planned output, to hash in blocks as it is
    /// written: the leaves of a Merkle tree.
    fn plan_leaves(&mut self, _asset: &PlannedAsset<'_, '_>) -> Result<Option<LeafPlan>> {
        Ok(None)
    }

    /// Store the leaf digests of the plan [`plan_leaves`](Self::plan_leaves)
    /// returned, one list per region, and complete the Merkle tree from them.
    fn set_leaves(&mut self, _leaves: LeafDigests) -> Result<()> {
        Ok(())
    }
}

/// A hard binding the caller already computed, signed unchanged as
/// `save_to_stream` signs it: nothing is hashed for it.
pub(crate) struct SuppliedBinding {
    assertion: Assertion,
    depends_on_store_size: bool,
}

impl SuppliedBinding {
    pub fn new(assertion: Assertion, depends_on_store_size: bool) -> Self {
        Self {
            assertion,
            depends_on_store_size,
        }
    }
}

impl AssetBinding for SuppliedBinding {
    fn assertion(&self) -> Result<Assertion> {
        Ok(self.assertion.clone())
    }

    fn check_structure(&self, _structure: &Structure) -> Result<()> {
        Ok(())
    }

    fn plan_hashes(
        &mut self,
        _asset: &mut PlannedAsset<'_, '_>,
        _default_alg: &str,
    ) -> Result<Vec<HashSpan>> {
        Ok(Vec::new())
    }

    fn set_hashes(&mut self, _digests: Vec<Vec<u8>>) {}

    fn depends_on_store_size(&self) -> bool {
        self.depends_on_store_size
    }
}

/// Whether `hash` holds a computed hash rather than a placeholder (empty or all
/// zeros), so its binding is signed as given.
pub(crate) fn is_computed(hash: &[u8]) -> bool {
    hash.iter().any(|&b| b != 0)
}

/// A binding, if one applies.
pub(crate) type MaybeBinding = Result<Option<Box<dyn AssetBinding>>>;

/// How one kind of hard binding is found in a claim and chosen by default. Each
/// assertion defines its own.
pub(crate) struct BindingKind {
    /// The claim's binding of this kind, if it has one, checked for what direct
    /// saving supports.
    pub from_claim: fn(&Claim) -> MaybeBinding,
    /// A new binding of this kind for a structure, using the context's settings,
    /// the claim and the default algorithm, if it is the right default.
    pub default_for: fn(&Structure, &Context, &Claim, &str) -> MaybeBinding,
}

/// Every binding direct saving supports, in the order a default is chosen: the
/// most specific first.
pub(crate) const BINDINGS: &[&BindingKind] = &[
    &crate::assertions::BmffHash::BINDING,
    &crate::assertions::BoxHash::BINDING,
    &crate::assertions::DataHash::BINDING,
];

/// The claim's hard binding, if any. More than one, or one direct saving does not
/// support, is an error.
pub(crate) fn binding_from_claim(claim: &Claim) -> MaybeBinding {
    let count = claim.hash_assertions().len();
    if count > 1 {
        return Err(Error::BadParam(
            "exactly one hard binding is supported".into(),
        ));
    }
    for kind in BINDINGS {
        if let Some(binding) = (kind.from_claim)(claim)? {
            return Ok(Some(binding));
        }
    }
    if count == 0 {
        Ok(None)
    } else {
        Err(Error::NotImplemented("unsupported hard binding".into()))
    }
}

/// The binding to use for `structure` when the claim has none.
pub(crate) fn default_binding(
    structure: &Structure,
    context: &Context,
    claim: &Claim,
    alg: &str,
) -> Result<Box<dyn AssetBinding>> {
    for kind in BINDINGS {
        if let Some(binding) = (kind.default_for)(structure, context, claim, alg)? {
            return Ok(binding);
        }
    }
    Err(Error::UnsupportedType)
}

/// An already-built [`Assertion`], to add to a claim whose binding type is only
/// known at run time.
pub(crate) struct BuiltAssertion {
    assertion: Assertion,
    label: String,
}

impl BuiltAssertion {
    pub fn new(assertion: Assertion) -> Self {
        Self {
            label: assertion.label(),
            assertion,
        }
    }
}

impl AssertionBase for BuiltAssertion {
    fn label(&self) -> &str {
        &self.label
    }

    fn to_assertion(&self) -> Result<Assertion> {
        Ok(self.assertion.clone())
    }

    fn from_assertion(assertion: &Assertion) -> Result<Self> {
        Ok(Self::new(assertion.clone()))
    }
}

/// Bytes streamed between progress reports, as the legacy hasher reports once per
/// buffer it hashes. Chunks are far smaller, so reporting each would slow large
/// assets down.
const PROGRESS_INTERVAL: u64 = 16 * 1024 * 1024;

/// Reports progress in `phase` as a plan streams through it, then passes each
/// chunk to `inner`: once at the start, once per [`PROGRESS_INTERVAL`] and once
/// at the end. A cancel or progress error stops the plan and is returned
/// unchanged by [`asset_io_error`].
pub(crate) struct ProgressSink<'c, S> {
    inner: S,
    context: &'c Context,
    phase: ProgressPhase,
    size: u64,
    step: u32,
    total: u32,
    /// The output offset whose reaching is reported next.
    next: u64,
}

impl<'c, S: Sink> ProgressSink<'c, S> {
    /// Report progress through `context` while streaming `size` bytes.
    pub fn new(inner: S, context: &'c Context, phase: ProgressPhase, size: u64) -> Self {
        let total = u32::try_from(size.div_ceil(PROGRESS_INTERVAL) + 1).unwrap_or(u32::MAX);
        Self {
            inner,
            context,
            phase,
            size,
            step: 0,
            total,
            next: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Sink> Sink for ProgressSink<'_, S> {
    fn begin(&mut self, structure: &Structure) -> ::asset_io::Result<()> {
        self.inner.begin(structure)
    }

    fn wants(&self, segment: &Segment, role: Role) -> bool {
        // Writes still need every chunk for progress, even without a hash binding.
        self.phase != ProgressPhase::VerifyingAssetHash || self.inner.wants(segment, role)
    }

    fn chunk(&mut self, chunk: Chunk<'_>) -> ::asset_io::Result<()> {
        let end = chunk.offset + chunk.data.len() as u64;
        while self.step < self.total && end >= self.next {
            self.step += 1;
            self.context
                .check_progress(self.phase.clone(), self.step, self.total)
                .map_err(::asset_io::Error::callback)?;
            self.next = (self.next + PROGRESS_INTERVAL).min(self.size);
        }
        self.inner.chunk(chunk)
    }
}

/// Hashes [`HashSpan`]s as a read or write streams through it.
pub(crate) struct SpanHasher {
    spans: Vec<SpanDigest>,
    order: Vec<usize>,
    next: usize,
    active: Vec<usize>,
}

struct SpanDigest {
    span: HashSpan,
    hasher: Option<Box<Hasher>>,
    digest: Vec<u8>,
}

impl SpanHasher {
    pub fn new(spans: Vec<HashSpan>) -> Result<Self> {
        let mut empty_hashes = std::collections::HashMap::<String, Vec<u8>>::new();
        let spans: Vec<_> = spans
            .into_iter()
            .map(|span| {
                let digest = match empty_hashes.get(&span.alg) {
                    Some(digest) => digest.clone(),
                    None => {
                        let digest = Hasher::finalize(Hasher::new(&span.alg)?);
                        empty_hashes.insert(span.alg.clone(), digest.clone());
                        digest
                    }
                };
                Ok(SpanDigest {
                    span,
                    hasher: None,
                    digest,
                })
            })
            .collect::<Result<_>>()?;
        let mut order: Vec<_> = (0..spans.len()).collect();
        order.sort_by_key(|&index| spans[index].span.range.offset());
        Ok(Self {
            spans,
            order,
            next: 0,
            active: Vec::new(),
        })
    }

    /// One digest per span, in order.
    pub fn finish(self) -> Vec<Vec<u8>> {
        self.spans
            .into_iter()
            .map(|entry| match entry.hasher {
                Some(hasher) => Hasher::finalize(*hasher),
                None => entry.digest,
            })
            .collect()
    }

    fn hash(span: &HashSpan, hasher: &mut Hasher, start: u64, data: &[u8]) {
        let end = start + data.len() as u64;
        let mut at = start;
        let first = span.exclusions.partition_point(|r| r.end() <= start);
        for range in &span.exclusions[first..] {
            if range.offset() >= end {
                break;
            }
            if at < range.offset() {
                Self::hash_with_offsets(
                    span,
                    hasher,
                    at,
                    &data[(at - start) as usize..(range.offset() - start) as usize],
                );
            }
            let excluded_end = range.end().min(end);
            let first_offset = span.offsets.partition_point(|&offset| offset < at);
            for &offset in &span.offsets[first_offset..] {
                if offset >= excluded_end {
                    break;
                }
                if offset >= range.offset() {
                    hasher.update(&offset.to_be_bytes());
                }
            }
            at = excluded_end;
        }
        if at < end {
            Self::hash_with_offsets(span, hasher, at, &data[(at - start) as usize..]);
        }
    }

    fn hash_with_offsets(span: &HashSpan, hasher: &mut Hasher, start: u64, bytes: &[u8]) {
        let end = start + bytes.len() as u64;
        let mut cursor = start;
        let first = span.offsets.partition_point(|&o| o < start);
        for &offset in &span.offsets[first..] {
            if offset >= end {
                break;
            }
            hasher.update(&bytes[(cursor - start) as usize..(offset - start) as usize]);
            hasher.update(&offset.to_be_bytes());
            cursor = offset;
        }
        hasher.update(&bytes[(cursor - start) as usize..]);
    }
}

impl Sink for SpanHasher {
    fn wants(&self, segment: &Segment, role: Role) -> bool {
        let range = match role {
            Role::Header => segment.header(),
            Role::Payload => segment.payload(),
            Role::Trailer => segment.trailer(),
        };
        let wanted = |index: &usize| {
            let span = &self.spans[*index].span;
            let start = range.offset().max(span.range.offset());
            let end = range.end().min(span.range.end());
            let first_offset = span.offsets.partition_point(|&offset| offset < start);
            let first_exclusion = span
                .exclusions
                .partition_point(|excluded| excluded.end() <= start);
            start < end
                && (span
                    .offsets
                    .get(first_offset)
                    .is_some_and(|&offset| offset < end)
                    || !span
                        .exclusions
                        .get(first_exclusion)
                        .is_some_and(|excluded| {
                            excluded.offset() <= start && excluded.end() >= end
                        }))
        };
        let end = self
            .order
            .partition_point(|&index| self.spans[index].span.range.offset() < range.end());
        self.active.iter().any(wanted) || self.order[self.next.min(end)..end].iter().any(wanted)
    }

    fn chunk(&mut self, chunk: Chunk<'_>) -> ::asset_io::Result<()> {
        self.update(chunk.offset, chunk.data)
    }
}

impl SpanHasher {
    /// Move the spans that `offset..chunk_end` reaches into `active` and retire
    /// those that end before it, without hashing anything.
    fn advance(&mut self, offset: u64, chunk_end: u64) {
        self.active.retain(|&index| {
            let entry = &mut self.spans[index];
            if entry.span.range.end() > offset {
                return true;
            }
            if let Some(hasher) = entry.hasher.take() {
                entry.digest = Hasher::finalize(*hasher);
            }
            false
        });
        while let Some(&index) = self.order.get(self.next) {
            let range = self.spans[index].span.range;
            if range.offset() >= chunk_end {
                break;
            }
            if range.end() > offset {
                self.active.push(index);
            }
            self.next += 1;
        }
    }

    /// Hash `data`, the bytes of the asset at `offset`. Bytes arrive in order.
    fn update(&mut self, offset: u64, data: &[u8]) -> ::asset_io::Result<()> {
        let chunk_end = offset + data.len() as u64;
        self.advance(offset, chunk_end);
        for &index in &self.active {
            let entry = &mut self.spans[index];
            let span = &entry.span;
            let start = offset.max(span.range.offset());
            let end = chunk_end.min(span.range.end());
            if start < end {
                let data = &data[(start - offset) as usize..(end - offset) as usize];
                let hasher = match &mut entry.hasher {
                    Some(hasher) => hasher,
                    slot @ None => slot.insert(Box::new(
                        Hasher::new(&span.alg).map_err(::asset_io::Error::callback)?,
                    )),
                };
                Self::hash(span, hasher, start, data);
            }
            if span.range.end() <= chunk_end {
                if let Some(hasher) = entry.hasher.take() {
                    entry.digest = Hasher::finalize(*hasher);
                }
            }
        }
        Ok(())
    }
}

/// Hash every span in one read of the parsed asset, skipping unneeded regions.
pub(crate) fn hash_structure(
    structure: &Structure,
    reader: &mut dyn ReadSeek,
    spans: Vec<HashSpan>,
    context: &Context,
) -> Result<Vec<Vec<u8>>> {
    for span in &spans {
        if span.range.end() > structure.total_size()
            || span
                .exclusions
                .iter()
                .any(|range| range.end() > structure.total_size())
            || span
                .offsets
                .iter()
                .any(|offset| *offset >= structure.total_size())
        {
            return Err(Error::BadParam(
                "hash range exceeds the asset length".into(),
            ));
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    if structure.total_size() >= pipelined::MIN_SIZE {
        return pipelined::hash_structure(structure, reader, spans, context);
    }
    let hasher = read_with_progress(structure, reader, SpanHasher::new(spans)?, context)?;
    Ok(hasher.finish())
}

/// Deliver the asset to `sink`, reporting [`ProgressPhase::VerifyingAssetHash`].
fn read_with_progress<S: Sink>(
    structure: &Structure,
    reader: &mut dyn ReadSeek,
    sink: S,
    context: &Context,
) -> Result<S> {
    let mut sink = ProgressSink::new(
        sink,
        context,
        ProgressPhase::VerifyingAssetHash,
        structure.total_size(),
    );
    context.check_progress(ProgressPhase::VerifyingAssetHash, 1, sink.total)?;
    sink.step = 1;
    sink.next = PROGRESS_INTERVAL.min(structure.total_size());
    structure
        .read(&mut &mut *reader, &mut sink)
        .map_err(asset_io_error)?;
    if sink.step < sink.total {
        context.check_progress(ProgressPhase::VerifyingAssetHash, sink.total, sink.total)?;
    }
    Ok(sink.into_inner())
}

/// Reading on this thread while a worker hashes what was read, as
/// `hash_stream_by_alg` does, so hashing a large asset costs about the hash alone.
#[cfg(not(target_arch = "wasm32"))]
mod pipelined {
    use std::sync::mpsc::{channel, Receiver, Sender};

    use super::*;

    /// Bytes handed to the worker at once. Reading and hashing already overlap at
    /// this size: on 128 MiB assets 256 KiB matches the legacy hasher, and 1 MiB
    /// gains about 1 ms more for three times the memory.
    const BATCH: usize = 256 * 1024;
    /// Batches allocated: one filling and the rest queued or hashing.
    const BATCHES: usize = 3;
    /// Assets smaller than this are hashed on this thread. Starting the worker and
    /// its buffers costs about 60 µs, which overlapping hides only once there is
    /// enough to read: measured, the two break even near 4 MiB, and at 8 MiB the
    /// pipeline is 5% faster, rising to 11% by 32 MiB.
    pub(super) const MIN_SIZE: u64 = 8 * 1024 * 1024;

    struct Batch {
        offset: u64,
        data: Vec<u8>,
    }

    /// Copies the bytes a read delivers into batches for the worker. It keeps a
    /// copy of the spans, unhashed, to answer [`Sink::wants`] in step with the read.
    struct Forward {
        spans: SpanHasher,
        batch_len: usize,
        batch: Batch,
        full: Sender<Batch>,
        empty: Receiver<Vec<u8>>,
    }

    fn worker_gone() -> ::asset_io::Error {
        ::asset_io::Error::callback(Error::ThreadReceiveError)
    }

    impl Forward {
        fn flush(&mut self) -> ::asset_io::Result<()> {
            if self.batch.data.is_empty() {
                return Ok(());
            }
            let next = self.empty.recv().map_err(|_| worker_gone())?;
            let batch = std::mem::replace(
                &mut self.batch,
                Batch {
                    offset: 0,
                    data: next,
                },
            );
            self.full.send(batch).map_err(|_| worker_gone())
        }
    }

    impl Sink for Forward {
        fn wants(&self, segment: &Segment, role: Role) -> bool {
            self.spans.wants(segment, role)
        }

        fn chunk(&mut self, chunk: Chunk<'_>) -> ::asset_io::Result<()> {
            self.spans
                .advance(chunk.offset, chunk.offset + chunk.data.len() as u64);
            let mut offset = chunk.offset;
            let mut data = chunk.data;
            while !data.is_empty() {
                let batch_end = self.batch.offset + self.batch.data.len() as u64;
                if !self.batch.data.is_empty()
                    && (batch_end != offset || self.batch.data.len() == self.batch_len)
                {
                    self.flush()?;
                }
                if self.batch.data.is_empty() {
                    self.batch.offset = offset;
                    self.batch.data.reserve_exact(self.batch_len);
                }
                let n = data.len().min(self.batch_len - self.batch.data.len());
                self.batch.data.extend_from_slice(&data[..n]);
                offset += n as u64;
                data = &data[n..];
            }
            Ok(())
        }
    }

    pub(super) fn hash_structure(
        structure: &Structure,
        reader: &mut dyn ReadSeek,
        spans: Vec<HashSpan>,
        context: &Context,
    ) -> Result<Vec<Vec<u8>>> {
        hash_structure_in_batches(structure, reader, spans, context, BATCH)
    }

    pub(super) fn hash_structure_in_batches(
        structure: &Structure,
        reader: &mut dyn ReadSeek,
        spans: Vec<HashSpan>,
        context: &Context,
        batch_len: usize,
    ) -> Result<Vec<Vec<u8>>> {
        let mut hasher = SpanHasher::new(spans.clone())?;
        let (full, batches) = channel::<Batch>();
        let (recycle, empty) = channel();
        for _ in 1..BATCHES {
            recycle
                .send(Vec::new())
                .map_err(|_| Error::ThreadReceiveError)?;
        }
        let forward = Forward {
            spans: SpanHasher::new(spans)?,
            batch_len: batch_len.max(1),
            batch: Batch {
                offset: 0,
                data: Vec::new(),
            },
            full,
            empty,
        };
        std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .name("c2pa-hash".to_string())
                .spawn_scoped(scope, move || -> ::asset_io::Result<SpanHasher> {
                    for mut batch in batches {
                        hasher.update(batch.offset, &batch.data)?;
                        batch.data.clear();
                        // The reader has finished or failed when nothing receives this.
                        let _ = recycle.send(batch.data);
                    }
                    Ok(hasher)
                })?;
            // Dropping the forwarder, on success or error, ends the worker's loop.
            let read = read_with_progress(structure, reader, forward, context)
                .and_then(|mut forward| forward.flush().map_err(asset_io_error));
            let hashed = worker.join().map_err(|_| Error::ThreadReceiveError)?;
            let hasher = hashed.map_err(asset_io_error)?;
            read?;
            Ok(hasher.finish())
        })
    }
}

/// The digests of the blocks of each region of a [`LeafPlan`], in order.
pub(crate) type LeafDigests = Vec<Vec<Vec<u8>>>;

/// Regions of the output to hash in consecutive blocks of one size, a digest per
/// block: the leaves of a Merkle tree. The last block of a region is whatever is
/// left of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LeafPlan {
    /// The regions, in output order and disjoint.
    pub regions: Vec<ByteRange>,
    /// The size of a full block, in bytes.
    pub block: u64,
    /// The hash algorithm.
    pub alg: String,
}

/// Hashes the blocks of a [`LeafPlan`] as a write streams through it. The output
/// arrives in order, so one hasher is open at a time however many leaves there are.
pub(crate) struct LeafHasher {
    plan: LeafPlan,
    /// The region being hashed.
    region: usize,
    /// The block being hashed, and how much of it has been.
    open: Option<(Hasher, u64)>,
    /// The digests so far, one list per region.
    leaves: LeafDigests,
}

impl LeafHasher {
    pub fn new(plan: LeafPlan) -> Result<Self> {
        if plan.block == 0 {
            return Err(Error::BadParam("Merkle block size is 0".into()));
        }
        Hasher::new(&plan.alg)?;
        Ok(Self {
            leaves: vec![Vec::new(); plan.regions.len()],
            plan,
            region: 0,
            open: None,
        })
    }

    /// The digests, one list per region.
    pub fn finish(self) -> LeafDigests {
        self.leaves
    }
}

impl Sink for LeafHasher {
    fn chunk(&mut self, chunk: Chunk<'_>) -> ::asset_io::Result<()> {
        let end = chunk.offset + chunk.data.len() as u64;
        let mut at = chunk.offset;
        while at < end {
            let Some(region) = self.plan.regions.get(self.region) else {
                break;
            };
            if region.is_empty() || at >= region.end() {
                self.region += 1;
                continue;
            }
            if at < region.offset() {
                at = region.offset().min(end);
                continue;
            }
            let stop = end.min(region.end());
            while at < stop {
                let (hasher, filled) = match self.open.take() {
                    Some(open) => open,
                    None => (
                        Hasher::new(&self.plan.alg).map_err(::asset_io::Error::callback)?,
                        0,
                    ),
                };
                let (mut hasher, mut filled) = (hasher, filled);
                let take = (self.plan.block - filled).min(stop - at);
                let from = (at - chunk.offset) as usize;
                hasher.update(&chunk.data[from..from + take as usize]);
                filled += take;
                at += take;
                if filled == self.plan.block || at == region.end() {
                    self.leaves[self.region].push(Hasher::finalize(hasher));
                } else {
                    self.open = Some((hasher, filled));
                }
            }
            if at == region.end() {
                self.region += 1;
            }
        }
        Ok(())
    }
}

/// Hashes the spans of a binding and, for a Merkle tree, its leaf blocks, in the
/// one pass of a write.
pub(crate) struct BindingHasher {
    spans: SpanHasher,
    leaves: Option<LeafHasher>,
}

impl BindingHasher {
    pub fn new(spans: Vec<HashSpan>, leaves: Option<LeafPlan>) -> Result<Self> {
        Ok(Self {
            spans: SpanHasher::new(spans)?,
            leaves: leaves.map(LeafHasher::new).transpose()?,
        })
    }

    /// The span digests, and the leaf digests if there was a plan for them.
    pub fn finish(self) -> (Vec<Vec<u8>>, Option<LeafDigests>) {
        (self.spans.finish(), self.leaves.map(LeafHasher::finish))
    }
}

impl Sink for BindingHasher {
    fn chunk(&mut self, chunk: Chunk<'_>) -> ::asset_io::Result<()> {
        self.spans.chunk(chunk)?;
        match &mut self.leaves {
            Some(leaves) => leaves.chunk(chunk),
            None => Ok(()),
        }
    }
}

/// Sort `ranges`, drop empty ones and merge those that overlap or touch.
pub(crate) fn normalize_ranges(ranges: &mut Vec<ByteRange>) -> Result<()> {
    ranges.sort_by_key(ByteRange::offset);
    let mut merged: Vec<ByteRange> = Vec::with_capacity(ranges.len());
    for range in ranges.drain(..) {
        if range.is_empty() {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if range.offset() <= last.end() {
                *last = ByteRange::new(last.offset(), last.end().max(range.end()) - last.offset())
                    .map_err(asset_io_error)?;
                continue;
            }
        }
        merged.push(range);
    }
    *ranges = merged;
    Ok(())
}

/// An asset-io error as an SDK error. A callback's own error (a progress cancel)
/// comes back unchanged.
pub(crate) fn asset_io_error(error: ::asset_io::Error) -> Error {
    match error {
        ::asset_io::Error::Io(error) => Error::IoError(error),
        ::asset_io::Error::UserCanceled => Error::OperationCancelled,
        ::asset_io::Error::Callback(error) => match error.downcast::<Error>() {
            Ok(error) => *error,
            Err(error) => Error::InvalidAsset(error.to_string()),
        },
        ::asset_io::Error::UnsupportedFormat => Error::UnsupportedType,
        ::asset_io::Error::UnsupportedFeature(feature) => {
            Error::NotImplemented(feature.to_string())
        }
        other => Error::InvalidAsset(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ::asset_io::{NullSink, Role, SegmentId};

    use super::*;
    use crate::{
        hash_utils::HashRange,
        utils::{hash_utils::hash_by_alg, test::test_context},
    };

    #[test]
    fn span_hasher_handles_chunk_boundaries_exclusions_and_spans() {
        let data: Vec<u8> = (0..40).collect();
        let ranges = [(0, 3), (7, 4), (16, 5), (29, 3)];
        let exclusions: Vec<_> = ranges
            .iter()
            .map(|&(start, len)| ByteRange::new(start, len).unwrap())
            .collect();
        let segment = SegmentId::from_index(0).unwrap();
        for alg in ["sha256", "sha384", "sha512"] {
            for chunk_size in [1, 3, 7, 40] {
                let spans = vec![
                    HashSpan::new(ByteRange::new(25, 10).unwrap(), alg),
                    HashSpan::new(ByteRange::new(0, 40).unwrap(), alg)
                        .excluding(exclusions.clone())
                        .unwrap(),
                    HashSpan::new(ByteRange::new(5, 20).unwrap(), alg),
                ];
                let mut sink = SpanHasher::new(spans).unwrap();
                for (i, chunk) in data.chunks(chunk_size).enumerate() {
                    sink.chunk(Chunk::new(
                        segment,
                        Role::Payload,
                        (i * chunk_size) as u64,
                        chunk,
                    ))
                    .unwrap();
                }
                let digests = sink.finish();
                let excluded = ranges
                    .iter()
                    .map(|&(start, len)| HashRange::new(start, len))
                    .collect();
                assert_eq!(
                    digests[1],
                    hash_by_alg(alg, &data, Some(excluded)),
                    "{alg}: chunk size {chunk_size}"
                );
                assert_eq!(digests[0], hash_by_alg(alg, &data[25..35], None), "{alg}");
                assert_eq!(digests[2], hash_by_alg(alg, &data[5..25], None), "{alg}");
            }
        }
    }

    /// Blocks and regions that straddle chunk edges are hashed as if the bytes had
    /// arrived at once, including a short last block, an empty region and bytes
    /// between regions.
    #[test]
    fn leaf_hasher_handles_chunk_boundaries_blocks_and_regions() {
        let data: Vec<u8> = (0..100).collect();
        let regions = [(4, 17), (21, 0), (30, 25), (60, 5), (70, 30)];
        let segment = SegmentId::from_index(0).unwrap();
        for alg in ["sha256", "sha512"] {
            for block in [1, 4, 5, 16, 17, 1000] {
                let expected: Vec<Vec<Vec<u8>>> = regions
                    .iter()
                    .map(|&(start, len)| {
                        data[start..start + len]
                            .chunks(block)
                            .map(|leaf| hash_by_alg(alg, leaf, None))
                            .collect()
                    })
                    .collect();
                for chunk_size in [1, 3, 7, 16, 100] {
                    let plan = LeafPlan {
                        regions: regions
                            .iter()
                            .map(|&(start, len)| ByteRange::new(start as u64, len as u64).unwrap())
                            .collect(),
                        block: block as u64,
                        alg: alg.to_owned(),
                    };
                    let mut sink = LeafHasher::new(plan).unwrap();
                    for (i, chunk) in data.chunks(chunk_size).enumerate() {
                        sink.chunk(Chunk::new(
                            segment,
                            Role::Payload,
                            (i * chunk_size) as u64,
                            chunk,
                        ))
                        .unwrap();
                    }
                    assert_eq!(
                        sink.finish(),
                        expected,
                        "{alg}: block {block}, chunk size {chunk_size}"
                    );
                }
            }
        }
    }

    #[test]
    fn leaf_hasher_rejects_a_zero_block() {
        let plan = LeafPlan {
            regions: Vec::new(),
            block: 0,
            alg: "sha256".into(),
        };
        assert!(LeafHasher::new(plan).is_err());
    }

    #[test]
    fn span_hasher_hashes_offsets_before_their_bytes() {
        let data: Vec<u8> = (0..20).collect();
        let span = HashSpan::new(ByteRange::new(0, 20).unwrap(), "sha256")
            .excluding(vec![ByteRange::new(4, 2).unwrap()])
            .unwrap()
            .with_offsets(vec![10, 0, 4]);
        let mut sink = SpanHasher::new(vec![span]).unwrap();
        for (i, chunk) in data.chunks(3).enumerate() {
            sink.chunk(Chunk::new(
                SegmentId::from_index(0).unwrap(),
                Role::Payload,
                (i * 3) as u64,
                chunk,
            ))
            .unwrap();
        }
        let mut expected = Vec::new();
        expected.extend_from_slice(&0u64.to_be_bytes());
        expected.extend_from_slice(&data[..4]);
        expected.extend_from_slice(&4u64.to_be_bytes());
        expected.extend_from_slice(&data[6..10]);
        expected.extend_from_slice(&10u64.to_be_bytes());
        expected.extend_from_slice(&data[10..]);
        assert_eq!(sink.finish()[0], hash_by_alg("sha256", &expected, None));
    }

    #[test]
    fn progress_is_reported_per_interval_not_per_chunk() {
        let steps = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = steps.clone();
        let context = test_context().with_progress_callback(move |phase, step, total| {
            seen.lock().unwrap().push((phase, step, total));
            true
        });
        let size = 2 * PROGRESS_INTERVAL + PROGRESS_INTERVAL / 2;
        let chunk = vec![0; 64 * 1024];
        let mut sink = ProgressSink::new(NullSink, &context, ProgressPhase::Writing, size);
        let mut offset = 0;
        while offset < size {
            let len = chunk.len().min((size - offset) as usize);
            sink.chunk(Chunk::new(
                SegmentId::from_index(0).unwrap(),
                Role::Payload,
                offset,
                &chunk[..len],
            ))
            .unwrap();
            offset += len as u64;
        }
        let expected: Vec<_> = (1..=4)
            .map(|step| (ProgressPhase::Writing, step, 4))
            .collect();
        assert_eq!(*steps.lock().unwrap(), expected);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn pipelined_hashing_matches_hashing_on_one_thread() {
        let bytes = include_bytes!("../../tests/fixtures/libpng-test.png");
        let structure = ::asset_io::containers::png::handler()
            .parse(&mut std::io::Cursor::new(bytes))
            .unwrap();
        let full = ByteRange::new(0, structure.total_size()).unwrap();
        let segments = structure.segments();
        // Excluding every other payload makes the read skip runs, so batches break
        // where the bytes stop being contiguous.
        let skipped: Vec<_> = segments
            .iter()
            .step_by(2)
            .map(|segment| segment.payload())
            .filter(|range| !range.is_empty())
            .collect();
        let starts: Vec<_> = segments.iter().map(|s| s.header().offset()).collect();
        let mut spans = vec![
            HashSpan::new(full, "sha256").excluding(skipped).unwrap(),
            HashSpan::new(full, "sha384").with_offsets(starts),
        ];
        spans.extend(
            segments
                .iter()
                .map(|segment| HashSpan::new(segment.header(), "sha512")),
        );
        let context = test_context();
        // Alone, the first span leaves runs no span wants; with the others, none.
        for spans in [spans[..1].to_vec(), spans.clone()] {
            let expected = read_with_progress(
                &structure,
                &mut std::io::Cursor::new(bytes),
                SpanHasher::new(spans.clone()).unwrap(),
                &context,
            )
            .unwrap()
            .finish();
            for batch_len in [1, 7, 4096, 1 << 20] {
                let digests = pipelined::hash_structure_in_batches(
                    &structure,
                    &mut std::io::Cursor::new(bytes),
                    spans.clone(),
                    &context,
                    batch_len,
                )
                .unwrap();
                assert_eq!(
                    digests,
                    expected,
                    "{} spans, batch {batch_len}",
                    spans.len()
                );
            }
        }

        let context = test_context().with_progress_callback(|_, step, _| step < 2);
        let error = pipelined::hash_structure_in_batches(
            &structure,
            &mut std::io::Cursor::new(bytes),
            spans,
            &context,
            7,
        )
        .unwrap_err();
        assert!(matches!(error, Error::OperationCancelled), "{error}");
    }

    #[test]
    fn a_progress_error_is_returned_unchanged() {
        let context = test_context().with_progress_callback(|_, _, _| false);
        let mut sink = ProgressSink::new(
            SpanHasher::new(vec![HashSpan::new(ByteRange::new(0, 4).unwrap(), "sha256")]).unwrap(),
            &context,
            ProgressPhase::Hashing,
            4,
        );
        let error = sink
            .chunk(Chunk::new(
                SegmentId::from_index(0).unwrap(),
                Role::Payload,
                0,
                &[0; 4],
            ))
            .unwrap_err();
        assert!(matches!(asset_io_error(error), Error::OperationCancelled));
    }
}
