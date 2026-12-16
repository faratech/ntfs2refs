//! Blocks of walk rows in one authenticated file of this process's own:
//! written a block at a time in ascending order of block number, and read
//! back a block at a time in any order once the file is finished. Nothing
//! but the handle that wrote a file may name it to a reader: the reader is
//! given the SHA-256 and the index the writer returned, never a path or a
//! digest from outside.
//!
//! A block is the JSON array of its rows, cut into chunks that fit a page of
//! [`crate::metadata_pages`]. Each chunk is one record, keyed by the block
//! number and the chunk number (both big-endian, so the records of a block
//! follow one another in the file). After the page format's NUL prefix,
//! tag 0 carries the original bytes and tag 1 carries a single zlib stream.
//! After the chunks come the block's independent uncompressed identities:
//! every row's native file identity (a byte that says whether the row has
//! one, and its 24 bytes), in records of the same form whose chunk numbers
//! begin at [`IDENTITIES`], so that a row's identity is read back without
//! the rows of its block. The record after them is the block's end: the
//! same block number with chunk number `u32::MAX`, and the counts of the
//! block's chunks, identity chunks, bytes and rows.
use super::super::ObjectReport;
use crate::metadata_pages::{PageBudget, Reader, Writer};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Write},
    path::Path,
};

mod codec;
pub(super) use codec::DECODER_BYTES;

const PURPOSE: [u8; 8] = *b"N2RROW04";
/// The chunk number of the record that ends a block.
const END: u32 = u32::MAX;
/// The chunk number of a block's first record of identities; the chunks of
/// its rows are numbered below it.
const IDENTITIES: u32 = 0x8000_0000;
/// The bytes of one row's identity in its block's identity records.
const IDENTITY_BYTES: usize = 25;
const KEY_BYTES: usize = 12;
/// The frame, record lengths, key, binary prefix and encoding tag in one page.
const CHUNK_OVERHEAD: u32 = 64 + 8 + KEY_BYTES as u32 + 2;
/// The smallest page that holds the longest end record and its key.
const MIN_PAGE_BYTES: u32 = 256;

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn require(ok: bool, message: impl FnOnce() -> String) -> io::Result<()> {
    if ok { Ok(()) } else { Err(invalid(message())) }
}
/// The bytes of a block's JSON in each of its chunks but the last.
fn chunk_bytes(budget: PageBudget) -> io::Result<usize> {
    budget.validate()?;
    require(budget.max_page_bytes >= MIN_PAGE_BYTES, || {
        format!(
            "a rows file needs pages of {MIN_PAGE_BYTES} bytes or more, not {}",
            budget.max_page_bytes
        )
    })?;
    Ok((budget.max_page_bytes - CHUNK_OVERHEAD) as usize)
}
fn key(block: u64, chunk: u32) -> [u8; KEY_BYTES] {
    let mut key = [0; KEY_BYTES];
    key[..8].copy_from_slice(&block.to_be_bytes());
    key[8..].copy_from_slice(&chunk.to_be_bytes());
    key
}
fn decode_key(key: &[u8]) -> Option<(u64, u32)> {
    let key: &[u8; KEY_BYTES] = key.try_into().ok()?;
    Some((
        u64::from_be_bytes(key[..8].try_into().unwrap()),
        u32::from_be_bytes(key[8..].try_into().unwrap()),
    ))
}

/// The record that ends a block.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockEnd {
    chunks: u32,
    identity_chunks: u32,
    bytes: u64,
    rows: u64,
}

/// Where each block of a rows file begins: the ordinal of its first record
/// and of its first record of identities, in ascending order of block
/// number. The original JSON length is kept with these ordinals. The
/// owner carries these 32 bytes per block from writer to reader.
#[derive(Clone, Debug, Default)]
pub(super) struct RowsFileIndex {
    blocks: Vec<BlockStart>,
    compressed: bool,
}
#[derive(Clone, Copy, Debug)]
struct BlockStart {
    block: u64,
    first_record: u64,
    identity_record: u64,
    json_bytes: u64,
}
impl RowsFileIndex {
    fn start(&self, block: u64) -> Option<BlockStart> {
        self.blocks
            .binary_search_by_key(&block, |start| start.block)
            .ok()
            .map(|at| self.blocks[at])
    }
}
/// The identities one identity record holds, in a file of `chunk_bytes`.
fn identities_per_chunk(chunk_bytes: usize) -> usize {
    (chunk_bytes / IDENTITY_BYTES).max(1)
}

/// A finished rows file: what its reader is opened with.
#[derive(Clone, Debug)]
pub(super) struct RowsFileSummary {
    /// SHA-256 of the complete file, as [`Writer::finish`] returns it.
    pub(super) sha256: String,
    pub(super) blocks: u64,
    pub(super) rows: u64,
    /// The length of the file.
    pub(super) bytes: u64,
    /// The bytes of the blocks' JSON, before they were cut into records.
    pub(super) row_bytes: u64,
    pub(super) records: u64,
    pub(super) index: RowsFileIndex,
}

pub(super) struct RowsFileWriter {
    writer: Writer,
    chunk_bytes: usize,
    // One raw record buffer, reused across chunks and blocks.
    chunk: Vec<u8>,
    encoder: Option<codec::Encoder>,
    index: RowsFileIndex,
    rows: u64,
    row_bytes: u64,
    records: u64,
    // A block that was not written to its end leaves records of a part of
    // it: the file can no longer be finished.
    poisoned: bool,
}
impl RowsFileWriter {
    /// A new file at `path`, which must not exist.
    pub(super) fn new(path: &Path, budget: PageBudget) -> io::Result<Self> {
        let chunk_bytes = chunk_bytes(budget)?;
        let mut chunk = Vec::new();
        chunk
            .try_reserve_exact(chunk_bytes + 2)
            .map_err(io::Error::other)?;
        Ok(Self {
            writer: Writer::new(path, PURPOSE, budget)?,
            chunk_bytes,
            chunk,
            encoder: None,
            index: RowsFileIndex::default(),
            rows: 0,
            row_bytes: 0,
            records: 0,
            poisoned: false,
        })
    }

    pub(super) fn encoding_workspace(&self) -> u64 {
        codec::ENCODER_BYTES + self.chunk_bytes as u64 + 2
    }

    pub(super) fn enable_compression(&mut self) -> io::Result<()> {
        self.encoder = Some(codec::Encoder::new(self.chunk_bytes)?);
        self.index.compressed = true;
        Ok(())
    }

    pub(super) fn projected_file_bytes(&self) -> io::Result<u64> {
        self.writer.projected_file_bytes()
    }

    pub(super) fn set_file_limit(&mut self, bytes: u64) -> io::Result<()> {
        self.writer.set_file_limit(bytes)
    }

    /// With no block number this measures the same encoding without
    /// changing the file, even when the raw JSON would exceed its limit.
    fn encode_chunks(
        &mut self,
        rows: &[ObjectReport],
        block: Option<u64>,
    ) -> io::Result<(u32, u64, u64)> {
        let mut sink = ChunkSink {
            writer: block.map(|number| (&mut self.writer, number)),
            encoder: self.encoder.as_mut(),
            chunk_bytes: self.chunk_bytes,
            chunk: &mut self.chunk,
            chunks: 0,
            bytes: 0,
            stored: 0,
        };
        sink.chunk.clear();
        sink.chunk.extend_from_slice(&[0, 0]);
        serde_json::to_writer(&mut sink, rows).map_err(io::Error::from)?;
        if sink.chunk.len() > 2 {
            sink.emit()?;
        }
        Ok((sink.chunks, sink.bytes, sink.stored))
    }

    /// Charging a separate page for each record covers any pending page.
    pub(super) fn measured_block_bound(&mut self, rows: &[ObjectReport]) -> io::Result<u64> {
        let (chunks, bytes, stored) = self.encode_chunks(rows, None)?;
        let identity_chunks =
            u32::try_from(rows.len().div_ceil(identities_per_chunk(self.chunk_bytes)))
                .map_err(io::Error::other)?;
        let end = BlockEnd {
            chunks,
            identity_chunks,
            bytes,
            rows: rows.len() as u64,
        };
        let end_bytes = serde_json::to_vec(&end).map_err(io::Error::other)?.len() as u64;
        let overhead = Writer::record_overhead(KEY_BYTES as u64);
        let identities = add(
            (rows.len() * IDENTITY_BYTES) as u64,
            u64::from(identity_chunks) * (overhead + 1),
        )?;
        add(
            add(add(stored, u64::from(chunks) * overhead)?, identities)?,
            overhead + end_bytes,
        )
    }

    /// Writes the rows of `block`, which may be none. A block number that is
    /// not greater than every one written before is refused, and leaves the
    /// file as it was.
    pub(super) fn write_block(&mut self, block: u64, rows: &[ObjectReport]) -> io::Result<()> {
        require(!self.poisoned, || {
            format!("the rows file is incomplete: block {block} cannot be added to it")
        })?;
        if let Some(last) = self.index.blocks.last() {
            require(last.block < block, || {
                format!(
                    "block {block} of the rows file was written after block {}",
                    last.block
                )
            })?;
        }
        self.index.blocks.try_reserve(1).map_err(io::Error::other)?;
        self.poisoned = true;
        let first_record = self.records;
        let (chunks, bytes, _) = self.encode_chunks(rows, Some(block)).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("block {block} of the rows file could not be written: {error}"),
            )
        })?;
        // Parent and hard-link lookups ask for these identities in
        // arbitrary order. Keep them and their end record off the large
        // JSON pages on either side. The measured bound already charges
        // for a page per record, including both frame and index.
        self.writer.end_record_group()?;
        let identity_record = add(first_record, u64::from(chunks))?;
        let mut identity_chunks = 0u32;
        for part in rows.chunks(identities_per_chunk(self.chunk_bytes)) {
            require(identity_chunks < END - IDENTITIES, || {
                format!("block {block} of the rows file has too many identity chunks")
            })?;
            self.chunk.clear();
            self.chunk.push(0);
            for row in part {
                match super::identity_of(row) {
                    Ok(identity) => {
                        self.chunk.push(1);
                        self.chunk.extend_from_slice(&identity);
                    }
                    Err(_) => self.chunk.extend_from_slice(&[0; IDENTITY_BYTES]),
                }
            }
            self.writer
                .push(&key(block, IDENTITIES + identity_chunks), &self.chunk)?;
            identity_chunks += 1;
        }
        let end = BlockEnd {
            chunks,
            identity_chunks,
            bytes,
            rows: rows.len() as u64,
        };
        self.writer.push(
            &key(block, END),
            &serde_json::to_vec(&end).map_err(io::Error::other)?,
        )?;
        self.writer.end_record_group()?;
        self.records = add(
            self.records,
            u64::from(end.chunks) + u64::from(end.identity_chunks) + 1,
        )?;
        self.rows = add(self.rows, end.rows)?;
        self.row_bytes = add(self.row_bytes, end.bytes)?;
        self.index.blocks.push(BlockStart {
            block,
            first_record,
            identity_record,
            json_bytes: bytes,
        });
        self.poisoned = false;
        Ok(())
    }

    /// Closes the file. It can be read from here on, and only with what this
    /// returns.
    pub(super) fn finish(self) -> io::Result<RowsFileSummary> {
        require(!self.poisoned, || {
            "the rows file is incomplete: it cannot be finished".to_owned()
        })?;
        let summary = self.writer.finish()?;
        require(summary.records == self.records, || {
            format!(
                "the rows file holds {} records where {} were written",
                summary.records, self.records
            )
        })?;
        Ok(RowsFileSummary {
            sha256: summary.sha256,
            blocks: self.index.blocks.len() as u64,
            rows: self.rows,
            bytes: summary.bytes,
            row_bytes: self.row_bytes,
            records: self.records,
            index: self.index,
        })
    }
}
fn add(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| io::Error::other("rows file count overflow"))
}

/// Cuts what serde writes of one block into chunk records.
struct ChunkSink<'a> {
    writer: Option<(&'a mut Writer, u64)>,
    encoder: Option<&'a mut codec::Encoder>,
    chunk_bytes: usize,
    chunk: &'a mut Vec<u8>,
    chunks: u32,
    bytes: u64,
    stored: u64,
}
impl ChunkSink<'_> {
    fn emit(&mut self) -> io::Result<()> {
        require(self.chunks < IDENTITIES, || {
            format!("a rows file block has more than {IDENTITIES} chunks")
        })?;
        let payload = match self.encoder.as_mut() {
            Some(encoder) => encoder.record(self.chunk)?,
            None => self.chunk.as_slice(),
        };
        self.stored = add(self.stored, payload.len() as u64)?;
        if let Some((writer, number)) = &mut self.writer {
            writer.push(&key(*number, self.chunks), payload)?;
        }
        self.chunks += 1;
        self.chunk.clear();
        self.chunk.extend_from_slice(&[0, 0]);
        Ok(())
    }
}
impl Write for ChunkSink<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let length = bytes.len();
        self.bytes = add(self.bytes, length as u64)?;
        while !bytes.is_empty() {
            let count = bytes.len().min(self.chunk_bytes + 2 - self.chunk.len());
            self.chunk.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if self.chunk.len() == self.chunk_bytes + 2 {
                self.emit()?;
            }
        }
        Ok(length)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) struct RowsFileReader {
    reader: Reader,
    chunk_bytes: usize,
    index: RowsFileIndex,
    decoder: Option<flate2::Decompress>,
    // The JSON of the block being read; kept from one block to the next.
    text: Vec<u8>,
}
impl RowsFileReader {
    /// The file at `path` that a writer finished with this `sha256` and
    /// `index`, under the budget it was written with. Any other file is
    /// refused: the whole of it is checked against the SHA-256.
    pub(super) fn open(
        path: &Path,
        sha256: &str,
        budget: PageBudget,
        index: RowsFileIndex,
    ) -> io::Result<Self> {
        let chunk_bytes = chunk_bytes(budget)?;
        let mut reader = Reader::open(path, sha256, PURPOSE, budget)?;
        // The rows keep the blocks they read back; the file itself is never
        // held in memory.
        reader.read_page_by_page();
        // Every block is one chunk or more and its end, in the writer's
        // order from the first record. Where exactly a block begins is
        // checked by the keys of its records when it is read.
        let mut previous = None;
        let mut next = 0u64;
        for start in &index.blocks {
            require(
                previous.is_none_or(|block| block < start.block)
                    && (start.first_record == 0) == previous.is_none()
                    && start.first_record >= next
                    && start
                        .first_record
                        .checked_add(2)
                        .is_some_and(|end| end <= reader.len()),
                || {
                    format!(
                        "the index of the rows file is not of this file at block {}",
                        start.block
                    )
                },
            )?;
            previous = Some(start.block);
            next = start.first_record + 2;
        }
        require(index.blocks.is_empty() == reader.is_empty(), || {
            "the index of the rows file is not of this file".to_owned()
        })?;
        Ok(Self {
            reader,
            chunk_bytes,
            decoder: index.compressed.then(|| flate2::Decompress::new(true)),
            index,
            text: Vec::new(),
        })
    }

    /// The rows of `block`, as they were written and in that order. A block
    /// that was never written is an error.
    pub(super) fn read_block(&mut self, block: u64) -> io::Result<Vec<ObjectReport>> {
        let start = self
            .index
            .start(block)
            .ok_or_else(|| invalid(format!("block {block} was never written to the rows file")))?;
        let first = start.first_record;
        let length = usize::try_from(start.json_bytes).map_err(io::Error::other)?;
        let differs = |what: &str| invalid(format!("block {block} of the rows file {what}"));
        let Self {
            reader,
            chunk_bytes,
            decoder,
            text,
            ..
        } = self;
        text.clear();
        text.try_reserve_exact(
            length
                .checked_add(1)
                .ok_or_else(|| differs("is too large"))?,
        )
        .map_err(io::Error::other)?;
        let mut chunks = 0u32;
        // The identity records passed by, which follow the rows' chunks.
        let mut identity_chunks = 0u32;
        let end = loop {
            let ordinal = add(first, u64::from(chunks) + u64::from(identity_chunks))?;
            let end = reader.with_record(ordinal, |key, payload| {
                let (of_block, chunk) =
                    decode_key(key).ok_or_else(|| differs("has a record without its key"))?;
                if of_block != block {
                    return Err(differs("is not where the index has it"));
                }
                if chunk == END {
                    return serde_json::from_slice::<BlockEnd>(payload)
                        .map(|end| Some(Some(end)))
                        .map_err(|error| differs(&format!("has no readable end: {error}")));
                }
                if chunk >= IDENTITIES {
                    // Read with `read_identities`; here only passed by.
                    if chunk != IDENTITIES + identity_chunks || chunks == 0 {
                        return Err(differs(&format!(
                            "has an identity chunk {chunk} that was not written"
                        )));
                    }
                    return Ok(Some(None));
                }
                if identity_chunks != 0 {
                    return Err(differs(&format!(
                        "has a chunk {chunk} after its identities"
                    )));
                }
                if chunk != chunks || text.len() >= length {
                    return Err(differs(&format!(
                        "has a chunk {chunk} that was not written"
                    )));
                }
                // Every decoded chunk but the last is full. Only the
                // in-memory index, never a length in the file, sizes it.
                let expected = (length - text.len()).min(*chunk_bytes);
                codec::append(decoder, payload, expected, text)
                    .map_err(|error| differs(&format!("chunk {chunk} is invalid: {error}")))?;
                Ok(None)
            })?;
            match end {
                Some(Some(end)) => break end,
                Some(None) => identity_chunks += 1,
                None => chunks += 1,
            }
        };
        if end.chunks != chunks
            || end.identity_chunks != identity_chunks
            || chunks == 0
            || end.bytes != start.json_bytes
            || end.bytes != text.len() as u64
        {
            return Err(differs("is not of the length its end records"));
        }
        let rows: Vec<ObjectReport> = serde_json::from_slice(text)
            .map_err(|error| differs(&format!("cannot be read back as rows: {error}")))?;
        if rows.len() as u64 != end.rows {
            return Err(differs("has another number of rows than its end records"));
        }
        Ok(rows)
    }

    /// The identity of every row of `block`, in the order of its rows, or
    /// none where a row has none to give: read from the block's identity
    /// records alone, without its rows.
    pub(super) fn read_identities(&mut self, block: u64) -> io::Result<Vec<Option<[u8; 24]>>> {
        let start = self
            .index
            .start(block)
            .ok_or_else(|| invalid(format!("block {block} was never written to the rows file")))?;
        let differs = |what: &str| invalid(format!("block {block} of the rows file {what}"));
        let per_chunk = identities_per_chunk(self.chunk_bytes);
        let reader = &mut self.reader;
        let mut identities: Vec<Option<[u8; 24]>> = Vec::new();
        let mut identity_chunks = 0u32;
        // Every identity record but the last is full.
        let mut last_full = true;
        let end = loop {
            let ordinal = add(start.identity_record, u64::from(identity_chunks))?;
            let end = reader.with_record(ordinal, |key, payload| {
                let (of_block, chunk) =
                    decode_key(key).ok_or_else(|| differs("has a record without its key"))?;
                if of_block != block {
                    return Err(differs("is not where the index has it"));
                }
                if chunk == END {
                    return serde_json::from_slice::<BlockEnd>(payload)
                        .map(Some)
                        .map_err(|error| differs(&format!("has no readable end: {error}")));
                }
                let raw = payload
                    .strip_prefix(&[0])
                    .filter(|raw| {
                        chunk == IDENTITIES + identity_chunks
                            && last_full
                            && !raw.is_empty()
                            && raw.len() % IDENTITY_BYTES == 0
                            && raw.len() / IDENTITY_BYTES <= per_chunk
                    })
                    .ok_or_else(|| {
                        differs(&format!(
                            "has an identity chunk {chunk} that was not written"
                        ))
                    })?;
                identities
                    .try_reserve(raw.len() / IDENTITY_BYTES)
                    .map_err(io::Error::other)?;
                for one in raw.chunks_exact(IDENTITY_BYTES) {
                    identities.push(match one[0] {
                        0 if one[1..] == [0; 24] => None,
                        1 => Some(one[1..].try_into().expect("24 bytes")),
                        _ => return Err(differs("has an identity that was not written")),
                    });
                }
                last_full = raw.len() / IDENTITY_BYTES == per_chunk;
                Ok(None)
            })?;
            match end {
                Some(end) => break end,
                None => identity_chunks += 1,
            }
        };
        if end.identity_chunks != identity_chunks || identities.len() as u64 != end.rows {
            return Err(differs(
                "has another number of identities than its end records",
            ));
        }
        Ok(identities)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::{
        CandidateReport, HardLinkObservation, InitializedRegionPages, NamedStreamReport,
        ObjectReport, sparse_stream,
    };
    use super::*;
    use crate::{
        attestation::{IoctlQuery, Query, SecurityQuery, Snapshot},
        namespace_layout,
        sparse_layout::{LogicalRange, SparseLayout},
    };

    fn snapshot(seed: u8, full: bool) -> Snapshot {
        Snapshot {
            queries: vec![
                Query {
                    class: 18,
                    bytes: vec![seed; 24],
                    native_error: None,
                },
                Query {
                    class: 48,
                    bytes: vec![],
                    native_error: Some(87),
                },
            ],
            security: vec![1, 0, 4, seed],
            security_error: None,
            kernel_security: full.then(|| SecurityQuery {
                bytes: vec![seed, 2],
                native_error: None,
            }),
            extended_attributes: None,
            extended_attributes_error: full.then(|| "no extended attributes".to_owned()),
            reparse: None,
            directory_case_sensitivity: full.then(|| Query {
                class: 23,
                bytes: vec![0; 4],
                native_error: None,
            }),
        }
    }

    fn ioctl(seed: u8, bytes: usize) -> IoctlQuery {
        IoctlQuery {
            code: 0x0009_0284,
            input: vec![seed; 16],
            bytes: (0..bytes).map(|at| (at as u8).wrapping_add(seed)).collect(),
            native_error: (bytes == 0).then_some(38),
        }
    }

    fn retrieval_proof(seed: u8) -> crate::retrieval_paging::Proof {
        crate::retrieval_paging::Proof {
            encoding: crate::retrieval_paging::ENCODING.to_owned(),
            canonical_sha256: "a".repeat(64),
            extent_count: 2,
            virtual_clusters: 9,
            pages: vec![crate::retrieval_paging::PageProof {
                input: vec![0; 8],
                response_header: [seed; 16],
                response_bytes: 48,
                native_error: None,
                response_sha256: "b".repeat(64),
            }],
        }
    }

    fn bitmap_proof(
        seed: u8,
        profile: crate::bitmap_paging::AssemblyProfile,
    ) -> crate::bitmap_paging::Proof {
        crate::bitmap_paging::Proof {
            encoding: "bitmap".to_owned(),
            cluster_count: 64,
            canonical_bitmap_sha256: "d".repeat(64),
            pages: vec![crate::bitmap_paging::PageProof {
                input: vec![0; 16],
                response_header: [seed; 16],
                response_bytes: 24,
                native_error: Some(234),
                response_sha256: "e".repeat(64),
            }],
            assembly_profile: profile,
            streaming: (profile != crate::bitmap_paging::AssemblyProfile::Legacy).then(|| {
                crate::bitmap_paging::StreamingProof {
                    bitmap_data_sha256: "f".repeat(64),
                    page_transcript_sha256: "0".repeat(64),
                    complete_page_count: 1,
                    returned_bytes: 24,
                }
            }),
        }
    }

    fn candidate(seed: u8) -> crate::bitmap_layout::Candidate {
        crate::bitmap_layout::Candidate {
            start_lcn: u64::from(seed) * 8,
            clusters: 3,
            declared_clusters: 3,
            allocated_clusters: 2,
            bitmap_sha256: "1".repeat(64),
        }
    }

    fn sparse(seed: u8) -> sparse_stream::Observation {
        let range = |offset| LogicalRange {
            offset,
            length: 4096,
        };
        sparse_stream::Observation {
            expected: SparseLayout {
                initialized_length: 4096,
                allocated: vec![range(0), range(8192)],
                holes: vec![range(4096)],
            },
            source_initialized_length: 4096,
            numeric_vdl_preservation_claimed: false,
            logical_zero_policy: "source_uninitialized_allocated_bytes_are_normalized_from_logical_zero_reads; final_full_stream_digest_required",
            layout_observation_verifies_logical_zero_bytes: false,
            actual_allocated: vec![range(0), range(8192)],
            allocation_matches: true,
            cached_regions: vec![ioctl(seed, 24)],
            storage_regions: vec![ioctl(seed, 24), ioctl(seed, 0)],
            data_storage_valid: true,
        }
    }

    /// A row with nothing optional in it and `bytes` bytes in each of its
    /// byte fields.
    fn plain_row(name: &str, seed: u8, bytes: usize) -> ObjectReport {
        let blob = |salt: u8| -> Vec<u8> {
            (0..bytes)
                .map(|at| (at as u8).wrapping_mul(31).wrapping_add(seed ^ salt))
                .collect()
        };
        ObjectReport {
            components: vec!["Users".to_owned(), name.to_owned()],
            additional_names: vec![],
            named_streams: vec![],
            sparse: None,
            before: snapshot(seed, false).into(),
            after: snapshot(seed, false).into(),
            logical_sha256: None,
            retrieval: blob(1),
            retrieval_page_proof: None,
            resident_data: false,
            cached_validity: blob(2),
            storage_validity: blob(3),
            cached_validity_pages: None,
            storage_validity_pages: None,
            integrity: blob(4),
            namespace: vec![],
            namespace_span: None,
            source_candidate: None,
            streams: blob(5),
        }
    }

    /// A row with every optional and repeated field filled.
    fn full_row(name: &str, seed: u8, bytes: usize) -> ObjectReport {
        let plain = plain_row(name, seed, bytes);
        ObjectReport {
            additional_names: vec![HardLinkObservation {
                components: vec!["Users".to_owned(), format!("{name}~1")],
                before: snapshot(seed, true),
                after: snapshot(seed, false),
                same_file_id: true,
                expected_link_count: 2,
                link_count_matches: true,
            }],
            named_streams: vec![
                NamedStreamReport {
                    name_utf16: "Zone.Identifier".encode_utf16().collect(),
                    expected_sha256: Some("2".repeat(64)),
                    before: snapshot(seed, false),
                    after: snapshot(seed, false),
                    logical_sha256: Some("2".repeat(64)),
                    retrieval: vec![seed; 5],
                    retrieval_page_proof: Some(retrieval_proof(seed)),
                    resident_data: false,
                    cached_validity: vec![1, 2],
                    storage_validity: vec![3],
                    cached_validity_pages: Some(InitializedRegionPages::for_test(
                        8192,
                        1,
                        vec![ioctl(seed, 40)],
                    )),
                    storage_validity_pages: Some(InitializedRegionPages::for_test(
                        8192,
                        2,
                        vec![ioctl(seed, 40), ioctl(seed, 0)],
                    )),
                    integrity: vec![0; 3],
                    sparse: Some(sparse(seed)),
                },
                NamedStreamReport {
                    name_utf16: vec![0xd800, 0x41],
                    expected_sha256: None,
                    before: snapshot(seed, false),
                    after: snapshot(seed, false),
                    logical_sha256: None,
                    retrieval: vec![],
                    retrieval_page_proof: None,
                    resident_data: true,
                    cached_validity: vec![],
                    storage_validity: vec![],
                    cached_validity_pages: None,
                    storage_validity_pages: None,
                    integrity: vec![],
                    sparse: None,
                },
            ],
            sparse: Some(sparse(seed.wrapping_add(1))),
            before: snapshot(seed, true).into(),
            after: snapshot(seed, true).into(),
            logical_sha256: Some("3".repeat(64)),
            retrieval_page_proof: Some(retrieval_proof(seed)),
            resident_data: true,
            cached_validity_pages: Some(InitializedRegionPages::for_test(
                4096,
                1,
                vec![ioctl(seed, 16)],
            )),
            storage_validity_pages: Some(InitializedRegionPages::for_test(
                4096,
                2,
                vec![ioctl(seed, 16)],
            )),
            namespace_span: None,
            namespace: vec![
                namespace_layout::Entry {
                    file_id: [seed; 16],
                    name_utf16: "child.txt".encode_utf16().collect(),
                    attributes: 0x20,
                },
                namespace_layout::Entry {
                    file_id: [seed.wrapping_add(1); 16],
                    name_utf16: vec![0xdc00],
                    attributes: 0x10,
                },
            ],
            source_candidate: Some(Box::new(CandidateReport {
                legacy: candidate(seed),
                metadata_inclusive: candidate(seed.wrapping_add(1)),
                legacy_page_proof: bitmap_proof(
                    seed,
                    crate::bitmap_paging::AssemblyProfile::Legacy,
                ),
                metadata_page_proof: bitmap_proof(
                    seed,
                    crate::bitmap_paging::AssemblyProfile::OneTiB,
                ),
            })),
            ..plain
        }
    }

    /// Pages far smaller than a long row, so that a block is many records.
    const BUDGET: PageBudget = PageBudget {
        max_page_bytes: 4096,
        max_records_per_page: 64,
        max_records: 1 << 20,
        max_pages: 1 << 16,
        max_file_bytes: 1 << 30,
    };

    fn json(rows: &[ObjectReport]) -> Vec<u8> {
        serde_json::to_vec(rows).unwrap()
    }

    /// The blocks of the tests' file, by block number: several rows, no
    /// row, one row longer than many pages, and a gap in the numbers.
    fn blocks() -> Vec<(u64, Vec<ObjectReport>)> {
        vec![
            (
                0,
                vec![
                    full_row("a.txt", 7, 3),
                    plain_row("b", 9, 0),
                    full_row("c.bin", 200, 300),
                ],
            ),
            (1, vec![]),
            (5, vec![plain_row("long", 3, 20_000)]),
            (6, vec![full_row("last", 1, 40), plain_row("z", 2, 16)]),
        ]
    }

    fn write(path: &Path, blocks: &[(u64, Vec<ObjectReport>)]) -> io::Result<RowsFileSummary> {
        let mut writer = RowsFileWriter::new(path, BUDGET)?;
        for (block, rows) in blocks {
            writer.write_block(*block, rows)?;
        }
        writer.finish()
    }

    fn open(path: &Path, summary: &RowsFileSummary) -> io::Result<RowsFileReader> {
        RowsFileReader::open(path, &summary.sha256, BUDGET, summary.index.clone())
    }

    #[test]
    fn a_row_serializes_as_it_did_before_it_could_be_read_back() {
        let json = serde_json::to_string(&[full_row("a.txt", 7, 3), plain_row("b", 9, 0)]).unwrap();
        assert_eq!(json, include_str!("pinned_rows.json").trim_end());
        // And what is read back from that text is written as the same text.
        let rows: Vec<ObjectReport> = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&rows).unwrap(), json);
    }

    #[test]
    fn optional_candidate_memory_is_paid_where_the_evidence_exists() {
        use super::super::super::report_memory::row_bytes;
        use std::mem::size_of;

        let mut report = full_row("candidate", 4, 32);
        let with = row_bytes(&report).unwrap();
        let candidate = report.source_candidate.take().unwrap();
        let without = row_bytes(&report).unwrap();
        assert!(with - without > size_of::<CandidateReport>() as u64);
        assert_eq!(
            size_of::<Option<Box<CandidateReport>>>(),
            size_of::<usize>()
        );
        report.source_candidate = Some(candidate);
        assert_eq!(row_bytes(&report).unwrap(), with);
        println!(
            "ROW-LAYOUT: {} bytes of row slots, {} bytes removed from each empty candidate slot",
            size_of::<ObjectReport>(),
            size_of::<Option<CandidateReport>>() - size_of::<Option<Box<CandidateReport>>>(),
        );
    }

    #[test]
    fn a_row_with_a_constant_it_was_not_written_with_is_refused() {
        let json = serde_json::to_string(&full_row("a.txt", 7, 3)).unwrap();
        serde_json::from_str::<ObjectReport>(&json).unwrap();
        for known in [
            "native-initialized-region-pages-v1",
            "final_full_stream_digest_required",
        ] {
            assert!(json.contains(known));
            let other = json.replace(known, &format!("{known}x"));
            assert!(serde_json::from_str::<ObjectReport>(&other).is_err());
        }
    }

    #[test]
    fn identity_reads_skip_large_json_pages_without_spending_a_tight_page_budget() {
        let blocks = [
            [plain_row("file", 7, 12000)],
            [plain_row("parent", 9, 12000)],
        ];
        for (limit, expected_pages) in [(1, 1), (65536, 4)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("walk.pages");
            let budget = PageBudget {
                max_page_bytes: 1 << 20,
                max_file_bytes: 4 << 20,
                max_pages: limit,
                ..BUDGET
            };
            let mut writer = RowsFileWriter::new(&path, budget).unwrap();
            for (i, block) in blocks.iter().enumerate() {
                let bound = writer.measured_block_bound(block).unwrap();
                let before = writer.projected_file_bytes().unwrap();
                writer.set_file_limit(before + bound).unwrap();
                writer.write_block(i as u64, block).unwrap();
                assert!(writer.projected_file_bytes().unwrap() <= before + bound);
            }
            let summary = writer.finish().unwrap();
            let mut reader =
                RowsFileReader::open(&path, &summary.sha256, budget, summary.index).unwrap();
            for i in [1, 0] {
                let ids = reader.read_identities(i).unwrap();
                assert_eq!(
                    ids,
                    [super::super::identity_of(&blocks[i as usize][0]).ok()]
                );
                let loaded = reader.reader.cached_page_body_bytes();
                if limit > 1 {
                    assert!(
                        (1..1024).contains(&loaded),
                        "identity and end pulled in {loaded} bytes"
                    );
                } else {
                    assert!(
                        loaded > 100_000,
                        "the tight case should keep a single packed page"
                    );
                }
            }
            assert_eq!(reader.reader.page_count(), expected_pages);
            for i in [0, 1] {
                assert_eq!(
                    json(&reader.read_block(i).unwrap()),
                    json(&blocks[i as usize])
                );
            }
        }
    }

    #[test]
    fn encoded_chunks_keep_independent_identities_and_the_writers_original_lengths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("coded.pages");
        let blocks = blocks();
        let mut writer = RowsFileWriter::new(&path, BUDGET).unwrap();
        writer.enable_compression().unwrap();
        for (number, rows) in &blocks {
            let before = writer.projected_file_bytes().unwrap();
            let measured = writer.measured_block_bound(rows).unwrap();
            assert_eq!(writer.projected_file_bytes().unwrap(), before);
            writer.set_file_limit(before + measured).unwrap();
            writer.write_block(*number, rows).unwrap();
            assert!(writer.projected_file_bytes().unwrap() <= before + measured);
        }
        let summary = writer.finish().unwrap();
        assert!(summary.bytes < summary.row_bytes);
        let mut reader = open(&path, &summary).unwrap();
        for at in [2, 0, 3, 1, 2] {
            let (number, rows) = &blocks[at];
            let ids: Vec<_> = rows
                .iter()
                .map(|row| super::super::identity_of(row).ok())
                .collect();
            assert_eq!(reader.read_identities(*number).unwrap(), ids);
            assert_eq!(json(&reader.read_block(*number).unwrap()), json(rows));
        }
        for delta in [-1i64, 1] {
            let mut unrelated = summary.clone();
            unrelated.index.blocks[2].json_bytes = unrelated.index.blocks[2]
                .json_bytes
                .checked_add_signed(delta)
                .unwrap();
            let mut reader = open(&path, &unrelated).unwrap();
            assert_eq!(
                reader.read_block(5).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn blocks_are_read_back_as_they_were_written_in_any_order() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rows.pages");
        let blocks = blocks();
        let summary = write(&path, &blocks).unwrap();
        let rows: u64 = blocks.iter().map(|(_, rows)| rows.len() as u64).sum();
        let row_bytes: u64 = blocks.iter().map(|(_, rows)| json(rows).len() as u64).sum();
        assert_eq!(
            (
                summary.blocks,
                summary.rows,
                summary.row_bytes,
                summary.bytes
            ),
            (4, rows, row_bytes, std::fs::metadata(&path).unwrap().len())
        );
        // The long row is many pages, so its block is many chunk records.
        let long = json(&blocks[2].1).len();
        assert!(long > 20 * BUDGET.max_page_bytes as usize);
        assert!(summary.records > (long / chunk_bytes(BUDGET).unwrap()) as u64);
        assert!(summary.bytes < summary.row_bytes + summary.row_bytes / 10);
        println!(
            "ROW-SIZES: full row {} bytes of JSON, plain row {} bytes, row with five 20,000-byte fields {} bytes; file {} bytes for {} bytes of JSON",
            json(&[full_row("a.txt", 7, 3)]).len() - 2,
            json(&[plain_row("b", 9, 0)]).len() - 2,
            long - 2,
            summary.bytes,
            summary.row_bytes,
        );

        let mut reader = open(&path, &summary).unwrap();
        // Out of order, and each of them twice.
        for at in [2, 0, 3, 1, 0, 2, 1, 3] {
            let (block, written) = &blocks[at];
            let read = reader.read_block(*block).unwrap();
            assert_eq!(read.len(), written.len());
            assert_eq!(json(&read), json(written), "block {block}");
        }
    }

    #[test]
    fn a_block_that_was_never_written_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rows.pages");
        let summary = write(&path, &blocks()).unwrap();
        let mut reader = open(&path, &summary).unwrap();
        for absent in [2, 4, 7, u64::MAX] {
            let refused = reader.read_block(absent).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
            assert!(refused.to_string().contains("never written"), "{refused}");
        }
        // The reader is as good as it was.
        assert_eq!(reader.read_block(6).unwrap().len(), 2);

        // A file of no block at all is a file, with nothing to read.
        let path = directory.path().join("empty.pages");
        let summary = write(&path, &[]).unwrap();
        assert_eq!((summary.blocks, summary.rows, summary.records), (0, 0, 0));
        let refused = open(&path, &summary).unwrap().read_block(0).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn blocks_are_written_in_ascending_order_only() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rows.pages");
        let mut writer = RowsFileWriter::new(&path, BUDGET).unwrap();
        let three = vec![plain_row("three", 3, 8)];
        let four = vec![full_row("four", 4, 8)];
        writer.write_block(3, &three).unwrap();
        for late in [3, 2, 0] {
            let refused = writer.write_block(late, &four).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        }
        // A refused block leaves nothing of itself in the file.
        writer.write_block(4, &four).unwrap();
        let summary = writer.finish().unwrap();
        assert_eq!((summary.blocks, summary.rows), (2, 2));
        let mut reader = open(&path, &summary).unwrap();
        assert_eq!(json(&reader.read_block(4).unwrap()), json(&four));
        assert_eq!(json(&reader.read_block(3).unwrap()), json(&three));
        assert!(reader.read_block(2).is_err());
    }

    #[test]
    fn a_file_is_read_only_with_what_its_writer_returned() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("rows.pages");
        let summary = write(&path, &blocks()).unwrap();

        // Another SHA-256.
        let mut other = summary.sha256.clone().into_bytes();
        other[0] = if other[0] == b'0' { b'1' } else { b'0' };
        let other = String::from_utf8(other).unwrap();
        let refused = RowsFileReader::open(&path, &other, BUDGET, summary.index.clone());
        assert_eq!(refused.err().unwrap().kind(), io::ErrorKind::InvalidData);

        // Another budget than it was written with.
        let mut budget = BUDGET;
        budget.max_records += 1;
        assert!(
            RowsFileReader::open(&path, &summary.sha256, budget, summary.index.clone()).is_err()
        );

        // The index of another file: one that fits no file of these records,
        // and one that does but has a block where this file has none.
        let other_path = directory.path().join("other.pages");
        let other = write(&other_path, &[(0, vec![]), (1, vec![]), (9, vec![])]).unwrap();
        assert!(
            RowsFileReader::open(&path, &summary.sha256, BUDGET, RowsFileIndex::default()).is_err()
        );
        let mut reader =
            RowsFileReader::open(&path, &summary.sha256, BUDGET, other.index.clone()).unwrap();
        // Even the first entry points at a different original JSON length.
        for misplaced in [0, 1, 9] {
            let refused = reader.read_block(misplaced).unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        }
        assert!(open(&other_path, &summary).is_err());
    }
}
