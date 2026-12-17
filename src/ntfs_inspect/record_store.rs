//! Sorted ordinary metadata records with a disk-resident fixed-width directory.
//! Pins describe stored facts; they never grant device or conversion authority.
use super::{
    SourceMetadataRange,
    paged_storage::{
        PagedMetadataRange, SourcePagePin, SourceRamLease, SourceRangeWriter, SourceScratch,
    },
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};

const DIRECTORY_BYTES: u64 = 32;
mod merge_memory;
pub(crate) use merge_memory::MemoryRecords;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordStorePin {
    pub schema_version: u32,
    pub purpose: [u8; 8],
    pub data: SourcePagePin,
    pub directory: SourcePagePin,
    pub records: u64,
}

pub struct SortedRecordWriter {
    data: SourceRangeWriter,
    directory: SourceRangeWriter,
    purpose: [u8; 8],
    maximum_record_bytes: u64,
    previous: Option<[u8; 16]>,
    records: u64,
    bytes: u64,
    poisoned: bool,
}

fn directory_purpose(mut purpose: [u8; 8]) -> [u8; 8] {
    purpose[0] ^= 0x80;
    purpose
}
fn sibling(base: &Path, extension: &str) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(extension);
    PathBuf::from(name)
}

impl SortedRecordWriter {
    pub fn new(base: &Path, purpose: [u8; 8], scratch: &SourceScratch) -> Result<Self> {
        Ok(Self {
            data: scratch.writer(&sibling(base, ".data.pages"), purpose)?,
            directory: scratch.writer(
                &sibling(base, ".directory.pages"),
                directory_purpose(purpose),
            )?,
            purpose,
            maximum_record_bytes: scratch.budget().record_bytes,
            previous: None,
            records: 0,
            bytes: 0,
            poisoned: false,
        })
    }

    /// Prepay the actual data and ordinal-directory files before native IO
    /// creates the next proof. This is a quota operation, not an advisory size.
    pub fn reserve_next_record(&mut self, maximum_json_bytes: u64) -> Result<()> {
        ensure!(
            !self.poisoned
                && maximum_json_bytes > 0
                && maximum_json_bytes <= self.maximum_record_bytes,
            "next record exceeds its actual resource working window"
        );
        self.reserve_record_batch(maximum_json_bytes, 1)
    }

    /// Reserve complete multi-record output before an external operation.
    /// Individual pushes retain the original per-record working-window check;
    /// this only prepays a bounded logical record split across many rows.
    pub fn reserve_record_batch(
        &mut self,
        maximum_json_bytes: u64,
        maximum_records: u64,
    ) -> Result<()> {
        ensure!(
            !self.poisoned && maximum_records > 0 && maximum_json_bytes >= maximum_records,
            "invalid prepaid record batch"
        );
        let data = self
            .bytes
            .checked_add(maximum_json_bytes)
            .context("prepaid record bytes overflow")?;
        let directory = self
            .records
            .checked_add(maximum_records)
            .and_then(|n| n.checked_mul(DIRECTORY_BYTES))
            .context("prepaid record directory overflow")?;
        self.data.reserve_logical_bytes(data)?;
        self.directory.reserve_logical_bytes(directory)
    }

    pub fn push(&mut self, key: [u8; 16], value: &impl Serialize) -> Result<()> {
        ensure!(!self.poisoned, "record writer is poisoned");
        // Mark intent before serialization: a partially encoded row can never
        // be certified by finish(), including errors unrelated to underlying IO.
        self.poisoned = true;
        ensure!(
            self.previous.is_none_or(|previous| previous < key),
            "record keys duplicate or unordered"
        );
        struct Row<'a> {
            output: &'a mut SourceRangeWriter,
            bytes: u64,
            maximum: u64,
        }
        impl Write for Row<'_> {
            fn write(&mut self, input: &[u8]) -> io::Result<usize> {
                let next = self
                    .bytes
                    .checked_add(input.len() as u64)
                    .filter(|n| *n <= self.maximum)
                    .ok_or_else(|| io::Error::other("record exceeds resource working window"))?;
                self.output.write_all(input)?;
                self.bytes = next;
                Ok(input.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.output.flush()
            }
        }
        let mut row = Row {
            output: &mut self.data,
            bytes: 0,
            maximum: self.maximum_record_bytes,
        };
        serde_json::to_writer(&mut row, value)?;
        let length = row.bytes;
        ensure!(length > 0, "empty record JSON");
        let end = self
            .bytes
            .checked_add(length)
            .context("record byte offset overflow")?;
        let records = self
            .records
            .checked_add(1)
            .context("record count overflow")?;
        let mut entry = [0u8; 32];
        entry[..16].copy_from_slice(&key);
        entry[16..24].copy_from_slice(&self.bytes.to_le_bytes());
        entry[24..].copy_from_slice(&length.to_le_bytes());
        self.directory.write_all(&entry)?;
        self.previous = Some(key);
        self.bytes = end;
        self.records = records;
        self.poisoned = false;
        Ok(())
    }

    /// As [`Self::push`], for the bytes `serde_json::to_vec` made of a value
    /// in this process (on another thread, while this one went on): they
    /// are what `push` would have written of it, under the same bounds.
    pub(crate) fn push_serialized(&mut self, key: [u8; 16], json: &[u8]) -> Result<()> {
        ensure!(!self.poisoned, "record writer is poisoned");
        self.poisoned = true;
        ensure!(
            self.previous.is_none_or(|previous| previous < key),
            "record keys duplicate or unordered"
        );
        ensure!(
            json.len() as u64 <= self.maximum_record_bytes,
            "record exceeds resource working window"
        );
        ensure!(!json.is_empty(), "empty record JSON");
        let length = json.len() as u64;
        let end = self
            .bytes
            .checked_add(length)
            .context("record byte offset overflow")?;
        let records = self
            .records
            .checked_add(1)
            .context("record count overflow")?;
        self.data.write_all(json)?;
        let mut entry = [0u8; 32];
        entry[..16].copy_from_slice(&key);
        entry[16..24].copy_from_slice(&self.bytes.to_le_bytes());
        entry[24..].copy_from_slice(&length.to_le_bytes());
        self.directory.write_all(&entry)?;
        self.previous = Some(key);
        self.bytes = end;
        self.records = records;
        self.poisoned = false;
        Ok(())
    }

    /// Preserve an already encoded spill/merge row exactly. Validation does
    /// not allocate a serde Value tree; partial writes poison this owner.
    pub fn push_json(&mut self, key: [u8; 16], payload: &[u8]) -> Result<()> {
        let mut parser = serde_json::Deserializer::from_slice(payload);
        let _ = serde::de::IgnoredAny::deserialize(&mut parser)?;
        parser.end()?;
        self.push_trusted_json(key, payload)
    }

    /// Preserve an in-process JSON row already produced by `serde_json::to_writer`
    /// without re-parsing it through `IgnoredAny`.
    pub(crate) fn push_trusted_json(&mut self, key: [u8; 16], payload: &[u8]) -> Result<()> {
        ensure!(!self.poisoned, "record writer is poisoned");
        self.poisoned = true;
        ensure!(
            self.previous.is_none_or(|previous| previous < key)
                && !payload.is_empty()
                && payload.len() as u64 <= self.maximum_record_bytes,
            "encoded record key/length exceeds complete resource domain"
        );
        let length = payload.len() as u64;
        let end = self
            .bytes
            .checked_add(length)
            .context("record byte offset overflow")?;
        let records = self
            .records
            .checked_add(1)
            .context("record count overflow")?;
        self.data.write_all(payload)?;
        let mut entry = [0u8; 32];
        entry[..16].copy_from_slice(&key);
        entry[16..24].copy_from_slice(&self.bytes.to_le_bytes());
        entry[24..].copy_from_slice(&length.to_le_bytes());
        self.directory.write_all(&entry)?;
        self.previous = Some(key);
        self.bytes = end;
        self.records = records;
        self.poisoned = false;
        Ok(())
    }

    /// The records written so far: the ordinal of the next one.
    pub(crate) fn records(&self) -> u64 {
        self.records
    }

    pub fn finish(self) -> Result<RecordStorePin> {
        ensure!(!self.poisoned, "cannot finish incomplete record store");
        let data = self.data.finish()?;
        let directory = self.directory.finish()?;
        ensure!(
            data.logical_bytes == self.bytes
                && self.records.checked_mul(DIRECTORY_BYTES) == Some(directory.logical_bytes),
            "complete record store lengths differ"
        );
        Ok(RecordStorePin {
            schema_version: 1,
            purpose: self.purpose,
            data,
            directory,
            records: self.records,
        })
    }
}

pub struct SortedRecordStore {
    data: PagedMetadataRange,
    directory: PagedMetadataRange,
    // A cache: given up, with its reservation, when the run's memory is
    // short.
    directory_cache: Option<n2r_win32::evict::Evictable<DirectoryCache>>,
    // Every `SPARSE_STRIDE`th key, for a lookup without the directory in
    // memory: also a cache.
    sparse_keys: Option<n2r_win32::evict::Evictable<SparseKeys>>,
    pin: RecordStorePin,
    maximum_record_bytes: u64,
}

/// One key in this many is kept by [`SparseKeys`]: a directory block of
/// 4 KiB between two of them.
const SPARSE_STRIDE: u64 = 128;

/// The key of every [`SPARSE_STRIDE`]th record, taken as the directory is
/// walked when the store opens. Where the directory itself cannot be held
/// in memory (or was given up), a lookup searches these and then reads one
/// directory block, instead of reading a directory entry (a page of the
/// directory's file) at every step of a binary search over all of it.
struct SparseKeys {
    keys: Vec<[u8; 16]>,
    // Declared after the keys so the allocation is dropped before its credit.
    _ram: SourceRamLease,
}
impl SparseKeys {
    /// Room for the sparse keys of `records` records, where the ledger has
    /// it for a cache; `None` otherwise (lookups then search the directory).
    fn try_reserve(records: u64, scratch: &SourceScratch) -> Option<Self> {
        let count = usize::try_from(records.div_ceil(SPARSE_STRIDE)).ok()?;
        let charge = u64::try_from(count.checked_mul(16)?)
            .ok()?
            .checked_add(std::mem::size_of::<Self>() as u64)?;
        let ram = scratch.lease_cache_ram(charge).ok()?;
        let mut keys = Vec::new();
        keys.try_reserve_exact(count).ok()?;
        Some(Self { keys, _ram: ram })
    }
}

struct DirectoryCache {
    bytes: Vec<u8>,
    // Declared after the buffer so the allocation is dropped before its credit.
    _ram: SourceRamLease,
}
impl DirectoryCache {
    fn try_load(directory: &PagedMetadataRange, scratch: &SourceScratch) -> Result<Option<Self>> {
        let budget = scratch.budget();
        let maximum = (budget.ram_bytes / 64).min(budget.record_bytes);
        let length = directory.byte_len();
        let Some(charge) = length
            .checked_add(std::mem::size_of::<Self>() as u64)
            .filter(|n| length > 0 && *n <= maximum)
        else {
            return Ok(None);
        };
        let Ok(size) = usize::try_from(length) else {
            return Ok(None);
        };
        // This is an optional optimization, never a new admission requirement.
        // Reservation/allocation refusals retain the original paged reader.
        let Ok(ram) = scratch.lease_cache_ram(charge) else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(size).is_err() || bytes.capacity() != size {
            return Ok(None);
        }
        bytes.resize(size, 0);
        // PagedMetadataRange already authenticates the complete logical stream.
        // Read failures remain failures, not an optimization fallback waiver.
        directory.read_exact_at(0, &mut bytes)?;
        Ok(Some(Self { bytes, _ram: ram }))
    }
}

impl SortedRecordStore {
    pub fn open(pin: &RecordStorePin, scratch: &SourceScratch) -> Result<Self> {
        Self::open_ranges(pin, scratch, None)
    }

    /// The recovery publication has already bound both exact held files.
    /// Revalidate their stored contents in the current reader's memory budget.
    pub(crate) fn open_recovery_held(
        pin: &RecordStorePin,
        scratch: &SourceScratch,
        files: [File; 2],
    ) -> Result<Self> {
        Self::open_ranges(pin, scratch, Some(files))
    }

    fn open_ranges(
        pin: &RecordStorePin,
        scratch: &SourceScratch,
        held: Option<[File; 2]>,
    ) -> Result<Self> {
        ensure!(
            pin.schema_version == 1
                && pin.data.purpose == pin.purpose
                && pin.directory.purpose == directory_purpose(pin.purpose)
                && pin.data.path != pin.directory.path
                && pin.records.checked_mul(DIRECTORY_BYTES) == Some(pin.directory.logical_bytes),
            "invalid record store root/counts"
        );
        let (data, mut directory) = match held {
            Some([data, directory]) => (
                PagedMetadataRange::open_recovery_held(&pin.data, scratch, data)?,
                PagedMetadataRange::open_recovery_held(&pin.directory, scratch, directory)?,
            ),
            None => (
                PagedMetadataRange::open(&pin.data, scratch)?,
                PagedMetadataRange::open(&pin.directory, scratch)?,
            ),
        };
        directory.retain_directory_pair();
        // The sparse keys first: a tiny cache, whose reservation should not
        // be what gives up the directory's.
        let mut sparse = SparseKeys::try_reserve(pin.records, scratch);
        let directory_cache =
            DirectoryCache::try_load(&directory, scratch)?.map(n2r_win32::evict::Evictable::new);
        let mut store = Self {
            data,
            directory,
            directory_cache,
            sparse_keys: None,
            pin: pin.clone(),
            maximum_record_bytes: scratch.budget().record_bytes,
        };
        // A store this process wrote and has not seen change (check-once
        // policy) had every record serialized by its writer; its directory is
        // still walked, but its records are not all parsed again to open it.
        let parse_records =
            !(store.data.written_by_this_process() && store.directory.written_by_this_process());
        let mut offset = 0;
        let mut previous = None;
        let mut largest = 0;
        for ordinal in 0..store.len() {
            let (key, start, length) = store.entry(ordinal)?;
            ensure!(
                previous.is_none_or(|prior| prior < key) && start == offset,
                "record directory duplicate, unordered or incomplete"
            );
            // Parse every complete record before returning any owner. This
            // retains only bounded decoder state, not a serde Value tree.
            if parse_records {
                store.data.with_bytes_at(start, length, |bytes| {
                    let mut parser = serde_json::Deserializer::from_slice(bytes);
                    let _ = serde::de::IgnoredAny::deserialize(&mut parser)?;
                    Ok(parser.end()?)
                })?;
            }
            previous = Some(key);
            if ordinal % SPARSE_STRIDE == 0
                && let Some(sparse) = &mut sparse
            {
                sparse.keys.push(key);
            }
            offset = start.checked_add(length).context("record range overflow")?;
            largest = largest.max(length);
        }
        store.sparse_keys = sparse.map(n2r_win32::evict::Evictable::new);
        ensure!(
            offset == store.data.byte_len(),
            "unindexed trailing metadata bytes"
        );
        store.revalidate()?;
        // The complete directory was validated against the admitted ceiling
        // above. The same held directory now supplies a tighter runtime bound.
        store.maximum_record_bytes = largest;
        Ok(store)
    }

    pub fn len(&self) -> u64 {
        self.pin.records
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn pin(&self) -> &RecordStorePin {
        &self.pin
    }
    /// Record `ordinal`'s key and the range of its bytes in the data.
    pub(crate) fn entry(&self, ordinal: u64) -> Result<([u8; 16], u64, u64)> {
        ensure!(
            ordinal < self.len(),
            "record ordinal outside complete domain"
        );
        let mut bytes = [0u8; DIRECTORY_BYTES as usize];
        let at = ordinal
            .checked_mul(DIRECTORY_BYTES)
            .context("record index overflow")?;
        if let Some(cache) = self.directory_cache.as_ref().and_then(|cache| cache.get()) {
            let start =
                usize::try_from(at).context("resident record index exceeds address space")?;
            let end = start
                .checked_add(bytes.len())
                .context("resident record index overflow")?;
            bytes.copy_from_slice(
                cache
                    .bytes
                    .get(start..end)
                    .context("resident record index exceeds complete directory")?,
            );
        } else {
            self.directory.read_exact_at(at, &mut bytes)?;
        }
        self.decode_entry(&bytes)
    }
    /// A directory entry's key and record range, held to the data's length
    /// and the largest record.
    fn decode_entry(&self, bytes: &[u8; DIRECTORY_BYTES as usize]) -> Result<([u8; 16], u64, u64)> {
        let key = bytes[..16].try_into()?;
        let offset = u64::from_le_bytes(bytes[16..24].try_into()?);
        let length = u64::from_le_bytes(bytes[24..].try_into()?);
        ensure!(
            length > 0
                && length <= self.maximum_record_bytes
                && offset
                    .checked_add(length)
                    .is_some_and(|end| end <= self.data.byte_len()),
            "record range exceeds complete data/resource budget"
        );
        Ok((key, offset, length))
    }
    pub fn key(&self, ordinal: u64) -> Result<[u8; 16]> {
        Ok(self.entry(ordinal)?.0)
    }
    pub fn record_bytes(&self, ordinal: u64) -> Result<u64> {
        Ok(self.entry(ordinal)?.2)
    }
    pub(crate) fn largest_record_bytes(&self) -> u64 {
        self.maximum_record_bytes
    }
    /// The bytes of the record at `offset` and `length` (from
    /// [`Self::entry`]) into `bytes`, which already has room for them: a
    /// reader of every row reuses one buffer.
    pub(crate) fn read_record_into(
        &self,
        offset: u64,
        length: u64,
        bytes: &mut Vec<u8>,
    ) -> Result<()> {
        let size = usize::try_from(length)?;
        ensure!(
            size <= bytes.capacity(),
            "record exceeds its reader's buffer"
        );
        bytes.clear();
        bytes.resize(size, 0);
        self.data.read_exact_at(offset, bytes)?;
        Ok(())
    }
    pub fn get_json(&self, ordinal: u64) -> Result<Vec<u8>> {
        let (_, offset, length) = self.entry(ordinal)?;
        let size = usize::try_from(length)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size)?;
        bytes.resize(size, 0);
        self.data.read_exact_at(offset, &mut bytes)?;
        Ok(bytes)
    }
    /// Decodes one record. The record is parsed from its bytes in memory: a
    /// reader-based parse took a fresh 64 KiB buffer and went through the
    /// JSON a byte at a time for every record looked up.
    ///
    /// The record is checked to be UTF-8 once, as a whole, and parsed as
    /// text. Parsed as bytes, every string in it, each field's name among
    /// them, was checked by itself: a tenth of what decoding rows cost.
    pub fn get<T: DeserializeOwned>(&self, ordinal: u64) -> Result<T> {
        let (_, offset, length) = self.entry(ordinal)?;
        // Counted, not timed: this decodes the rows of every store, and
        // reading the clock twice would weigh on the smallest of them.
        n2r_win32::perf::add_call(n2r_win32::perf::Point::SourceRowDecode);
        self.data.with_bytes_at(offset, length, |bytes| {
            Ok(serde_json::from_str(std::str::from_utf8(bytes)?)?)
        })
    }
    pub fn find_ordinal(&self, key: [u8; 16]) -> Result<Option<u64>> {
        n2r_win32::perf::add_call(n2r_win32::perf::Point::IndexProbe);
        // The directory was checked for strict key order when opened.
        // The smallest possible key (FILE 0 for the MFT) can only be the
        // first entry. Check that entry directly: a binary search for it
        // would displace the current user's chunk from both reader slots.
        if key == [0; 16] {
            return Ok((!self.is_empty() && self.key(0)? == key).then_some(0));
        }
        // The entire authenticated directory is one block. Borrow it once
        // for this lookup. Each probe still validates the record range.
        if let Some(cache) = self.directory_cache.as_ref().and_then(|cache| cache.get()) {
            n2r_win32::perf::add_call(n2r_win32::perf::Point::IndexFallback);
            ensure!(
                cache.bytes.len() as u64 == self.directory.byte_len(),
                "resident record index differs from complete directory length"
            );
            return self.find_in_block(key, 0, &cache.bytes);
        }
        if let Some(found) = self.find_ordinal_sparse(key)? {
            return Ok(found);
        }
        // With both indexes evicted, a search from the middle of the
        // directory displaces the page that the caller will usually
        // ask for again (sizing a FILE row, then reading it and its
        // neighbours). Only an exact, checked hit can end this search.
        if let Some(found) = self.directory.with_recent_chunks(|offset, bytes| {
            // A chunk can start or end part way through an entry.
            // A split entry must go through the ordinary reader.
            let first = offset.div_ceil(DIRECTORY_BYTES);
            let skip = (DIRECTORY_BYTES - offset % DIRECTORY_BYTES) % DIRECTORY_BYTES;
            self.find_in_block(key, first, bytes.get(skip as usize..).unwrap_or_default())
        })? {
            return Ok(Some(found));
        }
        self.search_directory(key)
    }
    fn search_directory(&self, key: [u8; 16]) -> Result<Option<u64>> {
        n2r_win32::perf::add_call(n2r_win32::perf::Point::IndexFallback);
        let mut low = 0;
        let mut high = self.len();
        while low < high {
            let middle = low + (high - low) / 2;
            match self.key(middle)?.cmp(&key) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(Some(middle)),
            }
        }
        Ok(None)
    }

    /// First ordinal with a key strictly greater than the argument. The
    /// directory was checked for strict ordering when this store opened.
    /// A physical lookup can include every tie by using an all-ones suffix.
    pub(crate) fn upper_bound(&self, key: [u8; 16]) -> Result<u64> {
        if self.is_empty() {
            return Ok(0);
        }
        if let Some(cache) = self.directory_cache.as_ref().and_then(|cache| cache.get()) {
            ensure!(
                cache.bytes.len() as u64 == self.directory.byte_len(),
                "resident record index differs from complete directory length"
            );
            return self
                .upper_bound_in_window(key, 0, &cache.bytes)?
                .context("complete directory missing upper bound");
        }
        // Successive positions in a capture usually belong to the same
        // directory page. Borrow it without displacing either reader slot.
        if let Some(at) = self
            .directory
            .with_recent_chunks(|offset, bytes| self.upper_bound_in_window(key, offset, bytes))?
        {
            return Ok(at);
        }
        let first = if let Some(sparse) = self.sparse_keys.as_ref().and_then(|s| s.get()) {
            ensure!(
                sparse.keys.len() as u64 == self.len().div_ceil(SPARSE_STRIDE),
                "sparse record index length differs"
            );
            let next = sparse.keys.partition_point(|entry| *entry <= key);
            Some(next.saturating_sub(1) as u64 * SPARSE_STRIDE)
        } else {
            None
        };
        if let Some(first) = first {
            // Include the next block's first entry so even a boundary
            // answer is justified by the directory itself. No cache
            // borrow may survive the read.
            let count = (self.len() - first).min(SPARSE_STRIDE + 1);
            let mut block = [0u8; ((SPARSE_STRIDE + 1) * DIRECTORY_BYTES) as usize];
            let bytes = &mut block[..(count * DIRECTORY_BYTES) as usize];
            let offset = first
                .checked_mul(DIRECTORY_BYTES)
                .context("record index overflow")?;
            self.directory.read_exact_at(offset, bytes)?;
            return self
                .upper_bound_in_window(key, offset, bytes)?
                .context("sparse record index does not bracket the requested key");
        }
        // Neither hint is required. Every probe in the cold search
        // still goes through entry(), including split directory entries.
        let (mut low, mut high) = (0, self.len());
        while low < high {
            let mid = low + (high - low) / 2;
            if self.key(mid)? <= key {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        Ok(low)
    }

    /// Use only whole entries. At a partial edge there is no evidence
    /// about the neighbouring key, so decline and let the reader fetch it.
    fn upper_bound_in_window(
        &self,
        key: [u8; 16],
        offset: u64,
        bytes: &[u8],
    ) -> Result<Option<u64>> {
        let first = offset.div_ceil(DIRECTORY_BYTES);
        let skip = (DIRECTORY_BYTES - offset % DIRECTORY_BYTES) % DIRECTORY_BYTES;
        let aligned = bytes.get(skip as usize..).unwrap_or_default();
        let (entries, _) = aligned.as_chunks::<{ DIRECTORY_BYTES as usize }>();
        if entries.is_empty() {
            return Ok(None);
        }
        let end = first
            .checked_add(entries.len() as u64)
            .filter(|&end| end <= self.len())
            .context("record index window outside the directory")?;
        if (first != 0 && self.decode_entry(&entries[0])?.0 > key)
            || (end != self.len() && self.decode_entry(&entries[entries.len() - 1])?.0 <= key)
        {
            return Ok(None);
        }
        let (mut low, mut high) = (0, entries.len());
        while low < high {
            let mid = low + (high - low) / 2;
            if self.decode_entry(&entries[mid])?.0 <= key {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        Ok(Some(first + low as u64))
    }

    /// [`Self::find_ordinal`] through the sparse keys: the block of
    /// [`SPARSE_STRIDE`] records the key would lie in, read with one request
    /// and searched in memory, each entry looked at held to the same checks
    /// as [`Self::entry`]. `None` where the sparse keys are not held.
    fn find_ordinal_sparse(&self, key: [u8; 16]) -> Result<Option<Option<u64>>> {
        let block = {
            let Some(sparse) = self.sparse_keys.as_ref().and_then(|sparse| sparse.get()) else {
                return Ok(None);
            };
            // The last block whose first key is not past the one asked for.
            match sparse
                .keys
                .partition_point(|first| *first <= key)
                .checked_sub(1)
            {
                None => return Ok(Some(None)),
                Some(block) => block as u64,
            }
        };
        let first = block * SPARSE_STRIDE;
        let count = (self.len() - first).min(SPARSE_STRIDE);
        let mut bytes = [0u8; (SPARSE_STRIDE * DIRECTORY_BYTES) as usize];
        let bytes = &mut bytes[..(count * DIRECTORY_BYTES) as usize];
        self.directory
            .read_exact_at(first * DIRECTORY_BYTES, bytes)?;
        self.find_in_block(key, first, bytes).map(Some)
    }
    /// Search whole, aligned directory entries, validating their ranges
    /// exactly as an ordinal lookup does. Ignore a partial trailing entry.
    fn find_in_block(&self, key: [u8; 16], first: u64, bytes: &[u8]) -> Result<Option<u64>> {
        let (entries, _) = bytes.as_chunks::<{ DIRECTORY_BYTES as usize }>();
        let (mut low, mut high) = (0, entries.len());
        while low < high {
            let middle = low + (high - low) / 2;
            match self.decode_entry(&entries[middle])?.0.cmp(&key) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Ok(Some(first + middle as u64)),
            }
        }
        Ok(None)
    }
    pub fn find<T: DeserializeOwned>(&self, key: [u8; 16]) -> Result<Option<T>> {
        self.find_ordinal(key)?
            .map(|ordinal| self.get(ordinal))
            .transpose()
    }
    pub fn revalidate(&self) -> Result<()> {
        self.data.revalidate()?;
        self.directory.revalidate()
    }
    /// Gives up the copy of the records held in memory, for good. The
    /// index of the records stays as it is: it is 32 bytes a record, and
    /// every lookup of a record goes through it.
    ///
    /// It was given up for good with the records. Once the ledger had also
    /// taken the index's own cache, each lookup decoded a chunk of the
    /// index's file again: on the full Windows volume held to 1,800 MiB,
    /// 200,000 decodings in twelve minutes of payload supply, a megabyte
    /// of text each, and an hour that did not end the step.
    pub(crate) fn clear_resident_cache(&mut self) {
        self.data.clear_resident_cache();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs_inspect::SourceMetadataBudget;

    #[test]
    fn offset_bounds_match_the_ordered_keys_with_every_cache_state() {
        let root = tempfile::tempdir().unwrap();
        let scratch = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 256 << 10,
            merge_fan_in: 8,
        })
        .unwrap();
        let mut writer =
            SortedRecordWriter::new(&root.path().join("routes"), *b"N2RROUT1", &scratch).unwrap();
        // Repeated offsets straddle sparse blocks. Probe both individual
        // ordinals and every tie at that offset, including the last key.
        let pair = |a: u64, b: u64| ((u128::from(a) << 64) | u128::from(b)).to_be_bytes();
        let mut keys = Vec::new();
        for i in 0..4098 {
            keys.push(pair(2 + 7 * (i / 3), i));
        }
        keys.push([u8::MAX; 16]);
        for (i, key) in keys.iter().enumerate() {
            writer.push(*key, &i).unwrap();
        }
        let pin = writer.finish().unwrap();
        let mut store = SortedRecordStore::open(&pin, &scratch).unwrap();
        let check = |store: &SortedRecordStore| {
            for key in [
                [0; 16],
                pair(2, 0),
                pair(2, u64::MAX),
                pair(u64::MAX, 0),
                [u8::MAX; 16],
            ] {
                let expected = keys.partition_point(|k| *k <= key);
                assert_eq!(store.upper_bound(key).unwrap(), expected as u64);
            }
            for i in (0..4098).rev().step_by(19) {
                let start = 2 + 7 * (i / 3);
                for key in [pair(start, i), pair(start, u64::MAX), pair(start + 1, 0)] {
                    let expected = keys.partition_point(|k| *k <= key);
                    assert_eq!(store.upper_bound(key).unwrap(), expected as u64);
                }
            }
        };
        let cache = store.directory_cache.as_ref().unwrap();
        assert!(cache.is_held());
        check(&store);
        {
            let mut resident = cache.get_mut().unwrap();
            let data = &mut resident.bytes;
            // Both edge entries are split. Only complete neighbours can
            // establish a boundary inside this slice.
            let slice = &data[5..(DIRECTORY_BYTES as usize * 5 - 1)];
            assert_eq!(
                store.upper_bound_in_window(keys[0], 5, slice).unwrap(),
                None
            );
            assert_eq!(
                store.upper_bound_in_window(keys[2], 5, slice).unwrap(),
                Some(3)
            );
            assert_eq!(
                store.upper_bound_in_window(keys[3], 5, slice).unwrap(),
                None
            );
            let length = (keys.len() / 2) * DIRECTORY_BYTES as usize + 24;
            data[length..length + 8].fill(0);
        }
        assert!(store.upper_bound(keys[1]).is_err());
        cache.clear();
        assert!(store.sparse_keys.as_ref().unwrap().is_held());
        check(&store);
        store.directory.clear_resident_cache();
        let _pressure = scratch.lease_ram(56 << 20).unwrap();
        while n2r_win32::evict::evict_oldest() {}
        assert!(!store.sparse_keys.as_ref().unwrap().is_held());
        assert!(!store.directory.is_held_in_memory());
        check(&store);

        // The answers below have both neighbours on a single page.
        // Warming that page must suffice, even with no optional index.
        let chunk = u64::from(pin.directory.chunk_bytes);
        assert_ne!(chunk % DIRECTORY_BYTES, 0);
        let first = (chunk * 2).div_ceil(DIRECTORY_BYTES);
        let end = chunk * 3 / DIRECTORY_BYTES;
        assert!(first + 2 < end && end < store.len());
        store.key(first).unwrap();
        let loaded = store.directory.chunk_decodes();
        for i in first..end - 1 {
            assert_eq!(store.upper_bound(keys[i as usize]).unwrap(), i + 1);
        }
        assert_eq!(store.directory.chunk_decodes(), loaded);
        store.revalidate().unwrap();
    }

    #[test]
    fn an_empty_directory_has_only_the_zero_insertion_point() {
        let root = tempfile::tempdir().unwrap();
        let scratch = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 8,
        })
        .unwrap();
        let writer =
            SortedRecordWriter::new(&root.path().join("empty"), *b"N2RALPH1", &scratch).unwrap();
        let store = SortedRecordStore::open(&writer.finish().unwrap(), &scratch).unwrap();
        assert_eq!(store.upper_bound([0; 16]).unwrap(), 0);
        assert_eq!(store.upper_bound([u8::MAX; 16]).unwrap(), 0);
    }

    #[test]
    fn resident_lookup_borrows_once_and_checks_every_probed_range() {
        use crate::ntfs_inspect::paged_files::file_key;
        let root = tempfile::tempdir().unwrap();
        let scratch = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 8,
        })
        .unwrap();
        let mut writer =
            SortedRecordWriter::new(&root.path().join("files"), *b"N2RFILE1", &scratch).unwrap();
        let count = 511;
        for i in 0..count {
            writer.push(file_key(i * 2), &i).unwrap();
        }
        let store = SortedRecordStore::open(&writer.finish().unwrap(), &scratch).unwrap();
        let cache = store.directory_cache.as_ref().unwrap();
        assert!(cache.is_held());
        let lookups = |resident: bool| {
            let start = n2r_win32::evict::now();
            for i in 0..(count * 2) {
                let actual = if resident {
                    store.find_ordinal(file_key(i))
                } else {
                    store.search_directory(file_key(i))
                };
                assert_eq!(actual.unwrap(), (i % 2 == 0).then_some(i / 2));
            }
            n2r_win32::evict::now() - start - 1
        };
        let per_probe = lookups(false);
        let per_key = lookups(true);
        assert_eq!(per_key, count * 2);
        assert!(per_probe > 7 * per_key);
        eprintln!("{per_probe} per-probe directory borrows, {per_key} per-key borrows");

        // Damage a middle entry, then ask for a different key. Even an
        // intermediate probe must validate the full range before comparing.
        let at = (count / 2 * DIRECTORY_BYTES) as usize + 24;
        cache.get_mut().unwrap().bytes[at..at + 8].fill(0);
        for result in [
            store.find_ordinal(file_key(2)),
            store.search_directory(file_key(2)),
        ] {
            assert!(
                result
                    .unwrap_err()
                    .to_string()
                    .contains("record range exceeds")
            );
        }
        cache.get_mut().unwrap().bytes.pop();
        assert!(
            store
                .find_ordinal(file_key(2))
                .unwrap_err()
                .to_string()
                .contains("complete directory length")
        );
        cache.clear();
        for i in 0..(count * 2) {
            assert_eq!(
                store.find_ordinal(file_key(i)).unwrap(),
                (i % 2 == 0).then_some(i / 2)
            );
        }
    }

    #[test]
    fn a_cold_windows_alias_index_keeps_the_file_and_its_parent() {
        use crate::ntfs_inspect::paged_files::file_key;

        let directory = tempfile::tempdir().unwrap();
        let scratch = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 8,
        })
        .unwrap();
        let mut writer =
            SortedRecordWriter::new(&directory.path().join("index"), *b"WINAIDX1", &scratch)
                .unwrap();
        let row = |i: u64| (i, (i + 3) as u16, i == 0);
        let key = |i: u64| file_key(i + 5);
        for i in 0..2048 {
            writer.push(key(i), &row(i)).unwrap();
        }
        let pin = writer.finish().unwrap();
        let store = SortedRecordStore::open(&pin, &scratch).unwrap();
        let chunk = u64::from(pin.data.chunk_bytes);
        let file = (1..store.len())
            .rev()
            .find(|i| {
                let (_, offset, len) = store.entry(*i).unwrap();
                offset >= chunk && offset / chunk == (offset + len - 1) / chunk
            })
            .unwrap();
        let _pressure = scratch.lease_ram(56 << 20).unwrap();
        while n2r_win32::evict::evict_oldest() {}
        assert!(!store.data.is_held_in_memory());
        assert!(!store.directory.is_held_in_memory());
        let start = store.data.chunk_decodes();
        for _ in 0..64 {
            for ordinal in [file, 0] {
                assert_eq!(store.find(key(ordinal)).unwrap(), Some(row(ordinal)));
            }
        }
        let decoded = store.data.chunk_decodes() - start;
        assert!(
            (1..=2).contains(&decoded),
            "decoded {decoded} chunks for two records"
        );
        assert!(
            store
                .find::<(u64, u16, bool)>(key(store.len()))
                .unwrap()
                .is_none()
        );
        store.revalidate().unwrap();
    }

    #[test]
    fn nearby_file_searches_reuse_the_last_checked_chunk_when_both_indexes_are_evicted() {
        use crate::ntfs_inspect::paged_files::file_key;

        let directory = tempfile::tempdir().unwrap();
        let scratch = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 8,
        })
        .unwrap();
        let mut writer =
            SortedRecordWriter::new(&directory.path().join("files"), *b"N2RFILE1", &scratch)
                .unwrap();
        let count = 4099;
        // Keys have gaps, and the last sparse block is short.
        let key = |ordinal: u64| file_key(3 * ordinal);
        for i in 0..count {
            writer.push(key(i), &i).unwrap();
        }
        let pin = writer.finish().unwrap();
        assert_ne!(u64::from(pin.directory.chunk_bytes) % DIRECTORY_BYTES, 0);
        let mut store = SortedRecordStore::open(&pin, &scratch).unwrap();
        assert_eq!(store.find_ordinal(key(count - 1)).unwrap(), Some(count - 1));
        store.directory_cache = None;
        assert!(store.sparse_keys.as_ref().unwrap().is_held());
        for i in [0, 1, SPARSE_STRIDE - 1, SPARSE_STRIDE, count - 1] {
            assert_eq!(store.find_ordinal(key(i)).unwrap(), Some(i));
            assert_eq!(store.find_ordinal(file_key(3 * i + 1)).unwrap(), None);
        }

        // Leave the mandatory reader and its decoded chunk, with no room
        // for optional pages, sparse keys, or a resident store.
        let _pressure = scratch.lease_ram(56 << 20).unwrap();
        while n2r_win32::evict::evict_oldest() {}
        assert!(!store.directory.is_held_in_memory());
        assert!(!store.sparse_keys.as_ref().unwrap().is_held());
        let measure = |indexed| {
            let start = store.directory.chunk_decodes();
            for i in 0..count {
                let found = if indexed {
                    store.find_ordinal(key(i))
                } else {
                    store.search_directory(key(i))
                };
                assert_eq!(found.unwrap(), Some(i));
            }
            store.directory.chunk_decodes() - start
        };
        let full = measure(false);
        let local = measure(true);
        eprintln!(
            "{count} FILE lookups without caches: {full} chunk decodes from the root, {local} using the reader slots"
        );
        assert!(local > 0 && local * 8 < full, "{local} against {full}");
        // The stream adapter sizes the current record, opens the MFT via
        // its first row, and then sizes the current record again.
        let start = store.directory.chunk_decodes();
        for i in 0..count {
            for ordinal in [i, 0, i] {
                let found = store.find_ordinal(key(ordinal)).unwrap().unwrap();
                assert_eq!(found, ordinal);
                assert!(store.record_bytes(found).unwrap() > 0);
            }
        }
        let alternating = store.directory.chunk_decodes() - start;
        eprintln!("{count} interleaved FILE lookups without caches: {alternating} chunk decodes");
        assert!(alternating < count, "{alternating} alternating decodes");
        // Misses between and after the rows and jumps that cross
        // chunks still have the full search as their authority.
        for i in (0..count).rev().step_by(137) {
            assert_eq!(store.find_ordinal(key(i)).unwrap(), Some(i));
            assert_eq!(store.find_ordinal(file_key(3 * i + 1)).unwrap(), None);
        }
        assert_eq!(store.find_ordinal(file_key(0)).unwrap(), Some(0));
        assert_eq!(store.find_ordinal(key(count)).unwrap(), None);
        let mut invalid = [0u8; DIRECTORY_BYTES as usize];
        invalid[..16].copy_from_slice(&key(0));
        assert!(store.find_in_block(key(0), 0, &invalid).is_err());
        assert_eq!(
            store.find_in_block(key(0), 0, &invalid[..31]).unwrap(),
            None
        );
        store.revalidate().unwrap();
    }

    #[test]
    fn held_row_bound_is_the_largest_validated_encoding() {
        let directory = tempfile::tempdir().unwrap();
        let scratch = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 4096,
            record_bytes: 64 << 10,
            merge_fan_in: 8,
        })
        .unwrap();
        let mut writer =
            SortedRecordWriter::new(&directory.path().join("rows"), *b"ROWLIMIT", &scratch)
                .unwrap();
        let larger = "α\"\\".repeat(200);
        writer.push([1; 16], &larger).unwrap();
        writer.push([2; 16], &"end").unwrap();
        let pin = writer.finish().unwrap();
        let store = SortedRecordStore::open(&pin, &scratch).unwrap();
        assert_eq!(
            store.largest_record_bytes(),
            serde_json::to_vec(&larger).unwrap().len() as u64
        );
        assert_eq!(store.get::<String>(0).unwrap(), larger);
        assert_eq!(store.get::<String>(1).unwrap(), "end");
        assert_eq!(store.find_ordinal([0; 16]).unwrap(), None);
    }

    #[test]
    fn held_recovery_pages_use_original_geometry_and_current_ram() {
        let directory = tempfile::tempdir().unwrap();
        let budget = SourceMetadataBudget {
            ram_bytes: 64 << 20,
            scratch_bytes: 256 << 20,
            page_bytes: 256 << 10,
            record_bytes: 1 << 20,
            merge_fan_in: 8,
        };
        let writing = SourceScratch::new(budget).unwrap();
        let mut writer =
            SortedRecordWriter::new(&directory.path().join("rows"), *b"OLDRANGE", &writing)
                .unwrap();
        let row = "a".repeat(300 << 10);
        writer.push([0; 16], &row).unwrap();
        let pin = writer.finish().unwrap();
        let hold = || {
            [
                File::open(&pin.data.path).unwrap(),
                File::open(&pin.directory.path).unwrap(),
            ]
        };
        let recovery_budget = SourceMetadataBudget {
            page_bytes: 4096,
            ..budget
        };
        let reading = SourceScratch::new(recovery_budget).unwrap();
        let normal_error = SortedRecordStore::open(&pin, &reading).err().unwrap();
        assert!(normal_error.to_string().contains("owner page cap"));

        let store = SortedRecordStore::open_recovery_held(&pin, &reading, hold()).unwrap();
        assert_eq!(store.get::<String>(0).unwrap(), row);
        let mut reversed = hold();
        reversed.swap(0, 1);
        assert!(SortedRecordStore::open_recovery_held(&pin, &reading, reversed).is_err());

        let tight = SourceScratch::new(SourceMetadataBudget {
            ram_bytes: 1 << 20,
            record_bytes: 256 << 10,
            ..recovery_budget
        })
        .unwrap();
        let error = SortedRecordStore::open_recovery_held(&pin, &tight, hold())
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("source metadata working RAM exhausted")
        );
    }
}
