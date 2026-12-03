//! The runs placement wants, by stream ([`DesiredRuns`]) and by physical
//! place ([`AvoidRanges`]): in memory, as they always were, up to the
//! placement ceiling (`Limits::desired`); in working storage beyond it.
//!
//! Both are built once, before the first move, and only read after it. In
//! working storage a stream's runs are 24-byte records, one after another
//! in slot order, and what stays in memory is an index of 24 bytes a stream
//! with runs (its slot, its run count, where its runs start and the lowest
//! place of any of them). Every run is also a 32-byte record of the ranges
//! file (place, length, logical offset, slot), sorted by place: chunks of
//! [`CHUNK_RUNS`] are sorted in memory and written, then merged
//! [`FAN_IN`] at a time. Of that file memory holds the end of the first
//! run of each page, which finds the page an offset is in. Lookups read
//! through a few pages leased with the store
//! ([`super::super::paged_records`]).
use super::super::paged_records::{READER_BYTES, RecordFile, STORE_BYTES};
use super::*;
use crate::shadow_native::report_memory::SpillSource;
use std::borrow::Cow;

/// Runs sorted in memory at once while the ranges file is built.
const CHUNK_RUNS: usize = 32 * 1024;
/// Sorted chunks merged at once, each read through a page of its own.
const FAN_IN: usize = 16;
/// What building the paged runs holds beside the two stores: a chunk of
/// runs being sorted, or the pages of the chunks being merged.
pub(super) const BUILD_BYTES: u64 =
    (CHUNK_RUNS * AVOID_RECORD + FAN_IN * READER_BYTES + 64 * 1024) as u64;
/// What the paged runs hold in memory beside their indexes: both stores.
pub(super) const PAGED_BYTES: u64 = 2 * STORE_BYTES;
/// What the index of the paged desired runs holds for a stream with runs.
pub(super) const INDEX_BYTES_A_STREAM: u64 = mem::size_of::<Entry>() as u64;

const DESIRED_RECORD: usize = 24;
const AVOID_RECORD: usize = 32;

/// One run of the ranges file: where it lies, and whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct AvoidEntry {
    pub physical: u64,
    pub length: u64,
    pub logical: u64,
    pub slot: u64,
}
impl AvoidEntry {
    fn encode(self) -> [u8; AVOID_RECORD] {
        let mut out = [0u8; AVOID_RECORD];
        for (at, value) in [self.physical, self.length, self.logical, self.slot]
            .into_iter()
            .enumerate()
        {
            out[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        out
    }
    fn decode(bytes: &[u8]) -> Self {
        let word = |at: usize| u64::from_le_bytes(bytes[at * 8..at * 8 + 8].try_into().unwrap());
        Self {
            physical: word(0),
            length: word(1),
            logical: word(2),
            slot: word(3),
        }
    }
    fn end(self) -> u64 {
        self.physical.saturating_add(self.length)
    }
}

fn encode_run(run: &SourceRun) -> io::Result<[u8; DESIRED_RECORD]> {
    let physical = run
        .physical_offset
        .ok_or_else(|| invalid("a desired run has no place on the source"))?;
    let mut out = [0u8; DESIRED_RECORD];
    out[..8].copy_from_slice(&run.logical_offset.to_le_bytes());
    out[8..16].copy_from_slice(&physical.to_le_bytes());
    out[16..].copy_from_slice(&run.length.to_le_bytes());
    Ok(out)
}
fn decode_run(bytes: &[u8]) -> SourceRun {
    let word = |at: usize| u64::from_le_bytes(bytes[at * 8..at * 8 + 8].try_into().unwrap());
    SourceRun {
        logical_offset: word(0),
        physical_offset: Some(word(1)),
        length: word(2),
    }
}

/// A stream with runs in the paged desired runs.
#[derive(Clone, Copy)]
struct Entry {
    slot: u32,
    count: u32,
    first: u64,
    lowest: u64,
}

/// The runs wanted of each stream, by slot.
pub(super) enum DesiredRuns {
    Memory(BTreeMap<usize, Vec<SourceRun>>),
    Paged { file: RecordFile, index: Vec<Entry> },
}
impl DesiredRuns {
    /// The runs wanted of the stream of `slot`: none where it has none.
    pub(super) fn get(&self, slot: usize) -> io::Result<Cow<'_, [SourceRun]>> {
        match self {
            Self::Memory(desired) => Ok(Cow::Borrowed(
                desired.get(&slot).map_or(&[][..], Vec::as_slice),
            )),
            Self::Paged { file, index } => {
                let Some(entry) = find(index, slot) else {
                    return Ok(Cow::Borrowed(&[]));
                };
                let mut bytes = Vec::new();
                file.read(entry.first, entry.count as usize, &mut bytes)?;
                Ok(Cow::Owned(
                    bytes.chunks_exact(DESIRED_RECORD).map(decode_run).collect(),
                ))
            }
        }
    }
    /// The lowest place on the source of any run of `slot`'s stream, or
    /// `u64::MAX` where it has none.
    pub(super) fn lowest(&self, slot: usize) -> u64 {
        match self {
            Self::Memory(desired) => desired
                .get(&slot)
                .and_then(|runs| runs.iter().filter_map(|r| r.physical_offset).min())
                .unwrap_or(u64::MAX),
            Self::Paged { index, .. } => find(index, slot).map_or(u64::MAX, |entry| entry.lowest),
        }
    }
    /// Every stream with runs and its runs, in slot order.
    pub(super) fn for_each(
        &self,
        mut visit: impl FnMut(usize, &[SourceRun]) -> io::Result<()>,
    ) -> io::Result<()> {
        match self {
            Self::Memory(desired) => desired
                .iter()
                .try_for_each(|(slot, runs)| visit(*slot, runs)),
            Self::Paged { file, index } => {
                let mut bytes = Vec::new();
                let mut runs = Vec::new();
                for entry in index {
                    bytes.clear();
                    file.read_direct(entry.first, entry.count as usize, &mut bytes)?;
                    runs.clear();
                    runs.extend(bytes.chunks_exact(DESIRED_RECORD).map(decode_run));
                    visit(entry.slot as usize, &runs)?;
                }
                Ok(())
            }
        }
    }
    /// Whether the runs are in working storage.
    pub(super) fn paged(&self) -> bool {
        matches!(self, Self::Paged { .. })
    }
}

fn find(index: &[Entry], slot: usize) -> Option<Entry> {
    let slot = u32::try_from(slot).ok()?;
    index
        .binary_search_by_key(&slot, |entry| entry.slot)
        .ok()
        .map(|at| index[at])
}

/// Every desired run's place, sorted and disjoint.
pub(super) enum AvoidRanges {
    Memory(Vec<(u64, u64)>),
    Paged {
        file: RecordFile,
        /// The end of the first run of each page.
        first_ends: Vec<u64>,
    },
}
impl AvoidRanges {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Memory(avoid) => avoid.len(),
            Self::Paged { file, .. } => file.len() as usize,
        }
    }
    /// Whether any desired run meets `length` bytes at `offset`.
    pub(super) fn intersects(&self, offset: u64, length: u64) -> io::Result<bool> {
        match self {
            Self::Memory(avoid) => {
                // `avoid` is sorted and disjoint, so its ends are sorted as well.
                let first = avoid.partition_point(|&(start, len)| start + len <= offset);
                Ok(avoid
                    .get(first)
                    .is_some_and(|&(start, _)| start < offset + length))
            }
            Self::Paged { file, first_ends } => {
                let per_page = file.page_records();
                let count = file.len();
                // Pages whose first run ends at or before `offset`: the
                // first run that ends after it is in the last of them, or
                // is the first of the next.
                let pages = first_ends.partition_point(|&end| end <= offset) as u64;
                let first = if pages == 0 {
                    0
                } else {
                    let low = (pages - 1) * per_page;
                    let high = (pages * per_page).min(count);
                    let mut bytes = Vec::new();
                    file.read(low, (high - low) as usize, &mut bytes)?;
                    low + bytes
                        .chunks_exact(AVOID_RECORD)
                        .map(AvoidEntry::decode)
                        .collect::<Vec<_>>()
                        .partition_point(|entry| entry.end() <= offset)
                        as u64
                };
                if first >= count {
                    return Ok(false);
                }
                let mut bytes = Vec::new();
                file.read(first, 1, &mut bytes)?;
                Ok(AvoidEntry::decode(&bytes).physical < offset.saturating_add(length))
            }
        }
    }
    /// Every run as (start, end), in order.
    pub(super) fn ranges(&self) -> Box<dyn Iterator<Item = io::Result<(u64, u64)>> + '_> {
        match self {
            Self::Memory(avoid) => Box::new(
                avoid
                    .iter()
                    .map(|&(start, length)| Ok((start, start + length))),
            ),
            Self::Paged { file, .. } => Box::new(
                Reader::new(file).map(|entry| entry.map(|entry| (entry.physical, entry.end()))),
            ),
        }
    }
    /// Every run with its stream, in order: only where they are paged.
    pub(super) fn entries(&self) -> io::Result<Reader<'_>> {
        match self {
            Self::Memory(_) => Err(invalid("desired runs in memory have no ranges file")),
            Self::Paged { file, .. } => Ok(Reader::new(file)),
        }
    }
}

/// The ranges file read once, in order, a page at a time.
pub(super) struct Reader<'a> {
    file: &'a RecordFile,
    next: u64,
    page: Vec<u8>,
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(file: &'a RecordFile) -> Self {
        Self {
            file,
            next: 0,
            page: Vec::new(),
            at: 0,
        }
    }
}
impl Iterator for Reader<'_> {
    type Item = io::Result<AvoidEntry>;
    fn next(&mut self) -> Option<io::Result<AvoidEntry>> {
        if self.at >= self.page.len() {
            let left = self.file.len().saturating_sub(self.next);
            if left == 0 {
                return None;
            }
            let count = left.min((READER_BYTES / AVOID_RECORD) as u64);
            self.page.clear();
            self.at = 0;
            if let Err(error) = self
                .file
                .read_direct(self.next, count as usize, &mut self.page)
            {
                self.next = self.file.len();
                return Some(Err(error));
            }
            self.next += count;
        }
        let entry = AvoidEntry::decode(&self.page[self.at..self.at + AVOID_RECORD]);
        self.at += AVOID_RECORD;
        Some(Ok(entry))
    }
}

/// The desired runs as the evacuation planner reads them, where they are
/// paged.
pub(super) struct Eligible<'a>(pub &'a AvoidRanges);
impl shadow_evacuation::SourceStream for Eligible<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn extents(
        &self,
    ) -> io::Result<Box<dyn Iterator<Item = io::Result<shadow_evacuation::Extent>> + '_>> {
        Ok(Box::new(self.0.entries()?.map(|entry| {
            let entry = entry?;
            Ok(shadow_evacuation::Extent {
                file_index: u32::try_from(entry.slot)
                    .map_err(|_| invalid("placement slot exceeds planner identity"))?,
                logical_offset: entry.logical,
                physical_offset: entry.physical,
                length: entry.length,
            })
        })))
    }
}

/// Builds both, from each stream's runs in slot order.
pub(super) struct Builder<'a> {
    state: State<'a>,
    runs: usize,
}
enum State<'a> {
    Memory {
        desired: BTreeMap<usize, Vec<SourceRun>>,
        avoid: Vec<(u64, u64)>,
    },
    Paged(Box<PagedBuilder<'a>>),
}
struct PagedBuilder<'a> {
    source: &'a dyn SpillSource,
    payer: Option<&'a dyn report_memory::ReportMemoryAccountant>,
    desired: RecordFile,
    index: Vec<Entry>,
    chunk: Vec<AvoidEntry>,
    chunks: Option<RecordFile>,
    spans: Vec<(u64, u64)>,
    _work: Option<Box<dyn report_memory::ReportMemoryLease>>,
}

impl<'a> Builder<'a> {
    /// Runs kept in memory, as they always were.
    pub(super) fn memory() -> Self {
        Self {
            state: State::Memory {
                desired: BTreeMap::new(),
                avoid: Vec::new(),
            },
            runs: 0,
        }
    }
    /// Runs kept in working storage, made through `source`; the stores'
    /// and the build's memory paid through `payer`.
    pub(super) fn paged(
        source: &'a dyn SpillSource,
        payer: Option<&'a dyn report_memory::ReportMemoryAccountant>,
    ) -> io::Result<Self> {
        let work = payer.map(|payer| payer.reserve(BUILD_BYTES)).transpose()?;
        let desired = RecordFile::create(source, DESIRED_RECORD, "desired runs", payer)?;
        Ok(Self {
            state: State::Paged(Box::new(PagedBuilder {
                source,
                payer,
                desired,
                index: Vec::new(),
                chunk: Vec::new(),
                chunks: None,
                spans: Vec::new(),
                _work: work,
            })),
            runs: 0,
        })
    }
    /// Runs added so far.
    pub(super) fn run_count(&self) -> usize {
        self.runs
    }
    /// Adds the runs of the stream of `slot`, after every lower slot's.
    pub(super) fn push(&mut self, slot: usize, runs: Vec<SourceRun>) -> io::Result<()> {
        self.runs = self
            .runs
            .checked_add(runs.len())
            .ok_or_else(|| invalid("desired run count overflow"))?;
        match &mut self.state {
            State::Memory { desired, avoid } => {
                for run in &runs {
                    avoid.push((
                        run.physical_offset
                            .ok_or_else(|| invalid("a desired run has no place on the source"))?,
                        run.length,
                    ));
                }
                // Only streams with runs are kept: the runs are admitted to a
                // tree-wide ceiling, and a stream without one was an entry and an
                // empty vector for every small file of the volume.
                if !runs.is_empty() {
                    desired.insert(slot, runs);
                }
                Ok(())
            }
            State::Paged(paged) => paged.push(slot, &runs),
        }
    }
    /// Both, with every run's place sorted and checked disjoint.
    pub(super) fn finish(self) -> io::Result<(DesiredRuns, AvoidRanges)> {
        match self.state {
            State::Memory { desired, mut avoid } => {
                avoid.sort_by_key(|r| r.0);
                if let Some(pair) = avoid
                    .windows(2)
                    .find(|w| w[0].0.checked_add(w[0].1).is_none_or(|end| end > w[1].0))
                {
                    return Err(overlap(pair[0], pair[1]));
                }
                Ok((DesiredRuns::Memory(desired), AvoidRanges::Memory(avoid)))
            }
            State::Paged(paged) => paged.finish(),
        }
    }
}

fn overlap(first: (u64, u64), second: (u64, u64)) -> io::Error {
    invalid(&format!(
        "source desired physical ownership overlaps: {} bytes at offset {} and {} bytes at offset {}",
        first.1, first.0, second.1, second.0
    ))
}

impl PagedBuilder<'_> {
    fn push(&mut self, slot: usize, runs: &[SourceRun]) -> io::Result<()> {
        if runs.is_empty() {
            return Ok(());
        }
        let slot32 = u32::try_from(slot).map_err(|_| invalid("placement slot exceeds 32 bits"))?;
        if self.index.last().is_some_and(|last| last.slot >= slot32) {
            return Err(invalid("desired runs added out of slot order"));
        }
        let first = self.desired.len();
        let mut lowest = u64::MAX;
        for run in runs {
            let physical = run
                .physical_offset
                .ok_or_else(|| invalid("a desired run has no place on the source"))?;
            lowest = lowest.min(physical);
            self.desired.push(&encode_run(run)?)?;
            if self.chunk.capacity() == 0 {
                self.chunk
                    .try_reserve_exact(CHUNK_RUNS)
                    .map_err(io::Error::other)?;
            }
            self.chunk.push(AvoidEntry {
                physical,
                length: run.length,
                logical: run.logical_offset,
                slot: slot as u64,
            });
            if self.chunk.len() == CHUNK_RUNS {
                self.spill_chunk()?;
            }
        }
        self.index
            .try_reserve(1)
            .map_err(|_| invalid("desired run index allocation failed"))?;
        self.index.push(Entry {
            slot: slot32,
            count: u32::try_from(runs.len()).map_err(|_| invalid("a stream of over 2^32 runs"))?,
            first,
            lowest,
        });
        Ok(())
    }

    /// Writes the chunk being gathered, sorted, as a span of the chunks file.
    fn spill_chunk(&mut self) -> io::Result<()> {
        if self.chunk.is_empty() {
            return Ok(());
        }
        self.chunk.sort_unstable();
        if self.chunks.is_none() {
            self.chunks = Some(RecordFile::create(
                self.source,
                AVOID_RECORD,
                "desired run ranges being sorted",
                self.payer,
            )?);
        }
        let chunks = self
            .chunks
            .as_mut()
            .ok_or_else(|| invalid("sorted chunks absent"))?;
        let start = chunks.len();
        for entry in &self.chunk {
            chunks.push(&entry.encode())?;
        }
        self.spans.push((start, self.chunk.len() as u64));
        self.chunk.clear();
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> io::Result<(DesiredRuns, AvoidRanges)> {
        self.desired.flush()?;
        let mut output =
            RecordFile::create(self.source, AVOID_RECORD, "desired run ranges", self.payer)?;
        let mut first_ends = Vec::new();
        let per_page = output.page_records();
        let mut previous: Option<AvoidEntry> = None;
        let mut emit = |output: &mut RecordFile, entry: AvoidEntry| -> io::Result<()> {
            if let Some(before) = previous
                && before
                    .physical
                    .checked_add(before.length)
                    .is_none_or(|end| end > entry.physical)
            {
                return Err(overlap(
                    (before.physical, before.length),
                    (entry.physical, entry.length),
                ));
            }
            if output.len().is_multiple_of(per_page) {
                first_ends.push(entry.end());
            }
            output.push(&entry.encode())?;
            previous = Some(entry);
            Ok(())
        };
        if self.chunks.is_none() {
            self.chunk.sort_unstable();
            for entry in std::mem::take(&mut self.chunk) {
                emit(&mut output, entry)?;
            }
        } else {
            self.spill_chunk()?;
            self.chunk = Vec::new();
            let mut input = self
                .chunks
                .take()
                .ok_or_else(|| invalid("sorted chunks absent"))?;
            input.flush()?;
            let mut spans = std::mem::take(&mut self.spans);
            // Merged FAN_IN at a time until FAN_IN or fewer are left.
            while spans.len() > FAN_IN {
                let mut next = RecordFile::create(
                    self.source,
                    AVOID_RECORD,
                    "desired run ranges being sorted",
                    self.payer,
                )?;
                let mut merged = Vec::new();
                for group in spans.chunks(FAN_IN) {
                    let start = next.len();
                    merge(&input, group, |entry| next.push(&entry.encode()))?;
                    merged.push((start, next.len() - start));
                }
                next.flush()?;
                input = next;
                spans = merged;
            }
            merge(&input, &spans, |entry| emit(&mut output, entry))?;
        }
        output.flush()?;
        let PagedBuilder { desired, index, .. } = *self;
        Ok((
            DesiredRuns::Paged {
                file: desired,
                index,
            },
            AvoidRanges::Paged {
                file: output,
                first_ends,
            },
        ))
    }
}

/// Merges the sorted spans of `input` into `emit`, in order.
fn merge(
    input: &RecordFile,
    spans: &[(u64, u64)],
    mut emit: impl FnMut(AvoidEntry) -> io::Result<()>,
) -> io::Result<()> {
    struct Cursor {
        next: u64,
        end: u64,
        page: Vec<u8>,
        at: usize,
    }
    let per_read = (READER_BYTES / AVOID_RECORD) as u64;
    let mut cursors: Vec<Cursor> = spans
        .iter()
        .map(|&(start, count)| Cursor {
            next: start,
            end: start + count,
            page: Vec::new(),
            at: 0,
        })
        .collect();
    let head = |cursor: &mut Cursor| -> io::Result<Option<AvoidEntry>> {
        if cursor.at >= cursor.page.len() {
            if cursor.next >= cursor.end {
                return Ok(None);
            }
            let count = (cursor.end - cursor.next).min(per_read);
            cursor.page.clear();
            cursor.at = 0;
            input.read_direct(cursor.next, count as usize, &mut cursor.page)?;
            cursor.next += count;
        }
        let entry = AvoidEntry::decode(&cursor.page[cursor.at..cursor.at + AVOID_RECORD]);
        cursor.at += AVOID_RECORD;
        Ok(Some(entry))
    };
    let mut heap = std::collections::BinaryHeap::new();
    for (at, cursor) in cursors.iter_mut().enumerate() {
        if let Some(entry) = head(cursor)? {
            heap.push(std::cmp::Reverse((entry, at)));
        }
    }
    while let Some(std::cmp::Reverse((entry, at))) = heap.pop() {
        emit(entry)?;
        if let Some(next) = head(&mut cursors[at])? {
            heap.push(std::cmp::Reverse((next, at)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::super::paged_records::test_storage::Directory;
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    /// Streams by slot, some with no runs, their runs disjoint on the
    /// source and scattered over it.
    fn volume(rng: &mut Rng, slots: usize, most: u64) -> Vec<(usize, Vec<SourceRun>)> {
        let c = 4096;
        // Places for every run, shuffled among the streams.
        let mut count = 0;
        let counts: Vec<u64> = (0..slots)
            .map(|_| {
                let n = if rng.below(4) == 0 {
                    0
                } else {
                    rng.below(most + 1)
                };
                count += n;
                n
            })
            .collect();
        let mut places = Vec::new();
        let mut at = rng.below(3);
        for _ in 0..count {
            let length = 1 + rng.below(5);
            places.push((at * c, length * c));
            at += length + rng.below(3);
        }
        for n in (1..places.len()).rev() {
            places.swap(n, rng.below(n as u64 + 1) as usize);
        }
        let mut places = places.into_iter();
        counts
            .iter()
            .enumerate()
            .map(|(slot, &n)| {
                let mut logical = 0;
                let runs = (0..n)
                    .map(|_| {
                        let (physical, length) = places.next().unwrap();
                        let run = SourceRun {
                            logical_offset: logical,
                            physical_offset: Some(physical),
                            length,
                        };
                        logical += length;
                        run
                    })
                    .collect();
                (slot * 3 + rng.below(3) as usize, runs)
            })
            .collect()
    }

    fn build<'a>(
        streams: &[(usize, Vec<SourceRun>)],
        mut builder: Builder<'a>,
    ) -> (DesiredRuns, AvoidRanges) {
        for (slot, runs) in streams {
            builder.push(*slot, runs.clone()).unwrap();
        }
        builder.finish().unwrap()
    }

    fn check(
        streams: &[(usize, Vec<SourceRun>)],
        rng: &mut Rng,
        desired: &DesiredRuns,
        avoid: &AvoidRanges,
    ) {
        // get, lowest and for_each against the input.
        let mut expected: BTreeMap<usize, Vec<SourceRun>> = BTreeMap::new();
        for (slot, runs) in streams {
            if !runs.is_empty() {
                expected.insert(*slot, runs.clone());
            }
        }
        let fields = |runs: &[SourceRun]| -> Vec<(u64, Option<u64>, u64)> {
            runs.iter()
                .map(|r| (r.logical_offset, r.physical_offset, r.length))
                .collect()
        };
        let last = streams.last().map_or(0, |s| s.0) + 4;
        for slot in 0..last {
            let want = expected.get(&slot).cloned().unwrap_or_default();
            assert_eq!(
                fields(&desired.get(slot).unwrap()),
                fields(&want),
                "slot {slot}"
            );
            assert_eq!(
                desired.lowest(slot),
                want.iter()
                    .filter_map(|r| r.physical_offset)
                    .min()
                    .unwrap_or(u64::MAX)
            );
        }
        let mut seen = Vec::new();
        desired
            .for_each(|slot, runs| {
                seen.push((slot, fields(runs)));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            seen,
            expected
                .iter()
                .map(|(slot, runs)| (*slot, fields(runs)))
                .collect::<Vec<_>>()
        );
        // Ranges in order, and intersects against a plain scan.
        let mut reference: Vec<(u64, u64)> = streams
            .iter()
            .flat_map(|(_, runs)| runs.iter().map(|r| (r.physical_offset.unwrap(), r.length)))
            .collect();
        reference.sort_unstable();
        assert_eq!(avoid.len(), reference.len());
        let ranges: Vec<(u64, u64)> = avoid.ranges().map(Result::unwrap).collect();
        assert_eq!(
            ranges,
            reference
                .iter()
                .map(|&(s, l)| (s, s + l))
                .collect::<Vec<_>>()
        );
        let end = reference.last().map_or(0, |r| r.0 + r.1);
        let mut probes: Vec<(u64, u64)> = (0..400)
            .map(|_| (rng.below(end + 8192), 1 + rng.below(20_000)))
            .collect();
        // Every run's edges, and around them.
        for &(start, length) in reference.iter().step_by(reference.len() / 50 + 1) {
            for offset in [
                start.saturating_sub(1),
                start,
                start + length - 1,
                start + length,
            ] {
                probes.push((offset, 1));
            }
        }
        for (offset, length) in probes {
            // Every run that could meet it starts before its end; of those
            // only the last few can still reach it, the runs being disjoint.
            let before = reference.partition_point(|&(start, _)| start < offset + length);
            let want = reference[before.saturating_sub(3)..before]
                .iter()
                .any(|&(start, len)| start < offset + length && offset < start + len);
            if reference.len() < 5000 {
                assert_eq!(
                    want,
                    reference
                        .iter()
                        .any(|&(start, len)| start < offset + length && offset < start + len)
                );
            }
            assert_eq!(
                avoid.intersects(offset, length).unwrap(),
                want,
                "{offset} {length}"
            );
        }
    }

    #[test]
    fn paged_and_memory_runs_agree_with_their_input() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for (slots, most) in [(0, 0), (1, 1), (50, 3), (300, 40), (3000, 30), (40, 3000)] {
            let directory = Directory::new("runs");
            let streams = volume(&mut rng, slots, most);
            let (desired, avoid) = build(&streams, Builder::memory());
            assert!(!desired.paged());
            check(&streams, &mut rng, &desired, &avoid);
            let (desired, avoid) = build(&streams, Builder::paged(&directory, None).unwrap());
            assert!(desired.paged());
            check(&streams, &mut rng, &desired, &avoid);
            // The paged runs read through the planner's stream as the
            // ranges do, with their streams.
            let eligible = Eligible(&avoid);
            let extents: Vec<_> = shadow_evacuation::SourceStream::extents(&eligible)
                .unwrap()
                .map(Result::unwrap)
                .collect();
            assert_eq!(extents.len(), avoid.len());
            for extent in &extents {
                let runs = desired.get(extent.file_index as usize).unwrap();
                assert!(
                    runs.iter()
                        .any(|r| r.physical_offset == Some(extent.physical_offset)
                            && r.logical_offset == extent.logical_offset
                            && r.length == extent.length)
                );
            }
            drop((desired, avoid));
            // Every working file was emptied and given back.
            assert_eq!(
                directory.closed.load(std::sync::atomic::Ordering::SeqCst),
                directory.made()
            );
        }
    }

    /// The free spans of scratch as they were found before: every occupied
    /// interval in one list, sorted, and walked.
    fn free_by_sorting(mut occupied: Vec<(u64, u64)>, partition: u64) -> Vec<(u64, u64)> {
        occupied.sort_unstable();
        let mut free = Vec::new();
        let mut cursor = 0;
        for (start, end) in occupied {
            if start > cursor {
                free.push((cursor, start));
            }
            cursor = cursor.max(end);
        }
        if cursor < partition {
            free.push((cursor, partition));
        }
        free
    }

    #[test]
    fn scratch_spans_merged_from_streams_are_those_of_the_sorted_list() {
        let mut rng = Rng(0x51ed_270b);
        for round in 0..60 {
            let streams = volume(&mut rng, 20 + round * 10, 6);
            let end = streams
                .iter()
                .flat_map(|(_, runs)| runs.iter().map(|r| r.physical_offset.unwrap() + r.length))
                .max()
                .unwrap_or(0);
            let partition = (end + 4096 * (1 + rng.below(64))) / 4096 * 4096 + 8 * 4096;
            // Two sorted views that overlap each other and the runs.
            let view = |rng: &mut Rng| {
                let mut out = Vec::new();
                let mut at = rng.below(8) * 4096;
                while at < partition {
                    let length = (1 + rng.below(6)) * 4096;
                    let stop = (at + length).min(partition);
                    if rng.below(3) == 0 {
                        out.push((at, stop));
                    }
                    at = stop + rng.below(5) * 4096;
                }
                out
            };
            let (a, b) = (view(&mut rng), view(&mut rng));
            let margin = 2 * 4096;
            let margins = [(0, margin), (partition - margin, partition)];
            let directory = Directory::new("scratch");
            for paged in [false, true] {
                let builder = if paged {
                    Builder::paged(&directory, None).unwrap()
                } else {
                    Builder::memory()
                };
                let (_, avoid) = build(&streams, builder);
                let occupied: Vec<(u64, u64)> = a
                    .iter()
                    .chain(&b)
                    .copied()
                    .chain(avoid.ranges().map(Result::unwrap))
                    .chain(margins)
                    .collect();
                let expected = free_by_sorting(occupied, partition);
                let sources = || -> Vec<super::super::ScratchIntervals<'_>> {
                    vec![
                        Box::new(a.iter().copied().map(Ok)),
                        Box::new(b.iter().copied().map(Ok)),
                        avoid.ranges(),
                        Box::new(margins.iter().copied().map(Ok)),
                    ]
                };
                assert_eq!(
                    super::super::count_free_spans(sources(), partition).unwrap(),
                    expected.len()
                );
                for capacity in [0, expected.len()] {
                    assert_eq!(
                        super::super::free_spans(sources(), partition, capacity).unwrap(),
                        expected,
                        "round {round} paged {paged}"
                    );
                }
            }
        }
    }

    #[test]
    fn many_sorted_chunks_merge_in_more_than_one_pass() {
        // More chunks than one merge takes: CHUNK_RUNS runs a chunk.
        let mut rng = Rng(99);
        let runs = CHUNK_RUNS * (FAN_IN + 3) + 17;
        let streams = volume(&mut rng, runs / 2, 8);
        assert!(streams.iter().map(|s| s.1.len()).sum::<usize>() > runs);
        let directory = Directory::new("merge");
        let (desired, avoid) = build(&streams, Builder::paged(&directory, None).unwrap());
        check(&streams, &mut rng, &desired, &avoid);
        assert!(directory.made() >= 4, "{}", directory.made());
    }

    #[test]
    fn overlapping_runs_are_refused_alike_in_memory_and_paged() {
        let streams = vec![
            (
                0,
                vec![SourceRun {
                    logical_offset: 0,
                    physical_offset: Some(8192),
                    length: 8192,
                }],
            ),
            (
                1,
                vec![SourceRun {
                    logical_offset: 0,
                    physical_offset: Some(12288),
                    length: 4096,
                }],
            ),
        ];
        let directory = Directory::new("overlap");
        let mut errors = Vec::new();
        for builder in [Builder::memory(), Builder::paged(&directory, None).unwrap()] {
            let mut builder = builder;
            for (slot, runs) in &streams {
                builder.push(*slot, runs.clone()).unwrap();
            }
            errors.push(builder.finish().err().unwrap().to_string());
        }
        assert_eq!(errors[0], errors[1]);
        assert!(errors[0].contains("8192 bytes at offset 8192 and 4096 bytes at offset 12288"));
    }
}
