//! Records put in order through the working storage a payer offers
//! ([`ReportMemoryAccountant::spill_source`]), for a check that would
//! otherwise hold an index of every object in memory. Records are kept in
//! a batch of fixed size; a full batch is put in order and written as a run,
//! a file of [`crate::metadata_pages`] that is hashed as it is written and
//! read back only with that hash. At the end the runs are merged, a bounded
//! number at a time, and the records are lent to a visitor in ascending
//! order of key. Records of equal keys come in the order they were added.
//! Nothing here depends on a cache: the runs are read through their pages.
//!
//! What the sort holds is its batch and, while it merges, a page window
//! for each run it reads: neither grows with the number of records.
use super::report_memory::{ReportMemoryAccountant, ReportMemoryLease, SpillFile, SpillSource};
use crate::metadata_pages::{PageBudget, Reader, Writer};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque, binary_heap::PeekMut};
use std::io;
use std::path::PathBuf;

const PURPOSE: [u8; 8] = *b"N2RSORT1";
/// A batch is written as a run once its records and their slots take this.
const BATCH_BYTES: u64 = 8 * 1024 * 1024;
/// The most runs merged at once. An individual merge can choose fewer.
const FAN_IN: usize = 32;
/// The preferred sequential page. A long record or tight file limits
/// can warrant a larger page up to the provider's original budget.
const MERGE_PAGE: u64 = 64 * 1024;
/// What one record's slot in the batch takes beside its bytes.
const SLOT_BYTES: u64 = std::mem::size_of::<(Vec<u8>, Vec<u8>)>() as u64;
/// The sequence number that follows every key: records of equal keys stay
/// in the order they were added, and no two keys of a run are equal.
const SEQUENCE_BYTES: usize = 8;

fn failed(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("the working file of a sorted check: {error}"))
}

struct Run {
    path: PathBuf,
    sha256: String,
    budget: PageBudget,
    records: u64,
    // The records' keys and payloads with their lengths, as written.
    bytes: u64,
    // Size of the largest actual record, including the sequence and lengths.
    largest: u64,
}

/// Each page includes a 64-byte frame. A page boundary due to record
/// count consumes that many records. At every other boundary the two
/// adjacent bodies together exceed one page's capacity. Every body
/// contributes at most twice to this bound. Retain the original budget
/// where the smaller pages might exceed the file or page allowance.
fn run_budget(
    mut limit: PageBudget,
    records: u64,
    bytes: u64,
    largest: u64,
) -> io::Result<PageBudget> {
    limit.validate()?;
    let maximum = u64::from(limit.max_page_bytes);
    let mut page = largest
        .checked_add(64)
        .ok_or_else(|| failed("record size overflow"))?;
    if page > maximum || records > limit.max_records || largest > bytes {
        return Err(failed("sort record exceeds its page or count allowance"));
    }
    page = page.max(MERGE_PAGE);
    while page < maximum {
        let by_count = records.div_ceil(u64::from(limit.max_records_per_page));
        let by_size = u128::from(bytes) * 2 / u128::from(page - 64);
        let pages = (u128::from(by_count) + by_size).min(u128::from(records));
        if pages <= u128::from(limit.max_pages)
            && u128::from(bytes) + 128 * pages + 192 <= u128::from(limit.max_file_bytes)
        {
            limit.max_page_bytes = page as u32;
            // Nine bytes is the smallest possible framed metadata record.
            limit.max_records_per_page = limit.max_records_per_page.min((page as u32 - 64) / 9);
            break;
        }
        page *= 2;
    }
    Ok(limit)
}

/// Pay for the current group before removing it from the queue. A failed
/// spare reservation reduces only this merge's width. Two readers suffice
/// to make progress. Never retry a failed read, write or comparison.
fn pay_readers(
    payer: &dyn ReportMemoryAccountant,
    runs: &VecDeque<Run>,
) -> io::Result<(usize, Box<dyn ReportMemoryLease>)> {
    let first = runs.front().ok_or_else(|| failed("empty merge queue"))?;
    let mut count = runs.len().min(FAN_IN);
    loop {
        // Reader page, index, current record and key workspace.
        let window = runs.iter().take(count).try_fold(0u64, |total, run| {
            total
                .checked_add(4 * u64::from(run.budget.max_page_bytes) + 65536)
                .ok_or_else(|| failed("merge memory overflow"))
        })?;
        if count <= 2 {
            let lease = payer.reserve(window).map_err(|e| {
                failed(format!(
                    "reserving {window} bytes for {count} merge readers starting at {}: {e}",
                    first.path.display()
                ))
            })?;
            return Ok((count, lease));
        }
        if let Ok(lease) = payer.reserve_spare(window) {
            return Ok((count, lease));
        }
        count = count.div_ceil(2);
    }
}

pub(super) struct SpillSort<'a> {
    payer: &'a dyn ReportMemoryAccountant,
    source: Box<dyn SpillSource>,
    batch: Vec<(Vec<u8>, Vec<u8>)>,
    // The bytes of the batch's records and of its slots.
    held: u64,
    runs: Vec<Run>,
    sequence: u64,
    // The batch, three times over: its records, and its slots while their
    // vector grows (both vectors exist until the move is done).
    _batch: Box<dyn ReportMemoryLease>,
}

impl<'a> SpillSort<'a> {
    pub(super) fn new(
        payer: &'a dyn ReportMemoryAccountant,
        source: Box<dyn SpillSource>,
    ) -> io::Result<Self> {
        let lease = payer.reserve(BATCH_BYTES.saturating_mul(3))?;
        Ok(Self {
            payer,
            source,
            batch: Vec::new(),
            held: 0,
            runs: Vec::new(),
            sequence: 0,
            _batch: lease,
        })
    }

    /// Adds a record. `key` orders it; `payload` is what the visitor is
    /// lent with it, as JSON.
    pub(super) fn push(&mut self, key: &[u8], payload: &impl Serialize) -> io::Result<()> {
        let payload = serde_json::to_vec(payload).map_err(failed)?;
        let mut full = Vec::new();
        full.try_reserve_exact(key.len() + SEQUENCE_BYTES)
            .map_err(io::Error::other)?;
        full.extend_from_slice(key);
        full.extend_from_slice(&self.sequence.to_be_bytes());
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| failed("record count overflow"))?;
        let bytes = (full.capacity() + payload.capacity()) as u64 + SLOT_BYTES;
        // The slots' vector at twice its length: what it grows to.
        let slots = (self.batch.len() as u64 + 1).saturating_mul(2 * SLOT_BYTES);
        if !self.batch.is_empty() && self.held + bytes + slots > BATCH_BYTES {
            self.spill()?;
        }
        self.batch.try_reserve(1).map_err(io::Error::other)?;
        self.batch.push((full, payload));
        self.held += bytes;
        Ok(())
    }

    /// Writes the batch as a run, in order.
    fn spill(&mut self) -> io::Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        self.batch.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let batch = std::mem::take(&mut self.batch);
        let mut bytes = 0u64;
        let mut largest = 0;
        for (key, payload) in &batch {
            let encoded = (key.len() + payload.len() + 8) as u64;
            largest = largest.max(encoded);
            bytes = bytes
                .checked_add(encoded)
                .ok_or_else(|| failed("run size overflow"))?;
        }
        let run = write_run(
            &*self.source,
            bytes,
            batch.len() as u64,
            largest,
            batch
                .iter()
                .map(|(key, payload)| Ok((key.as_slice(), payload.as_slice()))),
        )?;
        drop(batch);
        self.held = 0;
        self.runs.try_reserve(1).map_err(io::Error::other)?;
        self.runs.push(run);
        Ok(())
    }

    /// Lends every record, in ascending order of key, to `visit`: its key
    /// as it was added and its payload. Stops at the first error.
    pub(super) fn visit(
        mut self,
        mut visit: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let records = self.sequence;
        if self.runs.is_empty() {
            // Every record fitted the batch: no file was made.
            self.batch.sort_unstable_by(|a, b| a.0.cmp(&b.0));
            for (key, payload) in &self.batch {
                visit(&key[..key.len() - SEQUENCE_BYTES], payload)?;
            }
            return Ok(());
        }
        self.spill()?;
        // The batch's memory goes back before the runs are read.
        let Self {
            payer,
            source,
            runs,
            _batch,
            ..
        } = self;
        drop(_batch);
        // The old batch and the earlier construction workspaces are
        // gone. Only this merge and its visitor compete with the readers.
        let _pass = payer.begin_batching_pass(0);
        let mut pending = VecDeque::from(runs);
        let mut group = Vec::with_capacity(FAN_IN);
        let window = loop {
            let (count, lease) = pay_readers(payer, &pending)?;
            group.clear();
            group.extend(pending.drain(..count));
            if pending.is_empty() {
                break lease;
            }
            // A new run goes behind all remaining inputs, even when the
            // ledger can fund only two readers at a time.
            let run = merge_into_run(payer, &*source, &group, lease)?;
            pending.push_back(run);
        };
        let mut seen = 0u64;
        merge(&group, window, |key, payload| {
            let end = key
                .len()
                .checked_sub(SEQUENCE_BYTES)
                .ok_or_else(|| failed("missing record sequence"))?;
            seen = seen
                .checked_add(1)
                .ok_or_else(|| failed("merge count overflow"))?;
            visit(&key[..end], payload)
        })?;
        if seen != records {
            return Err(failed(format!(
                "{seen} records were read back of the {records} written"
            )));
        }
        Ok(())
    }
}

/// A new run of `records` records, which come in ascending order of key.
fn write_run<'k>(
    source: &dyn SpillSource,
    bytes: u64,
    records: u64,
    largest: u64,
    rows: impl Iterator<Item = io::Result<(&'k [u8], &'k [u8])>>,
) -> io::Result<Run> {
    let mut spill = source.create()?;
    let path = spill.path().to_owned();
    let budget = run_budget(spill.page_budget(), records, bytes, largest)?;
    let written = (|| {
        // The records with their lengths, a page frame and an index entry
        // for every record at most, and the file's header and footer.
        spill.extend(
            bytes
                .saturating_mul(2)
                .saturating_add(records.saturating_mul(128))
                .saturating_add(65536),
        )?;
        let mut writer = Writer::new(&path, PURPOSE, budget)?;
        for row in rows {
            let (key, payload) = row?;
            writer.push(key, payload)?;
        }
        writer.finish()
    })();
    finish_run(spill, written, path, budget, records, bytes, largest)
}

fn finish_run(
    spill: Box<dyn SpillFile>,
    written: io::Result<crate::metadata_pages::Summary>,
    path: PathBuf,
    budget: PageBudget,
    records: u64,
    bytes: u64,
    largest: u64,
) -> io::Result<Run> {
    let summary = written.map_err(|e| failed(format!("writing {}: {e}", path.display())))?;
    spill.close(&summary.sha256)?;
    if summary.records != records {
        return Err(failed(format!(
            "a run holds {} records where {records} were written",
            summary.records
        )));
    }
    Ok(Run {
        path,
        sha256: summary.sha256,
        budget,
        records,
        bytes,
        largest,
    })
}

/// Merges `runs` into one new run.
fn merge_into_run(
    payer: &dyn ReportMemoryAccountant,
    source: &dyn SpillSource,
    runs: &[Run],
    window: Box<dyn ReportMemoryLease>,
) -> io::Result<Run> {
    let mut bytes = 0u64;
    let mut records = 0u64;
    let mut largest = 0u64;
    for run in runs {
        bytes = bytes
            .checked_add(run.bytes)
            .ok_or_else(|| failed("merge size overflow"))?;
        records = records
            .checked_add(run.records)
            .ok_or_else(|| failed("merge record count overflow"))?;
        largest = largest.max(run.largest);
    }
    let mut spill = source.create()?;
    let path = spill.path().to_owned();
    let budget = run_budget(spill.page_budget(), records, bytes, largest)?;
    // The original batch has been returned. Pay separately for the
    // output's page, last key and framing while reading this group.
    let _writer = payer
        .reserve(2 * u64::from(budget.max_page_bytes) + 65536)
        .map_err(|e| {
            failed(format!(
                "reserving the merged output {}: {e}",
                path.display()
            ))
        })?;
    let written = (|| {
        spill.extend(
            bytes
                .saturating_mul(2)
                .saturating_add(records.saturating_mul(128))
                .saturating_add(65536),
        )?;
        let mut writer = Writer::new(&path, PURPOSE, budget)?;
        merge(runs, window, |key, payload| writer.push(key, payload))?;
        writer.finish()
    })();
    finish_run(spill, written, path, budget, records, bytes, largest)
}

/// Lends the records of `runs` in ascending order of key, each run read
/// through its pages from its first record to its last.
fn merge(
    runs: &[Run],
    _window: Box<dyn ReportMemoryLease>,
    mut visit: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    struct Head {
        reader: Reader,
        next: u64,
        payload: Vec<u8>,
    }
    fn advance(head: &mut Head, key: &mut Vec<u8>, run: &Run) -> io::Result<bool> {
        if head.next == head.reader.len() {
            return Ok(false);
        }
        let Head {
            reader,
            next,
            payload,
        } = head;
        reader
            .with_record(*next, |k, p| {
                if k.len() < SEQUENCE_BYTES || (k.len() + p.len() + 8) as u64 > run.largest {
                    return Err(failed("invalid sort record size or sequence"));
                }
                key.clear();
                key.extend_from_slice(k);
                payload.clear();
                payload.extend_from_slice(p);
                Ok(())
            })
            .map_err(|e| failed(format!("reading {} row {next}: {e}", run.path.display())))?;
        *next += 1;
        Ok(true)
    }

    let mut heads = Vec::new();
    heads
        .try_reserve_exact(runs.len())
        .map_err(io::Error::other)?;
    let mut order = BinaryHeap::with_capacity(runs.len());
    for (index, run) in runs.iter().enumerate() {
        let mut reader = Reader::open(&run.path, &run.sha256, PURPOSE, run.budget)
            .map_err(|e| failed(format!("opening {} for merge: {e}", run.path.display())))?;
        reader.read_page_by_page();
        if reader.len() != run.records {
            return Err(failed(format!(
                "{} holds another number of records",
                run.path.display()
            )));
        }
        let mut head = Head {
            reader,
            next: 0,
            payload: Vec::new(),
        };
        let mut key = Vec::new();
        if advance(&mut head, &mut key, run)? {
            order.push(Reverse((key, index)));
        }
        heads.push(head);
    }
    // Only the key of the reader that advanced changes. Keep the reader's
    // own key buffer and restore heap order in logarithmic time.
    let mut last = Vec::new();
    while let Some(mut first) = order.peek_mut() {
        let Reverse((ref mut key, at)) = *first;
        let head = &mut heads[at];
        if last.as_slice() >= key.as_slice() {
            return Err(failed(format!(
                "records came back out of order in {}",
                runs[at].path.display()
            )));
        }
        visit(key, &head.payload)?;
        last.clear();
        last.extend_from_slice(key);
        if !advance(head, key, &runs[at])? {
            PeekMut::pop(first);
        }
    }
    for (head, run) in heads.iter_mut().zip(runs) {
        head.reader.revalidate().map_err(|e| {
            failed(format!(
                "revalidating {} after merge: {e}",
                run.path.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadow_native::report_memory::test_payer::Counted;
    use std::path::Path;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const MIB: u64 = 1024 * 1024;
    fn limit() -> PageBudget {
        PageBudget {
            max_page_bytes: 4 << 20,
            max_records_per_page: 8192,
            max_records: 1 << 22,
            max_pages: 1 << 20,
            max_file_bytes: 1 << 34,
        }
    }

    struct Files(PathBuf, Arc<AtomicUsize>);
    struct File {
        path: PathBuf,
        allowed: u64,
    }
    impl SpillSource for Files {
        fn create(&self) -> io::Result<Box<dyn SpillFile>> {
            let i = self.1.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(File {
                path: self.0.join(format!("run-{i}.pages")),
                allowed: 0,
            }))
        }
    }
    impl SpillFile for File {
        fn path(&self) -> &Path {
            &self.path
        }
        fn page_budget(&self) -> PageBudget {
            limit()
        }
        fn extend(&mut self, bytes: u64) -> io::Result<()> {
            self.allowed += bytes;
            Ok(())
        }
        fn close(self: Box<Self>, digest: &str) -> io::Result<()> {
            assert_eq!(digest.len(), 64);
            assert!(self.path.metadata()?.len() <= self.allowed);
            Ok(())
        }
    }

    struct Account {
        paid: Counted,
        spare: u64,
        cuts: AtomicUsize,
    }
    impl ReportMemoryAccountant for Account {
        fn reserve(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
            self.paid.reserve(bytes)
        }
        fn reserve_spare(&self, bytes: u64) -> io::Result<Box<dyn ReportMemoryLease>> {
            if bytes > self.spare {
                self.cuts.fetch_add(1, Ordering::SeqCst);
                return Err(io::Error::other("batch too large for test ledger"));
            }
            self.reserve(bytes)
        }
        fn lease_heap_bytes(&self) -> u64 {
            self.paid.lease_heap_bytes()
        }
    }

    #[test]
    fn pages_follow_the_longest_record_and_keep_every_wire_limit() {
        let generous = limit();
        let small = run_budget(generous, 150000, 8 * MIB, 320).unwrap();
        assert_eq!(u64::from(small.max_page_bytes), MERGE_PAGE);
        let window = FAN_IN as u64 * (4 * u64::from(small.max_page_bytes) + 65536);
        assert_eq!(window, 10 * MIB);
        let long = run_budget(generous, 2, 2 * MIB, MIB).unwrap();
        assert_eq!(u64::from(long.max_page_bytes), MIB + 64);
        let mut tight = generous;
        tight.max_pages = 1;
        let single = run_budget(tight, 10, 128 * 1024, 14000).unwrap();
        assert!(
            single.max_page_bytes >= 128 * 1024 + 64
                && single.max_page_bytes <= tight.max_page_bytes
        );
        assert_eq!(single.max_pages, 1);
        tight.max_file_bytes = 192 + 128 * 1024 + 128;
        assert_eq!(
            run_budget(tight, 10, 128 * 1024, 14000)
                .unwrap()
                .max_file_bytes,
            tight.max_file_bytes
        );
        tight.max_page_bytes = 4096;
        assert_eq!(run_budget(tight, 1, 4032, 4032).unwrap(), tight);
        assert!(run_budget(tight, 1, 4033, 4033).is_err());
        assert!(run_budget(tight, 1, u64::MAX, u64::MAX).is_err());
        assert!(run_budget(generous, generous.max_records + 1, 100, 10).is_err());
    }

    #[test]
    fn adaptive_merges_keep_equal_keys_in_insertion_order_and_bound_the_lease() -> io::Result<()> {
        for spare in [0, 3 * MIB, u64::MAX] {
            let temp = tempfile::tempdir()?;
            let made = Arc::new(AtomicUsize::new(0));
            let payer = Account {
                paid: Counted::with_limit(25 * MIB),
                spare,
                cuts: AtomicUsize::new(0),
            };
            let mut sorter = SpillSort::new(
                &payer,
                Box::new(Files(temp.path().to_owned(), Arc::clone(&made))),
            )?;
            let mut expected = Vec::new();
            for n in 0..(FAN_IN + 5) {
                for j in (0..19).rev() {
                    let k = ((n * 31 + j) % 11) as u8;
                    let key = if n == 1 && j == 7 {
                        vec![123; 96 * 1024]
                    } else {
                        vec![k, b'k']
                    };
                    let seq = expected.len();
                    sorter.push(&key, &seq)?;
                    expected.push((key, seq));
                }
                sorter.spill()?;
            }
            expected.sort_by(|a, b| a.0.cmp(&b.0));
            let mut count = 0;
            sorter.visit(|key, payload| {
                assert_eq!(key, expected[count].0);
                assert_eq!(serde_json::from_slice::<usize>(payload)?, expected[count].1);
                count += 1;
                Ok(())
            })?;
            assert_eq!(count, expected.len());
            assert!(made.load(Ordering::SeqCst) > FAN_IN + 5);
            assert_eq!(payer.paid.held(), 0);
            assert!(payer.paid.peak() <= 25 * MIB);
            assert_eq!(payer.cuts.load(Ordering::SeqCst) > 0, spare != u64::MAX);
        }
        Ok(())
    }

    #[test]
    fn a_bad_run_or_the_first_visitor_error_stops_without_replaying_records() -> io::Result<()> {
        for damaged in [true, false] {
            let temp = tempfile::tempdir()?;
            let payer = Counted::with_limit(25 * MIB);
            let source = Files(temp.path().to_owned(), Default::default());
            let mut sort = SpillSort::new(&payer, Box::new(source))?;
            for i in (0..6u8).rev() {
                sort.push(&[i], &i)?;
                sort.spill()?;
            }
            if damaged {
                // Keep the file held to its original digest and count.
                sort.runs[2].sha256.replace_range(..2, "xx");
            }
            let mut seen = Vec::new();
            let err = sort
                .visit(|key, _| {
                    seen.push(key[0]);
                    if key == [2] {
                        return Err(io::Error::other("visitor stopped"));
                    }
                    Ok(())
                })
                .unwrap_err();
            if damaged {
                assert!(seen.is_empty());
                assert!(err.to_string().contains("run-2.pages"), "{err}");
            } else {
                assert_eq!(seen, vec![0, 1, 2]);
                assert_eq!(err.to_string(), "visitor stopped");
            }
            assert_eq!(payer.held(), 0);
        }
        Ok(())
    }
}
