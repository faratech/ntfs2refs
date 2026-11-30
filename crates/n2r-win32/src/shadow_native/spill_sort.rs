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
use std::io;
use std::path::PathBuf;

const PURPOSE: [u8; 8] = *b"N2RSORT1";
/// A batch is written as a run once its records and their slots take this.
const BATCH_BYTES: u64 = 8 * 1024 * 1024;
/// The runs merged at once.
const FAN_IN: usize = 32;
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
        let bytes = batch
            .iter()
            .map(|(key, payload)| (key.len() + payload.len() + 8) as u64)
            .sum();
        let run = write_run(
            &*self.source,
            bytes,
            batch.len() as u64,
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
            mut runs,
            _batch,
            ..
        } = self;
        drop(_batch);
        // Runs beyond what is merged at once are merged into fewer first.
        while runs.len() > FAN_IN {
            let rest = runs.split_off(FAN_IN);
            let group = std::mem::replace(&mut runs, rest);
            let bytes = group.iter().map(|run| run.bytes).sum();
            let count = group.iter().map(|run| run.records).sum();
            let run = merge_into_run(payer, &*source, &group, bytes, count)?;
            runs.try_reserve(1).map_err(io::Error::other)?;
            runs.push(run);
        }
        let mut seen = 0u64;
        merge(payer, &runs, |key, payload| {
            seen += 1;
            visit(&key[..key.len() - SEQUENCE_BYTES], payload)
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
    rows: impl Iterator<Item = io::Result<(&'k [u8], &'k [u8])>>,
) -> io::Result<Run> {
    let mut spill = source.create()?;
    let path = spill.path().to_owned();
    let budget = spill.page_budget();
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
    finish_run(spill, written, path, budget, records, bytes)
}

fn finish_run(
    spill: Box<dyn SpillFile>,
    written: io::Result<crate::metadata_pages::Summary>,
    path: PathBuf,
    budget: PageBudget,
    records: u64,
    bytes: u64,
) -> io::Result<Run> {
    let summary = written.map_err(failed)?;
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
    })
}

/// Merges `runs` into one new run.
fn merge_into_run(
    payer: &dyn ReportMemoryAccountant,
    source: &dyn SpillSource,
    runs: &[Run],
    bytes: u64,
    records: u64,
) -> io::Result<Run> {
    let mut spill = source.create()?;
    let path = spill.path().to_owned();
    let budget = spill.page_budget();
    let written = (|| {
        spill.extend(
            bytes
                .saturating_mul(2)
                .saturating_add(records.saturating_mul(128))
                .saturating_add(65536),
        )?;
        let mut writer = Writer::new(&path, PURPOSE, budget)?;
        merge(payer, runs, |key, payload| writer.push(key, payload))?;
        writer.finish()
    })();
    finish_run(spill, written, path, budget, records, bytes)
}

/// Lends the records of `runs` in ascending order of key, each run read
/// through its pages from its first record to its last.
fn merge(
    payer: &dyn ReportMemoryAccountant,
    runs: &[Run],
    mut visit: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    struct Head {
        reader: Reader,
        next: u64,
        key: Vec<u8>,
        payload: Vec<u8>,
        live: bool,
    }
    fn advance(head: &mut Head) -> io::Result<()> {
        if head.next == head.reader.len() {
            head.live = false;
            return Ok(());
        }
        let Head {
            reader,
            next,
            key,
            payload,
            ..
        } = head;
        reader.with_record(*next, |k, p| {
            key.clear();
            key.extend_from_slice(k);
            payload.clear();
            payload.extend_from_slice(p);
            Ok(())
        })?;
        head.next += 1;
        head.live = true;
        Ok(())
    }
    // A reader's page and its index, and the record each head holds.
    let window = runs.iter().try_fold(0u64, |total, run| {
        u64::from(run.budget.max_page_bytes)
            .checked_mul(4)
            .and_then(|n| n.checked_add(65536))
            .and_then(|n| n.checked_add(total))
            .ok_or_else(|| failed("merge memory overflow"))
    })?;
    let _window = payer.reserve(window)?;
    let mut heads = Vec::new();
    heads
        .try_reserve_exact(runs.len())
        .map_err(io::Error::other)?;
    for run in runs {
        let mut reader = Reader::open(&run.path, &run.sha256, PURPOSE, run.budget)?;
        reader.read_page_by_page();
        if reader.len() != run.records {
            return Err(failed("a run holds another number of records"));
        }
        let mut head = Head {
            reader,
            next: 0,
            key: Vec::new(),
            payload: Vec::new(),
            live: false,
        };
        advance(&mut head)?;
        heads.push(head);
    }
    let mut last: Option<Vec<u8>> = None;
    loop {
        let Some(at) = heads
            .iter()
            .enumerate()
            .filter(|(_, head)| head.live)
            .min_by(|a, b| a.1.key.cmp(&b.1.key))
            .map(|(at, _)| at)
        else {
            break;
        };
        let head = &mut heads[at];
        // The keys of every run are distinct and in order: so are those of
        // the merge.
        if last.as_ref().is_some_and(|last| *last >= head.key) {
            return Err(failed("records came back out of order"));
        }
        visit(&head.key, &head.payload)?;
        match &mut last {
            Some(last) => {
                last.clear();
                last.extend_from_slice(&head.key);
            }
            None => last = Some(head.key.clone()),
        }
        advance(head)?;
    }
    for head in &mut heads {
        head.reader.revalidate()?;
    }
    Ok(())
}
