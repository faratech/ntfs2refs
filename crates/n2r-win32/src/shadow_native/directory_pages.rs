//! Wide directory listings from the same native handles as the report rows.
//! One authenticated scratch file per walk, opened only if a row needs it.
use super::{ObjectReport, directory_queries, invalid, repeat_snapshot};
use crate::metadata_pages::{Reader, Writer};
use crate::namespace_layout::{Entry, visit_admitted_queries};
use serde::{Deserialize, Serialize};
use std::{fs::File, io};

use super::report_memory::{ReportMemoryAccountant, ReportMemoryLease, SpillFile, SpillSource};

pub(super) const INLINE_BYTES: usize = 1024 * 1024;
const PAGE_BYTES: u32 = 64 * 1024;
const PURPOSE: [u8; 8] = *b"N2RRDIR1";
const PAYLOAD_HEADER: usize = 21;

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Span {
    first: u64,
    pub(super) entries: u64,
    pub(super) name_units: u64,
}

pub(super) struct Capture {
    source: Box<dyn SpillSource>,
    store: Option<Writing>,
}
struct Writing {
    writer: Writer,
    spill: Box<dyn SpillFile>,
    records: u64,
    memory: Box<dyn ReportMemoryLease>,
}
pub(super) struct Listing {
    reader: Reader,
    _memory: Box<dyn ReportMemoryLease>,
}

fn page_budget(spill: &dyn SpillFile) -> crate::metadata_pages::PageBudget {
    let mut budget = spill.page_budget();
    budget.max_page_bytes = budget.max_page_bytes.min(PAGE_BYTES);
    budget
}

fn key(row: usize, entry: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&(row as u64).to_be_bytes());
    key[8..].copy_from_slice(&entry.to_be_bytes());
    key
}

impl Capture {
    pub(super) fn new(source: Box<dyn SpillSource>) -> Self {
        Self {
            source,
            store: None,
        }
    }

    pub(super) fn record(
        &mut self,
        payer: &dyn ReportMemoryAccountant,
        index: usize,
        row: &ObjectReport,
        directory: &File,
    ) -> io::Result<Span> {
        if !row.namespace.is_empty() || row.namespace_span.is_some() {
            return Err(invalid("wide directory row already has namespace data"));
        }
        if repeat_snapshot(directory, &row.after) != *row.after {
            return Err(invalid(
                "shadow metadata changed before paging its directory",
            ));
        }
        let span = self.write(payer, index, |write| {
            visit_admitted_queries(directory_queries(directory, usize::MAX), write)
        })?;
        if repeat_snapshot(directory, &row.after) != *row.after {
            return Err(invalid(
                "shadow metadata changed while paging its directory",
            ));
        }
        Ok(span)
    }

    pub(super) fn write(
        &mut self,
        payer: &dyn ReportMemoryAccountant,
        index: usize,
        visit: impl FnOnce(&mut dyn FnMut(Entry) -> io::Result<()>) -> io::Result<()>,
    ) -> io::Result<Span> {
        if self.store.is_none() {
            // The writer's two page buffers, the reader's page, and their
            // I/O workspace. The live query itself uses the paid row lease.
            let memory = payer.reserve(INLINE_BYTES as u64)?;
            let mut spill = self.source.create()?;
            spill.extend(256)?;
            let writer = Writer::new(spill.path(), PURPOSE, page_budget(&*spill))?;
            self.store = Some(Writing {
                writer,
                spill,
                records: 0,
                memory,
            });
        }
        let store = self.store.as_mut().expect("created");
        let mut span = Span {
            first: store.records,
            entries: 0,
            name_units: 0,
        };
        let mut payload = Vec::new();
        visit(&mut |entry| {
            payload.clear();
            payload.push(0);
            payload.extend_from_slice(&entry.attributes.to_le_bytes());
            payload.extend_from_slice(&entry.file_id);
            for unit in &entry.name_utf16 {
                payload.extend_from_slice(&unit.to_le_bytes());
            }
            let key = key(index, span.entries);
            // Cover the record header and, in the worst case, a 64-byte
            // frame and a 64-byte index entry for a page of its own.
            store
                .spill
                .extend((payload.len() + key.len() + 136) as u64)?;
            store.writer.push(&key, &payload)?;
            span.entries += 1;
            span.name_units = span
                .name_units
                .checked_add(entry.name_utf16.len() as u64)
                .ok_or_else(|| invalid("directory name units overflow"))?;
            store.records += 1;
            Ok(())
        })?;
        Ok(span)
    }

    pub(super) fn finish(self) -> io::Result<Option<Listing>> {
        let Some(store) = self.store else {
            return Ok(None);
        };
        let path = store.spill.path().to_owned();
        let budget = page_budget(&*store.spill);
        let summary = store.writer.finish()?;
        if summary.records != store.records {
            return Err(invalid("paged shadow directory record count differs"));
        }
        store.spill.close(&summary.sha256)?;
        let mut reader = Reader::open(&path, &summary.sha256, PURPOSE, budget)?;
        reader.read_page_by_page();
        Ok(Some(Listing {
            reader,
            _memory: store.memory,
        }))
    }
}

impl Listing {
    pub(super) fn visit(
        &mut self,
        index: usize,
        span: &Span,
        mut visit: impl FnMut(&Entry) -> io::Result<()>,
    ) -> io::Result<()> {
        let last = span
            .first
            .checked_add(span.entries)
            .filter(|&end| end <= self.reader.len())
            .ok_or_else(|| invalid("paged shadow directory span is outside its store"))?;
        let mut units = 0u64;
        for (entry, ordinal) in (0..span.entries).zip(span.first..last) {
            self.reader.with_record(ordinal, |stored_key, bytes| {
                let name = bytes.get(PAYLOAD_HEADER..).filter(|name| {
                    !name.is_empty() && name.len() <= 510 && name.len().is_multiple_of(2)
                });
                let name = name
                    .filter(|_| stored_key == key(index, entry) && bytes[0] == 0)
                    .ok_or_else(|| invalid("paged shadow directory entry differs"))?;
                units += (name.len() / 2) as u64;
                visit(&Entry {
                    attributes: u32::from_le_bytes(bytes[1..5].try_into().unwrap()),
                    file_id: bytes[5..PAYLOAD_HEADER].try_into().unwrap(),
                    name_utf16: name
                        .chunks_exact(2)
                        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                        .collect(),
                })
            })?;
        }
        if units != span.name_units {
            return Err(invalid("paged shadow directory name size differs"));
        }
        Ok(())
    }
}
