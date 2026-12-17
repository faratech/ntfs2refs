//! The fresh constructor visits file objects in increasing object order.
//! A bit per possible object and the count preceding each word locate the
//! exact file record without doing I/O for a membership test. The recovery
//! builder inserts out of order and keeps its sorted resident index.
use super::super::paged_records::RecordFile;
use super::Entry;
use crate::layout::invalid;
use crate::shadow_native::report_memory::{ReportMemoryAccountant, ReportMemoryLease, SpillSource};
use std::{io, mem};

const RECORD: usize = 4 + 24;
const WINDOW_OVERHEAD: u64 = 65536;

#[derive(Clone, Copy, Default)]
struct Word {
    preceding: usize,
    present: u64,
}

struct Paged {
    // Only the in-memory presence map is needed by contains_key().
    words: Vec<Word>,
    file: RecordFile,
    domain: usize,
    expected: usize,
    last: Option<u32>,
}

enum Storage {
    Resident(Vec<Entry>),
    Paged(Box<Paged>),
}

pub(super) struct Index {
    storage: Storage,
    _memory: Option<Box<dyn ReportMemoryLease>>,
}

fn bytes<T>(count: usize) -> io::Result<u64> {
    (count as u64)
        .checked_mul(mem::size_of::<T>() as u64)
        .and_then(|size| size.checked_add(WINDOW_OVERHEAD))
        .ok_or_else(|| invalid("metadata handle index RAM overflow"))
}

impl Index {
    pub(super) fn new(
        count: usize,
        domain: Option<usize>,
        payer: Option<&dyn ReportMemoryAccountant>,
        source: Option<&dyn SpillSource>,
    ) -> io::Result<Self> {
        let resident = bytes::<Entry>(count)?;
        let mut refused = None;
        if let (Some(domain), Some(payer), Some(source)) = (domain, payer, source) {
            if count > domain {
                return Err(invalid("metadata file count exceeds the object domain"));
            }
            let slots = domain.div_ceil(64);
            let ranks = bytes::<Word>(slots)?;
            let paged = RecordFile::checked_memory(RECORD, count)?
                .checked_add(ranks)
                .ok_or_else(|| invalid("metadata identity window size overflow"))?;
            if paged < resident {
                let attempt = || -> io::Result<Self> {
                    let memory = payer.reserve(ranks)?;
                    let mut words = Vec::new();
                    words.try_reserve_exact(slots).map_err(io::Error::other)?;
                    words.resize(slots, Word::default());
                    let file = RecordFile::create_checked(
                        source,
                        RECORD,
                        count,
                        "metadata handle identities",
                        payer,
                    )?;
                    Ok(Self {
                        storage: Storage::Paged(Box::new(Paged {
                            words,
                            file,
                            domain,
                            expected: count,
                            last: None,
                        })),
                        _memory: Some(memory),
                    })
                };
                match attempt() {
                    Ok(index) => return Ok(index),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::StorageFull | io::ErrorKind::OutOfMemory
                        ) =>
                    {
                        refused = Some(error);
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        // A refused file reservation precedes all handle transfers. Only
        // take the original memory path under its full reservation.
        let memory = payer.map(|p| p.reserve(resident)).transpose().map_err(|error| {
            let storage = refused.map(|e| format!(" (working file: {e})")).unwrap_or_default();
            io::Error::new(error.kind(), format!(
                "metadata handle index for {count} files cannot reserve {resident} bytes{storage}: {error}"
            ))
        })?;
        let mut entries = Vec::new();
        entries.try_reserve_exact(count).map_err(io::Error::other)?;
        Ok(Self {
            storage: Storage::Resident(entries),
            _memory: memory,
        })
    }

    pub(super) fn len(&self) -> usize {
        match &self.storage {
            Storage::Resident(entries) => entries.len(),
            Storage::Paged(index) => index.file.len() as usize,
        }
    }

    pub(super) fn position(&self, index: usize) -> Option<usize> {
        let object = u32::try_from(index).ok()?;
        match &self.storage {
            Storage::Resident(entries) => entries
                .binary_search_by_key(&object, |entry| entry.index)
                .ok(),
            Storage::Paged(store) => {
                let word = store.words.get(index / 64)?;
                let bit = 1u64 << (index % 64);
                (word.present & bit != 0)
                    .then(|| word.preceding + (word.present & (bit - 1)).count_ones() as usize)
            }
        }
    }

    pub(super) fn identity_at(&self, index: usize, position: usize) -> io::Result<[u8; 24]> {
        match &self.storage {
            Storage::Resident(entries) => entries
                .get(position)
                .filter(|entry| entry.index as usize == index)
                .map(|entry| entry.identity)
                .ok_or_else(|| invalid("metadata handle index position differs")),
            Storage::Paged(store) => {
                let page = position as u64 / store.file.page_records();
                let id = store.file.with_page(page, |bytes, first, _| {
                    let slot = (position - first as usize) * RECORD;
                    let row = bytes.get(slot..slot + RECORD)?;
                    if u32::from_le_bytes(row[..4].try_into().ok()?) as usize != index {
                        return None;
                    }
                    row[4..].try_into().ok()
                }).map_err(|error| io::Error::new(error.kind(), format!(
                    "reading metadata handle identity for object {index} at record {position}: {error}"
                )))?;
                id.ok_or_else(|| {
                    invalid(&format!(
                        "metadata handle identity for object {index} differs at record {position}"
                    ))
                })
            }
        }
    }

    pub(super) fn push(&mut self, entry: Entry, ordered: bool) -> io::Result<()> {
        match &mut self.storage {
            Storage::Resident(entries) => {
                if ordered && entries.last().is_some_and(|last| last.index >= entry.index) {
                    return Err(invalid("duplicate canonical metadata handle"));
                }
                if entries.len() == entries.capacity() {
                    return Err(invalid("metadata handle index exceeds its reservation"));
                }
                entries.push(entry);
            }
            Storage::Paged(store) => {
                let index = entry.index as usize;
                if !ordered
                    || store.last.is_some_and(|last| last >= entry.index)
                    || index >= store.domain
                {
                    return Err(invalid(&format!(
                        "unordered, duplicate or out-of-domain metadata handle {index}"
                    )));
                }
                let preceding = store.file.len() as usize;
                let mut record = [0u8; RECORD];
                record[..4].copy_from_slice(&entry.index.to_le_bytes());
                record[4..].copy_from_slice(&entry.identity);
                store.file.push(&record).map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("recording metadata handle identity for object {index}: {error}"),
                    )
                })?;
                let word = &mut store.words[index / 64];
                if word.present == 0 {
                    word.preceding = preceding;
                }
                word.present |= 1u64 << (index % 64);
                store.last = Some(entry.index);
            }
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) -> io::Result<()> {
        match &mut self.storage {
            Storage::Resident(entries) => {
                entries.sort_unstable_by_key(|entry| entry.index);
                if entries
                    .windows(2)
                    .any(|pair| pair[0].index == pair[1].index)
                {
                    return Err(invalid("duplicate canonical metadata handle"));
                }
            }
            Storage::Paged(store) => {
                if store.file.len() != store.expected as u64 {
                    return Err(invalid("incomplete metadata handle identity store"));
                }
                store.file.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::paged_records::test_storage::Directory;
    use super::*;
    use crate::shadow_native::report_memory::test_payer::Counted;

    fn entry(n: usize) -> Entry {
        // A gap at each parent directory. Include all eight bytes of the
        // volume serial and both halves of the file ID in the comparison.
        let index = (n + n / 1000 + 1) as u32;
        let mut identity = [0; 24];
        identity[..8].copy_from_slice(&0xfedc_ba98_7654_3210u64.to_le_bytes());
        identity[8..16].copy_from_slice(&(n as u64).to_le_bytes());
        identity[16..].copy_from_slice(&(!(n as u64)).to_le_bytes());
        Entry { index, identity }
    }

    #[test]
    fn two_million_ordered_identities_fit_a_two_mib_lease_and_survive_page_eviction() {
        let dir = Directory::new("identity");
        let count = 2_000_000;
        let payer = Counted::with_limit(2 << 20);
        let mut index = Index::new(count, Some(2_002_026), Some(&payer), Some(&dir)).unwrap();
        assert_eq!(dir.made(), 1);
        for n in 0..count {
            index.push(entry(n), true).unwrap();
        }
        index.finish().unwrap();
        assert!(payer.held() < 2 << 20);
        assert_eq!(index.len(), count);
        for n in (0..count).rev() {
            let expected = entry(n);
            let object = expected.index as usize;
            if n.is_multiple_of(1000) {
                assert!(index.position(object - 1).is_none());
            }
            assert_eq!(index.position(object), Some(n));
            assert_eq!(index.identity_at(object, n).unwrap(), expected.identity);
        }
        let last = entry(count - 1);
        assert_eq!(last.index, 2_001_999);
        assert_eq!(
            index.identity_at(last.index as usize, count - 1).unwrap(),
            last.identity
        );
        assert!(index.identity_at(2_002_000, count - 1).is_err());
        assert!(index.identity_at(2, 0).is_err());
        assert!(index.position(usize::MAX).is_none());
        drop(index);
        assert_eq!(payer.held(), 0);
        assert_eq!(dir.closed.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn an_ordered_index_refuses_reversals_duplicates_and_out_of_domain_writes() {
        let dir = Directory::new("index-errors");
        let payer = Counted::with_limit(2 << 20);
        let mut index = Index::new(40_000, Some(50_000), Some(&payer), Some(&dir)).unwrap();
        assert_eq!(dir.made(), 1);
        index.push(entry(64), true).unwrap();
        assert!(index.push(entry(64), true).is_err());
        assert!(index.push(entry(63), true).is_err());
        assert!(index.push(entry(65), false).is_err());
        assert!(index.push(entry(50_000), true).is_err());
        assert_eq!(index.len(), 1);
        assert!(index.finish().is_err());
    }

    #[test]
    fn a_refused_file_falls_back_only_with_full_funding_and_recovery_still_sorts() {
        let dir = Directory::with_quota("no-file-space", 0);
        let payer = Counted::with_limit(2 << 20);
        let index = Index::new(40_000, Some(50_000), Some(&payer), Some(&dir)).unwrap();
        assert!(matches!(index.storage, Storage::Resident(_)));
        assert_eq!(payer.held(), bytes::<Entry>(40_000).unwrap());
        drop(index);
        let err = Index::new(2_000_000, Some(2_002_026), Some(&payer), Some(&dir))
            .err()
            .unwrap();
        assert!(err.to_string().contains("working storage"), "{err}");
        assert_eq!(payer.held(), 0);
        let mut index = Index::new(3, None, Some(&payer), Some(&dir)).unwrap();
        index.push(entry(9), false).unwrap();
        index.push(entry(1), false).unwrap();
        index.finish().unwrap();
        assert_eq!(index.position(2), Some(0));
        index.push(entry(1), false).unwrap();
        assert!(index.finish().is_err());
    }
}
