//! Fixed-size records in a working file of the run's storage
//! ([`SpillSource`]), read back a page at a time through a few pages held
//! in memory under the store's lease.
//!
//! A store is written once, from the front, and then read; what was written
//! last and not yet a whole page is read from the page being written. The
//! file is the store's alone: it is emptied and given back to its storage,
//! closed with the digest of what it then holds, when the store is dropped
//! (as the placeholders' records are, `placeholders::close_log`).
use crate::shadow_native::report_memory::{
    ReportMemoryAccountant, ReportMemoryLease, SpillFile, SpillSource,
};
use std::fs::File;
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::sync::Mutex;

/// Bytes of a page read back at once, rounded down to whole records.
const PAGE_BYTES: usize = 64 * 1024;
/// Pages a store's lookups hold at once, the one used longest ago given up
/// first.
const CACHED_PAGES: usize = 8;
/// What a store holds in memory beside its caller's index: its cached
/// pages, the page it writes through, and a page for each of two
/// sequential readers.
pub(super) const STORE_BYTES: u64 = ((CACHED_PAGES + 3) * PAGE_BYTES) as u64;
/// What a sequential reader holds: one page.
pub(super) const READER_BYTES: usize = PAGE_BYTES;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Says which store working storage could not hold, and why.
fn storage_error(what: &str, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("working storage cannot hold the {what}: {error}"),
    )
}

#[derive(Default)]
struct Cache {
    clock: u64,
    pages: Vec<CachedPage>,
}
struct CachedPage {
    number: u64,
    used: u64,
    bytes: Vec<u8>,
}

/// A known number of records prepaid in working storage. The digest of
/// each page stays in the process that wrote it, under the store's lease.
struct Checked {
    records: u64,
    pages: Vec<blake3::Hash>,
}

pub(super) struct RecordFile {
    file: Option<File>,
    spill: Option<Box<dyn SpillFile>>,
    what: &'static str,
    record: usize,
    page: usize,
    // Records in the file; those after them are in `buffer`.
    flushed: u64,
    buffer: Vec<u8>,
    cache: Mutex<Cache>,
    checked: Option<Checked>,
    _lease: Option<Box<dyn ReportMemoryLease>>,
}

impl RecordFile {
    /// A new, empty store of `record`-byte records, named `what` in its
    /// errors. Its memory ([`STORE_BYTES`]) is paid through `payer`, where
    /// one is given; a caller that pays for it otherwise passes none.
    pub(super) fn create(
        source: &dyn SpillSource,
        record: usize,
        what: &'static str,
        payer: Option<&dyn ReportMemoryAccountant>,
    ) -> io::Result<Self> {
        if record == 0 || record > PAGE_BYTES {
            return Err(invalid("paged record size differs"));
        }
        let lease = payer.map(|payer| payer.reserve(STORE_BYTES)).transpose()?;
        let spill = source
            .create()
            .map_err(|error| storage_error(what, error))?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(0x0020_0000)
            .open(spill.path())
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "working file {:?} for the {what} could not be made: {error}",
                        spill.path()
                    ),
                )
            })?;
        Ok(Self {
            file: Some(file),
            spill: Some(spill),
            what,
            record,
            page: PAGE_BYTES / record * record,
            flushed: 0,
            buffer: Vec::new(),
            cache: Mutex::new(Cache::default()),
            checked: None,
            _lease: lease,
        })
    }

    fn checked_pages(record: usize, count: usize) -> io::Result<usize> {
        if record == 0 || record > PAGE_BYTES {
            return Err(invalid("checked record width differs"));
        }
        Ok(count.div_ceil(PAGE_BYTES / record))
    }

    pub(super) fn checked_memory(record: usize, count: usize) -> io::Result<u64> {
        (Self::checked_pages(record, count)? as u64)
            .checked_mul(std::mem::size_of::<blake3::Hash>() as u64)
            .and_then(|bytes| STORE_BYTES.checked_add(bytes))
            .ok_or_else(|| invalid("checked record page index overflow"))
    }

    /// Reserve every byte of a fixed store before the first record is
    /// transferred. Failing to fund it leaves the caller free to use RAM.
    pub(super) fn create_checked(
        source: &dyn SpillSource,
        record: usize,
        count: usize,
        what: &'static str,
        payer: &dyn ReportMemoryAccountant,
    ) -> io::Result<Self> {
        let total = (record as u64)
            .checked_mul(count as u64)
            .ok_or_else(|| invalid("checked record file length overflow"))?;
        let lease = payer.reserve(Self::checked_memory(record, count)?)?;
        let mut pages = Vec::new();
        pages
            .try_reserve_exact(Self::checked_pages(record, count)?)
            .map_err(io::Error::other)?;
        let mut store = Self::create(source, record, what, None)?;
        let spill = store
            .spill
            .as_mut()
            .ok_or_else(|| invalid("checked store lost its file permit"))?;
        spill
            .extend(total)
            .map_err(|error| storage_error(what, error))?;
        store.checked = Some(Checked {
            records: count as u64,
            pages,
        });
        store._lease = Some(lease);
        Ok(store)
    }

    /// Records in the store.
    pub(super) fn len(&self) -> u64 {
        self.flushed + (self.buffer.len() / self.record) as u64
    }

    /// Records in one page of the store.
    pub(super) fn page_records(&self) -> u64 {
        (self.page / self.record) as u64
    }

    /// Appends one record of the store's size.
    pub(super) fn push(&mut self, record: &[u8]) -> io::Result<()> {
        if record.len() != self.record {
            return Err(invalid("paged record size differs"));
        }
        if let Some(checked) = &self.checked
            && (self.len() >= checked.records || !self.flushed.is_multiple_of(self.page_records()))
        {
            return Err(invalid(
                "checked record exceeds its prepaid file or follows a partial page",
            ));
        }
        if self.buffer.capacity() == 0 {
            self.buffer
                .try_reserve_exact(self.page)
                .map_err(io::Error::other)?;
        }
        self.buffer.extend_from_slice(record);
        if self.buffer.len() >= self.page {
            self.flush()?;
        }
        Ok(())
    }

    /// Writes what is buffered to the file.
    pub(super) fn flush(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| invalid("paged store closed"))?;
        if let Some(checked) = &self.checked {
            if checked.pages.len() >= checked.pages.capacity()
                || checked.pages.len() as u64 != self.flushed / self.page_records()
                || self.len() > checked.records
            {
                return Err(invalid("checked page exceeds its record reservation"));
            }
        } else if let Some(spill) = self.spill.as_mut() {
            spill
                .extend(self.buffer.len() as u64)
                .map_err(|error| storage_error(self.what, error))?;
        }
        let offset = self
            .flushed
            .checked_mul(self.record as u64)
            .ok_or_else(|| invalid("paged store offset overflow"))?;
        write_at(file, offset, &self.buffer).map_err(|error| storage_error(self.what, error))?;
        if let Some(checked) = &mut self.checked {
            checked.pages.push(blake3::hash(&self.buffer));
        }
        self.flushed += (self.buffer.len() / self.record) as u64;
        self.buffer.clear();
        // A page read before this write may have been the file's last, and
        // short.
        self.cache
            .lock()
            .map_err(|_| invalid("paged store cache lock poisoned"))?
            .pages
            .clear();
        Ok(())
    }

    /// Appends the bytes of `count` records from record `first` to `out`,
    /// through the store's cached pages.
    pub(super) fn read(&self, first: u64, count: usize, out: &mut Vec<u8>) -> io::Result<()> {
        self.read_with(first, count, out, true)
    }

    /// As [`Self::read`], straight from the file into `out`: for a reader
    /// that goes through the store once, in order, with its own page.
    pub(super) fn read_direct(
        &self,
        first: u64,
        count: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.read_with(first, count, out, false)
    }

    fn read_with(
        &self,
        first: u64,
        count: usize,
        out: &mut Vec<u8>,
        cached: bool,
    ) -> io::Result<()> {
        let end = first
            .checked_add(count as u64)
            .filter(|end| *end <= self.len())
            .ok_or_else(|| invalid("paged store read beyond its records"))?;
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| invalid("paged store closed"))?;
        let mut at = first;
        let in_file = end.min(self.flushed);
        if at < in_file {
            if cached || self.checked.is_some() {
                let page_records = self.page_records();
                let mut cache = self
                    .cache
                    .lock()
                    .map_err(|_| invalid("paged store cache lock poisoned"))?;
                while at < in_file {
                    let number = at / page_records;
                    let page_first = number * page_records;
                    let page_end = (page_first + page_records).min(self.flushed);
                    let take_end = in_file.min(page_end);
                    let page = self.page_of(&mut cache, file, number, page_first, page_end)?;
                    let from = ((at - page_first) as usize) * self.record;
                    let to = ((take_end - page_first) as usize) * self.record;
                    out.extend_from_slice(&page[from..to]);
                    at = take_end;
                }
            } else {
                let bytes = ((in_file - at) as usize) * self.record;
                let start = out.len();
                out.try_reserve(bytes).map_err(io::Error::other)?;
                out.resize(start + bytes, 0);
                read_at(file, at * self.record as u64, &mut out[start..])?;
                at = in_file;
            }
        }
        if at < end {
            let from = ((at - self.flushed) as usize) * self.record;
            let to = ((end - self.flushed) as usize) * self.record;
            out.extend_from_slice(&self.buffer[from..to]);
        }
        Ok(())
    }

    /// Visits all records in page `number` (bounded to `[page_first, page_end)`)
    /// under a single cache lock with zero per-record heap allocations.
    pub(super) fn with_page<R>(
        &self,
        number: u64,
        visit: impl FnOnce(&[u8], u64, u64) -> R,
    ) -> io::Result<R> {
        let page_records = self.page_records();
        let page_first = number * page_records;
        let page_end = (page_first + page_records).min(self.len());
        if page_first >= self.flushed {
            let from = ((page_first - self.flushed) as usize) * self.record;
            let to = ((page_end - self.flushed) as usize) * self.record;
            return Ok(visit(&self.buffer[from..to], page_first, page_end));
        }
        let in_file_end = page_end.min(self.flushed);
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| invalid("paged store file absent"))?;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| invalid("paged store cache lock poisoned"))?;
        let page = self.page_of(&mut cache, file, number, page_first, in_file_end)?;
        if page_end == in_file_end {
            Ok(visit(page, page_first, page_end))
        } else {
            let tail = ((page_end - self.flushed) as usize) * self.record;
            let mut combined = Vec::with_capacity(page.len() + tail);
            combined.extend_from_slice(page);
            combined.extend_from_slice(&self.buffer[..tail]);
            Ok(visit(&combined, page_first, page_end))
        }
    }

    fn page_of<'c>(
        &self,
        cache: &'c mut Cache,
        file: &File,
        number: u64,
        first: u64,
        end: u64,
    ) -> io::Result<&'c [u8]> {
        cache.clock += 1;
        let clock = cache.clock;
        if let Some(at) = cache.pages.iter().position(|page| page.number == number) {
            cache.pages[at].used = clock;
            return Ok(&cache.pages[at].bytes);
        }
        let want = ((end - first) as usize) * self.record;
        let mut bytes = if cache.pages.len() < CACHED_PAGES {
            Vec::new()
        } else {
            let oldest = cache
                .pages
                .iter()
                .enumerate()
                .min_by_key(|(_, page)| page.used)
                .map(|(at, _)| at)
                .unwrap_or(0);
            // A short read can overwrite part of this buffer before
            // returning an error. Retire the old key before reusing it.
            cache.pages.swap_remove(oldest).bytes
        };
        bytes.resize(want, 0);
        read_at(file, first * self.record as u64, &mut bytes)?;
        if let Some(checked) = &self.checked
            && checked.pages.get(number as usize) != Some(&blake3::hash(&bytes))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} page {number} differs from its written digest",
                    self.what
                ),
            ));
        }
        cache.pages.push(CachedPage {
            number,
            used: clock,
            bytes,
        });
        Ok(&cache.pages.last().unwrap().bytes)
    }
}

impl Drop for RecordFile {
    fn drop(&mut self) {
        // Emptied (what it held was this store's alone) and closed with the
        // digest of what it then holds, which its storage checks.
        let Some(mut file) = self.file.take() else {
            return;
        };
        let digest = file
            .set_len(0)
            .and_then(|()| crate::metadata_pages::pinning_digest(&mut file, 0));
        drop(file);
        if let Some(spill) = self.spill.take() {
            let path = spill.path().to_owned();
            let result = digest.and_then(|digest| spill.close(&hex::encode(digest)));
            if let Err(error) = result {
                // Dropping an unfinished permit blocks the entire group.
                // Report the original error here, before the next caller
                // encounters the unusable group. Never panic during Drop.
                use std::io::Write;
                let _ = writeln!(
                    io::stderr().lock(),
                    "closing the temporary {} store at {} failed: {error:#}",
                    self.what,
                    path.display()
                );
            }
        }
    }
}

fn read_at(file: &File, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
    while !buffer.is_empty() {
        let n = file.seek_read(buffer, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "paged record store ends early in working storage",
            ));
        }
        offset += n as u64;
        buffer = &mut buffer[n..];
    }
    Ok(())
}

fn write_at(file: &File, mut offset: u64, mut buffer: &[u8]) -> io::Result<()> {
    while !buffer.is_empty() {
        let n = file.seek_write(buffer, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "paged record store write made no progress",
            ));
        }
        offset += n as u64;
        buffer = &buffer[n..];
    }
    Ok(())
}

/// Working storage in a directory of its own, for tests.
#[cfg(test)]
pub(super) mod test_storage {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(crate) struct Directory {
        path: PathBuf,
        made: Arc<AtomicU64>,
        pub(crate) closed: Arc<AtomicU64>,
        quota: u64,
    }
    impl Directory {
        pub(crate) fn new(name: &str) -> Self {
            Self::with_quota(name, u64::MAX)
        }
        pub(crate) fn with_quota(name: &str, quota: u64) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "n2r-paged-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self {
                path,
                made: Arc::new(AtomicU64::new(0)),
                closed: Arc::new(AtomicU64::new(0)),
                quota,
            }
        }
        pub(crate) fn made(&self) -> u64 {
            self.made.load(Ordering::SeqCst)
        }
        /// Storage in this directory that can be handed over; the directory
        /// itself must outlive what is made through it.
        pub(crate) fn source(&self) -> Box<dyn SpillSource> {
            Box::new(Shared {
                path: self.path.clone(),
                made: Arc::clone(&self.made),
                closed: Arc::clone(&self.closed),
                quota: self.quota,
            })
        }
    }
    struct Shared {
        path: PathBuf,
        made: Arc<AtomicU64>,
        closed: Arc<AtomicU64>,
        quota: u64,
    }
    impl SpillSource for Shared {
        fn create(&self) -> io::Result<Box<dyn SpillFile>> {
            let n = self.made.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Spill {
                path: self.path.join(format!("store-{n}.pages")),
                written: 0,
                quota: self.quota,
                closed: Arc::clone(&self.closed),
            }))
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
    struct Spill {
        path: PathBuf,
        written: u64,
        quota: u64,
        closed: Arc<AtomicU64>,
    }
    impl SpillSource for Directory {
        fn create(&self) -> io::Result<Box<dyn SpillFile>> {
            let n = self.made.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Spill {
                path: self.path.join(format!("store-{n}.pages")),
                written: 0,
                quota: self.quota,
                closed: Arc::clone(&self.closed),
            }))
        }
    }
    impl SpillFile for Spill {
        fn path(&self) -> &Path {
            &self.path
        }
        fn page_budget(&self) -> crate::metadata_pages::PageBudget {
            crate::metadata_pages::PageBudget {
                max_page_bytes: 4096,
                max_records_per_page: 64,
                max_records: 1 << 20,
                max_pages: 1 << 20,
                max_file_bytes: 1 << 40,
            }
        }
        fn extend(&mut self, bytes: u64) -> io::Result<()> {
            self.written = self
                .written
                .checked_add(bytes)
                .filter(|n| *n <= self.quota)
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::StorageFull, "test working storage is full")
                })?;
            Ok(())
        }
        fn close(self: Box<Self>, sha256: &str) -> io::Result<()> {
            // The store is emptied before it is closed.
            assert_eq!(
                std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0),
                0
            );
            assert_eq!(sha256.len(), 64);
            self.closed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn records_read_back_as_written_through_pages_and_the_tail() {
        let directory = Directory::new("records");
        let mut store = RecordFile::create(&directory, 24, "test records", None).unwrap();
        let count = 3 * store.page_records() + 7;
        for n in 0..count {
            let mut record = [0u8; 24];
            record[..8].copy_from_slice(&n.to_le_bytes());
            store.push(&record).unwrap();
        }
        assert_eq!(store.len(), count);
        let value = |bytes: &[u8], at: usize| {
            u64::from_le_bytes(bytes[at * 24..at * 24 + 8].try_into().unwrap())
        };
        for (first, n) in [
            (0u64, 1usize),
            (5, 3000),
            (count - 9, 9),
            (2730, 2),
            (100, 0),
        ] {
            for direct in [false, true] {
                let mut out = Vec::new();
                if direct {
                    store.read_direct(first, n, &mut out).unwrap();
                } else {
                    store.read(first, n, &mut out).unwrap();
                }
                assert_eq!(out.len(), n * 24);
                for k in 0..n {
                    assert_eq!(value(&out, k), first + k as u64);
                }
            }
        }
        assert!(store.read(count - 1, 2, &mut Vec::new()).is_err());
        store.flush().unwrap();
        let mut out = Vec::new();
        store.read(count - 1, 1, &mut out).unwrap();
        assert_eq!(value(&out, 0), count - 1);
        drop(store);
        assert_eq!(directory.closed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn checked_pages_reject_changed_identities_before_lending_any_bytes() {
        use crate::shadow_native::report_memory::test_payer::Counted;
        let directory = Directory::new("checked-records");
        let payer = Counted::with_limit(STORE_BYTES + 1024);
        let mut store =
            RecordFile::create_checked(&directory, 28, 7, "file identities", &payer).unwrap();
        for n in 0..7 {
            store.push(&[n; 28]).unwrap();
        }
        assert!(store.push(&[8; 28]).is_err());
        store.flush().unwrap();
        write_at(store.file.as_ref().unwrap(), 11, &[1, 2, 3]).unwrap();
        let error = store
            .with_page(0, |_, _, _| panic!("corrupt page lent"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("file identities page 0"));
        let mut bytes = Vec::new();
        assert!(store.read_direct(0, 1, &mut bytes).is_err());
        assert!(bytes.is_empty());
        drop(store);
        assert_eq!(payer.held(), 0);
    }

    #[test]
    fn a_short_replacement_read_cannot_overwrite_the_previous_cached_page() {
        let directory = Directory::new("replacement");
        let mut store = RecordFile::create(&directory, PAGE_BYTES, "test rows", None).unwrap();
        for page in 0..=CACHED_PAGES {
            store.push(&vec![page as u8; PAGE_BYTES]).unwrap();
        }
        for page in 0..CACHED_PAGES {
            store
                .with_page(page as u64, |bytes, _, _| assert_eq!(bytes[0], page as u8))
                .unwrap();
        }
        // Read half a replacement page, then hit EOF. The former page
        // must be reloaded, with none of the replacement bytes in it.
        let end = CACHED_PAGES * PAGE_BYTES + PAGE_BYTES / 2;
        store.file.as_ref().unwrap().set_len(end as u64).unwrap();
        let error = store
            .with_page(CACHED_PAGES as u64, |_, _, _| ())
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        store
            .with_page(0, |bytes, _, _| assert!(bytes.iter().all(|b| *b == 0)))
            .unwrap();
    }

    #[test]
    fn a_store_working_storage_cannot_hold_is_refused_by_name() {
        let directory = Directory::with_quota("full", 100_000);
        let mut store = RecordFile::create(&directory, 32, "test ranges", None).unwrap();
        let error = (0..10_000)
            .try_for_each(|_| store.push(&[0u8; 32]))
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("working storage cannot hold the test ranges"),
            "{error}"
        );
    }
}
