//! The constructor's private placeholders, by stream, with a bounded number
//! of them open.
//!
//! Every data stream the constructor makes has a placeholder: a file of the
//! shadow, made SYSTEM-only and without sharing, and what the constructor
//! knows of it ([`unwritten::PlaceholderState`]). They were all held open,
//! each in a map node, from their creation to the end of the run: a volume
//! of two million files held two million handles and charged some three
//! kilobytes of memory a file. Here what stays in memory for a stream is
//! its key and where its state is (sixteen bytes); the state of a closed
//! placeholder is a record in the run's working storage (or in memory, on a
//! payer that has none), and a window of placeholders is open, as many as
//! the run's memory and the admission's handles have room for, the one
//! used longest ago closed first. Where a reservation the run needs finds
//! no room, the window gives up placeholders as a last resort
//! ([`crate::evict::register_last_resort`]).
//!
//! A closed placeholder is opened again by its 128-bit file ID, with the
//! access, flags and sharing it was made with, and held to the volume
//! serial number, file ID, path and length it was made with
//! ([`unwritten::PrivatePlaceholder::reopen_by_id`]). A failure of that
//! check, or of working storage, ends every later use of the placeholders:
//! the tree is unusable from then on, as after any other identity failure.
//!
//! A named stream's placeholder is opened again through its file, by the
//! file's ID, and then by its name under the file's checked path; a carrier
//! is found by its ID and opened by its checked path, with the DELETE access
//! it is retired with (Windows refuses to delete a file through a handle
//! opened by its ID). What is never
//! closed: a placeholder an observation holds ([`Held`]) or pins
//! ([`Placeholders::pin`]); one handed out to be changed, until the store
//! is used again; and those of a batch on the calling thread
//! ([`Placeholders::batch_mut`]). A move is made and recorded within one
//! call on an open placeholder, so no file is closed between a submitted
//! move and the record of its result. A tree without a payer, or one whose
//! shadow root could not be held, closes nothing.
use super::*;
use crate::shadow_native::report_memory::{
    ReportMemoryAccountant, ReportMemoryLease, SpillFile, SpillSource,
};
use std::borrow::Cow;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use unwritten::{PlaceholderState, PrivatePlaceholder};

/// An open placeholder as a reader holds it: it is not closed while held.
pub(super) type Held = Arc<PrivatePlaceholder>;
type Lease = Box<dyn ReportMemoryLease>;

/// A stream that has no record in working storage yet: its placeholder has
/// been open since it was made.
const NOT_WRITTEN: u64 = u64::MAX;
/// A stream whose placeholder was closed for metadata completion
/// ([`Placeholders::close_for_metadata`]): it is never opened again.
const HANDED_TO_METADATA: u64 = u64::MAX - 1;
/// What an open handle on the shadow takes beside the placeholder in this
/// process's memory: the kernel's file object and context blocks and the
/// handle table's entry. Charged with every open placeholder.
pub(super) const HANDLE_BYTES: u64 = 4096;
/// Prefer a modest page when storage is temporarily unavailable. The
/// largest single record determines the minimum needed for that append.
const MEMORY_LOG_STEP: usize = 1024 * 1024;
/// The most streams a pass holds open at once where nothing else bounds
/// it (a tree without an admission's handle budget).
const UNBOUNDED_ROUND: usize = 4096;

/// A stream: its object and its name (0 for the unnamed stream, otherwise
/// one more than its place in `names`). The streams are kept in key order.
#[derive(Clone, Copy)]
struct Key {
    object: u32,
    name: u32,
}

struct Slot {
    file: Held,
    // Its place in `Window::order`; 0 for one that is never closed.
    used: u64,
    closable: bool,
    // Held open for the batch the calling thread is making.
    batch: bool,
    // Handed out to be changed ([`Placeholders::get_mut`]): not closed, and
    // not looked into by the last resort, until the store is used again.
    lent: bool,
    // Changed since its record was written (or never written): only such
    // a placeholder's state is written when it is closed, so that passes
    // that only read do not grow the records.
    dirty: bool,
    // Held by an owner of a duplicate of the handle, which outlives any
    // `Held` and would keep the file object (made without sharing) open:
    // the placeholder is not closed while it is held, and it does not keep
    // the placeholder from being changed.
    pins: Arc<()>,
    _lease: Option<Lease>,
}

/// The working file and the records temporarily kept in RAM have
/// independent offsets. A record never changes its address when the
/// working file starts accepting new records again.
#[derive(Default)]
struct Log {
    spill: Option<Box<dyn SpillSource>>,
    file: Option<FileLog>,
    refused: Option<io::Error>,
    memory: MemoryRecords,
}
const FILE_LOG_BUFFER: usize = 64 * 1024;
const READ_RECORD_PROBE: usize = 512;

struct FileLog {
    file: File,
    reader: std::cell::RefCell<RecordReader>,
    spill: Option<Box<dyn SpillFile>>,
    end: u64,
    /// Bytes flushed to `file`; `[flushed..end]` live in `buffer`.
    flushed: u64,
    buffer: Vec<u8>,
}
/// The place of a record kept in memory carries this bit.
const IN_MEMORY: u64 = 1 << 62;

#[derive(Default)]
struct MemoryRecords {
    pages: Vec<MemoryPage>,
    end: u64,
}
struct MemoryPage {
    start: u64,
    data: Vec<u8>,
    _lease: Option<Lease>,
}
impl MemoryRecords {
    fn fits(&self, length: usize) -> bool {
        self.pages
            .last()
            .is_some_and(|p| p.data.capacity() - p.data.len() >= length)
    }
    fn append(
        &mut self,
        record: &[u8],
        payer: Option<&Arc<dyn ReportMemoryAccountant>>,
    ) -> io::Result<u64> {
        let offset = self.end;
        let end = offset
            .checked_add(record.len() as u64)
            .filter(|n| *n < IN_MEMORY && *n > offset)
            .ok_or_else(|| invalid("invalid placeholder memory record extent"))?;
        if !self.fits(record.len()) {
            // A whole record fits one page. Pay for the data and the
            // directory slot, including the old slots during reallocation.
            // Never double a contiguous log or move its earlier bytes.
            let preferred = MEMORY_LOG_STEP.max(record.len());
            let (size, lease) = if let Some(payer) = payer {
                let charge = |n: usize| {
                    (n as u64)
                        .checked_add(4 * std::mem::size_of::<MemoryPage>() as u64)
                        .and_then(|n| n.checked_add(payer.lease_heap_bytes()))
                        .ok_or_else(|| invalid("placeholder memory page charge overflow"))
                };
                match payer.reserve_spare(charge(preferred)?) {
                    Ok(lease) => (preferred, Some(lease)),
                    Err(_) => {
                        let minimum = FILE_LOG_BUFFER.max(record.len());
                        (minimum, Some(payer.reserve(charge(minimum)?)?))
                    }
                }
            } else {
                (preferred, None)
            };
            let mut data = Vec::new();
            data.try_reserve_exact(size).map_err(io::Error::other)?;
            if data.capacity() != size {
                return Err(invalid("placeholder memory page exceeds its lease"));
            }
            self.pages.try_reserve(1).map_err(io::Error::other)?;
            self.pages.push(MemoryPage {
                start: offset,
                data,
                _lease: lease,
            });
        }
        self.pages
            .last_mut()
            .expect("paid page")
            .data
            .extend_from_slice(record);
        self.end = end;
        Ok(IN_MEMORY | offset)
    }
    fn at(&self, tagged: u64) -> io::Result<&[u8]> {
        let offset = tagged & !IN_MEMORY;
        let damaged = || invalid("placeholder memory record outside its paid page");
        if tagged & IN_MEMORY == 0 || offset >= self.end {
            return Err(damaged());
        }
        let i = self
            .pages
            .partition_point(|p| p.start <= offset)
            .checked_sub(1)
            .ok_or_else(damaged)?;
        let page = &self.pages[i];
        let from = usize::try_from(offset - page.start).map_err(|_| damaged())?;
        page.data.get(from..).ok_or_else(damaged)
    }
}

struct Window {
    // Where each stream's latest record is, in the order of `keys`.
    records: Vec<u64>,
    open: BTreeMap<StreamKey, Slot>,
    // The closable open placeholders, the one used longest ago first.
    order: BTreeMap<u64, StreamKey>,
    clock: u64,
    batch: Vec<StreamKey>,
    lent: Vec<StreamKey>,
    // Records the last resort wrote, which has no key order to place them
    // in: placed at the next use of the store.
    pending: Vec<(StreamKey, u64)>,
    // The most placeholders open at once, from the admission's handles.
    handle_limit: Option<usize>,
    log: Log,
    // The first failure of a reopen or of working storage: every later
    // use of the placeholders reports it.
    failed: Option<String>,
}

/// What a closed placeholder is opened again with: a handle on the shadow
/// volume for `OpenFileById`, and the shadow's root, held, for the path.
struct Reopen {
    volume: File,
    root: crate::file_storage::HeldVolumeRoot,
}

/// What the store and its last resort share.
struct Shared {
    window: Mutex<Window>,
    payer: Option<Arc<dyn ReportMemoryAccountant>>,
    // Closed placeholders can be opened again.
    reopenable: AtomicBool,
    // When the window was last used, on the thread's eviction clock.
    used: AtomicU64,
}

pub(super) struct Placeholders {
    keys: Vec<Key>,
    names: Vec<Vec<u16>>,
    shared: Arc<Shared>,
    reopen: Option<Reopen>,
    // The longest stream, path and stream name any placeholder was made
    // with: what a pass declares it may need for one stream
    // (`supply::largest_workspace_bytes`) without opening every closed one.
    largest: Largest,
}
/// The largest figures of the placeholders made ([`Placeholders::largest`]).
#[derive(Clone, Copy, Default)]
pub(super) struct Largest {
    pub length: u64,
    pub path: usize,
    pub name: usize,
}

/// The parts of [`Placeholders`] outside its lock, borrowed beside it.
struct Parts<'a> {
    keys: &'a [Key],
    names: &'a [Vec<u16>],
    payer: Option<&'a Arc<dyn ReportMemoryAccountant>>,
    reopen: Option<&'a Reopen>,
}

fn poisoned_lock() -> io::Error {
    invalid("private placeholder window lock poisoned")
}

fn unusable(message: &str) -> io::Error {
    invalid(&format!(
        "the private placeholders are unusable after an earlier failure: {message}"
    ))
}

fn read_at(file: &File, mut offset: u64, mut buffer: &mut [u8]) -> io::Result<()> {
    while !buffer.is_empty() {
        let n = file.seek_read(buffer, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "placeholder record ends early in working storage",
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
                "placeholder record write made no progress",
            ));
        }
        offset += n as u64;
        buffer = &buffer[n..];
    }
    Ok(())
}

/// The working file of the records, where the payer offers storage.
fn make_file(spill: Box<dyn SpillFile>) -> io::Result<FileLog> {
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
                    "private placeholder records: working file {:?} could not be made: {error}",
                    spill.path()
                ),
            )
        })?;
    Ok(FileLog {
        file,
        reader: Default::default(),
        spill: Some(spill),
        end: 0,
        flushed: 0,
        buffer: Vec::with_capacity(FILE_LOG_BUFFER),
    })
}

/// Appends the record of `state` and says where it is.
fn write_record(
    log: &mut Log,
    payer: Option<&Arc<dyn ReportMemoryAccountant>>,
    state: &PlaceholderState,
) -> io::Result<u64> {
    let mut body = Vec::new();
    state.encode(&mut body)?;
    let length = u32::try_from(body.len())
        .map_err(|_| invalid("placeholder record exceeds four gigabytes"))?;
    let mut record = Vec::with_capacity(body.len() + 12);
    record.extend_from_slice(&length.to_le_bytes());
    record.extend_from_slice(&body);
    record.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&body).to_le_bytes());
    append_record(log, payer, &record)
}

/// A capacity refusal precedes any file write. Keep the first reason
/// and try storage again at the next memory page boundary. An actual
/// open, write or checksum failure is never a reason to switch backends.
fn record_refusal(log: &mut Log, error: io::Error) -> io::Result<()> {
    if !matches!(
        error.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::OutOfMemory
    ) {
        return Err(error);
    }
    if log.refused.is_none() {
        crate::perf::print_line(&format!(
            "placeholder records: working storage declined a reservation ({error}). Retrying at the next memory page."
        ));
        log.refused = Some(error);
    }
    Ok(())
}

fn append_record(
    log: &mut Log,
    payer: Option<&Arc<dyn ReportMemoryAccountant>>,
    record: &[u8],
) -> io::Result<u64> {
    let try_file = log.refused.is_none() || !log.memory.fits(record.len());
    if try_file
        && log.file.is_none()
        && let Some(source) = &log.spill
    {
        match source.create() {
            Ok(spill) => log.file = Some(make_file(spill)?),
            Err(error) => record_refusal(log, error)?,
        }
    }
    if try_file && let Some(file) = log.file.as_mut() {
        let room = match file.spill.as_mut() {
            Some(spill) => spill.extend(record.len() as u64),
            None => Ok(()),
        };
        match room {
            Ok(()) => {
                let offset = file.end;
                if offset
                    .checked_add(record.len() as u64)
                    .is_none_or(|end| end >= IN_MEMORY)
                {
                    return Err(invalid("placeholder record file exceeds its address space"));
                }
                if !file.buffer.is_empty() && file.buffer.len() + record.len() > FILE_LOG_BUFFER {
                    write_at(&file.file, file.flushed, &file.buffer)?;
                    file.flushed += file.buffer.len() as u64;
                    file.buffer.clear();
                }
                if record.len() >= FILE_LOG_BUFFER {
                    write_at(&file.file, offset, record)?;
                    file.flushed = offset + record.len() as u64;
                } else {
                    file.buffer.extend_from_slice(record);
                }
                file.end += record.len() as u64;
                if log.refused.take().is_some() {
                    crate::perf::print_line(
                        "placeholder records: working storage accepted the next reservation",
                    );
                }
                return Ok(offset);
            }
            Err(error) => record_refusal(log, error)?,
        }
    }
    log.memory.append(record,payer).map_err(|error|match log.refused.as_ref(){
        Some(cause)=>io::Error::new(error.kind(),format!("placeholder storage reservation failed ({cause}), then reserving RAM at byte {} for a {}-byte record failed: {error}",log.memory.end,record.len())),
        None=>error,
    })
}

fn checked_body(record: &[u8]) -> io::Result<&[u8]> {
    let damaged = || invalid("placeholder record in working storage is damaged");
    let length = record
        .get(..4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
        .ok_or_else(damaged)?;
    let end = 4usize.checked_add(length).ok_or_else(damaged)?;
    let body = record.get(4..end).ok_or_else(damaged)?;
    let sum = record
        .get(end..)
        .and_then(|tail| tail.get(..8))
        .ok_or_else(damaged)?;
    if xxhash_rust::xxh3::xxh3_64(body).to_le_bytes() != sum {
        return Err(damaged());
    }
    Ok(body)
}

/// The state the record at `offset` holds.
fn read_record(
    log: &Log,
    payer: Option<&Arc<dyn ReportMemoryAccountant>>,
    offset: u64,
) -> io::Result<PlaceholderState> {
    let damaged = || invalid("placeholder record in working storage is damaged");
    let body = if offset & IN_MEMORY != 0 {
        return PlaceholderState::decode(checked_body(log.memory.at(offset)?)?, payer);
    } else {
        let file = log.file.as_ref().ok_or_else(damaged)?;
        if offset >= file.flushed {
            let start = usize::try_from(offset - file.flushed).map_err(|_| damaged())?;
            let record = file.buffer.get(start..).ok_or_else(damaged)?;
            return PlaceholderState::decode(checked_body(record)?, payer);
        }
        if offset.checked_add(4).is_none_or(|n| n > file.flushed) {
            return Err(damaged());
        }
        let probe = (file.flushed - offset).min(READ_RECORD_PROBE as u64) as usize;
        let mut head = [0u8; READ_RECORD_PROBE];
        if !crate::verify_policy::verifies_once()
            || !file
                .reader
                .borrow_mut()
                .read(&file.file, file.flushed, offset, &mut head[..probe])
        {
            read_at(&file.file, offset, &mut head[..probe])?;
        }
        let length = u32::from_le_bytes(head[..4].try_into().unwrap()) as u64;
        let total = 12u64.checked_add(length).ok_or_else(damaged)?;
        if offset.checked_add(total).is_none_or(|n| n > file.flushed) {
            return Err(damaged());
        }
        let total = total as usize;
        if total <= probe {
            let body = &head[4..total - 8];
            let sum = &head[total - 8..total];
            if xxhash_rust::xxh3::xxh3_64(body).to_le_bytes() != sum {
                return Err(damaged());
            }
            return PlaceholderState::decode(body, payer);
        }
        let mut body = vec![0u8; length as usize + 8];
        let have = probe - 4;
        body[..have].copy_from_slice(&head[4..probe]);
        read_at(&file.file, offset + probe as u64, &mut body[have..])?;
        body
    };
    let (body, sum) = body.split_at(body.len() - 8);
    if xxhash_rust::xxh3::xxh3_64(body).to_le_bytes() != sum {
        return Err(damaged());
    }
    PlaceholderState::decode(body, payer)
}

/// The working log is append-only. Consecutive short records normally
/// need one ReadFile each, including when only their state is needed.
/// Keep one leased window of the *flushed* prefix. Each record still goes
/// through the length, checksum and state checks above. A random probe,
/// a refused lease or an unsuccessful speculative read uses read_at.
#[derive(Default)]
struct RecordReader {
    previous: Option<u64>,
    retry: usize,
    page: Option<Arc<RecordPage>>,
}

struct RecordPage {
    used: AtomicU64,
    buffer: Mutex<Option<RecordBuffer>>,
}
struct RecordBuffer {
    offset: u64,
    data: Vec<u8>,
    _lease: Box<dyn std::any::Any + Send>,
}

// The log is Send and owned by the placeholder window. As for LastResort,
// only a weak link to it is registered on the owning thread.
struct EvictReader(std::sync::Weak<RecordPage>);
impl crate::evict::Evict for EvictReader {
    fn last_used(&self) -> u64 {
        self.0
            .upgrade()
            .map_or(0, |p| p.used.load(Ordering::Relaxed))
    }
    fn is_held(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|p| p.buffer.try_lock().map_or(true, |b| b.is_some()))
    }
    fn evict(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|p| p.buffer.try_lock().is_ok_and(|mut b| b.take().is_some()))
    }
}
thread_local! {
    static READERS:std::cell::RefCell<Vec<std::rc::Rc<EvictReader>>>=const {std::cell::RefCell::new(Vec::new())};
}

impl RecordReader {
    fn obtain(&mut self) -> Option<Arc<RecordPage>> {
        let crate::evict::CachePayment::Paid(lease) =
            crate::evict::pay_for_cache(FILE_LOG_BUFFER as u64 + 512)
        else {
            return None;
        };
        let page = Arc::new(RecordPage {
            used: AtomicU64::new(crate::evict::now()),
            buffer: Mutex::new(Some(RecordBuffer {
                offset: 0,
                data: Vec::with_capacity(FILE_LOG_BUFFER),
                _lease: lease,
            })),
        });
        let holder = std::rc::Rc::new(EvictReader(Arc::downgrade(&page)));
        crate::evict::register(&holder);
        READERS.with(|owners| {
            let mut owners = owners.borrow_mut();
            owners.retain(|o| o.0.strong_count() != 0);
            owners.push(holder);
        });
        Some(page)
    }
    fn read(&mut self, file: &File, flushed: u64, offset: u64, output: &mut [u8]) -> bool {
        if output.is_empty()
            || output.len() > FILE_LOG_BUFFER
            || offset
                .checked_add(output.len() as u64)
                .is_none_or(|end| end > flushed)
        {
            return false;
        }
        let near = self.previous.replace(offset).is_some_and(|prior| {
            offset >= prior && offset - prior <= (READ_RECORD_PROBE * 4) as u64
        });
        if self.page.is_none() {
            if self.retry > 0 {
                self.retry -= 1;
                return false;
            }
            if !near {
                return false;
            }
            self.page = self.obtain();
        }
        let access = self.page.as_ref().and_then(|page| {
            let mut guard = page.buffer.try_lock().ok()?;
            let buffer = guard.as_mut()?;
            let hit = offset
                .checked_sub(buffer.offset)
                .and_then(|v| usize::try_from(v).ok())
                .filter(|&start| {
                    start
                        .checked_add(output.len())
                        .is_some_and(|end| end <= buffer.data.len())
                });
            let start = match hit {
                Some(start) => start,
                None if near => {
                    let size = (flushed - offset).min(FILE_LOG_BUFFER as u64) as usize;
                    buffer.data.resize(size, 0);
                    if read_at(file, offset, &mut buffer.data).is_err() {
                        buffer.data.clear();
                        return Some(false);
                    }
                    buffer.offset = offset;
                    0
                }
                None => return Some(false),
            };
            output.copy_from_slice(&buffer.data[start..start + output.len()]);
            page.used.store(crate::evict::now(), Ordering::Relaxed);
            Some(true)
        });
        if access.is_none() {
            self.page = None;
            self.retry = FILE_LOG_BUFFER / READ_RECORD_PROBE;
        }
        access.unwrap_or(false)
    }
}

#[cfg(test)]
mod log_tests {
    use super::*;
    use crate::shadow_native::report_memory::test_payer::Counted;
    use std::path::{Path, PathBuf};

    struct TestStorage {
        path: PathBuf,
        creates: Arc<AtomicU64>,
        extensions: Arc<AtomicU64>,
    }
    impl SpillSource for TestStorage {
        fn create(&self) -> io::Result<Box<dyn SpillFile>> {
            if self.creates.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "registration pressure",
                ));
            }
            Ok(Box::new(Self {
                path: self.path.clone(),
                creates: self.creates.clone(),
                extensions: self.extensions.clone(),
            }))
        }
    }
    impl SpillFile for TestStorage {
        fn path(&self) -> &Path {
            &self.path
        }
        fn page_budget(&self) -> crate::metadata_pages::PageBudget {
            unreachable!()
        }
        fn extend(&mut self, _: u64) -> io::Result<()> {
            if self.extensions.fetch_add(1, Ordering::SeqCst) == 1 {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "space unavailable",
                ));
            }
            Ok(())
        }
        fn close(self: Box<Self>, digest: &str) -> io::Result<()> {
            assert_eq!(digest.len(), 64);
            assert_eq!(std::fs::metadata(&self.path)?.len(), 0);
            Ok(())
        }
    }
    fn test_log(dir: &Path, first: u64) -> (Log, Arc<AtomicU64>, Arc<AtomicU64>) {
        let creates = Arc::new(AtomicU64::new(first));
        let extensions = Arc::new(AtomicU64::new(0));
        let source = TestStorage {
            path: dir.join("records"),
            creates: creates.clone(),
            extensions: extensions.clone(),
        };
        (
            Log {
                spill: Some(Box::new(source)),
                ..Default::default()
            },
            creates,
            extensions,
        )
    }
    fn frame(bytes: usize, value: u8) -> Vec<u8> {
        let body = vec![value; bytes - 12];
        let mut out = ((bytes - 12) as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&body).to_le_bytes());
        out
    }

    #[test]
    fn transient_storage_refusals_only_cover_one_paid_page_and_keep_prior_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, creates, extensions) = test_log(dir.path(), 0);
        let paid = Arc::new(Counted::with_limit(192 * 1024));
        let payer: Arc<dyn ReportMemoryAccountant> = paid.clone();
        let mut append = |value| {
            append_record(&mut log, Some(&payer), &frame(FILE_LOG_BUFFER / 2, value)).unwrap()
        };
        // First the file registration fails. Next the second growth of
        // that same file fails. Both failures end at a page boundary.
        let positions = [
            append(1),
            append(2),
            append(3),
            append(4),
            append(5),
            append(6),
            append(7),
        ];
        let half = FILE_LOG_BUFFER as u64 / 2;
        assert_eq!(
            positions,
            [
                IN_MEMORY,
                IN_MEMORY + half,
                0,
                IN_MEMORY + 2 * half,
                IN_MEMORY + 3 * half,
                half,
                2 * half
            ]
        );
        assert_eq!(creates.load(Ordering::SeqCst), 2);
        assert_eq!(extensions.load(Ordering::SeqCst), 4);
        assert_eq!(log.memory.pages.len(), 2);
        assert!(log.refused.is_none());
        assert!((2 * FILE_LOG_BUFFER as u64..192 * 1024).contains(&paid.held()));
        let file = log.file.as_ref().unwrap();
        for (i, at) in positions.iter().copied().enumerate() {
            let mut buf = vec![0; half as usize];
            let bytes = if at & IN_MEMORY != 0 {
                log.memory.at(at).unwrap()
            } else if at < file.flushed {
                read_at(&file.file, at, &mut buf).unwrap();
                buf.as_slice()
            } else {
                &file.buffer[(at - file.flushed) as usize..]
            };
            let body = checked_body(bytes).unwrap();
            assert_eq!(body.len(), half as usize - 12);
            assert!(body.iter().all(|v| *v == i as u8 + 1));
        }
        assert!(log.memory.at(IN_MEMORY + 4 * half).is_err());
        assert!(log.memory.at(0).is_err());
        assert!(checked_body(&file.buffer[..file.buffer.len() - 1]).is_err());
        log.memory.pages[0].data[7] ^= 1;
        assert!(checked_body(log.memory.at(IN_MEMORY).unwrap()).is_err());
        close_log(&mut log).unwrap();
        assert_eq!(paid.held(), 0);
        assert_eq!(
            append_record(&mut log, Some(&payer), &frame(16, 8)).unwrap(),
            IN_MEMORY
        );
        assert_eq!(creates.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn memory_growth_never_doubles_the_history_and_accommodates_a_long_record() {
        let mut records = MemoryRecords::default();
        let paid = Arc::new(Counted::with_limit(8 * MEMORY_LOG_STEP as u64));
        let payer: Arc<dyn ReportMemoryAccountant> = paid.clone();
        let mut offsets = vec![];
        for n in 0..6 {
            let len = if n == 2 {
                MEMORY_LOG_STEP + 17
            } else {
                MEMORY_LOG_STEP - 1
            };
            let before = paid.held();
            offsets.push(records.append(&frame(len, n), Some(&payer)).unwrap());
            assert!(paid.held() - before < len as u64 + 4096);
        }
        for (i, at) in offsets.into_iter().enumerate().rev() {
            let data = records.at(at).unwrap();
            assert_eq!(checked_body(data).unwrap()[0], i as u8);
        }
        drop(records);
        assert_eq!(paid.held(), 0);
    }

    #[test]
    fn record_reservation_reports_both_causes_and_never_masks_a_file_error() {
        let dir = tempfile::tempdir().unwrap();
        let (mut log, creates, _) = test_log(dir.path(), 0);
        let payer: Arc<dyn ReportMemoryAccountant> = Arc::new(Counted::with_limit(0));
        let err = append_record(&mut log, Some(&payer), &frame(32, 7)).unwrap_err();
        assert!(err.to_string().contains("registration pressure"), "{err}");
        assert!(err.to_string().contains("32-byte record"), "{err}");
        assert!(log.memory.pages.is_empty());
        assert_eq!(log.memory.end, 0);
        let path = dir.path().join("records");
        std::fs::write(&path, b"held").unwrap();
        let err = append_record(&mut log, Some(&payer), &frame(32, 8)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"held");
        assert_eq!(creates.load(Ordering::SeqCst), 2);
        assert_eq!(
            record_refusal(&mut log, invalid("bad reservation"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn nearby_records_share_a_flushed_window_and_survive_eviction() {
    use crate::evict::Evict;
    let mut file = tempfile::tempfile().unwrap();
    let mut input = vec![0u8; FILE_LOG_BUFFER * 2];
    for (i, value) in input.iter_mut().enumerate() {
        *value = (i % 251) as u8;
    }
    std::io::Write::write_all(&mut file, &input).unwrap();
    let page = Arc::new(RecordPage {
        used: AtomicU64::new(0),
        buffer: Mutex::new(Some(RecordBuffer {
            offset: 0,
            data: Vec::with_capacity(FILE_LOG_BUFFER),
            _lease: Box::new(()),
        })),
    });
    let holder = EvictReader(Arc::downgrade(&page));
    let mut reader = RecordReader {
        previous: Some(0),
        retry: 0,
        page: Some(page.clone()),
    };
    let mut bytes = [0; READ_RECORD_PROBE];
    for n in [1, 123, 1024, 1924] {
        assert!(reader.read(&file, FILE_LOG_BUFFER as u64, n, &mut bytes));
        assert_eq!(bytes, input[n as usize..n as usize + READ_RECORD_PROBE]);
        assert_eq!(page.buffer.lock().unwrap().as_ref().unwrap().offset, 1);
    }
    assert!(!reader.read(
        &file,
        FILE_LOG_BUFFER as u64,
        FILE_LOG_BUFFER as u64 - 1,
        &mut bytes
    ));
    assert!(holder.evict());
    assert!(!holder.is_held());
    assert!(!reader.read(&file, input.len() as u64, 2000, &mut bytes));
    read_at(&file, 2000, &mut bytes).unwrap();
    assert_eq!(bytes, input[2000..2000 + READ_RECORD_PROBE]);
}

/// Closes the placeholder used longest ago that nothing holds, pins, has
/// handed out or batches, and writes its state where it changed. Says
/// which it closed and the place of its new record, if one was written.
fn close_oldest(
    window: &mut Window,
    payer: Option<&Arc<dyn ReportMemoryAccountant>>,
) -> io::Result<Option<(StreamKey, Option<u64>)>> {
    let mut chosen = None;
    for (&used, key) in &window.order {
        let slot = &window.open[key];
        // A placeholder handed out to be changed is not looked into.
        if slot.lent || slot.batch {
            continue;
        }
        if Arc::strong_count(&slot.file) == 1 && Arc::strong_count(&slot.pins) == 1 {
            chosen = Some(used);
            break;
        }
    }
    let Some(used) = chosen else {
        return Ok(None);
    };
    let key = window.order.remove(&used).expect("chosen open placeholder");
    let slot = window.open.remove(&key).expect("chosen open placeholder");
    let Ok(file) = Arc::try_unwrap(slot.file) else {
        return Err(invalid("closed placeholder is still held"));
    };
    let state = file.into_state();
    if !slot.dirty {
        drop(slot._lease);
        return Ok(Some((key, None)));
    }
    let offset = write_record(&mut window.log, payer, &state).map_err(|error| {
        let message = format!(
            "private placeholder of object {}, path {:?}: writing its state to working \
             storage when its file was closed failed: {error}",
            key.object_index, state.path
        );
        window.failed.get_or_insert_with(|| message.clone());
        io::Error::new(error.kind(), message)
    })?;
    drop(slot._lease);
    Ok(Some((key, Some(offset))))
}

/// The window as the run's last resort ([`crate::evict`]): asked, on the
/// thread that made the tree, to give up memory when a reservation it
/// cannot do without finds no room, it closes the placeholder used longest
/// ago that nothing holds, writing its record. It never waits for the
/// window: a reservation made while the store is being used finds it held.
struct LastResort(std::sync::Weak<Shared>);
impl crate::evict::Evict for LastResort {
    fn evict(&self) -> bool {
        let Some(shared) = self.0.upgrade() else {
            return false;
        };
        if !shared.reopenable.load(Ordering::Acquire) {
            return false;
        }
        let Ok(mut window) = shared.window.try_lock() else {
            return false;
        };
        if window.failed.is_some() {
            return false;
        }
        match close_oldest(&mut window, shared.payer.as_ref()) {
            Ok(Some((key, Some(offset)))) => {
                window.pending.push((key, offset));
                true
            }
            Ok(Some((_, None))) => true,
            _ => false,
        }
    }
    fn last_used(&self) -> u64 {
        self.0
            .upgrade()
            .map_or(0, |shared| shared.used.load(Ordering::Relaxed))
    }
}
thread_local! {
    static LAST_RESORTS: std::cell::RefCell<Vec<std::rc::Rc<LastResort>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// An allocation made under the window lock cannot call back into this
/// window's last-resort eviction. Give up idle handles here if the normal
/// reservation already failed. Only the reservation is retried, never
/// opening a file, reading a record, or checking an identity.
fn reserve_in_window<T>(
    mut reserve: impl FnMut() -> io::Result<T>,
    mut close_idle: impl FnMut() -> io::Result<bool>,
) -> io::Result<T> {
    match reserve() {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::Other | io::ErrorKind::OutOfMemory
            ) =>
        {
            if !close_idle()? {
                return Err(error);
            }
            while close_idle()? {}
            reserve()
        }
        result => result,
    }
}

impl<'a> Parts<'a> {
    fn key_of(&self, key: Key) -> StreamKey {
        StreamKey {
            object_index: key.object as usize,
            name_utf16: match key.name {
                0 => Vec::new(),
                n => self.names[n as usize - 1].clone(),
            },
        }
    }
    fn name_of(&self, key: Key) -> &'a [u16] {
        match key.name {
            0 => &[],
            n => &self.names[n as usize - 1],
        }
    }
    fn position(&self, key: &StreamKey) -> Result<usize, usize> {
        let Ok(object) = u32::try_from(key.object_index) else {
            return Err(self.keys.len());
        };
        self.keys.binary_search_by(|probe| {
            probe
                .object
                .cmp(&object)
                .then_with(|| self.name_of(*probe).cmp(key.name_utf16.as_slice()))
        })
    }

    /// Ends what an earlier use left: placeholders handed out to be
    /// changed (their borrow of the store has ended, since the store is in
    /// use again), and the records the last resort wrote.
    fn settle(&self, window: &mut Window) {
        for key in std::mem::take(&mut window.lent) {
            if let Some(slot) = window.open.get_mut(&key) {
                slot.lent = false;
            }
        }
        for (key, offset) in std::mem::take(&mut window.pending) {
            if let Ok(position) = self.position(&key) {
                window.records[position] = offset;
            }
        }
    }

    /// What one open placeholder of `state` is charged: itself, its node
    /// in the window's maps, and its handle.
    fn open_bytes(&self, state: &PlaceholderState, key: &StreamKey) -> io::Result<u64> {
        let node = (std::mem::size_of::<StreamKey>()
            + std::mem::size_of::<Slot>()
            + std::mem::size_of::<u64>())
            * 16
            / 3
            + 256;
        state
            .open_memory_bytes()?
            .checked_add(node as u64 + HANDLE_BYTES)
            .and_then(|n| n.checked_add(2 * 2 * key.name_utf16.len() as u64))
            .and_then(|n| n.checked_add(self.payer.map_or(0, |payer| payer.lease_heap_bytes())))
            .ok_or_else(|| invalid("private placeholder window RAM overflow"))
    }

    /// The lease of a placeholder about to be held open.
    ///
    /// The window is held to the admission's handles: where as many are
    /// open as it may hold, the one used longest ago is closed first. It
    /// grows while the run has memory to spare: a closable placeholder is
    /// then held as spare memory, which the ledger grants only while room
    /// stays for what the run cannot do without. Where it refuses, the
    /// placeholder used longest ago is closed to make way for this one,
    /// and where the run is short of memory (what it cannot do without is
    /// half of what it may hold) a second one is closed too, so the window
    /// shrinks as the run needs its memory. A placeholder that cannot be
    /// closed, or one for which nothing could be closed, is memory the run
    /// cannot do without.
    fn lease(&self, window: &mut Window, bytes: u64, closable: bool) -> io::Result<Option<Lease>> {
        if self.reopen.is_some()
            && let Some(limit) = window.handle_limit
        {
            while window.open.len() >= limit && self.close_one(window)? {}
        }
        let Some(payer) = self.payer else {
            return Ok(None);
        };
        if !closable || self.reopen.is_none() {
            return payer.reserve(bytes).map(Some);
        }
        let spare = payer.has_memory_to_spare();
        if spare && let Ok(lease) = payer.reserve_spare(bytes) {
            return Ok(Some(lease));
        }
        if self.close_one(window)? && !spare {
            self.close_one(window)?;
        }
        reserve_in_window(|| payer.reserve(bytes), || self.close_one(window)).map(Some)
    }

    /// Closes the placeholder used longest ago that nothing holds, and
    /// records its state where it changed. `false` where none can be.
    fn close_one(&self, window: &mut Window) -> io::Result<bool> {
        match close_oldest(window, self.payer)? {
            None => Ok(false),
            Some((_, None)) => Ok(true),
            Some((key, Some(offset))) => {
                let position = self
                    .position(&key)
                    .map_err(|_| invalid("open placeholder has no stream"))?;
                window.records[position] = offset;
                Ok(true)
            }
        }
    }

    /// The open placeholder of `key`, opened again where it was closed;
    /// `None` where the tree has no placeholder for it. With `batch` it is
    /// held open for the calling thread's batch.
    fn load(&self, window: &mut Window, key: &StreamKey, batch: bool) -> io::Result<Option<Held>> {
        self.load_for(window, key, batch, false)
    }

    // For passes visiting every existing key, skip a closed placeholder
    // where the pass would do no work. Inspect the checked state exactly
    // once, including for the streams that do need a native handle.
    fn load_for(
        &self,
        window: &mut Window,
        key: &StreamKey,
        batch: bool,
        prefix_only: bool,
    ) -> io::Result<Option<Held>> {
        if let Some(message) = &window.failed {
            return Err(unusable(message));
        }
        if window.open.contains_key(key) {
            if prefix_only
                && window
                    .open
                    .get(key)
                    .is_some_and(|slot| slot.file.no_prefix_work())
            {
                return Ok(None);
            }
            window.clock += 1;
            let clock = window.clock;
            let slot = window.open.get_mut(key).expect("open placeholder");
            if slot.closable {
                window.order.remove(&slot.used);
                slot.used = clock;
                window.order.insert(clock, key.clone());
            }
            if batch && !slot.batch {
                slot.batch = true;
                window.batch.push(key.clone());
            }
            return Ok(Some(Arc::clone(&slot.file)));
        }
        let Ok(position) = self.position(key) else {
            if prefix_only {
                return Err(invalid("private prefix pass lost an existing stream"));
            }
            return Ok(None);
        };
        let offset = window.records[position];
        let reopen = self.reopen.ok_or_else(|| {
            invalid("a closed private placeholder cannot be opened without its shadow root")
        })?;
        if offset == HANDED_TO_METADATA {
            return Err(invalid(&format!(
                "private placeholder of object {} was handed to metadata completion",
                key.object_index
            )));
        }
        if offset == NOT_WRITTEN {
            return Err(invalid(&format!(
                "private placeholder of object {} is neither open nor recorded",
                key.object_index
            )));
        }
        let mut state = read_record(&window.log, self.payer, offset).map_err(|error| {
            let message = format!(
                "private placeholder of object {}: reading its state from working storage \
                 failed: {error}",
                key.object_index
            );
            window.failed.get_or_insert_with(|| message.clone());
            io::Error::new(error.kind(), message)
        })?;
        if prefix_only && state.no_prefix_work() {
            return Ok(None);
        }
        let bytes = self.open_bytes(&state, key)?;
        // Pay the state and its retained mappings before asking Windows
        // for the handle. A failed native reopen still poisons the state.
        let lease = self.lease(window, bytes, true).and_then(|lease| {
            reserve_in_window(|| state.attach_resource(), || self.close_one(window))?;
            Ok(lease)
        }).map_err(|error| {
            let message = format!(
                "private placeholder of object {}, path {:?}: reserving the window and mapping before reopening by file ID failed: {error}",
                key.object_index, state.path
            );
            window.failed.get_or_insert_with(|| message.clone());
            io::Error::new(error.kind(), message)
        })?;
        let file = match PrivatePlaceholder::reopen_by_id(
            state,
            &reopen.volume,
            &reopen.root,
            key.object_index,
        ) {
            Ok(file) => file,
            Err(error) => {
                // The placeholder stays poisoned in its record, and the
                // tree is unusable from here on.
                if let Ok(mut state) = read_record(&window.log, self.payer, offset) {
                    state.poison();
                    if let Ok(poisoned) = write_record(&mut window.log, self.payer, &state) {
                        window.records[position] = poisoned;
                    }
                }
                window.failed.get_or_insert_with(|| error.to_string());
                return Err(error);
            }
        };
        window.clock += 1;
        let used = window.clock;
        let file = Arc::new(file);
        window.order.insert(used, key.clone());
        if batch {
            window.batch.push(key.clone());
        }
        window.open.insert(
            key.clone(),
            Slot {
                file: Arc::clone(&file),
                used,
                closable: true,
                batch,
                lent: false,
                dirty: false,
                pins: Arc::new(()),
                _lease: lease,
            },
        );
        Ok(Some(file))
    }
}

impl Placeholders {
    /// No placeholders yet. With a payer, what stays open is paid for and
    /// what is closed is recorded in its working storage; without one
    /// nothing is closed.
    pub(super) fn new(payer: Option<Arc<dyn ReportMemoryAccountant>>) -> Self {
        let spill = payer.as_ref().and_then(|payer| payer.spill_source());
        Self {
            keys: Vec::new(),
            names: Vec::new(),
            shared: Arc::new(Shared {
                window: Mutex::new(Window {
                    records: Vec::new(),
                    open: BTreeMap::new(),
                    order: BTreeMap::new(),
                    clock: 0,
                    batch: Vec::new(),
                    lent: Vec::new(),
                    pending: Vec::new(),
                    handle_limit: None,
                    log: Log {
                        spill,
                        ..Log::default()
                    },
                    failed: None,
                }),
                payer,
                reopenable: AtomicBool::new(false),
                used: AtomicU64::new(0),
            }),
            reopen: None,
            largest: Largest::default(),
        }
    }

    /// The longest stream, path and stream name any placeholder was made
    /// with, open or closed.
    pub(super) fn largest(&self) -> Largest {
        self.largest
    }

    /// Lets placeholders be closed: `volume` is the shadow volume they are
    /// opened again on, `shadow_volume` its GUID path (`\\?\Volume{...}`).
    /// Only where there is a payer for what is held open. The window is
    /// then the last resort of the calling thread's reservations.
    pub(super) fn bind(&mut self, volume: &File, shadow_volume: &str) -> io::Result<()> {
        if self.shared.payer.is_none() || self.reopen.is_some() {
            return Ok(());
        }
        let root = crate::file_storage::HeldVolumeRoot::open(&format!("{shadow_volume}\\"))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "private placeholders: the shadow root {shadow_volume:?} could not \
                             be held for reopening closed files: {error}"
                    ),
                )
            })?;
        self.reopen = Some(Reopen {
            volume: volume.try_clone()?,
            root,
        });
        self.shared.reopenable.store(true, Ordering::Release);
        let last_resort = std::rc::Rc::new(LastResort(Arc::downgrade(&self.shared)));
        crate::evict::register_last_resort(&last_resort);
        LAST_RESORTS.with(|kept| {
            let mut kept = kept.borrow_mut();
            kept.retain(|kept| kept.0.strong_count() != 0);
            kept.push(last_resort);
        });
        Ok(())
    }

    /// Holds the window to `limit` open placeholders: the handles the
    /// admission leaves for them once everything else the tree and its
    /// helpers hold is counted. Placeholders that cannot be closed (named
    /// streams, carriers) count among them.
    pub(super) fn set_handle_limit(&mut self, limit: usize) -> io::Result<()> {
        // Where more are open, those used longest ago are closed now.
        let (parts, mut window) = self.locked()?;
        window.handle_limit = Some(limit);
        if parts.reopen.is_some() {
            while window.open.len() > limit && parts.close_one(&mut window)? {}
        }
        Ok(())
    }

    /// How many streams a pass may hold open together (a round of queries
    /// on helper threads): what the window's handle limit leaves beside
    /// the placeholders that are never closed, at least one.
    pub(super) fn round_limit(&self) -> usize {
        let Ok(window) = self.shared.window.lock() else {
            return 1;
        };
        let Some(limit) = window.handle_limit else {
            return UNBOUNDED_ROUND;
        };
        let fixed = window.open.values().filter(|slot| !slot.closable).count();
        limit.saturating_sub(fixed).clamp(1, UNBOUNDED_ROUND)
    }

    fn locked(&self) -> io::Result<(Parts<'_>, MutexGuard<'_, Window>)> {
        let mut window = self.shared.window.lock().map_err(|_| poisoned_lock())?;
        let parts = Parts {
            keys: &self.keys,
            names: &self.names,
            payer: self.shared.payer.as_ref(),
            reopen: self.reopen.as_ref(),
        };
        parts.settle(&mut window);
        self.shared
            .used
            .store(crate::evict::now(), Ordering::Relaxed);
        Ok((parts, window))
    }

    pub(super) fn len(&self) -> usize {
        self.keys.len()
    }
    /// The keys are sorted by object first, including objects whose only
    /// placeholders are for named streams.
    pub(super) fn object_count(&self) -> usize {
        self.keys.chunk_by(|a, b| a.object == b.object).count()
    }
    pub(super) fn contains_key(&self, key: &StreamKey) -> bool {
        self.view().position(key).is_ok()
    }
    fn view(&self) -> Parts<'_> {
        Parts {
            keys: &self.keys,
            names: &self.names,
            payer: self.shared.payer.as_ref(),
            reopen: self.reopen.as_ref(),
        }
    }
    /// Every stream with a placeholder, in key order.
    pub(super) fn keys(&self) -> impl Iterator<Item = StreamKey> + '_ {
        let view = self.view();
        self.keys.iter().map(move |key| view.key_of(*key))
    }
    /// What the placeholders of object `index` keep in memory while closed:
    /// their keys and the places of their records, and the names of named
    /// streams. What an open one holds is the window's.
    pub(super) fn object_bytes(&self, index: usize) -> u64 {
        let Ok(object) = u32::try_from(index) else {
            return 0;
        };
        let start = self.keys.partition_point(|key| key.object < object);
        let per_stream = 2 * (std::mem::size_of::<Key>() + std::mem::size_of::<u64>()) as u64;
        self.keys[start..]
            .iter()
            .take_while(|key| key.object == object)
            .map(|key| match key.name {
                0 => per_stream,
                n => {
                    per_stream
                        + 2 * std::mem::size_of::<Vec<u16>>() as u64
                        + 2 * self.names[n as usize - 1].capacity() as u64
                }
            })
            .sum()
    }
    /// How many placeholders are open now: the handles they hold.
    pub(super) fn open_handles(&self) -> usize {
        self.shared
            .window
            .lock()
            .map_or(self.keys.len(), |window| window.open.len())
    }

    /// Adds the placeholder of a stream that has none yet, open.
    pub(super) fn insert(&mut self, key: StreamKey, file: PrivatePlaceholder) -> io::Result<()> {
        let object = u32::try_from(key.object_index)
            .map_err(|_| invalid("private placeholder object index exceeds 32 bits"))?;
        // Every placeholder can be closed: an unnamed stream is opened again
        // by its file ID, a carrier by its ID and then its path, a named
        // stream by its file's ID and its name
        // (`PrivatePlaceholder::reopen_by_id`).
        let closable = true;
        let position = match self.view().position(&key) {
            Ok(_) => {
                return Err(invalid(&format!(
                    "private placeholder of object {} is made twice",
                    key.object_index
                )));
            }
            Err(position) => position,
        };
        let lease = {
            let (parts, mut window) = self.locked()?;
            if let Some(message) = &window.failed {
                return Err(unusable(message));
            }
            let bytes = parts.open_bytes(&file, &key)?;
            parts.lease(&mut window, bytes, closable)?
        };
        self.largest = Largest {
            length: self.largest.length.max(file.logical_length()),
            path: self.largest.path.max(file.path.len()),
            name: self.largest.name.max(key.name_utf16.len()),
        };
        // Closing one moved nothing in the key order: records of other
        // streams keep their places.
        let name = if key.name_utf16.is_empty() {
            0
        } else {
            self.names.push(key.name_utf16.clone());
            u32::try_from(self.names.len())
                .map_err(|_| invalid("private named stream count exceeds 32 bits"))?
        };
        self.keys.insert(position, Key { object, name });
        let mut window = self.shared.window.lock().map_err(|_| poisoned_lock())?;
        window.records.insert(position, NOT_WRITTEN);
        window.clock += 1;
        let used = if closable { window.clock } else { 0 };
        if closable {
            window.order.insert(used, key.clone());
        }
        window.open.insert(
            key,
            Slot {
                file: Arc::new(file),
                used,
                closable,
                batch: false,
                lent: false,
                dirty: true,
                pins: Arc::new(()),
                _lease: lease,
            },
        );
        Ok(())
    }

    /// The open placeholder of `key`, opened again where it was closed, or
    /// `None` where the tree has none. It is not closed while it is held.
    pub(super) fn get(&self, key: &StreamKey) -> io::Result<Option<Held>> {
        let (parts, mut window) = self.locked()?;
        parts.load(&mut window, key, false)
    }
    pub(super) fn for_prefix_comparison(&self, key: &StreamKey) -> io::Result<Option<Held>> {
        let (parts, mut window) = self.locked()?;
        parts.load_for(&mut window, key, false, true)
    }

    /// A pin that keeps the placeholder of `key` open while a duplicate of
    /// its handle lives, without keeping it from being changed.
    pub(super) fn pin(&self, key: &StreamKey) -> io::Result<Option<Arc<()>>> {
        let (parts, mut window) = self.locked()?;
        if parts.load(&mut window, key, false)?.is_none() {
            return Ok(None);
        }
        Ok(window.open.get(key).map(|slot| Arc::clone(&slot.pins)))
    }

    /// The placeholder of `key` in its slot, to be changed: marked lent and
    /// changed, and checked to be held by nobody else.
    fn lend(window: &mut Window, key: &StreamKey) -> io::Result<*mut PrivatePlaceholder> {
        let slot = window
            .open
            .get_mut(key)
            .ok_or_else(|| invalid("loaded placeholder is not open"))?;
        let path = slot.file.path.clone();
        let file = Arc::get_mut(&mut slot.file).ok_or_else(|| {
            invalid(&format!(
                "private placeholder of object {}, path {path:?}, is held by an observation \
                 while it is to be changed",
                key.object_index
            ))
        })? as *mut PrivatePlaceholder;
        slot.dirty = true;
        if !slot.lent {
            slot.lent = true;
            window.lent.push(key.clone());
        }
        Ok(file)
    }

    /// The open placeholder of `key` to change, opened again where it was
    /// closed, or `None` where the tree has none.
    pub(super) fn get_mut(
        &mut self,
        key: &StreamKey,
    ) -> io::Result<Option<&mut PrivatePlaceholder>> {
        self.get_mut_for(key, false)
    }

    fn get_mut_for(
        &mut self,
        key: &StreamKey,
        prefix_only: bool,
    ) -> io::Result<Option<&mut PrivatePlaceholder>> {
        let file = {
            let (parts, mut window) = self.locked()?;
            if parts
                .load_for(&mut window, key, false, prefix_only)?
                .is_none()
            {
                return Ok(None);
            }
            Self::lend(&mut window, key)?
        };
        // SAFETY: the placeholder is in its own allocation (an `Arc` held
        // only by its slot, checked above), which nothing moves or frees
        // while the slot is lent: closing skips a lent slot without looking
        // into it, and every other way to drop or reach it is a use of this
        // store, which the returned borrow of `self` excludes until it ends
        // and which then ends the lending (`Parts::settle`). The last
        // resort that may run meanwhile on this thread touches the window
        // under its lock and never this placeholder.
        Ok(Some(unsafe { &mut *file }))
    }

    /// The open placeholders of `keys` to change at once, each opened again
    /// where it was closed: a round of moves of distinct streams, made on
    /// helper threads (`placement::rounds`). The keys are distinct, so each
    /// borrow is of a placeholder of its own.
    pub(super) fn get_many_mut(
        &mut self,
        keys: &[StreamKey],
    ) -> io::Result<Vec<&mut PrivatePlaceholder>> {
        for (at, key) in keys.iter().enumerate() {
            if keys[..at].contains(key) {
                return Err(invalid(&format!(
                    "private placeholder of object {} is lent twice at once",
                    key.object_index
                )));
            }
        }
        let files = {
            let (parts, mut window) = self.locked()?;
            let mut files = Vec::with_capacity(keys.len());
            for key in keys {
                // A lent slot is not closed to open the next one.
                if parts.load(&mut window, key, false)?.is_none() {
                    return Err(invalid(&format!(
                        "private placeholder of object {} is absent",
                        key.object_index
                    )));
                }
                files.push(Self::lend(&mut window, key)?);
            }
            files
        };
        // SAFETY: as in `get_mut`, for each of them: every placeholder is in
        // its own allocation (an `Arc` held only by its slot, checked by
        // `lend`), which nothing moves or frees while the slot is lent, and
        // the keys are distinct, so no two borrows are of one placeholder.
        // The returned borrows of `self` exclude every other use of this
        // store until they end, which then ends the lending.
        Ok(files
            .into_iter()
            .map(|file| unsafe { &mut *file })
            .collect())
    }

    /// Takes the placeholder of `key` out of the tree, open.
    pub(super) fn remove(&mut self, key: &StreamKey) -> io::Result<Option<PrivatePlaceholder>> {
        let file = {
            let (parts, mut window) = self.locked()?;
            let Ok(position) = parts.position(key) else {
                return Ok(None);
            };
            drop(parts.load(&mut window, key, false)?);
            let slot = window
                .open
                .remove(key)
                .ok_or_else(|| invalid("loaded placeholder is not open"))?;
            if slot.closable {
                window.order.remove(&slot.used);
            }
            window.batch.retain(|batched| batched != key);
            window.records.remove(position);
            let file = Arc::try_unwrap(slot.file).map_err(|_| {
                invalid(&format!(
                    "private placeholder of object {} is held by an observation while it is taken",
                    key.object_index
                ))
            })?;
            (position, file)
        };
        self.keys.remove(file.0);
        Ok(Some(file.1))
    }

    /// The stream at `position` in key order.
    pub(super) fn key_at(&self, position: usize) -> Option<StreamKey> {
        let view = self.view();
        self.keys.get(position).map(|key| view.key_of(*key))
    }

    /// Closes the placeholder of `key` for good: its file goes to metadata
    /// completion, which opens it with other rights while a guard holds it,
    /// and the store never opens it again. Its state is written where it
    /// changed. Named streams and carriers are closed so too.
    pub(super) fn close_for_metadata(&mut self, key: &StreamKey) -> io::Result<()> {
        let (parts, mut window) = self.locked()?;
        let position = parts
            .position(key)
            .map_err(|_| invalid("placeholder closed for metadata has no stream"))?;
        let Some(slot) = window.open.remove(key) else {
            window.records[position] = HANDED_TO_METADATA;
            return Ok(());
        };
        if slot.closable {
            window.order.remove(&slot.used);
        }
        window.batch.retain(|batched| batched != key);
        let Ok(file) = Arc::try_unwrap(slot.file) else {
            return Err(invalid(&format!(
                "private placeholder of object {} is held by an observation while it is handed \
                 to metadata completion",
                key.object_index
            )));
        };
        drop(file.into_state());
        drop(slot._lease);
        window.records[position] = HANDED_TO_METADATA;
        Ok(())
    }

    /// Closes and drops every placeholder, and gives the records' working
    /// file back to its storage, checked.
    pub(super) fn clear(&mut self) -> io::Result<()> {
        let mut window = self.shared.window.lock().map_err(|_| poisoned_lock())?;
        window.lent.clear();
        window.pending.clear();
        window.open.clear();
        window.order.clear();
        window.batch.clear();
        window.records.clear();
        self.keys.clear();
        self.names.clear();
        close_log(&mut window.log).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("private placeholder records: closing their working file failed: {error}"),
            )
        })
    }

    /// Advance prefixes in key order, with the file open for every change.
    pub(super) fn for_each_prefix_mut(
        &mut self,
        mut change: impl FnMut(&StreamKey, &mut PrivatePlaceholder) -> io::Result<()>,
    ) -> io::Result<()> {
        let prefix_only = crate::verify_policy::verifies_once();
        for position in 0..self.keys.len() {
            let key = self.view().key_of(self.keys[position]);
            let Some(file) = self.get_mut_for(&key, prefix_only)? else {
                if prefix_only {
                    continue;
                }
                return Err(invalid("private placeholder vanished while visited"));
            };
            change(&key, file)?;
        }
        Ok(())
    }

    /// `observe` for every placeholder in key order, each open while it is
    /// observed.
    pub(super) fn for_each(
        &self,
        mut observe: impl FnMut(&StreamKey, &PrivatePlaceholder) -> io::Result<()>,
    ) -> io::Result<()> {
        for key in self.keys() {
            let file = self
                .get(&key)?
                .ok_or_else(|| invalid("private placeholder vanished while visited"))?;
            observe(&key, &file)?;
        }
        Ok(())
    }

    /// `observe` for the state of a single placeholder by key, without opening
    /// a closed placeholder.
    pub(super) fn with_state<R>(
        &self,
        key: &StreamKey,
        observe: impl FnOnce(&PlaceholderState) -> io::Result<R>,
    ) -> io::Result<Option<R>> {
        let (parts, window) = self.locked()?;
        if let Some(message) = &window.failed {
            return Err(unusable(message));
        }
        if let Some(slot) = window.open.get(key) {
            return observe(&slot.file).map(Some);
        }
        let Ok(position) = parts.position(key) else {
            return Ok(None);
        };
        let state = read_record(&window.log, parts.payer, window.records[position])?;
        observe(&state).map(Some)
    }

    /// `observe` for the state of every placeholder in key order, without
    /// opening a closed one.
    pub(super) fn for_each_state(
        &self,
        mut observe: impl FnMut(&StreamKey, &PlaceholderState) -> io::Result<()>,
    ) -> io::Result<()> {
        let (parts, window) = self.locked()?;
        if let Some(message) = &window.failed {
            return Err(unusable(message));
        }
        for (position, key) in parts.keys.iter().enumerate() {
            let key = parts.key_of(*key);
            if let Some(slot) = window.open.get(&key) {
                observe(&key, &slot.file)?;
            } else {
                let state = read_record(&window.log, parts.payer, window.records[position])?;
                observe(&key, &state)?;
            }
        }
        Ok(())
    }

    /// `change` for the state of every placeholder in key order, without
    /// opening a closed one; `true` is passed for an open one.
    pub(super) fn update_states(
        &mut self,
        mut change: impl FnMut(&StreamKey, &mut PlaceholderState, bool) -> io::Result<()>,
    ) -> io::Result<()> {
        let (parts, mut window) = self.locked()?;
        if let Some(message) = &window.failed {
            return Err(unusable(message));
        }
        let window = &mut *window;
        for position in 0..parts.keys.len() {
            let key = parts.key_of(parts.keys[position]);
            if let Some(slot) = window.open.get_mut(&key) {
                slot.dirty = true;
                let file = Arc::get_mut(&mut slot.file).ok_or_else(|| {
                    invalid(&format!(
                        "private placeholder of object {} is held by an observation while it \
                         is to be changed",
                        key.object_index
                    ))
                })?;
                change(&key, file.state_mut(), true)?;
            } else {
                let mut state = read_record(&window.log, parts.payer, window.records[position])?;
                change(&key, &mut state, false)?;
                window.records[position] = write_record(&mut window.log, parts.payer, &state)?;
            }
        }
        Ok(())
    }

    /// The open placeholders of `keys` (in key order, each once), to be
    /// changed together: they are held open until [`Self::end_batch`].
    pub(super) fn batch_mut(
        &mut self,
        keys: &[StreamKey],
    ) -> io::Result<Vec<&mut PrivatePlaceholder>> {
        if !keys.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(invalid("a placeholder batch is not in key order"));
        }
        self.end_batch();
        let files = {
            let (parts, mut window) = self.locked()?;
            for key in keys {
                if parts.load(&mut window, key, true)?.is_none() {
                    return Err(invalid(&format!(
                        "private placeholder of object {} is absent from its batch",
                        key.object_index
                    )));
                }
            }
            let mut files = Vec::with_capacity(keys.len());
            for key in keys {
                files.push(Self::lend(&mut window, key)?);
            }
            files
        };
        // SAFETY: as in `get_mut`, for each placeholder of the batch: each
        // is held only by its own slot, distinct keys are distinct slots
        // and allocations, and each is lent and batched until this store
        // is used again.
        Ok(files
            .into_iter()
            .map(|file| unsafe { &mut *file })
            .collect())
    }

    /// The placeholders of the last batch may be closed again.
    pub(super) fn end_batch(&mut self) {
        let Ok(mut window) = self.shared.window.lock() else {
            return;
        };
        for key in std::mem::take(&mut window.batch) {
            if let Some(slot) = window.open.get_mut(&key) {
                slot.batch = false;
            }
        }
    }
}

/// Gives the records' working file back to its storage: emptied (what it
/// held was this tree's alone), and closed with the digest of what it then
/// holds, which its storage checks. Later records are kept in memory.
fn close_log(log: &mut Log) -> io::Result<()> {
    log.spill = None;
    log.refused = None;
    log.memory = MemoryRecords::default();
    let Some(FileLog {
        mut file, spill, ..
    }) = log.file.take()
    else {
        return Ok(());
    };
    file.set_len(0)?;
    let digest = crate::metadata_pages::pinning_digest(&mut file, 0)?;
    drop(file);
    match spill {
        Some(spill) => spill.close(&hex::encode(digest)),
        None => Ok(()),
    }
}

impl Drop for Placeholders {
    fn drop(&mut self) {
        self.shared.reopenable.store(false, Ordering::Release);
        let mut window = match self.shared.window.lock() {
            Ok(window) => window,
            Err(poisoned) => poisoned.into_inner(),
        };
        window.lent.clear();
        window.open.clear();
        window.order.clear();
        // A failure here is reported where the tree is cleared
        // ([`Placeholders::clear`]); a tree dropped otherwise ends the run.
        let _ = close_log(&mut window.log);
    }
}

/// The placement slots of the tree's streams: a stream's unnamed data has
/// its object's index, and each named stream a slot of its own after the
/// objects', in key order. They were a map of every slot to its stream,
/// some 300 bytes a stream; the unnamed streams' slots now follow from the
/// placeholders, and only the named streams, which are few, are listed.
pub(super) struct StreamSlots {
    base: usize,
    named: Vec<StreamKey>,
}
impl StreamSlots {
    /// The slots of the streams of `files`, the named ones from `base` on.
    pub(super) fn new(base: usize, files: &Placeholders) -> Self {
        Self {
            base,
            named: files
                .keys()
                .filter(|key| !key.name_utf16.is_empty())
                .collect(),
        }
    }
    /// Keeps what the named streams' slots hold for as long as the tree.
    pub(super) fn retain(&self, memory: &super::memory::Owner) -> io::Result<()> {
        for key in &self.named {
            let bytes = super::memory::slot_bytes(key)?;
            memory.retain(memory.working(bytes)?, bytes)?;
        }
        Ok(())
    }
    pub(super) fn key(&self, slot: usize, files: &Placeholders) -> Option<StreamKey> {
        if slot < self.base {
            let key = StreamKey::unnamed(slot);
            files.contains_key(&key).then_some(key)
        } else {
            self.named.get(slot - self.base).cloned()
        }
    }
    pub(super) fn iter<'a>(
        &'a self,
        files: &'a Placeholders,
    ) -> impl Iterator<Item = (usize, StreamKey)> + 'a {
        files
            .keys()
            .filter(|key| key.name_utf16.is_empty())
            .map(|key| (key.object_index, key))
            .chain(
                self.named
                    .iter()
                    .enumerate()
                    .map(|(n, key)| (self.base + n, key.clone())),
            )
    }
    pub(super) fn len(&self, files: &Placeholders) -> usize {
        files.keys().filter(|key| key.name_utf16.is_empty()).count() + self.named.len()
    }
}

/// The source coordinates kept from a placement, by stream: the pieces of
/// each stream's data that stay where they were on the source. They were a
/// map node and a vector a stream (some 400 bytes); here a stream with
/// pieces is sixteen bytes in an index sorted by key, and its pieces lie
/// together in one vector.
#[derive(Default)]
pub(super) struct Coordinates {
    entries: Vec<CoordinateEntry>,
    names: Vec<Vec<u16>>,
    pieces: Vec<(u64, u64, u64)>,
    // The index is in key order (pieces added out of order are put in it
    // by `finish`).
    sorted: bool,
    // Where a placement of more runs than memory holds keeps the pieces
    // beyond `ceiling`: all of them go to a store in working storage
    // ([`super::paged_records`]) once there are more, and are read back a
    // page at a time.
    spill: Option<Box<dyn SpillSource>>,
    ceiling: usize,
    stored: Option<super::paged_records::RecordFile>,
}
#[derive(Clone, Copy)]
pub(super) struct CoordinateEntry {
    object: u32,
    name: u32,
    start: u32,
    count: u32,
}
const COORDINATE_RECORD: usize = 24;
/// A stream's kept pieces, borrowed from memory or read from storage.
type Pieces<'a> = Cow<'a, [(u64, u64, u64)]>;
impl Coordinates {
    fn name_of(&self, entry: &CoordinateEntry) -> &[u16] {
        match entry.name {
            0 => &[],
            n => &self.names[n as usize - 1],
        }
    }
    fn entry_key(&self, entry: &CoordinateEntry) -> StreamKey {
        StreamKey {
            object_index: entry.object as usize,
            name_utf16: self.name_of(entry).to_vec(),
        }
    }
    pub(super) fn new() -> Self {
        Self {
            sorted: true,
            ..Self::default()
        }
    }
    /// Coordinates whose pieces beyond `ceiling` are kept in working storage
    /// made through `spill`, where there is any.
    pub(super) fn paged(spill: Option<Box<dyn SpillSource>>, ceiling: usize) -> Self {
        Self {
            sorted: true,
            spill,
            ceiling,
            ..Self::default()
        }
    }
    pub(super) fn clear(&mut self) {
        *self = Self::new();
    }
    fn piece_count(&self) -> usize {
        match &self.stored {
            Some(stored) => stored.len() as usize,
            None => self.pieces.len(),
        }
    }
    /// Adds one piece of `key`'s coordinates. A stream's pieces are added
    /// one after another, with no other stream's between them.
    pub(super) fn push_piece(&mut self, key: &StreamKey, piece: (u64, u64, u64)) -> io::Result<()> {
        let overflow = || invalid("retained coordinate index exceeds 32 bits");
        let object = u32::try_from(key.object_index).map_err(|_| overflow())?;
        let start = u32::try_from(self.piece_count()).map_err(|_| overflow())?;
        let same = self.entries.last().is_some_and(|last| {
            last.object == object && self.name_of(last) == key.name_utf16.as_slice()
        });
        if same {
            let last = self.entries.last_mut().expect("last coordinate entry");
            last.count = last.count.checked_add(1).ok_or_else(overflow)?;
        } else {
            if let Some(last) = self.entries.last()
                && (last.object, self.name_of(last)) >= (object, key.name_utf16.as_slice())
            {
                self.sorted = false;
            }
            let name = if key.name_utf16.is_empty() {
                0
            } else {
                self.names.push(key.name_utf16.clone());
                u32::try_from(self.names.len()).map_err(|_| overflow())?
            };
            self.entries.push(CoordinateEntry {
                object,
                name,
                start,
                count: 1,
            });
        }
        if let Some(stored) = self.stored.as_mut() {
            return stored.push(&encode_piece(piece));
        }
        self.pieces.push(piece);
        if self.pieces.len() > self.ceiling
            && let Some(spill) = self.spill.as_deref()
        {
            let mut stored = super::paged_records::RecordFile::create(
                spill,
                COORDINATE_RECORD,
                "kept source coordinates",
                None,
            )?;
            for &piece in &self.pieces {
                stored.push(&encode_piece(piece))?;
            }
            self.stored = Some(stored);
            self.pieces = Vec::new();
        }
        Ok(())
    }
    /// Adds the pieces of a stream that has none yet.
    pub(super) fn push(&mut self, key: &StreamKey, pieces: &[(u64, u64, u64)]) -> io::Result<()> {
        if self.entries.last().is_some_and(|last| {
            last.object as usize == key.object_index
                && self.name_of(last) == key.name_utf16.as_slice()
        }) {
            return Err(invalid("retained stream coordinates collide"));
        }
        for &piece in pieces {
            self.push_piece(key, piece)?;
        }
        Ok(())
    }
    /// Puts the index in key order; refuses a stream added twice.
    pub(super) fn finish(&mut self) -> io::Result<()> {
        if !self.sorted {
            let mut entries = std::mem::take(&mut self.entries);
            entries.sort_by(|a, b| (a.object, self.name_of(a)).cmp(&(b.object, self.name_of(b))));
            self.entries = entries;
            self.sorted = true;
        }
        if self.entries.windows(2).any(|pair| {
            (pair[0].object, self.name_of(&pair[0])) == (pair[1].object, self.name_of(&pair[1]))
        }) {
            return Err(invalid("retained streams collide after slot translation"));
        }
        if let Some(stored) = self.stored.as_mut() {
            stored.flush()?;
        }
        Ok(())
    }
    fn entry(&self, key: &StreamKey) -> Option<CoordinateEntry> {
        if !self.sorted {
            return self
                .entries
                .iter()
                .find(|entry| {
                    entry.object as usize == key.object_index
                        && self.name_of(entry) == key.name_utf16.as_slice()
                })
                .copied();
        }
        let object = u32::try_from(key.object_index).ok()?;
        let at = self
            .entries
            .binary_search_by(|entry| {
                (entry.object, self.name_of(entry)).cmp(&(object, key.name_utf16.as_slice()))
            })
            .ok()?;
        Some(self.entries[at])
    }
    fn pieces_of(&self, entry: CoordinateEntry) -> io::Result<Pieces<'_>> {
        let (start, count) = (entry.start as usize, entry.count as usize);
        match &self.stored {
            Some(stored) => {
                let mut bytes = Vec::new();
                stored.read(start as u64, count, &mut bytes)?;
                Ok(Cow::Owned(
                    coordinate_records(&bytes, count)?
                        .iter()
                        .map(decode_piece)
                        .collect(),
                ))
            }
            None => self
                .pieces
                .get(start..start + count)
                .map(Cow::Borrowed)
                .ok_or_else(|| invalid("retained coordinate index differs")),
        }
    }
    /// The pieces of `key`, where it has any.
    pub(super) fn get(&self, key: &StreamKey) -> io::Result<Option<Pieces<'_>>> {
        self.entry(key)
            .map(|entry| self.pieces_of(entry))
            .transpose()
    }
    /// Whether any piece of `key` is one `test` holds to.
    pub(super) fn any_piece(
        &self,
        key: &StreamKey,
        test: impl Fn(&(u64, u64, u64)) -> bool,
    ) -> io::Result<bool> {
        let Some(entry) = self.entry(key) else {
            return Ok(false);
        };
        let Some(stored) = &self.stored else {
            return Ok(self.pieces_of(entry)?.iter().any(test));
        };
        // An overlap check for a small write must not copy a fragmented
        // stream's entire coordinate list into two temporary vectors. The
        // paid reader page holds both full and partial batches. Finish the
        // reads even after a hit so a later storage error is still reported.
        let mut at = u64::from(entry.start);
        let mut left = u64::from(entry.count);
        let mut bytes = Vec::new();
        let mut found = false;
        while left > 0 {
            let count = left.min(stored.page_records());
            bytes.clear();
            stored.read(at, count as usize, &mut bytes)?;
            let records = coordinate_records(&bytes, count as usize)?;
            if !found {
                found = records.iter().any(|record| test(&decode_piece(record)));
            }
            at += count;
            left -= count;
        }
        Ok(found)
    }
    /// How many pieces `key` has.
    pub(super) fn count(&self, key: &StreamKey) -> usize {
        self.entry(key).map_or(0, |entry| entry.count as usize)
    }
    /// The most pieces any stream has.
    pub(super) fn largest(&self) -> usize {
        self.entries
            .iter()
            .map(|entry| entry.count as usize)
            .max()
            .unwrap_or(0)
    }
    /// Every stream with pieces and its pieces, in index order.
    #[allow(dead_code)]
    pub(super) fn iter(&self) -> impl Iterator<Item = io::Result<(StreamKey, Pieces<'_>)>> + '_ {
        self.entries
            .iter()
            .map(|entry| Ok((self.entry_key(entry), self.pieces_of(*entry)?)))
    }
    /// What it holds in memory.
    pub(super) fn retained_bytes(&self) -> io::Result<u64> {
        let names = self.names.iter().try_fold(
            (self.names.capacity() * std::mem::size_of::<Vec<u16>>()) as u64,
            |n, name| n.checked_add(2 * name.capacity() as u64),
        );
        names
            .and_then(|n| {
                n.checked_add(
                    (self.entries.capacity() * std::mem::size_of::<CoordinateEntry>()) as u64,
                )
            })
            .and_then(|n| {
                n.checked_add(
                    (self.pieces.capacity() * std::mem::size_of::<(u64, u64, u64)>()) as u64,
                )
            })
            .and_then(|n| {
                n.checked_add(if self.stored.is_some() {
                    super::paged_records::STORE_BYTES
                } else {
                    0
                })
            })
            .and_then(|n| n.checked_add(65536))
            .ok_or_else(|| invalid("retained coordinate RAM overflow"))
    }
}
fn encode_piece(piece: (u64, u64, u64)) -> [u8; COORDINATE_RECORD] {
    let mut out = [0u8; COORDINATE_RECORD];
    out[..8].copy_from_slice(&piece.0.to_le_bytes());
    out[8..16].copy_from_slice(&piece.1.to_le_bytes());
    out[16..].copy_from_slice(&piece.2.to_le_bytes());
    out
}
fn coordinate_records(bytes: &[u8], expected: usize) -> io::Result<&[[u8; COORDINATE_RECORD]]> {
    let (records, trailing) = bytes.as_chunks::<COORDINATE_RECORD>();
    if !trailing.is_empty() || records.len() != expected {
        return Err(invalid("retained coordinate record coverage differs"));
    }
    Ok(records)
}
fn decode_piece(bytes: &[u8; COORDINATE_RECORD]) -> (u64, u64, u64) {
    let word = |at: usize| u64::from_le_bytes(bytes[at * 8..at * 8 + 8].try_into().unwrap());
    (word(0), word(1), word(2))
}

/// The plain tails the constructor materialized, by stream: what metadata
/// completion holds a digest-free partial stream's tail to. They were a map
/// node and a record of strings and vectors a stream, and a second set of
/// keys to charge each once (some 500 bytes a stream with a tail); here a
/// stream's tail is one entry of an index sorted by key, its digest and
/// identity in place. An entry taken back stays, marked absent, so that a
/// tail recorded again for the stream is not charged again.
#[derive(Default)]
pub(super) struct Tails {
    entries: Vec<TailEntry>,
    names: Vec<Vec<u16>>,
}
struct TailEntry {
    object: u32,
    name: u32,
    present: bool,
    logical_length: u64,
    sha256: [u8; 32],
    native_file_id: [u8; 24],
}
impl Tails {
    fn name_of(&self, entry: &TailEntry) -> &[u16] {
        match entry.name {
            0 => &[],
            n => &self.names[n as usize - 1],
        }
    }
    fn position(&self, key: &StreamKey) -> Result<usize, usize> {
        let Ok(object) = u32::try_from(key.object_index) else {
            return Err(self.entries.len());
        };
        self.entries.binary_search_by(|entry| {
            (entry.object, self.name_of(entry)).cmp(&(object, key.name_utf16.as_slice()))
        })
    }
    /// What one stream's entry holds, for its charge: twice its slot (the
    /// index doubles as it grows) and its name.
    pub(super) fn entry_bytes(key: &StreamKey) -> u64 {
        2 * std::mem::size_of::<TailEntry>() as u64
            + 2 * std::mem::size_of::<Vec<u16>>() as u64
            + 2 * 2 * key.name_utf16.len() as u64
    }
    /// Records the tail of `key`, a stream of `logical_length` bytes, with
    /// the SHA-256 (hex) of its bytes and its file's identity. Says whether
    /// the stream had no entry before (and is to be charged).
    pub(super) fn insert(
        &mut self,
        key: &StreamKey,
        logical_length: u64,
        sha256: &str,
        native_file_id: &[u8],
    ) -> io::Result<bool> {
        let sha256: [u8; 32] = hex::decode(sha256)
            .ok()
            .and_then(|digest| digest.try_into().ok())
            .ok_or_else(|| invalid("materialized tail digest is not a SHA-256"))?;
        let native_file_id: [u8; 24] = native_file_id
            .try_into()
            .map_err(|_| invalid("materialized tail file identity has another length"))?;
        match self.position(key) {
            Ok(at) => {
                let entry = &mut self.entries[at];
                entry.present = true;
                entry.logical_length = logical_length;
                entry.sha256 = sha256;
                entry.native_file_id = native_file_id;
                Ok(false)
            }
            Err(at) => {
                let object = u32::try_from(key.object_index)
                    .map_err(|_| invalid("materialized tail object index exceeds 32 bits"))?;
                let name = if key.name_utf16.is_empty() {
                    0
                } else {
                    self.names.push(key.name_utf16.clone());
                    u32::try_from(self.names.len())
                        .map_err(|_| invalid("materialized tail name count exceeds 32 bits"))?
                };
                self.entries.insert(
                    at,
                    TailEntry {
                        object,
                        name,
                        present: true,
                        logical_length,
                        sha256,
                        native_file_id,
                    },
                );
                Ok(true)
            }
        }
    }
    /// The record of `key`'s tail, where one is held.
    pub(super) fn get(&self, key: &StreamKey) -> Option<super::MaterializedTail> {
        let entry = &self.entries[self.position(key).ok()?];
        if !entry.present {
            return None;
        }
        let prefix = crate::target_cluster::floor(entry.logical_length);
        Some(super::MaterializedTail {
            scope: "constructor-owned-plain-tail-materialization-v1",
            object_index: entry.object as usize,
            stream_name_utf16: self.name_of(entry).to_vec(),
            logical_length: entry.logical_length,
            offset: prefix,
            bytes: entry.logical_length - prefix,
            sha256: hex::encode(entry.sha256),
            readback_verified: true,
            native_file_id: entry.native_file_id.to_vec(),
            source_prefix_contents_verified: false,
        })
    }
    /// Takes back the record of `key`'s tail.
    pub(super) fn remove(&mut self, key: &StreamKey) {
        if let Ok(at) = self.position(key) {
            self.entries[at].present = false;
        }
    }
}

#[cfg(test)]
#[test]
fn locked_window_reclaims_only_idle_handles_before_retrying_memory() {
    let mut calls = 0;
    let mut idle = 3;
    let result = reserve_in_window(
        || {
            calls += 1;
            if calls == 1 {
                Err(io::Error::other("short"))
            } else {
                Ok(42)
            }
        },
        || {
            if idle == 0 {
                return Ok(false);
            }
            idle -= 1;
            Ok(true)
        },
    )
    .unwrap();
    assert_eq!((result, calls, idle), (42, 2, 0));
    let exhausted = reserve_in_window::<()>(|| Err(io::Error::other("still short")), || Ok(false));
    assert_eq!(exhausted.unwrap_err().to_string(), "still short");
    let close = reserve_in_window::<()>(
        || Err(io::Error::other("short")),
        || Err(io::Error::other("log failed")),
    );
    assert_eq!(close.unwrap_err().to_string(), "log failed");
    let invalid = reserve_in_window::<()>(
        || Err(invalid("damaged record")),
        || panic!("invalid data is not memory pressure"),
    );
    assert_eq!(invalid.unwrap_err().kind(), io::ErrorKind::InvalidData);
    reserve_in_window(|| Ok(()), || panic!("no need to close")).unwrap();
}

#[cfg(test)]
mod coordinate_tests {
    use super::super::paged_records::test_storage::Directory;
    use super::*;

    fn fill(coordinates: &mut Coordinates, streams: &[(StreamKey, Vec<(u64, u64, u64)>)]) {
        for (key, pieces) in streams {
            for &piece in pieces {
                coordinates.push_piece(key, piece).unwrap();
            }
        }
        coordinates.finish().unwrap();
    }

    #[test]
    fn a_coordinate_page_requires_exactly_the_requested_complete_frames() {
        let record = encode_piece((4096, 8192, 12288));
        assert_eq!(
            decode_piece(&coordinate_records(&record, 1).unwrap()[0]),
            (4096, 8192, 12288)
        );
        assert!(coordinate_records(&record[..record.len() - 1], 1).is_err());
        assert!(coordinate_records(&record, 0).is_err());
        assert!(coordinate_records(&record, 2).is_err());
        assert!(coordinate_records(&[], 0).unwrap().is_empty());
    }

    #[test]
    fn coordinates_past_the_ceiling_are_kept_in_working_storage_and_read_alike() {
        let mut seed = 0x1234_5678_9abc_def1u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Streams out of key order, some named, some with many pieces.
        let mut streams = Vec::new();
        for n in 0..600u64 {
            let object = ((n * 7919) % 1000) as usize;
            let key = if next() % 4 == 0 {
                StreamKey::named(object, &[0x61, (n % 26) as u16 + 0x61])
            } else {
                StreamKey::unnamed(object)
            };
            if streams.iter().any(|(k, _): &(StreamKey, _)| *k == key) {
                continue;
            }
            let count = if n % 50 == 0 { 3000 } else { next() % 9 };
            let pieces = (0..count)
                .map(|p| (p * 4096, next() % (1 << 30) * 4096, 4096))
                .collect::<Vec<_>>();
            if !pieces.is_empty() {
                streams.push((key, pieces));
            }
        }
        let directory = Directory::new("coordinates");
        let mut memory = Coordinates::new();
        fill(&mut memory, &streams);
        let mut paged = Coordinates::paged(Some(directory.source()), 500);
        fill(&mut paged, &streams);
        assert!(paged.stored.is_some() && memory.stored.is_none());
        assert_eq!(memory.largest(), paged.largest());
        assert!(paged.retained_bytes().unwrap() < memory.retained_bytes().unwrap());
        for (key, pieces) in &streams {
            for coordinates in [&memory, &paged] {
                assert_eq!(
                    coordinates.get(key).unwrap().unwrap().as_ref(),
                    pieces.as_slice()
                );
                assert_eq!(coordinates.count(key), pieces.len());
                let first = pieces[0];
                assert!(coordinates.any_piece(key, |p| *p == first).unwrap());
                let last = *pieces.last().unwrap();
                assert!(coordinates.any_piece(key, |p| *p == last).unwrap());
                assert!(!coordinates.any_piece(key, |p| p.2 == 0).unwrap());
            }
        }
        let absent = StreamKey::unnamed(5000);
        assert!(paged.get(&absent).unwrap().is_none());
        assert_eq!(paged.count(&absent), 0);
        paged.clear();
        assert_eq!(
            directory.closed.load(std::sync::atomic::Ordering::SeqCst),
            directory.made()
        );
        assert!(directory.made() >= 1);
    }
}
