//! The rows of a native report: one [`ObjectReport`] for each object of the
//! volume walk, in the order of the walk. Nothing outside this module holds
//! the rows' storage: a row is lent to a closure and to nothing longer.
//!
//! Where the walk's payer offers working storage, the rows are kept in
//! blocks. They are held in memory, each row under the reservation it
//! came with, as rows always were, while the run has memory to spare
//! (what it cannot do without is under half of what it may hold). When
//! it has not, as a block is closed, the blocks go to a rows file and are
//! read back from it, two at a time. Later blocks stay in RAM when it
//! becomes available again. They go to the file when a reservation the run cannot do
//! without finds no room after every cache was given up
//! ([`crate::evict::register_last_resort`]). A run that has the memory
//! makes no file and is not slowed. Where the payer has no working storage the
//! rows are one vector, as before.
use super::report_memory::{
    ReportMemoryAccountant, ReportMemoryLease, SNAPSHOT_OWNER_BYTES, SpillFile, SpillSource,
    spill_row_bytes,
};
use super::{ObjectReport, directory_pages};
use crate::layout::invalid;
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Serialize, Serializer};
use std::cell::RefCell;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

mod file;

/// A block is closed at this many rows,
const BLOCK_ROWS: usize = 256;
/// or at this many bytes of rows, whichever comes first.
const BLOCK_BYTES: u64 = 2 * 1024 * 1024;
/// What paged rows reserve for themselves: two blocks read back from the
/// file, the file's page and chunk buffers, the list of blocks and the
/// identities of the blocks read back last ([`IDENTITY_WINDOW`]).
const STORE_BYTES: u64 = 16 * 1024 * 1024;
/// The blocks whose identities are kept once read back from the file: at
/// most 64 times 256 rows of 25 bytes, 400 KiB, inside [`STORE_BYTES`].
const IDENTITY_WINDOW: usize = 64;
type BlockIdentities = Arc<Vec<Option<[u8; 24]>>>;

pub struct Rows {
    store: Store,
    directories: Option<Mutex<OwnerOnly<directory_pages::Listing>>>,
}
enum Store {
    Held(Vec<ObjectReport>),
    Paged(Arc<Paged>),
}
impl fmt::Debug for Rows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Rows({})", self.len())
    }
}

type Lease = Box<dyn ReportMemoryLease>;
type BlockRows = Arc<BlockData>;

pub(super) struct BlockData {
    rows: Vec<ObjectReport>,
    // The allocations stay charged even if a reader still holds this block
    // after the store moves it to the spill file.
    _row_leases: Vec<Lease>,
    _slots: Option<Lease>,
}
impl std::ops::Deref for BlockData {
    type Target = [ObjectReport];

    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

fn block_slot_bytes(capacity: usize, lease_heap_bytes: u64) -> u64 {
    let bytes = capacity * std::mem::size_of::<ObjectReport>()
        + std::mem::size_of::<BlockData>()
        + 2 * std::mem::size_of::<usize>();
    (bytes as u64).saturating_add(lease_heap_bytes)
}

struct Paged {
    state: Mutex<State>,
    // The thread that made the rows: the one whose caches are asked back.
    owner: std::thread::ThreadId,
    // When that thread last read a block, on its clock of cache uses.
    used: AtomicU64,
}
struct State {
    count: usize,
    // Closed blocks, in order.
    blocks: Vec<Block>,
    written_blocks: usize,
    // A measured reservation for the first unwritten block, if it had to
    // wait for scratch. Blocks cannot overtake one another.
    next_spill_bound: Option<u64>,
    // The identities of blocks in the file, read back from the block's
    // identity records alone, the one read last at the end. Identities are
    // asked for by index in no order (a link's parent and target, a
    // directory's children), which the rows in the file could answer only
    // by reading a block back for each. (They were all kept in memory, 64
    // bytes a row charged: 128 MiB at two million objects.)
    identity_window: Vec<(usize, BlockIdentities)>,
    // The block being filled, each row with the reservation it came with.
    tail: Vec<ObjectReport>,
    tail_leases: Vec<Lease>,
    tail_slots: Option<Lease>,
    tail_bytes: u64,
    // All rows are in: nothing is pushed any more.
    complete: bool,
    // Blocks read back from the file, the one read last at the end.
    window: Vec<(usize, BlockRows)>,
    // The largest block's bytes the window's reservation covers twice.
    window_block_bytes: u64,
    // Where the rows file is made, when the first block has to go to it.
    source: Box<dyn SpillSource>,
    file: OwnerOnly<FileState>,
    // The file is being written, and a file was made at all.
    writing: bool,
    made: bool,
    // Even the slots alone exceed the walk's admitted RAM. Keep the
    // working file current instead of competing with the reader caches.
    stream_blocks: bool,
    // The source cannot create a spill file (for example its group was
    // sealed). Temporary RAM and storage pressure can clear at the next block.
    refused: bool,
    // Report the first refusal while the phase, path and cause are known.
    reported_refusal: bool,
    // Writing or reading the file failed: every later use says so.
    failed: Option<String>,
    // Dropped after the rows and buffers they pay for.
    codec: Option<Lease>,
    _leases: Vec<Lease>,
}
struct Block {
    first: usize,
    rows: usize,
    bytes: u64,
    // In memory, with what pays for it.
    held: Option<BlockRows>,
}
enum FileState {
    None,
    Writing {
        writer: Box<file::RowsFileWriter>,
        spill: Box<dyn SpillFile>,
        path: PathBuf,
        budget: crate::metadata_pages::PageBudget,
    },
    Reading(Box<file::RowsFileReader>),
    Closed,
}

/// Something only the thread that made it may use: the rows file's writer
/// and reader hold a hash handle and pages that belong to that thread. The
/// rows themselves are read on other threads too, from memory; a block
/// that would have to come from the file is refused there (a pass that
/// reads rows on helper threads pins them first, [`Rows::pin`]).
struct OwnerOnly<T> {
    value: std::mem::ManuallyDrop<T>,
    owner: std::thread::ThreadId,
}
// SAFETY: the value is reached only through `get`, which refuses every
// thread but the one that made it, and is dropped only on that thread.
unsafe impl<T> Send for OwnerOnly<T> {}
// SAFETY: as above; no shared reference to the value is ever handed out.
unsafe impl<T> Sync for OwnerOnly<T> {}
impl<T> OwnerOnly<T> {
    fn new(value: T) -> Self {
        Self {
            value: std::mem::ManuallyDrop::new(value),
            owner: std::thread::current().id(),
        }
    }
    fn get(&mut self) -> io::Result<&mut T> {
        if std::thread::current().id() != self.owner {
            return Err(failed(
                "a block can be written or read back only on the thread that made the rows",
            ));
        }
        Ok(&mut self.value)
    }
}
impl<T> Drop for OwnerOnly<T> {
    fn drop(&mut self) {
        if std::thread::current().id() == self.owner {
            // SAFETY: dropped once, here, on the owning thread.
            unsafe { std::mem::ManuallyDrop::drop(&mut self.value) };
        }
        // On another thread the value is left as it is: its handles belong
        // to the thread that made them.
    }
}

thread_local! {
    // The rows this thread made, as caches it can be asked to give up. The
    // registry of caches holds them weakly; this list is what keeps them.
    static EVICTORS: RefCell<Vec<Rc<Evictor>>> = const { RefCell::new(Vec::new()) };
}
struct Evictor(Weak<Paged>);
impl crate::evict::Evict for Evictor {
    fn evict(&self) -> bool {
        self.0.upgrade().is_some_and(|rows| rows.give_up())
    }
    fn last_used(&self) -> u64 {
        self.0
            .upgrade()
            .map_or(0, |rows| rows.used.load(Ordering::Relaxed))
    }
}

fn failed(error: impl fmt::Display) -> io::Error {
    io::Error::other(format!("the walk's rows file: {error}"))
}

impl State {
    fn take_tail(&mut self) -> (BlockData, u64) {
        (
            BlockData {
                rows: std::mem::take(&mut self.tail),
                _row_leases: std::mem::take(&mut self.tail_leases),
                _slots: self.tail_slots.take(),
            },
            std::mem::take(&mut self.tail_bytes),
        )
    }

    fn check(&self) -> io::Result<()> {
        match &self.failed {
            Some(reason) => Err(failed(reason)),
            None => Ok(()),
        }
    }
    /// Writes every closed block that is in memory and not in the file, in
    /// order. A failure is kept: the rows cannot be used after it.
    fn write_held(&mut self) -> io::Result<std::ops::Range<usize>> {
        let start = self.written_blocks;
        let _timed = (start < self.blocks.len())
            .then(|| crate::perf::scope(crate::perf::Point::RowsSpillWrite));
        let State {
            file,
            blocks,
            written_blocks,
            next_spill_bound,
            ..
        } = self;
        let result = (|| {
            let FileState::Writing { writer, spill, .. } = file.get()? else {
                return Err(io::Error::other("the file is not being written"));
            };
            for (offset, block) in blocks[start..].iter().enumerate() {
                let number = start + offset;
                let Some(rows) = &block.held else {
                    return Err(io::Error::other("a block is neither held nor written"));
                };
                // Avoid serializing twice when there is room for the usual
                // estimate. A tight reservation uses the measured wire size.
                let mut funded = next_spill_bound
                    .unwrap_or_else(|| block.bytes.saturating_mul(8).saturating_add(65536));
                if let Err(error) = spill.extend(funded) {
                    if error.kind() != io::ErrorKind::StorageFull {
                        return Err(error);
                    }
                    if next_spill_bound.is_some() {
                        break;
                    }
                    funded = writer.measured_block_bound(rows)?;
                    *next_spill_bound = Some(funded);
                    if let Err(error) = spill.extend(funded) {
                        if error.kind() == io::ErrorKind::StorageFull {
                            if !self.reported_refusal {
                                eprintln!(
                                    "ReFS walk: block {number}, object {} could not reserve {funded} bytes in {}: {error}",
                                    block.first,
                                    spill.path().display()
                                );
                                self.reported_refusal = true;
                            }
                            break;
                        }
                        return Err(error);
                    }
                }
                let before = writer.projected_file_bytes()?;
                let limit = before
                    .checked_add(funded)
                    .ok_or_else(|| failed("block allocation limit overflow"))?;
                writer.set_file_limit(limit)?;
                writer.write_block(number as u64, rows)?;
                let after = writer.projected_file_bytes()?;
                spill.refund_unwritten(limit - after)?;
                crate::perf::add_call(crate::perf::Point::ReportBlockToScratch);
                crate::perf::add_bytes(crate::perf::Point::ReportBlockToScratch, after - before);
                *written_blocks = number + 1;
                *next_spill_bound = None;
            }
            Ok(start..*written_blocks)
        })();
        if let Err(error) = &result {
            self.failed = Some(error.to_string());
        }
        result
    }

    fn release_written(&mut self, written: std::ops::Range<usize>) -> Vec<BlockRows> {
        self.blocks[written]
            .iter_mut()
            .filter_map(|block| block.held.take())
            .collect()
    }
    /// Makes the rows file, if there is none yet. A refusal is not kept as
    /// a failure: the rows are where they were.
    fn make_file(&mut self) -> io::Result<()> {
        if self.made {
            return Ok(());
        }
        // Only the thread that made the rows writes their file.
        self.file.get()?;
        let mut spill = match self.source.create() {
            Ok(spill) => spill,
            Err(error) => {
                if !self.reported_refusal {
                    eprintln!(
                        "ReFS walk: could not create the rows file after {} objects ({:?}): {error}",
                        self.count,
                        error.kind()
                    );
                    self.reported_refusal = true;
                }
                self.refused = !matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::OutOfMemory
                );
                return Err(error);
            }
        };
        let made: io::Result<FileState> = (|| {
            spill.extend(crate::metadata_pages::Writer::EMPTY_FILE_BYTES)?;
            let path = spill.path().to_owned();
            let budget = spill.page_budget();
            // A file that was reserved has to be closed: if its writer
            // cannot be made, the storage it is in is told so by the file
            // left open.
            let writer = Box::new(file::RowsFileWriter::new(&path, budget)?);
            Ok(FileState::Writing {
                writer,
                spill,
                path,
                budget,
            })
        })();
        match made {
            Ok(state) => *self.file.get()? = state,
            Err(error) => {
                self.failed = Some(error.to_string());
                return Err(error);
            }
        }
        self.writing = true;
        self.made = true;
        Ok(())
    }
    /// Closes the file and opens it for reading. Every block is in it.
    fn finish_file(&mut self) -> io::Result<()> {
        let result = (|| {
            let file = self.file.get()?;
            let FileState::Writing {
                writer,
                spill,
                path,
                budget,
            } = std::mem::replace(file, FileState::Closed)
            else {
                return Err(io::Error::other("the file is not being written"));
            };
            self.writing = false;
            let summary = writer.finish()?;
            // The encoder and its output page have been dropped. A reader
            // needs only the decoder in addition to its usual JSON buffer.
            if let Some(lease) = &mut self.codec {
                lease.shrink_to(file::DECODER_BYTES)?;
            }
            spill.close(&summary.sha256)?;
            crate::perf::add_call(crate::perf::Point::NativeReportSpill);
            crate::perf::add_bytes(crate::perf::Point::NativeReportSpill, summary.bytes);
            *file = FileState::Reading(Box::new(file::RowsFileReader::open(
                &path,
                &summary.sha256,
                budget,
                summary.index,
            )?));
            Ok(())
        })();
        if let Err(error) = &result {
            self.failed = Some(error.to_string());
        }
        result
    }
    fn block_of(&self, index: usize) -> io::Result<usize> {
        if index >= self.count || !self.complete {
            return Err(absent(index, self.count));
        }
        Ok(self.blocks.partition_point(|block| block.first <= index) - 1)
    }
    /// The rows of a closed block: from memory, or read back.
    fn block(&mut self, number: usize) -> io::Result<BlockRows> {
        self.check()?;
        if let Some(rows) = &self.blocks[number].held {
            return Ok(Arc::clone(rows));
        }
        if let Some(at) = self.window.iter().position(|(held, _)| *held == number) {
            let entry = self.window.remove(at);
            let rows = Arc::clone(&entry.1);
            self.window.push(entry);
            return Ok(rows);
        }
        // Not kept as a failure: on its own thread the same block is there.
        self.file.get()?;
        if self.writing {
            if !self.complete {
                return Err(failed("a block was asked for while rows were still added"));
            }
            let written = self.write_held()?;
            drop(self.release_written(written));
            self.finish_file()?;
        }
        if number >= self.written_blocks {
            return Err(failed("a block is in neither memory nor the file"));
        }
        let FileState::Reading(reader) = self.file.get()? else {
            return Err(failed("a block is in neither memory nor the file"));
        };
        if self.window.len() >= 2 {
            self.window.remove(0);
        }
        let rows = match {
            let _timed = crate::perf::scope(crate::perf::Point::RowsSpillRead);
            reader.read_block(number as u64)
        } {
            Ok(rows) => rows,
            Err(error) => {
                self.failed = Some(error.to_string());
                return Err(failed(error));
            }
        };
        if rows.len() != self.blocks[number].rows {
            let reason = "a block came back with another number of rows";
            self.failed = Some(reason.to_owned());
            return Err(failed(reason));
        }
        let rows = Arc::new(BlockData {
            rows,
            _row_leases: Vec::new(),
            _slots: None,
        });
        self.window.push((number, Arc::clone(&rows)));
        Ok(rows)
    }
    /// The identity of the row at `index`, where it is at hand: from its
    /// block in memory, or from the block's identity records in the file.
    /// `None` where the row has none to give; its row says why.
    fn identity(&mut self, index: usize) -> io::Result<Option<[u8; 24]>> {
        self.check()?;
        let number = self.block_of(index)?;
        let at = index - self.blocks[number].first;
        let rows = self.blocks[number]
            .held
            .as_ref()
            .map(Arc::clone)
            .or_else(|| {
                self.window
                    .iter()
                    .find(|(held, _)| *held == number)
                    .map(|(_, rows)| Arc::clone(rows))
            });
        if let Some(rows) = rows {
            return Ok(identity_of(&rows[at]).ok());
        }
        if let Some(place) = self
            .identity_window
            .iter()
            .position(|(held, _)| *held == number)
        {
            let entry = self.identity_window.remove(place);
            let identity = entry.1[at];
            self.identity_window.push(entry);
            return Ok(identity);
        }
        // Not kept as a failure: on its own thread the same block is there.
        self.file.get()?;
        if self.writing {
            if !self.complete {
                return Err(failed(
                    "an identity was asked for while rows were still added",
                ));
            }
            let written = self.write_held()?;
            drop(self.release_written(written));
            self.finish_file()?;
        }
        if number >= self.written_blocks {
            return Err(failed("a block is in neither memory nor the file"));
        }
        let FileState::Reading(reader) = self.file.get()? else {
            return Err(failed("a block is in neither memory nor the file"));
        };
        let identities = match {
            let _timed = crate::perf::scope(crate::perf::Point::RowsSpillRead);
            reader.read_identities(number as u64)
        } {
            Ok(identities) => identities,
            Err(error) => {
                self.failed = Some(error.to_string());
                return Err(failed(error));
            }
        };
        if identities.len() != self.blocks[number].rows {
            let reason = "a block's identities came back with another number of rows";
            self.failed = Some(reason.to_owned());
            return Err(failed(reason));
        }
        let identity = identities[at];
        if self.identity_window.len() >= IDENTITY_WINDOW {
            self.identity_window.remove(0);
        }
        self.identity_window.push((number, Arc::new(identities)));
        Ok(identity)
    }
}

impl Paged {
    fn lock(&self) -> io::Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| failed("its state was left by a thread that panicked"))
    }
    fn touch(&self) {
        if std::thread::current().id() == self.owner {
            self.used.store(crate::evict::now(), Ordering::Relaxed);
        }
    }
    /// A reservation the run needs found no room: the blocks in memory go
    /// to the file. Nothing is reserved here before their memory is back.
    /// After the walk the file is closed here as well, so that no file is
    /// left open when its storage is sealed.
    fn give_up(&self) -> bool {
        // Held by this thread: the rows are in use at this moment.
        let Ok(mut state) = self.state.try_lock() else {
            return false;
        };
        if state.failed.is_some() {
            return false;
        }
        // Blocks that are in the file and still held in memory: their copies
        // go first, and nothing is written for them.
        let in_file = state.written_blocks;
        let copies = state.release_written(0..in_file);
        if !copies.is_empty() {
            drop(copies);
            return true;
        }
        if state.refused
            || (state.made && !state.writing)
            || state.written_blocks == state.blocks.len()
        {
            return false;
        }
        if state.make_file().is_err() {
            return false;
        }
        let Ok(written) = state.write_held() else {
            return false;
        };
        // The rows that are in the file first, then what paid for them.
        let held = state.release_written(written);
        let any = !held.is_empty();
        drop(held);
        if state.complete {
            let _ = state.finish_file();
        }
        any
    }
    fn block(&self, number: usize) -> io::Result<BlockRows> {
        let rows = self.lock()?.block(number)?;
        self.touch();
        Ok(rows)
    }
    // The verification walk can have more bytes per row than capture.
    // Try before gathering the first batch and again at block boundaries
    // if creating the file or funding its codec had to wait. Any earlier
    // raw records stay readable. Never call the payer under the store lock.
    fn fund_encoding<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        payer: &dyn ReportMemoryAccountant,
    ) -> io::Result<MutexGuard<'a, State>> {
        if !state.stream_blocks || state.codec.is_some() || !state.writing {
            return Ok(state);
        }
        let FileState::Writing { writer, .. } = state.file.get()? else {
            return Err(failed("missing report writer before encoding"));
        };
        let bytes = writer.encoding_workspace();
        drop(state);
        let lease = payer.reserve_if_room(bytes);
        let mut state = self.lock()?;
        state.check()?;
        if let Ok(lease) = lease
            && let FileState::Writing { writer, .. } = state.file.get()?
        {
            writer.enable_compression()?;
            state.codec = Some(lease);
        }
        Ok(state)
    }
    /// Closes the block that was being filled. Called with no lock held:
    /// the payer may ask this very store for memory back.
    fn close_block(
        &self,
        payer: &dyn ReportMemoryAccountant,
        rows: BlockData,
        bytes: u64,
    ) -> io::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        // The window holds two blocks read back: it has to cover this one.
        // The spill wire decodes separate snapshot owners. Include them
        // and the growing Vec, with room on both sides of a reallocation.
        let slots = (rows.len() as u64).saturating_mul(3).max(4);
        let read_bytes = bytes
            .saturating_add(slots.saturating_mul(std::mem::size_of::<ObjectReport>() as u64))
            .saturating_add((rows.len() as u64).saturating_mul(2 * SNAPSHOT_OWNER_BYTES));
        let covered = self.lock()?.window_block_bytes;
        if read_bytes > covered {
            let more = payer.reserve((read_bytes - covered).saturating_mul(2))?;
            let mut state = self.lock()?;
            state._leases.push(more);
            state.window_block_bytes = read_bytes;
        }
        // Asked with no lock held, like everything of the payer's.
        let spare = payer.has_memory_to_spare();
        let mut state = self.lock()?;
        state.check()?;
        let first = state.blocks.last().map_or(0, |last| last.first + last.rows);
        let count = rows.len();
        state.blocks.push(Block {
            first,
            rows: count,
            bytes,
            held: Some(Arc::new(rows)),
        });
        let spare = spare && !state.stream_blocks;
        // No memory to spare: the blocks go to the file now, before the
        // run's caches are pressed for the room the rows take. A file the
        // storage refuses leaves them where they are.
        if !spare && !state.writing && !state.refused {
            let _ = state.make_file();
        }
        state.check()?;
        // Re-evaluate each new block even when earlier blocks already spilled.
        if !spare && state.writing {
            let mut state = self.fund_encoding(state, payer)?;
            let written = state.write_held()?;
            let written = state.release_written(written);
            drop(state);
            drop(written);
        } else if spare && state.written_blocks != 0 {
            crate::perf::add_call(crate::perf::Point::ReportBlockInRam);
            crate::perf::add_bytes(crate::perf::Point::ReportBlockInRam, bytes);
        }
        Ok(())
    }
}
impl Drop for Paged {
    fn drop(&mut self) {
        // A working file has to be closed, whatever is in it: left open it
        // breaks the accounting of the storage it is in.
        let Ok(state) = self.state.get_mut() else {
            return;
        };
        if let Ok(file) = state.file.get()
            && let FileState::Writing { writer, spill, .. } =
                std::mem::replace(file, FileState::Closed)
            && let Ok(summary) = writer.finish()
        {
            let _ = spill.close(&summary.sha256);
        }
    }
}

/// Borrowed in-memory view of [`Rows`] when every block is resident (not
/// spilled), allowing lock-free indexed reads during sorting.
pub enum InMemoryRows<'a> {
    Held(&'a [ObjectReport]),
    Paged(MutexGuard<'a, State>),
}
impl InMemoryRows<'_> {
    pub fn get(&self, index: usize) -> Option<&ObjectReport> {
        match self {
            Self::Held(rows) => rows.get(index),
            Self::Paged(state) => {
                let number = state.block_of(index).ok()?;
                let block = state.blocks.get(number)?;
                let held = block.held.as_deref()?;
                held.get(index - block.first)
            }
        }
    }
}

impl Rows {
    /// Whether any block has been spilled to working storage.
    pub fn is_spilled(&self) -> bool {
        match &self.store {
            Store::Held(_) => false,
            Store::Paged(paged) => paged
                .state
                .lock()
                .map_or(true, |state| state.written_blocks > 0),
        }
    }

    /// Returns a lock-holding in-memory view when every block is resident,
    /// avoiding per-element mutex acquisition during O(N log N) sorts.
    pub fn in_memory(&self) -> Option<InMemoryRows<'_>> {
        match &self.store {
            Store::Held(rows) => Some(InMemoryRows::Held(rows)),
            Store::Paged(paged) => {
                let state = paged.state.lock().ok()?;
                if state.complete
                    && state.written_blocks == 0
                    && state.blocks.iter().all(|block| block.held.is_some())
                {
                    Some(InMemoryRows::Paged(state))
                } else {
                    None
                }
            }
        }
    }

    /// No rows and no storage.
    pub(super) fn new() -> Self {
        Self {
            store: Store::Held(Vec::new()),
            directories: None,
        }
    }

    /// Room for exactly the `count` rows a walk will push.
    pub(super) fn with_exact_capacity(count: usize) -> io::Result<Self> {
        let mut rows = Vec::new();
        rows.try_reserve_exact(count).map_err(io::Error::other)?;
        Ok(Self {
            store: Store::Held(rows),
            directories: None,
        })
    }

    /// The rows of a walk that observed all its objects at once, in its
    /// order. The allocation is kept as it is.
    pub(super) fn from_observed(rows: Vec<ObjectReport>) -> Self {
        Self {
            store: Store::Held(rows),
            directories: None,
        }
    }

    /// Rows kept in blocks, with `source` for a file for the blocks that
    /// have no room in memory. Made on the thread that drives the run.
    pub(super) fn paged(
        payer: &dyn ReportMemoryAccountant,
        source: Box<dyn SpillSource>,
    ) -> io::Result<Self> {
        let own = payer.reserve(STORE_BYTES)?;
        let paged = Arc::new(Paged {
            state: Mutex::new(State {
                count: 0,
                blocks: Vec::new(),
                written_blocks: 0,
                next_spill_bound: None,
                identity_window: Vec::new(),
                tail: Vec::new(),
                tail_leases: Vec::new(),
                tail_slots: None,
                tail_bytes: 0,
                complete: false,
                window: Vec::new(),
                window_block_bytes: BLOCK_BYTES,
                source,
                file: OwnerOnly::new(FileState::None),
                writing: false,
                made: false,
                stream_blocks: false,
                refused: false,
                reported_refusal: false,
                failed: None,
                codec: None,
                _leases: vec![own],
            }),
            owner: std::thread::current().id(),
            used: AtomicU64::new(crate::evict::now()),
        });
        let evictor = Rc::new(Evictor(Arc::downgrade(&paged)));
        crate::evict::register_last_resort(&evictor);
        EVICTORS.with(|kept| {
            let mut kept = kept.borrow_mut();
            kept.retain(|evictor| evictor.0.strong_count() != 0);
            kept.push(evictor);
        });
        Ok(Self {
            store: Store::Paged(paged),
            directories: None,
        })
    }

    /// If even the row slots cannot fit, pay for the working file while
    /// the query batches have yet to claim the remaining RAM. Its writer
    /// is covered by STORE_BYTES. Only an actual write failure poisons
    /// the store. A refused reservation still leaves the RAM path open.
    pub(super) fn prepare_walk(
        &self,
        objects: usize,
        ram_bytes: u64,
        payer: &dyn ReportMemoryAccountant,
    ) -> io::Result<()> {
        let Store::Paged(paged) = &self.store else {
            return Ok(());
        };
        let slot_bytes = std::mem::size_of::<ObjectReport>() as u64;
        if objects as u64 > ram_bytes / slot_bytes {
            let mut state = paged.lock()?;
            state.stream_blocks = true;
            let _ = state.make_file();
            state.check()?;
            drop(paged.fund_encoding(state, payer)?);
        }
        Ok(())
    }

    pub(super) fn set_directory_pages(&mut self, directories: Option<directory_pages::Listing>) {
        self.directories = directories.map(|listing| Mutex::new(OwnerOnly::new(listing)));
    }

    pub fn visit_directory(
        &self,
        index: usize,
        visit: impl FnMut(&crate::namespace_layout::Entry) -> io::Result<()>,
    ) -> io::Result<()> {
        self.with(index, |row| self.visit_directory_row(index, row, visit))
    }

    pub(super) fn visit_directory_row(
        &self,
        index: usize,
        row: &ObjectReport,
        mut visit: impl FnMut(&crate::namespace_layout::Entry) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Some(span) = &row.namespace_span {
            if !row.namespace.is_empty() {
                return Err(invalid("mixed inline and paged shadow directory"));
            }
            self.directories
                .as_ref()
                .ok_or_else(|| invalid("paged shadow directory is missing its store"))?
                .try_lock()
                .map_err(|error| {
                    io::Error::other(format!("reading paged shadow directory: {error}"))
                })?
                .get()?
                .visit(index, span, visit)
        } else {
            row.namespace.iter().try_for_each(visit)
        }
    }

    /// Whether the rows are kept in blocks, each row added with its
    /// reservation ([`Self::push_paid`]).
    pub(super) fn in_blocks(&self) -> bool {
        matches!(self.store, Store::Paged(_))
    }

    /// Adds the row of the next index. The storage never grows beyond what
    /// was reserved for it: its memory was paid for at that size.
    pub(super) fn push(&mut self, row: ObjectReport) -> io::Result<()> {
        let Store::Held(rows) = &mut self.store else {
            return Err(invalid("rows in blocks are added with their reservation"));
        };
        if rows.len() == rows.capacity() {
            return Err(invalid(
                "native object slots exceeded their initial reservation",
            ));
        }
        rows.push(row);
        Ok(())
    }

    /// Adds the row of the next index to rows kept in blocks, with the
    /// reservation that pays for it, already shrunk to the row.
    pub(super) fn push_paid(
        &mut self,
        payer: &dyn ReportMemoryAccountant,
        row: ObjectReport,
        lease: Lease,
    ) -> io::Result<()> {
        let Store::Paged(paged) = &self.store else {
            return Err(invalid(
                "rows in one vector are added without a reservation",
            ));
        };
        let bytes = spill_row_bytes(&row)?;
        let capacity = {
            let state = paged.lock()?;
            state.check()?;
            if state.complete {
                return Err(invalid("a row was added after the last"));
            }
            (state.tail.len() == state.tail.capacity())
                .then(|| (2 * state.tail.capacity()).clamp(4, BLOCK_ROWS))
        };
        // Take the whole new allocation before growing the Vec. The old
        // allocation remains charged until reallocation has succeeded.
        let slots = capacity
            .map(|capacity| payer.reserve(block_slot_bytes(capacity, payer.lease_heap_bytes())))
            .transpose()?;
        let closed = {
            let mut state = paged.lock()?;
            state.check()?;
            if let Some(capacity) = capacity {
                let additional = capacity - state.tail.len();
                state
                    .tail
                    .try_reserve_exact(additional)
                    .map_err(io::Error::other)?;
                if state.tail.capacity() != capacity {
                    return Err(invalid(
                        "shadow row slot capacity differs from prepaid allocation",
                    ));
                }
                state.tail_slots = slots;
            }
            state.tail.push(row);
            state.tail_leases.push(lease);
            state.tail_bytes = state.tail_bytes.saturating_add(bytes);
            state.count += 1;
            (state.tail.len() >= BLOCK_ROWS || state.tail_bytes >= BLOCK_BYTES)
                .then(|| state.take_tail())
        };
        match closed {
            Some((rows, bytes)) => paged.close_block(payer, rows, bytes),
            None => Ok(()),
        }
    }

    /// Every row is in. Rows in one vector need nothing done.
    pub(super) fn finish(&mut self, payer: Option<&dyn ReportMemoryAccountant>) -> io::Result<()> {
        let Store::Paged(paged) = &self.store else {
            return Ok(());
        };
        let payer = payer.ok_or_else(|| invalid("rows in blocks have a payer"))?;
        let (rows, bytes) = paged.lock()?.take_tail();
        paged.close_block(payer, rows, bytes)?;
        let spare = payer.has_memory_to_spare();
        let mut state = paged.lock()?;
        state.complete = true;
        // A file that was begun is finished here, with every block that
        // can go to it, and closed before the storage it is in is sealed.
        if state.writing {
            // Every block goes to the file before it is closed, so that one
            // kept in memory can still be given up later (`give_up`). Its
            // memory goes now only where there is none to spare.
            let written = state.write_held()?;
            if !spare || state.stream_blocks {
                drop(state.release_written(written));
            }
            state.finish_file()?;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        match &self.store {
            Store::Held(rows) => rows.len(),
            Store::Paged(paged) => paged.lock().map_or(0, |state| state.count),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The number of row slots held in one vector, which the report's
    /// memory is bound to; none where the rows are in blocks.
    pub(super) fn capacity(&self) -> usize {
        match &self.store {
            Store::Held(rows) => rows.capacity(),
            Store::Paged(_) => 0,
        }
    }

    /// Every row with its index, in ascending order of index. Stops at the
    /// first error and returns it.
    pub fn for_each(
        &self,
        visit: impl FnMut(usize, &ObjectReport) -> io::Result<()>,
    ) -> io::Result<()> {
        self.try_for_each(visit)
    }

    /// [`Self::for_each`] for a visitor with an error type of its own.
    pub fn try_for_each<E: From<io::Error>>(
        &self,
        mut visit: impl FnMut(usize, &ObjectReport) -> Result<(), E>,
    ) -> Result<(), E> {
        match &self.store {
            Store::Held(rows) => {
                for (index, row) in rows.iter().enumerate() {
                    visit(index, row)?;
                }
            }
            Store::Paged(paged) => {
                let blocks = {
                    let state = paged.lock()?;
                    if !state.complete {
                        return Err(failed("rows were read while they were still added").into());
                    }
                    state.blocks.len()
                };
                for number in 0..blocks {
                    // Lent with no lock held: the visitor may ask for rows.
                    let first = paged.lock()?.blocks[number].first;
                    let rows = paged.block(number)?;
                    for (offset, row) in rows.iter().enumerate() {
                        visit(first + offset, row)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// The row at `index`. An index beyond the rows is an error.
    pub fn with<T>(
        &self,
        index: usize,
        read: impl FnOnce(&ObjectReport) -> io::Result<T>,
    ) -> io::Result<T> {
        self.try_with(index, read)
    }

    /// [`Self::with`] for a reader with an error type of its own.
    pub fn try_with<T, E: From<io::Error>>(
        &self,
        index: usize,
        read: impl FnOnce(&ObjectReport) -> Result<T, E>,
    ) -> Result<T, E> {
        match &self.store {
            Store::Held(rows) => {
                let count = rows.len();
                read(rows.get(index).ok_or_else(|| absent(index, count))?)
            }
            Store::Paged(paged) => {
                let (number, first) = {
                    let state = paged.lock()?;
                    let number = state.block_of(index)?;
                    (number, state.blocks[number].first)
                };
                let rows = paged.block(number)?;
                read(&rows[index - first])
            }
        }
    }

    /// The native file identity of the row at `index`: 24 bytes of its
    /// first snapshot. Rows in blocks answer from the block in memory, or
    /// from the block's identity records in the file without its rows,
    /// through a window of the blocks asked for last.
    pub(super) fn identity(&self, index: usize) -> io::Result<[u8; 24]> {
        if let Store::Paged(paged) = &self.store {
            let found = paged.lock()?.identity(index)?;
            paged.touch();
            if let Some(identity) = found {
                return Ok(identity);
            }
        }
        // A row with no identity to give: its row says why.
        self.with(index, identity_of)
    }

    /// The row at `index`, kept at hand for as long as the result lives:
    /// for a pass that reads rows on helper threads, which pins what it
    /// will read while still on the thread that made the rows.
    pub(super) fn pin(&self, index: usize) -> io::Result<Pinned<'_>> {
        match &self.store {
            Store::Held(rows) => {
                let count = rows.len();
                Ok(Pinned::Held(
                    rows.get(index).ok_or_else(|| absent(index, count))?,
                ))
            }
            Store::Paged(paged) => {
                let (number, first) = {
                    let state = paged.lock()?;
                    let number = state.block_of(index)?;
                    (number, state.blocks[number].first)
                };
                Ok(Pinned::Block {
                    rows: paged.block(number)?,
                    at: index - first,
                    block: number,
                })
            }
        }
    }

    /// Records the digest of the default stream of the row at `index`.
    pub(super) fn set_logical_sha256(
        &mut self,
        index: usize,
        digest: Option<String>,
    ) -> io::Result<()> {
        self.change(index, |row| {
            row.logical_sha256 = digest;
            Ok(())
        })
    }

    /// Records the digest of the named stream at `stream`, in the order of
    /// the row's `named_streams`, of the row at `index`.
    pub(super) fn set_named_stream_logical_sha256(
        &mut self,
        index: usize,
        stream: usize,
        digest: Option<String>,
    ) -> io::Result<()> {
        self.change(index, |row| {
            row.named_streams
                .get_mut(stream)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("native report row {index} has no named stream {stream}"),
                    )
                })?
                .logical_sha256 = digest;
            Ok(())
        })
    }

    /// Changes a row in place. Rows in blocks are never changed: a block
    /// may be in working storage at any time.
    fn change(
        &mut self,
        index: usize,
        change: impl FnOnce(&mut ObjectReport) -> io::Result<()>,
    ) -> io::Result<()> {
        match &mut self.store {
            Store::Held(rows) => {
                let count = rows.len();
                change(rows.get_mut(index).ok_or_else(|| absent(index, count))?)
            }
            Store::Paged(_) => {
                let _ = (index, change);
                Err(failed("rows kept in blocks are not changed"))
            }
        }
    }
}

fn identity_of(row: &ObjectReport) -> io::Result<[u8; 24]> {
    super::query_bytes(&row.before, 18, 24)?
        .try_into()
        .map_err(|_| invalid("native file identity length differs"))
}

/// A row kept at hand ([`Rows::pin`]).
pub(super) enum Pinned<'a> {
    Held(&'a ObjectReport),
    Block {
        rows: BlockRows,
        at: usize,
        block: usize,
    },
}
impl Pinned<'_> {
    pub(super) fn row(&self) -> &ObjectReport {
        match self {
            Self::Held(row) => row,
            Self::Block { rows, at, .. } => &rows[*at],
        }
    }
    /// The block that is kept in memory for this row, where rows are in
    /// blocks: a pass pins rows of no more than two blocks at a time, which
    /// is what the rows reserved for blocks read back.
    pub(super) fn block(&self) -> Option<usize> {
        match self {
            Self::Held(_) => None,
            Self::Block { block, .. } => Some(*block),
        }
    }
}

fn absent(index: usize, count: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("native report row {index} was asked of {count} rows"),
    )
}

/// A JSON array of the rows, as the vector of them was.
impl Serialize for Rows {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.store {
            Store::Held(rows) => serializer.collect_seq(rows),
            Store::Paged(_) => {
                let mut sequence = serializer.serialize_seq(Some(self.len()))?;
                let mut inner = None;
                let walked = self.for_each(|index, row| {
                    if inner.is_none()
                        && let Err(error) = sequence.serialize_element(&ReportRow {
                            rows: self,
                            index,
                            row,
                        })
                    {
                        inner = Some(error);
                    }
                    Ok(())
                });
                if let Some(error) = inner {
                    return Err(error);
                }
                walked.map_err(serde::ser::Error::custom)?;
                sequence.end()
            }
        }
    }
}

struct ReportRow<'a> {
    rows: &'a Rows,
    index: usize,
    row: &'a ObjectReport,
}
impl Serialize for ReportRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.row
            .serialize_with_namespace(serializer, &DirectoryEntries(self), false)
    }
}
struct DirectoryEntries<'a>(&'a ReportRow<'a>);
impl Serialize for DirectoryEntries<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let ReportRow { rows, index, row } = self.0;
        let Some(span) = &row.namespace_span else {
            return row.namespace.serialize(serializer);
        };
        let count = usize::try_from(span.entries).map_err(serde::ser::Error::custom)?;
        let mut sequence = serializer.serialize_seq(Some(count))?;
        let mut output_error = None;
        let read = rows.visit_directory_row(*index, row, |entry| {
            sequence.serialize_element(entry).map_err(|error| {
                output_error = Some(error);
                io::Error::other("serializing shadow directory entry")
            })
        });
        if let Some(error) = output_error {
            return Err(error);
        }
        read.map_err(serde::ser::Error::custom)?;
        sequence.end()
    }
}

impl Serialize for ObjectReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.serialize_with_namespace(serializer, &self.namespace, true)
    }
}
impl ObjectReport {
    // Blocks encode private spans. The complete public report streams the
    // same namespace array that an inline-only report would have emitted.
    fn serialize_with_namespace<S: Serializer>(
        &self,
        serializer: S,
        namespace: &impl Serialize,
        include_span: bool,
    ) -> Result<S::Ok, S::Error> {
        let span = self.namespace_span.as_ref().filter(|_| include_span);
        let mut row = serializer.serialize_struct(
            "ObjectReport",
            13 + usize::from(!self.additional_names.is_empty())
                + usize::from(!self.named_streams.is_empty())
                + usize::from(self.sparse.is_some())
                + usize::from(self.cached_validity_pages.is_some())
                + usize::from(self.storage_validity_pages.is_some())
                + usize::from(span.is_some()),
        )?;
        row.serialize_field("components", &self.components)?;
        if !self.additional_names.is_empty() {
            row.serialize_field("additional_names", &self.additional_names)?;
        }
        if !self.named_streams.is_empty() {
            row.serialize_field("named_streams", &self.named_streams)?;
        }
        if self.sparse.is_some() {
            row.serialize_field("sparse", &self.sparse)?;
        }
        row.serialize_field("before", &self.before)?;
        row.serialize_field("after", &self.after)?;
        row.serialize_field("logical_sha256", &self.logical_sha256)?;
        row.serialize_field("retrieval", &self.retrieval)?;
        row.serialize_field("retrieval_page_proof", &self.retrieval_page_proof)?;
        row.serialize_field("resident_data", &self.resident_data)?;
        row.serialize_field("cached_validity", &self.cached_validity)?;
        row.serialize_field("storage_validity", &self.storage_validity)?;
        if self.cached_validity_pages.is_some() {
            row.serialize_field("cached_validity_pages", &self.cached_validity_pages)?;
        }
        if self.storage_validity_pages.is_some() {
            row.serialize_field("storage_validity_pages", &self.storage_validity_pages)?;
        }
        row.serialize_field("integrity", &self.integrity)?;
        row.serialize_field("namespace", namespace)?;
        if let Some(span) = span {
            row.serialize_field("namespace_span", span)?;
        }
        row.serialize_field("source_candidate", &self.source_candidate)?;
        row.serialize_field("streams", &self.streams)?;
        row.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::Snapshot;
    use crate::shadow_native::report_memory::row_bytes;

    fn snapshot() -> Snapshot {
        Snapshot {
            queries: vec![],
            security: vec![],
            security_error: None,
            kernel_security: None,
            extended_attributes: None,
            extended_attributes_error: None,
            reparse: None,
            directory_case_sensitivity: None,
        }
    }

    fn row(name: &str) -> ObjectReport {
        ObjectReport {
            components: vec![name.to_owned()],
            additional_names: vec![],
            named_streams: vec![],
            sparse: None,
            before: snapshot().into(),
            after: snapshot().into(),
            logical_sha256: None,
            retrieval: vec![1, 2, 3],
            retrieval_page_proof: None,
            resident_data: false,
            cached_validity: vec![],
            storage_validity: vec![],
            cached_validity_pages: None,
            storage_validity_pages: None,
            integrity: vec![],
            namespace: vec![],
            namespace_span: None,
            source_candidate: None,
            streams: vec![],
        }
    }

    #[test]
    fn rows_are_the_vector_they_replace() {
        let names = ["a", "b", "c"];
        let plain: Vec<ObjectReport> = names.iter().map(|name| row(name)).collect();
        let mut rows = Rows::with_exact_capacity(names.len()).unwrap();
        for name in names {
            rows.push(row(name)).unwrap();
        }
        assert_eq!((rows.len(), rows.is_empty()), (3, false));
        assert!(Rows::new().is_empty());
        // No row is taken beyond the slots that were reserved.
        if rows.len() == rows.capacity() {
            assert!(rows.push(row("d")).is_err());
        }

        assert_eq!(
            serde_json::to_vec(&rows).unwrap(),
            serde_json::to_vec(&plain).unwrap()
        );
        rows.set_logical_sha256(1, Some("digest".to_owned()))
            .unwrap();
        assert_eq!(
            serde_json::to_value(&rows).unwrap()[1]["logical_sha256"],
            "digest"
        );
        assert!(rows.set_logical_sha256(3, None).is_err());
        assert!(rows.set_named_stream_logical_sha256(0, 0, None).is_err());

        let mut seen = Vec::new();
        rows.for_each(|index, row| {
            seen.push((index, row.components[0].clone()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            seen,
            [
                (0, "a".to_owned()),
                (1, "b".to_owned()),
                (2, "c".to_owned())
            ]
        );
        // The first error ends the walk and is what the walk returns.
        let mut visited = 0;
        let stopped = rows.for_each(|index, _| {
            visited += 1;
            if index == 1 {
                Err(invalid("stop"))
            } else {
                Ok(())
            }
        });
        assert_eq!(
            (visited, stopped.unwrap_err().to_string()),
            (2, "stop".to_owned())
        );

        assert_eq!(
            rows.with(2, |row| Ok(row.components[0].clone())).unwrap(),
            "c"
        );
        let refused = rows.with(3, |_| Ok(())).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
    }

    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// A payer that counts what is reserved and offers one working file in
    /// a directory.
    struct Payer {
        held: Arc<AtomicU64>,
        // Whether the run has memory to spare.
        spare: AtomicBool,
        directory: std::path::PathBuf,
        closed: Arc<AtomicBool>,
    }
    struct Counted(Arc<AtomicU64>, u64);
    impl ReportMemoryLease for Counted {
        fn shrink_to(&mut self, bytes: u64) -> io::Result<()> {
            assert!(bytes <= self.1);
            self.0.fetch_sub(self.1 - bytes, Ordering::SeqCst);
            self.1 = bytes;
            Ok(())
        }
    }
    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::SeqCst);
        }
    }
    impl ReportMemoryAccountant for Payer {
        fn reserve(&self, bytes: u64) -> io::Result<Lease> {
            self.held.fetch_add(bytes, Ordering::SeqCst);
            Ok(Box::new(Counted(Arc::clone(&self.held), bytes)))
        }
        fn reserve_if_room(&self, bytes: u64) -> io::Result<Lease> {
            if self.has_memory_to_spare() {
                self.reserve(bytes)
            } else {
                Err(io::ErrorKind::OutOfMemory.into())
            }
        }
        fn has_memory_to_spare(&self) -> bool {
            self.spare.load(Ordering::SeqCst)
        }
        fn spill_source(&self) -> Option<Box<dyn SpillSource>> {
            Some(Box::new(Source {
                path: self.directory.join("rows.pages"),
                closed: Arc::clone(&self.closed),
                quota: Arc::new(AtomicU64::new(u64::MAX)),
            }))
        }
        fn lease_heap_bytes(&self) -> u64 {
            16
        }
    }
    struct Source {
        path: std::path::PathBuf,
        closed: Arc<AtomicBool>,
        quota: Arc<AtomicU64>,
    }
    impl SpillSource for Source {
        fn create(&self) -> io::Result<Box<dyn SpillFile>> {
            assert!(!self.path.exists(), "one file for the rows");
            Ok(Box::new(File {
                path: self.path.clone(),
                closed: Arc::clone(&self.closed),
                quota: self.quota.clone(),
                funded: 0,
            }))
        }
    }
    struct File {
        path: std::path::PathBuf,
        closed: Arc<AtomicBool>,
        quota: Arc<AtomicU64>,
        funded: u64,
    }
    impl SpillFile for File {
        fn path(&self) -> &std::path::Path {
            &self.path
        }
        fn page_budget(&self) -> crate::metadata_pages::PageBudget {
            crate::metadata_pages::PageBudget {
                max_page_bytes: 4096,
                max_records_per_page: 64,
                max_records: 1 << 20,
                max_pages: 1 << 20,
                max_file_bytes: 1 << 30,
            }
        }
        fn extend(&mut self, bytes: u64) -> io::Result<()> {
            self.funded = self
                .funded
                .checked_add(bytes)
                .filter(|next| *next <= self.quota.load(Ordering::SeqCst))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::StorageFull, "test scratch quota exhausted")
                })?;
            Ok(())
        }
        fn refund_unwritten(&mut self, bytes: u64) -> io::Result<()> {
            self.funded -= bytes;
            Ok(())
        }
        fn close(self: Box<Self>, sha256: &str) -> io::Result<()> {
            assert_eq!(sha256.len(), 64);
            assert!(std::fs::metadata(&self.path)?.len() <= self.funded);
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    fn text(rows: &Rows) -> Vec<String> {
        let mut seen = Vec::new();
        rows.for_each(|index, row| {
            assert_eq!(index, seen.len());
            seen.push(serde_json::to_string(row).unwrap());
            Ok(())
        })
        .unwrap();
        seen
    }

    struct Walk {
        rows: Rows,
        payer: Payer,
        expected: Vec<String>,
        // What the rows' own reservations come to.
        paid: u64,
        _directory: tempfile::TempDir,
    }
    #[test]
    fn paged_directory_preserves_exact_names_and_report_serialization() {
        use crate::namespace_layout::Entry;

        let walk = Walk::new();
        let payer = &walk.payer;
        let mut rows = walk.rows;
        let entries: Vec<_> = (0..129u16)
            .map(|i| Entry {
                file_id: (u128::from(i) + 1).to_le_bytes(),
                name_utf16: vec![0xd800, 0x0061, i],
                attributes: u32::from(i),
            })
            .collect();
        let mut capture = directory_pages::Capture::new(Box::new(Source {
            path: payer.directory.join("directories.pages"),
            closed: Arc::new(AtomicBool::new(false)),
            quota: Arc::new(AtomicU64::new(u64::MAX)),
        }));
        let span = capture
            .write(payer, 0, |write| {
                entries.iter().cloned().try_for_each(write)
            })
            .unwrap();
        let listing = capture.finish().unwrap();
        let mut object = row("wide");
        object.namespace_span = Some(span);
        let mut listing = listing.unwrap();
        assert!(
            listing
                .visit(1, object.namespace_span.as_ref().unwrap(), |_| Ok(()))
                .is_err()
        );
        let lease = payer.reserve(row_bytes(&object).unwrap()).unwrap();
        rows.push_paid(payer, object, lease).unwrap();
        payer.spare.store(false, Ordering::SeqCst);
        rows.finish(Some(payer)).unwrap();
        assert!(payer.directory.join("rows.pages").exists());
        rows.set_directory_pages(Some(listing));
        let mut actual = Vec::new();
        rows.visit_directory(0, |entry| {
            actual.push(entry.clone());
            Ok(())
        })
        .unwrap();
        assert_eq!(actual, entries);
        let output = serde_json::to_value(&rows).unwrap();
        assert!(output[0].get("namespace_span").is_none());
        assert_eq!(
            output[0]["namespace"],
            serde_json::to_value(entries).unwrap()
        );
    }
    impl Walk {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let payer = Payer {
                held: Arc::new(AtomicU64::new(0)),
                spare: AtomicBool::new(true),
                directory: directory.path().to_owned(),
                closed: Arc::new(AtomicBool::new(false)),
            };
            let rows = Rows::paged(&payer, payer.spill_source().unwrap()).unwrap();
            assert!(rows.in_blocks());
            Self {
                rows,
                payer,
                expected: Vec::new(),
                paid: 0,
                _directory: directory,
            }
        }
        fn add(&mut self, count: usize) {
            for _ in 0..count {
                let row = row(&format!("object-{}", self.expected.len()));
                self.expected.push(serde_json::to_string(&row).unwrap());
                let bytes = row_bytes(&row).unwrap();
                self.paid += bytes;
                let lease = self.payer.reserve(bytes).unwrap();
                self.rows.push_paid(&self.payer, row, lease).unwrap();
            }
        }
        fn finish(&mut self) {
            self.rows.finish(Some(&self.payer)).unwrap();
            assert_eq!(self.rows.len(), self.expected.len());
        }
        fn inner(&self) -> Arc<Paged> {
            let Store::Paged(inner) = &self.rows.store else {
                panic!("rows in blocks")
            };
            Arc::clone(inner)
        }
        fn held(&self) -> u64 {
            self.payer.held.load(Ordering::SeqCst)
        }
        fn file(&self) -> bool {
            self.payer.directory.join("rows.pages").exists()
        }
        /// What the rows hold whatever becomes of the blocks.
        fn own(&self) -> u64 {
            STORE_BYTES
        }
    }

    #[test]
    fn a_shared_snapshot_keeps_both_wire_fields_and_pays_for_one_copy() {
        let mut object = row("stable");
        Arc::get_mut(&mut object.before).unwrap().security = vec![9; 512];
        object.after = Arc::clone(&object.before);
        let shared_bytes = row_bytes(&object).unwrap();
        let json = serde_json::to_string(&object).unwrap();
        let decoded: ObjectReport = serde_json::from_str(&json).unwrap();
        assert_eq!(object.before, object.after);
        assert_eq!(object.before, decoded.before);
        assert_eq!(object.after, decoded.after);
        assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
        let spill_bytes = spill_row_bytes(&object).unwrap();
        object.after = Arc::new((*object.before).clone());
        assert_eq!(spill_row_bytes(&object).unwrap(), spill_bytes);
        assert!(row_bytes(&object).unwrap() > shared_bytes + 512);
    }

    #[test]
    fn rows_in_blocks_stay_in_memory_and_make_no_file_while_nothing_asks() {
        let mut walk = Walk::new();
        walk.add(700);
        walk.finish();
        assert!(!walk.file());
        let slots = walk
            .inner()
            .lock()
            .unwrap()
            .blocks
            .iter()
            .map(|block| {
                block_slot_bytes(
                    block.held.as_ref().unwrap().rows.capacity(),
                    walk.payer.lease_heap_bytes(),
                )
            })
            .sum::<u64>();
        assert_eq!(walk.held(), walk.own() + walk.paid + slots);
        assert_eq!(text(&walk.rows), walk.expected);
        assert_eq!(
            walk.rows
                .with(699, |row| Ok(row.components[0].clone()))
                .unwrap(),
            "object-699"
        );
        assert!(walk.rows.with(700, |_| Ok(())).is_err());
        assert_eq!(serde_json::to_string(&walk.rows).unwrap(), {
            format!("[{}]", walk.expected.join(","))
        });
    }

    #[test]
    fn rows_in_blocks_go_to_the_file_as_a_last_resort_after_the_walk() {
        let mut walk = Walk::new();
        walk.add(700);
        walk.finish();
        let inner = walk.inner();
        // No lock is held while a row is lent.
        walk.rows
            .with(5, |_| {
                assert!(inner.state.try_lock().is_ok());
                Ok(())
            })
            .unwrap();
        // A reservation the run needs found no room: every block goes to
        // the file, which is closed at once, and the rows read as before.
        let pinned_before_spill = walk.rows.pin(5).unwrap();
        assert!(inner.give_up());
        assert!(walk.file());
        assert!(walk.payer.closed.load(Ordering::SeqCst));
        assert!(
            walk.held() > walk.own(),
            "the pinned block still owns its reservations"
        );
        assert_eq!(pinned_before_spill.row().components[0], "object-5");
        drop(pinned_before_spill);
        assert_eq!(walk.held(), walk.own());
        assert!(!inner.give_up(), "nothing is left to give up");
        assert_eq!(text(&walk.rows), walk.expected);
        // Out of order, and from inside a walk over the rows.
        for index in [650, 3, 300, 699, 0] {
            let name = walk
                .rows
                .with(index, |row| Ok(row.components[0].clone()))
                .unwrap();
            assert_eq!(name, format!("object-{index}"));
        }
        walk.rows
            .for_each(|index, row| {
                let other = 699 - index;
                walk.rows.with(other, |far| {
                    assert_eq!(far.components[0], format!("object-{other}"));
                    Ok(())
                })?;
                assert_eq!(row.components[0], format!("object-{index}"));
                Ok(())
            })
            .unwrap();
        let pinned = walk.rows.pin(400).unwrap();
        assert_eq!(pinned.row().components[0], "object-400");
        assert!(pinned.block().is_some());
        drop(pinned);
        assert_eq!(walk.held(), walk.own());
        drop(inner);
        drop(walk.rows);
        assert_eq!(walk.payer.held.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rows_in_blocks_go_to_the_file_as_a_last_resort_during_the_walk() {
        let mut walk = Walk::new();
        // Two blocks are closed and in memory, with rows of a third.
        walk.add(600);
        let inner = walk.inner();
        let before = walk.held();
        assert!(inner.give_up());
        assert!(walk.held() < before);
        assert!(walk.file());
        assert!(!inner.give_up(), "nothing is left to give up");
        // Memory is short: the blocks that follow go to the file as they
        // are closed, and at the end of the walk every row is in it.
        walk.payer.spare.store(false, Ordering::SeqCst);
        walk.add(400);
        assert!(!walk.payer.closed.load(Ordering::SeqCst));
        walk.finish();
        assert!(walk.payer.closed.load(Ordering::SeqCst));
        assert_eq!(walk.held(), walk.own());
        assert_eq!(text(&walk.rows), walk.expected);
    }

    #[test]
    fn rows_in_blocks_go_to_the_file_when_the_run_has_no_memory_to_spare() {
        let mut walk = Walk::new();
        // Two blocks close while there is memory to spare: no file.
        walk.add(600);
        assert!(!walk.file());
        // The run needs more than half of what it may hold: the next block
        // to close takes every block to the file, and so do those after.
        walk.payer.spare.store(false, Ordering::SeqCst);
        let before = walk.held();
        walk.add(300);
        assert!(walk.file());
        assert!(walk.held() < before);
        walk.payer.spare.store(true, Ordering::SeqCst);
        walk.add(300);
        walk.finish();
        assert!(walk.payer.closed.load(Ordering::SeqCst));
        assert!(walk.held() > walk.own());
        assert!(
            walk.inner()
                .lock()
                .unwrap()
                .blocks
                .last()
                .unwrap()
                .held
                .is_some()
        );
        assert_eq!(text(&walk.rows), walk.expected);
    }

    #[test]
    fn rows_in_blocks_are_not_changed() {
        let mut walk = Walk::new();
        walk.add(700);
        walk.finish();
        assert!(
            walk.rows
                .set_logical_sha256(300, Some("digest".to_owned()))
                .is_err()
        );
        assert!(
            walk.rows
                .set_named_stream_logical_sha256(300, 0, None)
                .is_err()
        );
    }

    #[test]
    fn an_oversized_walk_funds_its_file_before_the_first_batch_and_keeps_it_current() {
        let mut walk = Walk::new();
        let count = BLOCK_ROWS * 2 + 13;
        let slots = count as u64 * std::mem::size_of::<ObjectReport>() as u64;
        walk.rows.prepare_walk(count, slots, &walk.payer).unwrap();
        assert!(!walk.file(), "a walk that fits keeps the lazy file policy");
        walk.rows
            .prepare_walk(count, slots - 1, &walk.payer)
            .unwrap();
        assert!(walk.file());
        let writing = walk.held();
        assert!(writing > walk.own() + file::DECODER_BYTES);
        walk.add(BLOCK_ROWS);
        assert_eq!(walk.held(), writing);
        assert!(walk.rows.is_spilled());
        walk.add(count - BLOCK_ROWS);
        walk.finish();
        assert!(walk.payer.closed.load(Ordering::SeqCst));
        assert_eq!(walk.held(), walk.own() + file::DECODER_BYTES);
        assert_eq!(text(&walk.rows), walk.expected);
    }

    #[test]
    fn an_oversized_walk_uses_its_wire_quota_without_retaining_a_growing_suffix() {
        let count = 4 * BLOCK_ROWS;
        // Enough for the encoded blocks including all the identity records,
        // but less than the first block of uncompressed JSON.
        let quota = BLOCK_ROWS as u64 * serde_json::to_vec(&row("object-0")).unwrap().len() as u64;
        let mut walk = Walk::new();
        walk.rows = Rows::paged(
            &walk.payer,
            Box::new(Source {
                path: walk.payer.directory.join("rows.pages"),
                closed: Arc::clone(&walk.payer.closed),
                quota: Arc::new(AtomicU64::new(quota)),
            }),
        )
        .unwrap();
        walk.rows.prepare_walk(count, 1, &walk.payer).unwrap();
        let writing = walk.held();
        for block in 1..=4 {
            walk.add(BLOCK_ROWS);
            assert_eq!(walk.inner().lock().unwrap().written_blocks, block);
            assert_eq!(walk.held(), writing);
        }
        assert!(
            walk.expected[..BLOCK_ROWS]
                .iter()
                .map(String::len)
                .sum::<usize>()
                > quota as usize
        );
        walk.finish();
        assert!(
            std::fs::metadata(walk.payer.directory.join("rows.pages"))
                .unwrap()
                .len()
                <= quota
        );
        assert_eq!(text(&walk.rows), walk.expected);
        drop(walk.rows);
        assert_eq!(walk.payer.held.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_oversized_walk_can_still_spill_raw_chunks_without_a_codec_lease() {
        let mut walk = Walk::new();
        walk.payer.spare.store(false, Ordering::SeqCst);
        walk.rows.prepare_walk(BLOCK_ROWS, 1, &walk.payer).unwrap();
        walk.add(BLOCK_ROWS);
        walk.finish();
        assert_eq!(walk.held(), walk.own());
        assert_eq!(walk.inner().lock().unwrap().written_blocks, 1);
        assert_eq!(text(&walk.rows), walk.expected);
    }

    #[test]
    fn a_returned_codec_lease_can_follow_an_uncompressed_block() {
        let mut walk = Walk::new();
        walk.payer.spare.store(false, Ordering::SeqCst);
        walk.rows
            .prepare_walk(2 * BLOCK_ROWS, 1, &walk.payer)
            .unwrap();
        walk.add(BLOCK_ROWS);
        assert_eq!(walk.held(), walk.own());
        walk.payer.spare.store(true, Ordering::SeqCst);
        walk.add(BLOCK_ROWS);
        walk.finish();
        assert_eq!(walk.held(), walk.own() + file::DECODER_BYTES);
        assert_eq!(walk.inner().lock().unwrap().written_blocks, 2);
        assert_eq!(text(&walk.rows), walk.expected);
    }

    #[test]
    fn a_failed_writer_cannot_be_mistaken_for_a_temporary_create_refusal() {
        let mut walk = Walk::new();
        walk.rows = Rows::paged(
            &walk.payer,
            Box::new(Source {
                path: walk.payer.directory.join("rows.pages"),
                closed: Arc::clone(&walk.payer.closed),
                quota: Arc::new(AtomicU64::new(0)),
            }),
        )
        .unwrap();
        let err = walk.rows.prepare_walk(1, 0, &walk.payer).unwrap_err();
        assert!(err.to_string().contains("test scratch quota exhausted"));
        assert!(walk.inner().lock().unwrap().check().is_err());
        assert!(!walk.inner().give_up());
        assert!(!walk.payer.closed.load(Ordering::SeqCst));
    }

    #[test]
    fn a_temporary_registry_refusal_does_not_pin_all_later_rows() {
        struct RefuseOnce {
            refused: AtomicBool,
            source: Box<dyn SpillSource>,
        }
        impl SpillSource for RefuseOnce {
            fn create(&self) -> io::Result<Box<dyn SpillFile>> {
                if !self.refused.swap(true, Ordering::SeqCst) {
                    return Err(io::Error::new(io::ErrorKind::OutOfMemory, "registry full"));
                }
                self.source.create()
            }
        }
        for eviction in [false, true] {
            let mut walk = Walk::new();
            walk.rows = Rows::paged(
                &walk.payer,
                Box::new(RefuseOnce {
                    refused: AtomicBool::new(false),
                    source: walk.payer.spill_source().unwrap(),
                }),
            )
            .unwrap();
            walk.payer.spare.store(false, Ordering::SeqCst);
            walk.add(BLOCK_ROWS);
            assert!(!walk.file());
            if eviction {
                assert!(walk.inner().give_up());
            }
            walk.add(BLOCK_ROWS + 3);
            assert!(walk.file());
            walk.finish();
            assert_eq!(walk.held(), walk.own());
            assert_eq!(text(&walk.rows), walk.expected);
        }
    }

    #[test]
    fn rows_in_blocks_stay_in_memory_where_no_file_can_be_made() {
        struct NoFile;
        impl SpillSource for NoFile {
            fn create(&self) -> io::Result<Box<dyn SpillFile>> {
                Err(io::Error::other("the storage takes no new file"))
            }
        }
        let mut walk = Walk::new();
        walk.rows = Rows::paged(&walk.payer, Box::new(NoFile)).unwrap();
        walk.add(700);
        walk.finish();
        let inner = walk.inner();
        assert!(!inner.give_up());
        assert!(!walk.file());
        assert_eq!(text(&walk.rows), walk.expected);
        // The first rows made for `walk` reserved their own 16 MiB too.
        drop(inner);
        drop(walk.rows);
        assert_eq!(walk.payer.held.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_small_scratch_quota_pays_for_wire_bytes_and_keeps_the_unwritten_suffix() {
        let count = 3 * BLOCK_ROWS;
        for paid_blocks in [1, 3] {
            let json_bytes: u64 = (0..paid_blocks * BLOCK_ROWS)
                .map(|index| {
                    serde_json::to_vec(&row(&format!("object-{index}")))
                        .unwrap()
                        .len() as u64
                        + 1
                })
                .sum();
            let quota = json_bytes + json_bytes / 10 + 4096;
            let mut walk = Walk::new();
            walk.rows = Rows::paged(
                &walk.payer,
                Box::new(Source {
                    path: walk.payer.directory.join("rows.pages"),
                    closed: Arc::clone(&walk.payer.closed),
                    quota: Arc::new(AtomicU64::new(quota)),
                }),
            )
            .unwrap();
            walk.payer.spare.store(false, Ordering::SeqCst);
            walk.add(count);
            walk.finish();
            assert_eq!(walk.inner().lock().unwrap().written_blocks, paid_blocks);
            assert!(walk.payer.closed.load(Ordering::SeqCst));
            assert_eq!(text(&walk.rows), walk.expected);
        }
    }

    #[test]
    fn blocks_change_backing_as_scratch_and_ram_return() {
        let mut walk = Walk::new();
        let quota = Arc::new(AtomicU64::new(4096));
        walk.rows = Rows::paged(
            &walk.payer,
            Box::new(Source {
                path: walk.payer.directory.join("changing.pages"),
                closed: walk.payer.closed.clone(),
                quota: quota.clone(),
            }),
        )
        .unwrap();
        walk.payer.spare.store(false, Ordering::SeqCst);
        walk.add(BLOCK_ROWS);
        assert_eq!(walk.inner().lock().unwrap().written_blocks, 0);
        quota.store(u64::MAX, Ordering::SeqCst);
        walk.add(BLOCK_ROWS);
        let written = walk.inner().lock().unwrap().written_blocks;
        assert!(written >= 2);
        walk.payer.spare.store(true, Ordering::SeqCst);
        walk.add(BLOCK_ROWS);
        walk.finish();
        // Every block goes to the file when the rows are finished, so that
        // one kept in memory can still be given up later (#344); the block
        // added while memory was spare keeps its copy in memory.
        let paged = walk.inner();
        let state = paged.lock().unwrap();
        assert_eq!(state.written_blocks, state.blocks.len());
        assert!(state.written_blocks > written);
        assert!(state.blocks.last().unwrap().held.is_some());
        drop(state);
        drop(paged);
        assert_eq!(text(&walk.rows), walk.expected);
    }

    #[test]
    fn the_last_resort_is_asked_through_the_thread_s_registry() {
        let mut walk = Walk::new();
        walk.add(700);
        walk.finish();
        // Other tests' rows on this thread are gone; these are asked.
        assert!(crate::evict::give_up_last_resort());
        assert!(walk.file());
        assert_eq!(walk.held(), walk.own());
        assert_eq!(text(&walk.rows), walk.expected);
    }
}
