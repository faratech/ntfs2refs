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
//! the run's memory has room for, the one used longest ago closed first.
//!
//! A closed placeholder is opened again by its 128-bit file ID, with the
//! access, flags and sharing it was made with, and held to the volume
//! serial number, file ID, path and length it was made with
//! ([`unwritten::PrivatePlaceholder::reopen_by_id`]). A failure of that
//! check, or of working storage, ends every later use of the placeholders:
//! the tree is unusable from then on, as after any other identity failure.
//!
//! What is never closed: a named stream's placeholder (a file ID opens the
//! file's unnamed stream) and a carrier (it is retired through its handle);
//! a placeholder an observation holds ([`Held`]); and those of a batch on
//! the calling thread ([`Placeholders::batch_mut`]). A move is made and
//! recorded within one call on an open placeholder, so no file is closed
//! between a submitted move and the record of its result. A tree without a
//! payer, or one whose shadow root could not be held, closes nothing.
use super::*;
use crate::shadow_native::report_memory::{
    ReportMemoryAccountant, ReportMemoryLease, SpillFile, SpillSource,
};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::sync::{Arc, Mutex, MutexGuard};
use unwritten::{PlaceholderState, PrivatePlaceholder};

/// An open placeholder as a reader holds it: it is not closed while held.
pub(super) type Held = Arc<PrivatePlaceholder>;
type Lease = Box<dyn ReportMemoryLease>;

/// A stream that has no record in working storage yet: its placeholder has
/// been open since it was made.
const NOT_WRITTEN: u64 = u64::MAX;
/// What an open handle on the shadow takes beside the placeholder in this
/// process's memory: the kernel's file object and context blocks and the
/// handle table's entry. Charged with every open placeholder.
const HANDLE_BYTES: u64 = 4096;
/// The least a record store in memory grows by at a time.
const MEMORY_LOG_STEP: u64 = 1024 * 1024;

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

/// Where closed placeholders' records are: a working file of the payer's
/// for as long as its storage grants room, and memory for the rest (a
/// record in memory has [`IN_MEMORY`] in its place).
#[derive(Default)]
struct Log {
    // Made with the first record; `None` where the payer offers no storage.
    file: Option<FileLog>,
    file_tried: bool,
    memory: Vec<u8>,
    leases: Vec<Lease>,
    reserved: u64,
}
struct FileLog {
    file: File,
    spill: Option<Box<dyn SpillFile>>,
    end: u64,
    // The storage refused more room: later records go to memory.
    refused: bool,
}
/// The place of a record kept in memory carries this bit.
const IN_MEMORY: u64 = 1 << 62;

struct Window {
    // Where each stream's latest record is, in the order of `keys`.
    records: Vec<u64>,
    open: BTreeMap<StreamKey, Slot>,
    // The closable open placeholders, the one used longest ago first.
    order: BTreeMap<u64, StreamKey>,
    clock: u64,
    batch: Vec<StreamKey>,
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

pub(super) struct Placeholders {
    keys: Vec<Key>,
    names: Vec<Vec<u16>>,
    window: Mutex<Window>,
    payer: Option<Arc<dyn ReportMemoryAccountant>>,
    reopen: Option<Reopen>,
    spill: Option<Box<dyn SpillSource>>,
}

/// The parts of [`Placeholders`] outside its lock, borrowed beside it.
struct Parts<'a> {
    keys: &'a [Key],
    names: &'a [Vec<u16>],
    payer: Option<&'a Arc<dyn ReportMemoryAccountant>>,
    reopen: Option<&'a Reopen>,
    spill: Option<&'a dyn SpillSource>,
}

fn poisoned_lock() -> io::Error {
    invalid("private placeholder window lock poisoned")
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
            .and_then(|n| {
                n.checked_add(self.payer.map_or(0, |payer| payer.lease_heap_bytes()))
            })
            .ok_or_else(|| invalid("private placeholder window RAM overflow"))
    }

    /// The lease of a placeholder about to be held open.
    ///
    /// The window grows while the run has memory to spare: a closable
    /// placeholder is then held as spare memory, which the ledger grants
    /// only while room stays for what the run cannot do without. Where it
    /// refuses, the placeholder used longest ago is closed to make way for
    /// this one, and where the run is short of memory (what it cannot do
    /// without is half of what it may hold) a second one is closed too, so
    /// the window shrinks as the run needs its memory. A placeholder that
    /// cannot be closed, or one for which nothing could be closed, is
    /// memory the run cannot do without.
    fn lease(&self, window: &mut Window, bytes: u64, closable: bool) -> io::Result<Option<Lease>> {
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
        payer.reserve(bytes).map(Some)
    }

    /// Closes the placeholder used longest ago that nothing holds, and
    /// writes its state. `false` where every open one is held.
    fn close_one(&self, window: &mut Window) -> io::Result<bool> {
        let mut chosen = None;
        for (&used, key) in &window.order {
            let slot = &window.open[key];
            if !slot.batch
                && Arc::strong_count(&slot.file) == 1
                && Arc::strong_count(&slot.pins) == 1
            {
                chosen = Some(used);
                break;
            }
        }
        let Some(used) = chosen else {
            return Ok(false);
        };
        let key = window.order.remove(&used).expect("chosen open placeholder");
        let slot = window.open.remove(&key).expect("chosen open placeholder");
        let Ok(file) = Arc::try_unwrap(slot.file) else {
            return Err(invalid("closed placeholder is still held"));
        };
        let position = self
            .position(&key)
            .map_err(|_| invalid("open placeholder has no stream"))?;
        let state = file.into_state();
        if !slot.dirty && window.records[position] != NOT_WRITTEN {
            drop(slot._lease);
            return Ok(true);
        }
        let offset = self.write(window, &state).map_err(|error| {
            let message = format!(
                "private placeholder of object {}, path {:?}: writing its state to working \
                 storage when its file was closed failed: {error}",
                key.object_index, state.path
            );
            window.failed.get_or_insert_with(|| message.clone());
            io::Error::new(error.kind(), message)
        })?;
        window.records[position] = offset;
        drop(slot._lease);
        Ok(true)
    }

    /// Appends the record of `state` and says where it is.
    fn write(&self, window: &mut Window, state: &PlaceholderState) -> io::Result<u64> {
        let mut body = Vec::new();
        state.encode(&mut body)?;
        let length = u32::try_from(body.len())
            .map_err(|_| invalid("placeholder record exceeds four gigabytes"))?;
        let mut record = Vec::with_capacity(body.len() + 12);
        record.extend_from_slice(&length.to_le_bytes());
        record.extend_from_slice(&body);
        record.extend_from_slice(&xxhash_rust::xxh3::xxh3_64(&body).to_le_bytes());
        let log = &mut window.log;
        if !log.file_tried {
            log.file_tried = true;
            log.file = self.make_file()?;
        }
        if let Some(file) = log.file.as_mut().filter(|file| !file.refused) {
            let room = match file.spill.as_mut() {
                Some(spill) => spill.extend(record.len() as u64),
                None => Ok(()),
            };
            match room {
                Ok(()) => {
                    let offset = file.end;
                    if offset.checked_add(record.len() as u64).is_none_or(|end| end >= IN_MEMORY) {
                        return Err(invalid("placeholder record file exceeds its address space"));
                    }
                    write_at(&file.file, offset, &record)?;
                    file.end += record.len() as u64;
                    return Ok(offset);
                }
                // The working storage has no more room: what is written
                // from here on is kept in memory, paid for as it is.
                Err(_) => file.refused = true,
            }
        }
        let offset = log.memory.len() as u64;
        let needed = offset + record.len() as u64;
        if needed > log.reserved {
            let more = (needed - log.reserved)
                .max(MEMORY_LOG_STEP)
                .max(log.reserved);
            if let Some(payer) = self.payer {
                log.leases.push(payer.reserve(more)?);
            }
            log.memory
                .try_reserve_exact(more as usize)
                .map_err(io::Error::other)?;
            log.reserved += more;
        }
        log.memory.extend_from_slice(&record);
        Ok(IN_MEMORY | offset)
    }

    /// The working file of the records, where the payer offers storage.
    fn make_file(&self) -> io::Result<Option<FileLog>> {
        let Some(source) = self.spill else {
            return Ok(None);
        };
        let Ok(spill) = source.create() else {
            return Ok(None);
        };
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
        Ok(Some(FileLog {
            file,
            spill: Some(spill),
            end: 0,
            refused: false,
        }))
    }

    /// The state the record at `offset` holds.
    fn read(&self, window: &Window, offset: u64) -> io::Result<PlaceholderState> {
        let damaged = || invalid("placeholder record in working storage is damaged");
        let log = &window.log;
        let body = if offset & IN_MEMORY != 0 {
            let start = usize::try_from(offset & !IN_MEMORY).map_err(|_| damaged())?;
            let bytes = &log.memory;
            let length = bytes
                .get(start..start + 4)
                .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize)
                .ok_or_else(damaged)?;
            let body = bytes
                .get(start + 4..start + 4 + length)
                .ok_or_else(damaged)?;
            let sum = bytes
                .get(start + 4 + length..start + 12 + length)
                .ok_or_else(damaged)?;
            if xxhash_rust::xxh3::xxh3_64(body).to_le_bytes() != sum {
                return Err(damaged());
            }
            return PlaceholderState::decode(body, self.payer);
        } else {
            let file = log.file.as_ref().ok_or_else(damaged)?;
            let mut length = [0u8; 4];
            if offset.checked_add(4).is_none_or(|n| n > file.end) {
                return Err(damaged());
            }
            read_at(&file.file, offset, &mut length)?;
            let length = u32::from_le_bytes(length) as u64;
            if (offset + 12).checked_add(length).is_none_or(|n| n > file.end) {
                return Err(damaged());
            }
            let mut body = vec![0u8; length as usize + 8];
            read_at(&file.file, offset + 4, &mut body)?;
            body
        };
        let (body, sum) = body.split_at(body.len() - 8);
        if xxhash_rust::xxh3::xxh3_64(body).to_le_bytes() != sum {
            return Err(damaged());
        }
        PlaceholderState::decode(body, self.payer)
    }

    /// The open placeholder of `key`, opened again where it was closed;
    /// `None` where the tree has no placeholder for it. With `batch` it is
    /// held open for the calling thread's batch.
    fn load(&self, window: &mut Window, key: &StreamKey, batch: bool) -> io::Result<Option<Held>> {
        if let Some(message) = &window.failed {
            return Err(invalid(&format!(
                "the private placeholders are unusable after an earlier failure: {message}"
            )));
        }
        if window.open.contains_key(key) {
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
            return Ok(None);
        };
        let offset = window.records[position];
        let reopen = self.reopen.ok_or_else(|| {
            invalid("a closed private placeholder cannot be opened without its shadow root")
        })?;
        if offset == NOT_WRITTEN {
            return Err(invalid(&format!(
                "private placeholder of object {} is neither open nor recorded",
                key.object_index
            )));
        }
        let state = self.read(window, offset).map_err(|error| {
            let message = format!(
                "private placeholder of object {}: reading its state from working storage \
                 failed: {error}",
                key.object_index
            );
            window.failed.get_or_insert_with(|| message.clone());
            io::Error::new(error.kind(), message)
        })?;
        let bytes = self.open_bytes(&state, key)?;
        let lease = self.lease(window, bytes, true)?;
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
                if let Ok(mut state) = self.read(window, offset) {
                    state.poison();
                    if let Ok(poisoned) = self.write(window, &state) {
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
            window: Mutex::new(Window {
                records: Vec::new(),
                open: BTreeMap::new(),
                order: BTreeMap::new(),
                clock: 0,
                batch: Vec::new(),
                log: Log::default(),
                failed: None,
            }),
            payer,
            reopen: None,
            spill,
        }
    }

    /// Lets placeholders be closed: `volume` is the shadow volume they are
    /// opened again on, `shadow_volume` its GUID path (`\\?\Volume{...}`).
    /// Only where there is a payer for what is held open.
    pub(super) fn bind(&mut self, volume: &File, shadow_volume: &str) -> io::Result<()> {
        if self.payer.is_none() || self.reopen.is_some() {
            return Ok(());
        }
        let root =
            crate::file_storage::HeldVolumeRoot::open(&format!("{shadow_volume}\\")).map_err(
                |error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "private placeholders: the shadow root {shadow_volume:?} could not \
                             be held for reopening closed files: {error}"
                        ),
                    )
                },
            )?;
        self.reopen = Some(Reopen {
            volume: volume.try_clone()?,
            root,
        });
        Ok(())
    }

    fn parts_and_window(&mut self) -> (Parts<'_>, &mut Window) {
        let window = self.window.get_mut().unwrap_or_else(|p| p.into_inner());
        (
            Parts {
                keys: &self.keys,
                names: &self.names,
                payer: self.payer.as_ref(),
                reopen: self.reopen.as_ref(),
                spill: self.spill.as_deref(),
            },
            window,
        )
    }
    fn parts(&self) -> io::Result<(Parts<'_>, MutexGuard<'_, Window>)> {
        let window = self.window.lock().map_err(|_| poisoned_lock())?;
        Ok((
            Parts {
                keys: &self.keys,
                names: &self.names,
                payer: self.payer.as_ref(),
                reopen: self.reopen.as_ref(),
                spill: self.spill.as_deref(),
            },
            window,
        ))
    }

    pub(super) fn len(&self) -> usize {
        self.keys.len()
    }
    pub(super) fn contains_key(&self, key: &StreamKey) -> bool {
        self.view().position(key).is_ok()
    }
    fn view(&self) -> Parts<'_> {
        Parts {
            keys: &self.keys,
            names: &self.names,
            payer: self.payer.as_ref(),
            reopen: self.reopen.as_ref(),
            spill: self.spill.as_deref(),
        }
    }
    /// Every stream with a placeholder, in key order.
    pub(super) fn keys(&self) -> impl Iterator<Item = StreamKey> + '_ {
        let view = self.view();
        self.keys.iter().map(move |key| view.key_of(*key))
    }
    /// The streams of object `index` with a placeholder, in key order.
    pub(super) fn object_keys(&self, index: usize) -> Vec<StreamKey> {
        let view = self.view();
        let Ok(object) = u32::try_from(index) else {
            return Vec::new();
        };
        let start = self.keys.partition_point(|key| key.object < object);
        self.keys[start..]
            .iter()
            .take_while(|key| key.object == object)
            .map(|key| view.key_of(*key))
            .collect()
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
        self.window
            .lock()
            .map_or(self.keys.len(), |window| window.open.len())
    }

    /// Adds the placeholder of a stream that has none yet, open.
    pub(super) fn insert(&mut self, key: StreamKey, file: PrivatePlaceholder) -> io::Result<()> {
        let object = u32::try_from(key.object_index)
            .map_err(|_| invalid("private placeholder object index exceeds 32 bits"))?;
        let closable = key.name_utf16.is_empty() && !file.is_carrier();
        let position = match self.view().position(&key) {
            Ok(_) => {
                return Err(invalid(&format!(
                    "private placeholder of object {} is made twice",
                    key.object_index
                )));
            }
            Err(position) => position,
        };
        let (parts, window) = self.parts_and_window();
        if let Some(message) = &window.failed {
            return Err(invalid(&format!(
                "the private placeholders are unusable after an earlier failure: {message}"
            )));
        }
        let bytes = parts.open_bytes(&file, &key)?;
        let lease = parts.lease(window, bytes, closable)?;
        // Closing one may have moved nothing in the key order: records of
        // other streams keep their places.
        let name = if key.name_utf16.is_empty() {
            0
        } else {
            self.names.push(key.name_utf16.clone());
            u32::try_from(self.names.len())
                .map_err(|_| invalid("private named stream count exceeds 32 bits"))?
        };
        self.keys.insert(position, Key { object, name });
        let window = self.window.get_mut().unwrap_or_else(|p| p.into_inner());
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
        let (parts, mut window) = self.parts()?;
        parts.load(&mut window, key, false)
    }

    /// A pin that keeps the placeholder of `key` open while a duplicate of
    /// its handle lives, without keeping it from being changed.
    pub(super) fn pin(&self, key: &StreamKey) -> io::Result<Option<Arc<()>>> {
        let (parts, mut window) = self.parts()?;
        if parts.load(&mut window, key, false)?.is_none() {
            return Ok(None);
        }
        Ok(window.open.get(key).map(|slot| Arc::clone(&slot.pins)))
    }

    /// The open placeholder of `key` to change, opened again where it was
    /// closed, or `None` where the tree has none.
    pub(super) fn get_mut(&mut self, key: &StreamKey) -> io::Result<Option<&mut PrivatePlaceholder>> {
        let (parts, window) = self.parts_and_window();
        if parts.load(window, key, false)?.is_none() {
            return Ok(None);
        }
        let slot = window.open.get_mut(key).expect("loaded placeholder");
        slot.dirty = true;
        let path = slot.file.path.clone();
        Arc::get_mut(&mut slot.file).map(Some).ok_or_else(|| {
            invalid(&format!(
                "private placeholder of object {}, path {path:?}, is held by an observation \
                 while it is to be changed",
                key.object_index
            ))
        })
    }

    /// Takes the placeholder of `key` out of the tree, open.
    pub(super) fn remove(&mut self, key: &StreamKey) -> io::Result<Option<PrivatePlaceholder>> {
        let (parts, window) = self.parts_and_window();
        let Ok(position) = parts.position(key) else {
            return Ok(None);
        };
        drop(parts.load(window, key, false)?);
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
        self.keys.remove(position);
        Ok(Some(file))
    }

    /// Closes and drops every placeholder, and gives the records' working file back to its storage, checked.
    pub(super) fn clear(&mut self) -> io::Result<()> {
        let window = self.window.get_mut().unwrap_or_else(|p| p.into_inner());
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

    /// `change` for every placeholder in key order, each open while it is
    /// changed.
    pub(super) fn for_each_mut(
        &mut self,
        mut change: impl FnMut(&StreamKey, &mut PrivatePlaceholder) -> io::Result<()>,
    ) -> io::Result<()> {
        for position in 0..self.keys.len() {
            let key = self.view().key_of(self.keys[position]);
            let file = self
                .get_mut(&key)?
                .ok_or_else(|| invalid("private placeholder vanished while visited"))?;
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

    /// `observe` for the state of every placeholder in key order, without
    /// opening a closed one.
    pub(super) fn for_each_state(
        &self,
        mut observe: impl FnMut(&StreamKey, &PlaceholderState) -> io::Result<()>,
    ) -> io::Result<()> {
        let (parts, window) = self.parts()?;
        if let Some(message) = &window.failed {
            return Err(invalid(&format!(
                "the private placeholders are unusable after an earlier failure: {message}"
            )));
        }
        for (position, key) in parts.keys.iter().enumerate() {
            let key = parts.key_of(*key);
            if let Some(slot) = window.open.get(&key) {
                observe(&key, &slot.file)?;
            } else {
                let state = parts.read(&window, window.records[position])?;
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
        let (parts, window) = self.parts_and_window();
        if let Some(message) = &window.failed {
            return Err(invalid(&format!(
                "the private placeholders are unusable after an earlier failure: {message}"
            )));
        }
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
                let mut state = parts.read(window, window.records[position])?;
                change(&key, &mut state, false)?;
                window.records[position] = parts.write(window, &state)?;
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
        let (parts, window) = self.parts_and_window();
        for key in keys {
            if parts.load(window, key, true)?.is_none() {
                return Err(invalid(&format!(
                    "private placeholder of object {} is absent from its batch",
                    key.object_index
                )));
            }
        }
        let mut wanted = keys.iter().peekable();
        let mut files = Vec::with_capacity(keys.len());
        for (key, slot) in window.open.iter_mut() {
            if wanted.peek() != Some(&key) {
                continue;
            }
            wanted.next();
            slot.dirty = true;
            let path = slot.file.path.clone();
            files.push(Arc::get_mut(&mut slot.file).ok_or_else(|| {
                invalid(&format!(
                    "private placeholder of object {}, path {path:?}, is held by an observation \
                     while its batch is changed",
                    key.object_index
                ))
            })?);
        }
        if files.len() != keys.len() {
            return Err(invalid("a placeholder batch lost a member"));
        }
        Ok(files)
    }

    /// The placeholders of the last batch may be closed again.
    pub(super) fn end_batch(&mut self) {
        let window = self.window.get_mut().unwrap_or_else(|p| p.into_inner());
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
    log.file_tried = true;
    let Some(FileLog { mut file, spill, .. }) = log.file.take() else {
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
        let window = self.window.get_mut().unwrap_or_else(|p| p.into_inner());
        window.open.clear();
        window.order.clear();
        // A failure here is reported where the tree is cleared
        // ([`Placeholders::clear`]); a tree dropped otherwise ends the run.
        let _ = close_log(&mut window.log);
    }
}
