//! The plain copy store: the bytes of an object a conversion makes a plain
//! file, as a program reading it through Windows sees them.
//!
//! Some features keep a file's contents somewhere the raw NTFS reader does
//! not see as the file's data: WOF in a compressed stream behind its
//! reparse point, EFS as ciphertext, Data Deduplication in its chunk store.
//! Windows' filters show a program the plain bytes. For such an object the
//! run reads the stream through the filter, on the frozen source mounted
//! read-only, opened *without* FILE_FLAG_OPEN_REPARSE_POINT (and with
//! FILE_FLAG_OPEN_NO_RECALL, so nothing is ever recalled from elsewhere),
//! and keeps the bytes here, in a working store of its own. The shadow is
//! then supplied from this copy (`SupplyKind::PlainCopy`), never from the
//! source's clusters.
//!
//! Each copy is hashed as it is appended to the held payload file and read
//! back through the same handle. The file excludes other writers and
//! deleters. [`PlainCopyStore::reverify`] reads every range again at the verify
//! gate; [`PlainCopyStore::remove`] deletes the store when the run is
//! finalized, cancelled or rolled back. A store that is dropped is left on
//! the disk, so a run cut short keeps its working files for the way back.
use crate::shadow_native::report_memory::{ReportMemoryAccountant, ReportMemoryLease};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN |
/// FILE_FLAG_OPEN_NO_RECALL, and not FILE_FLAG_OPEN_REPARSE_POINT: a read
/// through the filter that owns the object, as a program makes it, that
/// recalls nothing.
pub const PLAIN_READ_FLAGS: u32 = 0x0a10_0000;
/// FILE_FLAG_OPEN_REPARSE_POINT, which a plain read never has.
pub const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Which stream of which object a copy holds.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PlainCopyKey {
    pub record_number: u64,
    pub sequence_number: u16,
    /// Empty for the unnamed stream.
    pub stream_name_utf16: Vec<u16>,
}

/// One copy in the store.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PlainCopyPin {
    pub record_number: u64,
    pub sequence_number: u16,
    pub stream_name_utf16: Vec<u16>,
    pub offset: u64,
    pub bytes: u64,
    pub sha256: String,
    /// The copy's [`crate::content_digest`] (XXH3-128): what the shadow's
    /// expected stream carries, and holds the converted file to.
    pub content_digest: String,
}

const PAYLOAD_FILE: &str = "payloads.plain";
const COPY_BUFFER_BYTES: usize = 1 << 20;
const SHA256_HEX_BYTES: usize = 64;

/// The run's plain copies, in a directory of their own.
pub struct PlainCopyStore {
    directory: PathBuf,
    payload: Mutex<File>,
    bytes: u64,
    copies: Vec<PlainCopyPin>,
    memory: Option<Arc<dyn ReportMemoryAccountant>>,
    _pins_memory: Option<Box<dyn ReportMemoryLease>>,
}

struct PlainCopyReader<'a> {
    file: &'a Mutex<File>,
    position: u64,
    remaining: u64,
}

impl Read for PlainCopyReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = self.remaining.min(buffer.len() as u64) as usize;
        if limit == 0 {
            return Ok(0);
        }
        let mut file = self
            .file
            .lock()
            .map_err(|_| io::Error::other("plain payload lock poisoned"))?;
        file.seek(SeekFrom::Start(self.position))?;
        let count = file.read(&mut buffer[..limit])?;
        if count == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.position += count as u64;
        self.remaining -= count as u64;
        Ok(count)
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// SHA-256 and length of what `reader` holds from where it is.
fn digest(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<(u64, String)> {
    let mut hash = crate::sha256_native::Sha256::new()?;
    let mut bytes = 0u64;
    loop {
        let count = reader.read(buffer)?;
        if count == 0 {
            return Ok((bytes, hex::encode(hash.finish()?)));
        }
        hash.update(&buffer[..count])?;
        bytes += count as u64;
    }
}

impl PlainCopyStore {
    /// Makes the store's directory, which must not exist yet.
    pub fn create(directory: &Path) -> io::Result<Self> {
        std::fs::create_dir(directory).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "the plain copy store {} could not be made: {error}",
                    directory.display()
                ),
            )
        })?;
        let path = directory.join(PAYLOAD_FILE);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true).read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(1); // FILE_SHARE_READ
        }
        let payload = options.open(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("creating plain payload {}: {error}", path.display()),
            )
        })?;
        Ok(Self {
            directory: directory.to_owned(),
            payload: Mutex::new(payload),
            bytes: 0,
            copies: Vec::new(),
            memory: None,
            _pins_memory: None,
        })
    }

    fn reserve_copy_buffer(
        memory: Option<&dyn ReportMemoryAccountant>,
    ) -> io::Result<Option<Box<dyn ReportMemoryLease>>> {
        memory
            .map(|memory| {
                let bytes = (COPY_BUFFER_BYTES as u64)
                    .checked_add(memory.lease_heap_bytes())
                    .ok_or_else(|| invalid("plain copy workspace RAM overflow".into()))?;
                memory.reserve(bytes)
            })
            .transpose()
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
    pub fn pins(&self) -> impl Iterator<Item = &PlainCopyPin> {
        self.copies.iter()
    }
    /// The bytes the store holds, for the working-storage account.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Copies what `source` reads into the store under `key`. `expected` is
    /// the length the source said the stream has; a read that ends
    /// elsewhere is an error, and nothing of it is kept.
    pub fn copy(
        &mut self,
        key: PlainCopyKey,
        source: &mut impl Read,
        expected: u64,
    ) -> io::Result<&PlainCopyPin> {
        let _memory = Self::reserve_copy_buffer(self.memory.as_deref())?;
        let mut buffer = vec![0; COPY_BUFFER_BYTES];
        self.copy_with_buffer(key, source, expected, &mut buffer)
    }

    fn copy_with_buffer(
        &mut self,
        key: PlainCopyKey,
        source: &mut impl Read,
        expected: u64,
        buffer: &mut [u8],
    ) -> io::Result<&PlainCopyPin> {
        let index = match self.search(&key) {
            Ok(_) => {
                return Err(invalid(format!(
                    "MFT record {} already has a plain copy of that stream",
                    key.record_number
                )));
            }
            Err(index) => index,
        };
        let offset = self.bytes;
        let end = offset
            .checked_add(expected)
            .ok_or_else(|| invalid("plain payload length overflow".into()))?;
        let file = self
            .payload
            .get_mut()
            .map_err(|_| io::Error::other("plain payload lock poisoned"))?;
        if file.metadata()?.len() != offset {
            return Err(invalid(
                "plain payload length differs from its completed copies".into(),
            ));
        }
        let written = (|| {
            file.seek(SeekFrom::Start(offset))?;
            let mut hash = crate::sha256_native::Sha256::new()?;
            let mut content = crate::content_digest::Hasher::new();
            let mut bytes = 0u64;
            loop {
                let count = source.read(buffer)?;
                if count == 0 {
                    break;
                }
                bytes = bytes
                    .checked_add(count as u64)
                    .ok_or_else(|| invalid("plain stream length overflow".into()))?;
                if bytes > expected {
                    return Err(invalid(format!(
                        "the plain read of MFT record {} exceeded its {expected}-byte stream",
                        key.record_number
                    )));
                }
                hash.update(&buffer[..count])?;
                content.update(&buffer[..count]);
                file.write_all(&buffer[..count])?;
            }
            if bytes != expected {
                return Err(invalid(format!(
                    "the plain read of MFT record {} gave {bytes} bytes, and the stream has {expected}",
                    key.record_number
                )));
            }
            file.sync_all()?;
            let sha256 = hex::encode(hash.finish()?);
            // Read back once, through the handle it was written with.
            file.seek(SeekFrom::Start(offset))?;
            let (read, read_sha256) = digest(&mut Read::by_ref(file).take(expected), buffer)?;
            if read != bytes || read_sha256 != sha256 {
                return Err(invalid(format!(
                    "the plain copy of MFT record {} did not read back as it was written",
                    key.record_number
                )));
            }
            Ok((bytes, sha256, content.finish()))
        })();
        let (bytes, sha256, content_digest) = match written {
            Ok(done) => done,
            Err(error) => {
                // Nothing half-written stays in the store.
                if let Err(truncate) = file.set_len(offset) {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "{error}; truncating the failed copy at {offset} in {}: {truncate}",
                            self.directory.display()
                        ),
                    ));
                }
                return Err(error);
            }
        };
        self.bytes = end;
        self.copies.insert(
            index,
            PlainCopyPin {
                record_number: key.record_number,
                sequence_number: key.sequence_number,
                stream_name_utf16: key.stream_name_utf16,
                offset,
                bytes,
                sha256,
                content_digest,
            },
        );
        Ok(&self.copies[index])
    }

    fn search(&self, key: &PlainCopyKey) -> Result<usize, usize> {
        self.copies.binary_search_by(|pin| {
            (
                pin.record_number,
                pin.sequence_number,
                pin.stream_name_utf16.as_slice(),
            )
                .cmp(&(
                    key.record_number,
                    key.sequence_number,
                    key.stream_name_utf16.as_slice(),
                ))
        })
    }

    fn find(&self, key: &PlainCopyKey) -> Option<&PlainCopyPin> {
        self.search(key).ok().map(|index| &self.copies[index])
    }

    /// Reads `output.len()` bytes of one copy from `offset`; a range past
    /// its end is an error.
    pub fn read_at(&self, key: &PlainCopyKey, offset: u64, output: &mut [u8]) -> io::Result<()> {
        let pin = self.find(key).ok_or_else(|| {
            invalid(format!(
                "MFT record {} has no plain copy of that stream",
                key.record_number
            ))
        })?;
        if offset
            .checked_add(output.len() as u64)
            .is_none_or(|end| end > pin.bytes)
        {
            return Err(invalid(format!(
                "a read of {} bytes at {offset} escapes the {}-byte plain copy of MFT record {}",
                output.len(),
                pin.bytes,
                key.record_number
            )));
        }
        let mut file = self
            .payload
            .lock()
            .map_err(|_| io::Error::other("plain payload lock poisoned"))?;
        file.seek(SeekFrom::Start(pin.offset + offset))?;
        file.read_exact(output)
    }

    /// Reads one copy from its start, for the shadow to be supplied from.
    pub fn reader(&self, key: &PlainCopyKey) -> io::Result<impl Read + '_> {
        let pin = self.find(key).ok_or_else(|| {
            invalid(format!(
                "MFT record {} has no plain copy of that stream",
                key.record_number
            ))
        })?;
        Ok(PlainCopyReader {
            file: &self.payload,
            position: pin.offset,
            remaining: pin.bytes,
        })
    }

    /// Reads every copy again and holds it to what was written: the verify
    /// gate before the first write to the source.
    pub fn reverify(&self) -> io::Result<()> {
        let _memory = Self::reserve_copy_buffer(self.memory.as_deref())?;
        let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
        let mut file = self
            .payload
            .lock()
            .map_err(|_| io::Error::other("plain payload lock poisoned"))?;
        if file.metadata()?.len() != self.bytes {
            return Err(invalid("held plain payload length changed".into()));
        }
        let shown = crate::progress::activity(
            "Checking the plain copies again",
            crate::progress::Unit::Bytes,
            Some(self.bytes),
        );
        for pin in &self.copies {
            file.seek(SeekFrom::Start(pin.offset))?;
            shown.advance(pin.bytes);
            let (bytes, sha256) =
                digest(&mut Read::by_ref(&mut *file).take(pin.bytes), &mut buffer)?;
            if bytes != pin.bytes || sha256 != pin.sha256 {
                return Err(invalid(format!(
                    "the plain copy at {}:{} of MFT record {} changed: {bytes} bytes, sha256 {sha256}; it was {} bytes, sha256 {}",
                    self.directory.join(PAYLOAD_FILE).display(),
                    pin.offset,
                    pin.record_number,
                    pin.bytes,
                    pin.sha256
                )));
            }
        }
        Ok(())
    }

    /// Deletes every copy and the store's directory: when the run is
    /// finalized, cancelled or rolled back. Anything in the directory that
    /// the store did not write is left, and the directory with it, and that
    /// is an error that names it.
    pub fn remove(self) -> io::Result<()> {
        let Self {
            directory, payload, ..
        } = self;
        drop(payload);
        std::fs::remove_file(directory.join(PAYLOAD_FILE))?;
        if let Some(entry) = std::fs::read_dir(&directory)?.next() {
            return Err(io::Error::other(format!(
                "the plain copy store {} holds {} that it did not write; it is left",
                directory.display(),
                entry?.file_name().to_string_lossy()
            )));
        }
        std::fs::remove_dir(&directory)
    }
}

/// The directory of a run's plain copies, in the run's directory.
pub const DIRECTORY: &str = "plain-copies";

/// One stream to copy when the frozen source is observed: its identity and
/// the length the raw source gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlainCopyRequest {
    pub key: PlainCopyKey,
    pub bytes: u64,
    pub through: PlainRead,
}

/// How a copy is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlainRead {
    /// Through the filter that owns the object (Data Deduplication, a cloud
    /// files provider), as [`PLAIN_READ_FLAGS`].
    Filter,
    /// A file WOF keeps compressed, read through WOF as [`PlainRead::Filter`]
    /// reads, once WOF has answered, of the very handle that is read, that
    /// it backs the file. Where WOF is not attached (a recovery environment
    /// that did not load it), the open file is WOF's sparse placeholder and
    /// would read as zeros of the file's length: such a read is refused.
    Wof,
    /// An EFS file, opened as any program opens it, without backup
    /// semantics, with this process's token: EFS decrypts it only where that
    /// token holds its key, and refuses the open otherwise.
    Decrypted,
    /// A Single Instance Storage link's: the unnamed stream of the common
    /// store file its reparse point names (an ordinary file, opened by its
    /// file reference as [`PlainRead::Filter`] opens one). The link itself
    /// is not opened: no filter of this Windows reads it.
    CommonStore {
        record_number: u64,
        sequence_number: u16,
    },
}

/// FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_NO_RECALL: [`PlainRead::Decrypted`].
pub const DECRYPTED_READ_FLAGS: u32 = 0x0810_0000;

enum Lifecycle {
    Idle,
    /// What to copy, and where, at the next read-only observation.
    Armed {
        directory: PathBuf,
        requests: Vec<PlainCopyRequest>,
        memory: Option<Arc<dyn ReportMemoryAccountant>>,
        _requests_memory: Option<Box<dyn ReportMemoryLease>>,
    },
    /// The copies, held, until the run is finalized, cancelled or rolled back.
    Taken(PlainCopyStore),
}

static LIFECYCLE: std::sync::Mutex<Lifecycle> = std::sync::Mutex::new(Lifecycle::Idle);

fn lifecycle() -> std::sync::MutexGuard<'static, Lifecycle> {
    LIFECYCLE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Names the streams this run copies at its read-only observation of the
/// frozen source, into `directory` (made then; it must not exist).
pub fn arm(directory: &Path, requests: Vec<PlainCopyRequest>) -> io::Result<()> {
    arm_with_memory(directory, requests, None)
}

fn copy_list_bytes(
    requests: &[PlainCopyRequest],
    capacity: usize,
    item_bytes: usize,
    lease_bytes: u64,
) -> io::Result<u64> {
    let overflow = || invalid("plain copy list RAM overflow".into());
    let mut bytes = (capacity as u64)
        .checked_mul(item_bytes as u64)
        .and_then(|bytes| bytes.checked_add(lease_bytes))
        .ok_or_else(overflow)?;
    for request in requests {
        let name = (request.key.stream_name_utf16.capacity() as u64)
            .checked_mul(std::mem::size_of::<u16>() as u64)
            .ok_or_else(overflow)?;
        bytes = bytes.checked_add(name).ok_or_else(overflow)?;
    }
    Ok(bytes)
}

/// Attach the run's memory accountant to the copy and verification workspaces.
pub fn arm_with_memory(
    directory: &Path,
    mut requests: Vec<PlainCopyRequest>,
    memory: Option<Arc<dyn ReportMemoryAccountant>>,
) -> io::Result<()> {
    let mut state = lifecycle();
    if !matches!(*state, Lifecycle::Idle) {
        return Err(invalid(
            "this process already has plain copies to take or held".into(),
        ));
    }
    if !requests.is_empty() {
        let requests_memory = memory
            .as_ref()
            .map(|accountant| {
                accountant.reserve(copy_list_bytes(
                    &requests,
                    requests.capacity(),
                    std::mem::size_of::<PlainCopyRequest>(),
                    accountant.lease_heap_bytes(),
                )?)
            })
            .transpose()?;
        // Copying in key order appends to the sorted store without shifting
        // existing pins or retaining a second per-stream lookup index.
        requests.sort_unstable_by(|left, right| left.key.cmp(&right.key));
        *state = Lifecycle::Armed {
            directory: directory.to_owned(),
            requests,
            memory,
            _requests_memory: requests_memory,
        };
    }
    Ok(())
}

/// Takes the armed copies, each read by `open` (a read through the filter
/// that owns the object, on the frozen source mounted read-only). Nothing
/// to do when nothing is armed. A copy that fails leaves the store's
/// directory for the way back, and the copies are not taken.
pub fn take_armed_with<R: Read>(
    mut open: impl FnMut(&PlainCopyKey) -> io::Result<R>,
) -> io::Result<()> {
    take_armed_requests(|request| open(&request.key))
}

fn take_armed_requests<R: Read>(
    mut open: impl FnMut(&PlainCopyRequest) -> io::Result<R>,
) -> io::Result<()> {
    let mut state = lifecycle();
    let Lifecycle::Armed {
        directory,
        requests,
        memory,
        ..
    } = &*state
    else {
        return Ok(());
    };
    let _memory = PlainCopyStore::reserve_copy_buffer(memory.as_deref())?;
    // The requests and pins coexist while copying. Reserve both until the
    // store takes over, then release the request lease with the request list.
    let pins_memory = memory
        .as_ref()
        .map(|accountant| {
            accountant.reserve(copy_list_bytes(
                requests,
                requests.len(),
                std::mem::size_of::<PlainCopyPin>()
                    + SHA256_HEX_BYTES
                    + crate::content_digest::HEX_LEN,
                accountant.lease_heap_bytes(),
            )?)
        })
        .transpose()?;
    let mut pins = Vec::new();
    pins.try_reserve_exact(requests.len())
        .map_err(io::Error::other)?;
    if pins_memory.is_some() && pins.capacity() != requests.len() {
        return Err(invalid(
            "plain copy pin allocation exceeded its reservation".into(),
        ));
    }
    let mut store = PlainCopyStore::create(directory)?;
    store.memory = memory.clone();
    store.copies = pins;
    store._pins_memory = pins_memory;
    let mut buffer = vec![0; COPY_BUFFER_BYTES];
    let shown = crate::progress::activity(
        "Copying files that cannot stay in place",
        crate::progress::Unit::Bytes,
        Some(requests.iter().map(|request| request.bytes).sum()),
    );
    for request in requests {
        let mut source = open(request).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "opening MFT record {} for its plain copy: {error}",
                    request.key.record_number
                ),
            )
        })?;
        store.copy_with_buffer(request.key.clone(), &mut source, request.bytes, &mut buffer)?;
        shown.advance(request.bytes);
    }
    *state = Lifecycle::Taken(store);
    Ok(())
}

/// [`take_armed_with`] on the volume `volume` (`\\?\Volume{...}\`), each
/// object opened by its file reference, without FILE_FLAG_OPEN_REPARSE_POINT:
/// the reference names the record and its sequence number, so a reused
/// record is not opened.
#[cfg(windows)]
pub fn take_armed(volume: &str) -> io::Result<()> {
    if !matches!(*lifecycle(), Lifecycle::Armed { .. }) {
        return Ok(());
    }
    let volume = open_volume(volume.trim_end_matches('\\'))?;
    take_armed_requests(|request| {
        let key = &request.key;
        if !key.stream_name_utf16.is_empty() {
            return Err(invalid("a named stream is not copied plain".into()));
        }
        match request.through {
            PlainRead::Decrypted => open_by_id_with(
                &volume,
                key.record_number,
                key.sequence_number,
                DECRYPTED_READ_FLAGS,
            )
            .map_err(|error| {
                if error.raw_os_error() == Some(5) {
                    io::Error::new(
                        error.kind(),
                        format!("MFT record {} is EFS-encrypted, and {error}: this account holds no key for it", key.record_number),
                    )
                } else {
                    error
                }
            }),
            PlainRead::CommonStore {
                record_number,
                sequence_number,
            } => open_plain_by_id(&volume, record_number, sequence_number),
            PlainRead::Filter => open_plain_by_id(&volume, key.record_number, key.sequence_number),
            PlainRead::Wof => {
                let file = open_plain_by_id(&volume, key.record_number, key.sequence_number)?;
                require_wof_backed(&file, key.record_number)?;
                Ok(file)
            }
        }
    })
}

/// That WOF backs `file`, asked of the handle its plain copy is read from.
#[cfg(windows)]
pub fn require_wof_backed(file: &File, record_number: u64) -> io::Result<()> {
    match crate::wof_files::backs(file) {
        Ok(true) => Ok(()),
        Ok(false) => Err(invalid(format!(
            "MFT record {record_number} is a file WOF keeps compressed, and WOF does not back it as it is opened here (WOF is not attached to the volume in this Windows): its plain bytes cannot be read, and its placeholder is not copied in their place"
        ))),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("asking WOF whether it backs MFT record {record_number}: {error}"),
        )),
    }
}

/// Fails when copies were armed and never taken: the observation that
/// takes them did not run (a reopened source cache, say).
pub fn require_taken() -> io::Result<()> {
    match &*lifecycle() {
        Lifecycle::Armed { requests, .. } => Err(invalid(format!(
            "{} plain cop(ies) were to be taken at the read-only observation of the frozen source, which did not take them",
            requests.len()
        ))),
        _ => Ok(()),
    }
}

/// The copy of a stream, where this process holds one.
pub fn taken_pin(key: &PlainCopyKey) -> Option<PlainCopyPin> {
    match &*lifecycle() {
        Lifecycle::Taken(store) => store.find(key).cloned(),
        _ => None,
    }
}

/// Reads `output.len()` bytes of a held copy from `offset`.
pub fn read_taken(key: &PlainCopyKey, offset: u64, output: &mut [u8]) -> io::Result<()> {
    match &*lifecycle() {
        Lifecycle::Taken(store) => store.read_at(key, offset, output),
        _ => Err(invalid(format!(
            "MFT record {} has no plain copy in this process",
            key.record_number
        ))),
    }
}

/// [`PlainCopyStore::reverify`] of the held copies, at the gate before the
/// first write to the source. How many there are.
pub fn reverify_taken() -> io::Result<usize> {
    match &mut *lifecycle() {
        Lifecycle::Taken(store) => {
            store.reverify()?;
            // The last read that reserves memory: the store lets go of the
            // preparation's ledger here. It is kept to the end of the run
            // (it is deleted after finalization), and its accountant holds
            // the ledger, whose state holds the journal open, which the
            // finalizer reopens exclusively (os error 32, #348). The pins'
            // lease stays: they are still held, and a lease holds its
            // ledger only weakly.
            store.memory = None;
            Ok(store.copies.len())
        }
        Lifecycle::Armed { .. } => Err(invalid(
            "plain copies were armed and never taken before the gate".into(),
        )),
        Lifecycle::Idle => Ok(0),
    }
}

/// Deletes the held copies and their directory, when the run is finalized,
/// cancelled or rolled back. A process that holds none deletes what a run
/// left in `run` instead (a recovery, or a cancellation, of a run made by
/// another process). Whether there was anything.
pub fn remove(run: &Path) -> io::Result<bool> {
    let held = std::mem::replace(&mut *lifecycle(), Lifecycle::Idle);
    match held {
        Lifecycle::Taken(store) => store.remove().map(|()| true),
        _ => {
            let directory = run.join(DIRECTORY);
            if !directory.exists() {
                return Ok(false);
            }
            std::fs::remove_dir_all(&directory).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "the plain copies at {} could not be deleted: {error}",
                        directory.display()
                    ),
                )
            })?;
            Ok(true)
        }
    }
}

#[cfg(windows)]
fn open_volume(volume: &str) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_FLAG_BACKUP_SEMANTICS: the volume's root, for OpenFileById.
    OpenOptions::new()
        .read(true)
        .share_mode(7)
        .custom_flags(0x0200_0000)
        .open(format!("{volume}\\"))
}

/// Whether this process's account can read an EFS-encrypted file: it is
/// opened for its data as any program opens it, without backup semantics,
/// and closed without a byte read. EFS refuses the open (access denied)
/// where the account holds no key for it.
#[cfg(windows)]
pub fn probe_decryption(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        // FILE_READ_DATA | SYNCHRONIZE
        .access_mode(0x0010_0001)
        .share_mode(7)
        .custom_flags(DECRYPTED_READ_FLAGS)
        .open(path)
        .map(drop)
}

/// Whether this Windows has the Data Deduplication filter, through which a
/// deduplicated file reads as its whole contents: its driver's service is
/// registered and not disabled.
#[cfg(windows)]
pub fn dedup_filter_present() -> bool {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW,
        RegOpenKeyExW,
    };
    let path: Vec<u16> = "SYSTEM\\CurrentControlSet\\Services\\Dedup"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: a terminated path and an out pointer that lives across the call.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) } != 0 {
        return false;
    }
    let name: Vec<u16> = "Start".encode_utf16().chain(Some(0)).collect();
    let mut start = 0u32;
    let mut size = 4u32;
    // SAFETY: the key just opened, a terminated name and a DWORD of room.
    let read = unsafe {
        RegGetValueW(
            key,
            std::ptr::null(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&mut start as *mut u32).cast(),
            &mut size,
        )
    };
    // SAFETY: closes the key opened above, once.
    unsafe { RegCloseKey(key) };
    // SERVICE_DISABLED is 4.
    read == 0 && start != 4
}

/// Opens one object of the volume by its file reference for a plain read.
#[cfg(windows)]
pub fn open_plain_by_id(volume: &File, record: u64, sequence: u16) -> io::Result<File> {
    open_by_id_with(volume, record, sequence, PLAIN_READ_FLAGS)
}

/// Opens one object of the volume by its file reference for reading its
/// data, with `flags`, which never hold FILE_FLAG_OPEN_REPARSE_POINT.
#[cfg(windows)]
pub fn open_by_id_with(volume: &File, record: u64, sequence: u16, flags: u32) -> io::Result<File> {
    if flags & OPEN_REPARSE_POINT != 0 {
        return Err(invalid("a plain read never opens the reparse point".into()));
    }
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FileIdType, OpenFileById},
    };
    let descriptor = FILE_ID_DESCRIPTOR {
        dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
        Type: FileIdType,
        Anonymous: FILE_ID_DESCRIPTOR_0 {
            FileId: (record | (u64::from(sequence) << 48)) as i64,
        },
    };
    // SAFETY: a live volume handle, a complete descriptor; FILE_READ_DATA |
    // FILE_READ_ATTRIBUTES | SYNCHRONIZE, shared, and PLAIN_READ_FLAGS (no
    // reparse point opened, nothing recalled).
    let handle = unsafe {
        OpenFileById(
            volume.as_raw_handle(),
            &descriptor,
            0x0010_0081,
            7,
            std::ptr::null(),
            flags,
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle was just opened and is owned here alone.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Opens an object of a mounted volume for a plain read: through whatever
/// filter owns it, without FILE_FLAG_OPEN_REPARSE_POINT, recalling nothing.
/// `path` is a Win32 path, such as `\\?\Volume{...}\dir\file` or with a
/// stream name after a colon.
#[cfg(windows)]
pub fn open_plain(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    OpenOptions::new()
        // FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        .access_mode(0x0010_0081)
        .share_mode(7)
        .custom_flags(PLAIN_READ_FLAGS)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A WOF copy is read only once WOF has said, of the handle it is read
    /// through, that it backs the file: a plain file (as a WOF file looks
    /// where WOF is not attached) is refused, by record.
    #[cfg(windows)]
    #[test]
    fn a_wof_copy_is_read_only_where_wof_backs_the_file() {
        let directory = tempfile::tempdir().unwrap();
        let plain = directory.path().join("plain.txt");
        std::fs::write(&plain, "not compressed ".repeat(10_000)).unwrap();
        let error = require_wof_backed(&open_plain(&plain).unwrap(), 4242).unwrap_err();
        assert!(
            error.to_string().contains(
                "MFT record 4242 is a file WOF keeps compressed, and WOF does not back it"
            ),
            "{error}"
        );

        let compressed = directory.path().join("compressed.txt");
        std::fs::write(&compressed, "compressed by WOF ".repeat(100_000)).unwrap();
        let made = std::process::Command::new("compact.exe")
            .args(["/c", "/exe:xpress4k"])
            .arg(&compressed)
            .output()
            .unwrap();
        if !made.status.success() || !crate::wof_files::wof_backed(&compressed).unwrap() {
            eprintln!("WOF does not back files here; only the refusal is checked");
            return;
        }
        let file = open_plain(&compressed).unwrap();
        require_wof_backed(&file, 4243).unwrap();
        // And it reads the plain bytes, not the placeholder.
        let mut bytes = String::new();
        (&file).read_to_string(&mut bytes).unwrap();
        assert_eq!(bytes, "compressed by WOF ".repeat(100_000));
    }
    use sha2::{Digest, Sha256};

    fn key(record: u64, stream: &str) -> PlainCopyKey {
        PlainCopyKey {
            record_number: record,
            sequence_number: 3,
            stream_name_utf16: stream.encode_utf16().collect(),
        }
    }

    #[test]
    fn a_plain_read_never_opens_the_reparse_point() {
        assert_eq!(PLAIN_READ_FLAGS & OPEN_REPARSE_POINT, 0);
        // A decrypting read is a program's: no reparse point, no backup
        // semantics (which would not be the account's own access).
        assert_eq!(DECRYPTED_READ_FLAGS & OPEN_REPARSE_POINT, 0);
        assert_eq!(DECRYPTED_READ_FLAGS & 0x0200_0000, 0);
        // Backup semantics and no recall are both asked for.
        assert_eq!(PLAIN_READ_FLAGS & 0x0200_0000, 0x0200_0000);
        assert_eq!(PLAIN_READ_FLAGS & 0x0010_0000, 0x0010_0000);
    }

    #[test]
    fn a_copy_is_hashed_held_read_back_and_removed() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("plain-copies");
        let mut store = PlainCopyStore::create(&directory).unwrap();
        // A second store in the same place is refused.
        assert!(PlainCopyStore::create(&directory).is_err());
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let pin = store
            .copy(key(64, ""), &mut data.as_slice(), data.len() as u64)
            .unwrap()
            .clone();
        assert_eq!(pin.bytes, data.len() as u64);
        assert_eq!(pin.sha256, hex::encode(Sha256::digest(&data)));
        store
            .copy(key(64, "s"), &mut &b"named"[..], 5)
            .expect("a named stream of the same object");
        assert_eq!(store.bytes(), data.len() as u64 + 5);
        assert_eq!(store.pins().count(), 2);
        // The same stream twice is refused.
        assert!(store.copy(key(64, ""), &mut &b"x"[..], 1).is_err());

        {
            let mut unnamed = store.reader(&key(64, "")).unwrap();
            let mut named = store.reader(&key(64, "s")).unwrap();
            let mut back = vec![0; 64];
            unnamed.read_exact(&mut back).unwrap();
            let mut named_bytes = Vec::new();
            named.read_to_end(&mut named_bytes).unwrap();
            assert_eq!(named_bytes, b"named");
            unnamed.read_to_end(&mut back).unwrap();
            assert_eq!(back, data);
        }
        assert!(store.reader(&key(65, "")).is_err());
        store.reverify().unwrap();

        // Held: nobody else may write to a copy meanwhile.
        #[cfg(windows)]
        assert!(
            OpenOptions::new()
                .write(true)
                .open(directory.join(PAYLOAD_FILE))
                .is_err()
        );
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);

        store.remove().unwrap();
        assert!(!directory.exists());
    }

    #[test]
    fn a_short_or_long_read_keeps_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("plain-copies");
        let mut store = PlainCopyStore::create(&directory).unwrap();
        let mut buffer = [0; 4];
        let error = store
            .copy_with_buffer(key(70, ""), &mut &b"abc"[..], 4, &mut buffer)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("gave 3 bytes, and the stream has 4"),
            "{error}"
        );
        assert!(
            store
                .copy_with_buffer(key(70, ""), &mut &b"abcde"[..], 4, &mut buffer)
                .is_err()
        );
        assert_eq!(store.pins().count(), 0);
        assert_eq!(
            std::fs::metadata(directory.join(PAYLOAD_FILE))
                .unwrap()
                .len(),
            0
        );
        store
            .copy_with_buffer(key(70, ""), &mut &b"yz"[..], 2, &mut buffer)
            .unwrap();
        let mut restored = Vec::new();
        store
            .reader(&key(70, ""))
            .unwrap()
            .read_to_end(&mut restored)
            .unwrap();
        assert_eq!(restored, b"yz");
        store.remove().unwrap();
    }

    #[test]
    fn a_store_with_a_stranger_in_it_is_not_removed_silently() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("plain-copies");
        let mut store = PlainCopyStore::create(&directory).unwrap();
        store.copy(key(80, ""), &mut &b"abc"[..], 3).unwrap();
        std::fs::write(directory.join("stranger.txt"), b"?").unwrap();
        let error = store.remove().unwrap_err().to_string();
        assert!(error.contains("stranger.txt"), "{error}");
        assert!(directory.join("stranger.txt").exists());
        assert!(!directory.join(PAYLOAD_FILE).exists());
    }

    #[test]
    fn copies_are_armed_taken_read_reverified_and_removed_once() {
        let run = tempfile::tempdir().unwrap();
        let directory = run.path().join(DIRECTORY);
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 7) as u8).collect();
        let efs = PlainCopyRequest {
            key: key(41, ""),
            bytes: data.len() as u64,
            through: PlainRead::Decrypted,
        };
        let sis = PlainCopyRequest {
            key: key(43, ""),
            bytes: 3,
            through: PlainRead::CommonStore {
                record_number: 59,
                sequence_number: 7,
            },
        };
        // Nothing armed: nothing taken, nothing held, nothing to remove.
        take_armed_with(|_| Ok(&b""[..])).unwrap();
        assert_eq!(reverify_taken().unwrap(), 0);
        assert!(!remove(run.path()).unwrap());
        let requests = vec![sis.clone(), efs.clone()];
        // Both requests have unnamed streams. Each lease's adapter adds 32 bytes.
        let request_bytes =
            (requests.capacity() * std::mem::size_of::<PlainCopyRequest>()) as u64 + 32;
        let pin_bytes =
            (requests.len() * (std::mem::size_of::<PlainCopyPin>() + 64 + 32)) as u64 + 32;
        let copy_workspace = COPY_BUFFER_BYTES as u64 + 32;
        let limit = request_bytes + pin_bytes + copy_workspace;
        let memory =
            Arc::new(crate::shadow_native::report_memory::test_payer::Counted::with_limit(limit));
        arm_with_memory(&directory, requests, Some(memory.clone())).unwrap();
        assert_eq!(memory.held(), request_bytes);
        assert!(require_taken().is_err());
        assert!(reverify_taken().is_err());
        assert!(arm(&directory, Vec::new()).is_err());
        let blocker = memory.reserve(1).unwrap();
        let err = take_armed_with(|_| Ok(data.as_slice())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
        assert!(!directory.exists());
        drop(blocker);
        take_armed_requests(|request| {
            if request == &efs {
                Ok(data.as_slice())
            } else {
                assert_eq!(request, &sis);
                Ok(&b"sis"[..])
            }
        })
        .unwrap();
        assert_eq!(memory.held(), pin_bytes);
        assert_eq!(memory.peak(), limit);
        require_taken().unwrap();
        let pin = taken_pin(&key(41, "")).unwrap();
        assert_eq!(pin.content_digest, crate::content_digest::of(&data));
        assert!(taken_pin(&key(42, "")).is_none());
        assert_eq!(
            taken_pin(&key(43, "")).unwrap().content_digest,
            crate::content_digest::of(b"sis")
        );
        let mut middle = [0u8; 100];
        read_taken(&key(41, ""), 1000, &mut middle).unwrap();
        assert_eq!(&middle[..], &data[1000..1100]);
        assert!(read_taken(&key(41, ""), data.len() as u64 - 50, &mut middle).is_err());
        let blocker = memory.reserve(request_bytes + 1).unwrap();
        assert_eq!(
            reverify_taken().unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
        drop(blocker);
        assert_eq!(reverify_taken().unwrap(), 2);
        assert_eq!(memory.held(), pin_bytes);
        assert!(remove(run.path()).unwrap());
        assert_eq!(memory.held(), 0);
        assert!(!directory.exists());
        assert!(taken_pin(&key(41, "")).is_none());

        // What another process left is removed by its path.
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("x.plain"), b"x").unwrap();
        assert!(remove(run.path()).unwrap());
        assert!(!directory.exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_plain_read_reads_an_ordinary_file_as_it_is() {
        let parent = tempfile::tempdir().unwrap();
        let source = parent.path().join("source.bin");
        std::fs::write(&source, b"plain bytes").unwrap();
        let mut file = open_plain(&source).unwrap();
        let mut store = PlainCopyStore::create(&parent.path().join("copies")).unwrap();
        let pin = store.copy(key(90, ""), &mut file, 11).unwrap();
        assert_eq!(pin.sha256, hex::encode(Sha256::digest(b"plain bytes")));
        store.remove().unwrap();
    }
}
