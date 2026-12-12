//! The handles metadata completion works through, by object.
//!
//! Completion took one handle with metadata rights for every object and
//! held them all to its end: the directories, the root and the formatter's
//! system objects, which the constructor holds for the whole session as the
//! anchors of its namespace (opened without DELETE sharing, they keep every
//! path below them from being renamed or removed), and every file object,
//! one handle a file: two million handles for two million files.
//!
//! The anchors stay as they are. A file object's handle is now one of a
//! window ([`WindowedHandles`]): its 128-bit file ID and volume serial are
//! recorded when it is taken, it is closed when the window has no room,
//! and it is opened again by its file ID with the same rights and sharing
//! (read and write, never DELETE) and held to the same identity before it
//! is handed out again. Read-only file objects (completion restores the
//! READONLY attribute) are opened again without the data-write rights,
//! which Windows refuses for them; their metadata rights are the same.
//!
//! In a fresh completion of a run that checks and verifies once
//! ([`narrows_file_handles`]) a file object's handle holds no data rights
//! at all ([`crate::shadow_native::METADATA_FILE_ACCESS`]): no call that
//! completion then makes through it reads, writes or flushes data. Where
//! one needs the data-write rights (a reparse point set on a file), it asks
//! [`WindowedHandles::held_writable`], which opens the file again with them.
//!
//! What a closed file object loses is the exclusion of delete and rename
//! between the passes that use it: each use holds the handle, so a pass,
//! and the batch of objects its helpers work on, keeps the guarantee for
//! the objects it touches while it touches them. A file object replaced in
//! between fails its identity check when it is opened again, and a rename
//! is found by the namespace check every pass of completion makes.
use super::*;
use std::sync::{Arc, Mutex};

/// A handle on an object, borrowed from its holder or shared with the
/// window that opened it (which does not close it while it is held).
pub(in crate::shadow_native) enum HandleRef<'a> {
    Borrowed(&'a File),
    Shared(Arc<File>),
}
impl std::ops::Deref for HandleRef<'_> {
    type Target = File;
    fn deref(&self) -> &File {
        match self {
            Self::Borrowed(file) => file,
            Self::Shared(file) => file,
        }
    }
}

/// Where metadata completion takes an object's handle from.
pub(in crate::shadow_native) trait HandleSource: Sync {
    /// How many objects have a handle.
    fn len(&self) -> usize;
    /// Whether object `index` has a handle.
    fn contains_key(&self, index: &usize) -> bool;
    /// The handle of object `index`, opened again where it was closed;
    /// `None` where the object has none.
    fn held(&self, index: usize) -> io::Result<Option<HandleRef<'_>>>;
    /// The handle of object `index` where it is one held open for the
    /// whole session (a directory, the root, a system object).
    fn anchor(&self, index: usize) -> Option<&File>;
    /// [`Self::held`] with data-write rights where the source can give
    /// them to a handle it opened without (`WindowedHandles::held_writable`).
    fn held_writable(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        self.held(index)
    }
    /// The volume serial and file ID of object `index` as its handle was
    /// taken (`FILE_ID_INFO`): a held handle is asked, which cannot have
    /// changed; a window answers what it recorded, without opening it.
    fn recorded_identity(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
        match self.held(index)? {
            Some(handle) => Ok(Some(info(&handle, 18, 24)?)),
            None => Ok(None),
        }
    }
}

impl HandleSource for BTreeMap<usize, File> {
    fn len(&self) -> usize {
        BTreeMap::len(self)
    }
    fn contains_key(&self, index: &usize) -> bool {
        BTreeMap::contains_key(self, index)
    }
    fn held(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        Ok(self.get(&index).map(HandleRef::Borrowed))
    }
    fn anchor(&self, index: usize) -> Option<&File> {
        self.get(&index)
    }
}

/// The anchors the tree holds and the file objects of a window, together.
pub(in crate::shadow_native) struct MetadataHandles<'a> {
    pub(in crate::shadow_native) anchors: &'a BTreeMap<usize, File>,
    pub(in crate::shadow_native) files: &'a WindowedHandles,
}
impl HandleSource for MetadataHandles<'_> {
    fn len(&self) -> usize {
        self.anchors.len() + self.files.len()
    }
    fn contains_key(&self, index: &usize) -> bool {
        self.anchors.contains_key(index) || self.files.contains(*index)
    }
    fn held(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        if let Some(file) = self.anchors.get(&index) {
            return Ok(Some(HandleRef::Borrowed(file)));
        }
        self.files.held(index)
    }
    fn anchor(&self, index: usize) -> Option<&File> {
        self.anchors.get(&index)
    }
    fn held_writable(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        if let Some(file) = self.anchors.get(&index) {
            return Ok(Some(HandleRef::Borrowed(file)));
        }
        self.files.held_writable(index)
    }
    fn recorded_identity(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
        if let Some(file) = self.anchors.get(&index) {
            return Ok(Some(info(file, 18, 24)?));
        }
        Ok(self.files.identity(index))
    }
}

#[derive(Clone, Copy)]
struct Entry {
    index: u32,
    identity: [u8; 24],
}

#[derive(Default)]
struct Window {
    open: BTreeMap<usize, (Arc<File>, u64)>,
    // Open without data-write rights: READONLY when they were opened.
    reduced: std::collections::BTreeSet<usize>,
    order: BTreeMap<u64, usize>,
    clock: u64,
}

/// Whether a fresh metadata completion holds its file objects' handles with
/// metadata rights alone ([`crate::shadow_native::METADATA_FILE_ACCESS`]): a
/// run that checks once and verifies once, which neither flushes a file
/// (`verify_policy::flush_working_file`) nor reads one back through its
/// handle (`cache_refresh`'s read-back runs in a recovery and where a run
/// does not verify once). A recovery's handles are its own and keep theirs.
pub(in crate::shadow_native) fn narrows_file_handles() -> bool {
    crate::verify_policy::checks_once() && crate::verify_policy::verifies_once()
}

/// The handles of file objects with metadata rights, a window of them open.
pub(in crate::shadow_native) struct WindowedHandles {
    // In object order: each object's identity.
    entries: Vec<Entry>,
    // Handles taken and opened again with metadata rights alone
    // (`METADATA_FILE_ACCESS`) rather than `METADATA_WRITE_ACCESS`.
    narrow: bool,
    // A handle on the shadow volume to open closed ones again by ID, or
    // `None` where nothing is closed.
    volume: Option<File>,
    limit: usize,
    window: Mutex<Window>,
    _memory: Option<Box<dyn report_memory::ReportMemoryLease>>,
}

impl WindowedHandles {
    /// Room for `objects` file objects, of which at most `limit` are open
    /// at once where `volume` (a handle on the shadow volume) lets a closed
    /// one be opened again; without it, every handle is kept. With `narrow`
    /// the handles are taken, and opened again, with metadata rights alone
    /// ([`narrows_file_handles`]).
    pub(in crate::shadow_native) fn new(
        objects: usize,
        volume: Option<File>,
        limit: usize,
        payer: Option<&dyn report_memory::ReportMemoryAccountant>,
        narrow: bool,
    ) -> io::Result<Self> {
        let bytes = (objects as u64)
            .checked_mul(std::mem::size_of::<Entry>() as u64)
            .and_then(|n| n.checked_add(65536))
            .ok_or_else(|| invalid("metadata handle index RAM overflow"))?;
        let memory = payer.map(|payer| payer.reserve(bytes)).transpose()?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(objects)
            .map_err(io::Error::other)?;
        Ok(Self {
            entries,
            narrow,
            limit: if volume.is_some() {
                limit.max(1)
            } else {
                usize::MAX
            },
            volume,
            window: Mutex::new(Window::default()),
            _memory: memory,
        })
    }

    pub(in crate::shadow_native) fn len(&self) -> usize {
        self.entries.len()
    }

    /// After the last metadata pass the remaining ordinary files can
    /// close in parallel, just as the tree's directory anchors do. Keep
    /// the index, volume and memory lease alive until the workers join.
    pub(in crate::shadow_native) fn take_open(&mut self) -> impl Iterator<Item = File> + Send + '_ {
        let window = self
            .window
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        window.order.clear();
        window.reduced.clear();
        std::mem::take(&mut window.open)
            .into_values()
            .filter_map(|(handle, _)| Arc::into_inner(handle))
    }
    fn position(&self, index: usize) -> Option<usize> {
        let index = u32::try_from(index).ok()?;
        self.entries
            .binary_search_by_key(&index, |entry| entry.index)
            .ok()
    }
    pub(in crate::shadow_native) fn contains(&self, index: usize) -> bool {
        self.position(index).is_some()
    }
    /// The identity recorded for object `index` when its handle was taken.
    pub(in crate::shadow_native) fn identity(&self, index: usize) -> Option<Vec<u8>> {
        self.position(index)
            .map(|position| self.entries[position].identity.to_vec())
    }

    /// Adds the handle of object `index`, taken with metadata rights; the
    /// objects come in increasing order. `identity` is the FILE_ID_INFO the
    /// caller has just read through `handle` and held to the object's: it is
    /// recorded as it is, not asked of the same handle again.
    pub(in crate::shadow_native) fn insert(
        &mut self,
        index: usize,
        handle: File,
        identity: [u8; 24],
    ) -> io::Result<()> {
        let object = u32::try_from(index)
            .map_err(|_| invalid("metadata handle object index exceeds 32 bits"))?;
        if self.entries.last().is_some_and(|last| last.index >= object) {
            return Err(invalid("duplicate canonical metadata handle"));
        }
        self.push(object, index, handle, Some(identity))
    }

    /// [`Self::insert`] for objects that come in another order (a recovery
    /// opens them parents first): the index is put in object order by
    /// [`Self::finish`], before any handle is asked for.
    pub(in crate::shadow_native) fn insert_unordered(
        &mut self,
        index: usize,
        handle: File,
    ) -> io::Result<()> {
        let object = u32::try_from(index)
            .map_err(|_| invalid("metadata handle object index exceeds 32 bits"))?;
        self.push(object, index, handle, None)
    }

    /// Puts the objects in order; refuses an object added twice.
    pub(in crate::shadow_native) fn finish(&mut self) -> io::Result<()> {
        self.entries.sort_unstable_by_key(|entry| entry.index);
        if self
            .entries
            .windows(2)
            .any(|pair| pair[0].index == pair[1].index)
        {
            return Err(invalid("duplicate canonical metadata handle"));
        }
        Ok(())
    }

    fn push(
        &mut self,
        object: u32,
        index: usize,
        handle: File,
        identity: Option<[u8; 24]>,
    ) -> io::Result<()> {
        let identity: [u8; 24] = match identity {
            Some(identity) => identity,
            None => info(&handle, 18, 24)?
                .try_into()
                .map_err(|_| invalid("metadata handle identity has another length"))?,
        };
        if self.entries.len() == self.entries.capacity() {
            return Err(invalid("metadata handle index exceeds its reservation"));
        }
        self.entries.push(Entry {
            index: object,
            identity,
        });
        let narrow = self.narrow;
        let window = self.window.get_mut().map_err(|_| poisoned())?;
        Self::admit(window, self.limit, index, Arc::new(handle));
        if narrow {
            // Taken with metadata rights alone: no data-write rights.
            window.reduced.insert(index);
        }
        Ok(())
    }

    /// Holds `file` open for `index`, closing those used longest ago that
    /// nothing holds where the window is full.
    fn admit(window: &mut Window, limit: usize, index: usize, file: Arc<File>) {
        while window.open.len() >= limit {
            let chosen = window
                .order
                .iter()
                .find(|(_, index)| {
                    window
                        .open
                        .get(index)
                        .is_some_and(|(file, _)| Arc::strong_count(file) == 1)
                })
                .map(|(&used, &index)| (used, index));
            let Some((used, closed)) = chosen else {
                break;
            };
            window.order.remove(&used);
            window.open.remove(&closed);
            window.reduced.remove(&closed);
        }
        window.clock += 1;
        let used = window.clock;
        window.order.insert(used, index);
        window.open.insert(index, (file, used));
    }

    /// The handle of object `index`, opened again by its file ID where it
    /// was closed and held to the identity it was taken with.
    pub(in crate::shadow_native) fn held(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        let Some(position) = self.position(index) else {
            return Ok(None);
        };
        {
            let mut window = self.window.lock().map_err(|_| poisoned())?;
            window.clock += 1;
            let clock = window.clock;
            if let Some((file, used)) = window.open.get_mut(&index) {
                let file = Arc::clone(file);
                let previous = std::mem::replace(used, clock);
                window.order.remove(&previous);
                window.order.insert(clock, index);
                return Ok(Some(HandleRef::Shared(file)));
            }
        }
        // Opened outside the lock: helpers of a pass open theirs at once.
        let (file, reduced) = self.reopen(index, &self.entries[position].identity, false)?;
        let file = Arc::new(file);
        let mut window = self.window.lock().map_err(|_| poisoned())?;
        if let Some((open, _)) = window.open.get(&index) {
            // Another helper opened it meanwhile: its handle is kept.
            return Ok(Some(HandleRef::Shared(Arc::clone(open))));
        }
        Self::admit(&mut window, self.limit, index, Arc::clone(&file));
        if reduced {
            window.reduced.insert(index);
        }
        Ok(Some(HandleRef::Shared(file)))
    }

    /// [`Self::held`] with data-write rights, for a pass that flushes the
    /// file or sets its reparse point. A file opened again while READONLY
    /// has none: its READONLY attribute is cleared through the handle it
    /// has (with the attribute rights it keeps, the times left as they
    /// are), the handle is closed and the file opened again with every
    /// right. The caller restores the file's attributes and times (basic
    /// restoration sets all of them). A handle with metadata rights alone
    /// ([`narrows_file_handles`]) is closed and the file opened again the
    /// same way; a file that is not READONLY has nothing cleared.
    pub(in crate::shadow_native) fn held_writable(
        &self,
        index: usize,
    ) -> io::Result<Option<HandleRef<'_>>> {
        let Some(handle) = self.held(index)? else {
            return Ok(None);
        };
        let reduced = self
            .window
            .lock()
            .map_err(|_| poisoned())?
            .reduced
            .contains(&index);
        if !reduced {
            return Ok(Some(handle));
        }
        let failed = |phase: &str, error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("metadata handle of object {index}, {phase}: {error}"),
            )
        };
        let basic = info(&handle, 0, 40)
            .map_err(|error| failed("attribute query before write access", error))?;
        let attributes = crate::layout::u32_at(&basic, 32)
            .map_err(|error| failed("attribute query before write access", error))?;
        let mut cleared = [0u64; 5];
        cleared[4] = match u64::from(attributes & !1) {
            0 => 0x80,
            other => other,
        };
        if attributes & 1 != 0 {
            crate::perf::add_call(crate::perf::Point::Sets);
            // SAFETY: FILE_BASIC_INFO layout, aligned initialized forty-byte
            // buffer; zero times leave the times as they are.
            if unsafe {
                windows_sys::Win32::Storage::FileSystem::SetFileInformationByHandle(
                    handle.as_raw_handle(),
                    0,
                    cleared.as_ptr().cast(),
                    40,
                )
            } == 0
            {
                return Err(failed(
                    "clearing READONLY for write access",
                    io::Error::last_os_error(),
                ));
            }
        }
        drop(handle);
        {
            let mut window = self.window.lock().map_err(|_| poisoned())?;
            let held_elsewhere = window
                .open
                .get(&index)
                .is_some_and(|(file, _)| Arc::strong_count(file) != 1);
            if held_elsewhere {
                return Err(invalid(&format!(
                    "metadata handle of object {index} is held elsewhere while it is opened \
                     again for write access"
                )));
            }
            if let Some((_, used)) = window.open.remove(&index) {
                window.order.remove(&used);
            }
            window.reduced.remove(&index);
        }
        let Some(position) = self.position(index) else {
            return Ok(None);
        };
        let (file, reduced) = self.reopen(index, &self.entries[position].identity, true)?;
        if reduced {
            return Err(invalid(&format!(
                "metadata handle of object {index} still lacks write access with READONLY cleared"
            )));
        }
        let file = Arc::new(file);
        let mut window = self.window.lock().map_err(|_| poisoned())?;
        Self::admit(&mut window, self.limit, index, Arc::clone(&file));
        Ok(Some(HandleRef::Shared(file)))
    }

    /// The file of object `index` opened again by its file ID and held to
    /// `identity`; whether it lacks the data-write rights. With metadata
    /// rights alone where the window is narrow and `writable` is not asked.
    fn reopen(
        &self,
        index: usize,
        identity: &[u8; 24],
        writable: bool,
    ) -> io::Result<(File, bool)> {
        let volume = self.volume.as_ref().ok_or_else(|| {
            invalid(&format!(
                "metadata handle of object {index} was closed but cannot be opened again"
            ))
        })?;
        Self::open_identity(volume, index, identity, self.narrow && !writable, false)
    }

    /// A fresh alias was created empty with the private descriptor. Only
    /// the same file on this shadow volume, with full mutation access, may
    /// receive its reparse point. Never reopen by walking its path.
    pub(in crate::shadow_native) fn reopen_alias(
        volume: &File,
        index: usize,
        identity: &[u8; 24],
        directory: bool,
    ) -> io::Result<File> {
        let (file, reduced) = Self::open_identity(volume, index, identity, false, directory)?;
        if reduced {
            return Err(invalid("a reopened fresh alias lacks write access"));
        }
        Ok(file)
    }

    fn open_identity(
        volume: &File,
        index: usize,
        identity: &[u8; 24],
        narrow: bool,
        directory: bool,
    ) -> io::Result<(File, bool)> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::{
            Foundation::INVALID_HANDLE_VALUE,
            Storage::FileSystem::{
                ExtendedFileIdType, FILE_ID_128, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
                OpenFileById,
            },
        };
        let failed = |phase: &str, detail: String, kind: io::ErrorKind| {
            io::Error::new(
                kind,
                format!(
                    "metadata handle of object {index}, {phase}: expected volume serial {} and \
                     file ID {}: {detail}",
                    hex::encode(&identity[..8]),
                    hex::encode(&identity[8..24])
                ),
            )
        };
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&identity[8..24]);
        let descriptor = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: ExtendedFileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                ExtendedFileId: FILE_ID_128 {
                    Identifier: identifier,
                },
            },
        };
        let open = |access: u32| {
            crate::perf::add_call(crate::perf::Point::Opens);
            // SAFETY: an initialized descriptor and a live handle on the
            // shadow volume; read and write sharing, never DELETE, backup
            // semantics and no reparse traversal, as the handle was taken.
            let handle = unsafe {
                OpenFileById(
                    volume.as_raw_handle(),
                    &descriptor,
                    access,
                    3,
                    ptr::null(),
                    0x02200000,
                )
            };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                Err(io::Error::last_os_error())
            } else {
                // SAFETY: sole ownership of the handle just opened.
                Ok(unsafe { File::from_raw_handle(handle) })
            }
        };
        let mut reduced = false;
        let file = if narrow {
            reduced = true;
            open(crate::shadow_native::METADATA_FILE_ACCESS)
                .map_err(|error| failed("reopen by file ID", error.to_string(), error.kind()))?
        } else {
            match open(crate::shadow_native::METADATA_WRITE_ACCESS) {
                Ok(file) => file,
                // A file whose READONLY attribute completion restored refuses
                // data-write rights; its metadata rights are asked again alone.
                Err(error) if error.raw_os_error() == Some(5) => {
                    reduced = true;
                    open(crate::shadow_native::METADATA_WRITE_ACCESS & !0x6).map_err(|error| {
                        failed("reopen by file ID", error.to_string(), error.kind())
                    })?
                }
                Err(error) => {
                    return Err(failed("reopen by file ID", error.to_string(), error.kind()));
                }
            }
        };
        let actual = info(&file, 18, 24).map_err(|error| {
            failed(
                "identity query after reopen",
                error.to_string(),
                error.kind(),
            )
        })?;
        if actual.as_slice() != identity.as_slice() {
            return Err(failed(
                "identity check after reopen",
                format!(
                    "the file opened has volume serial {} and file ID {}",
                    hex::encode(&actual[..8.min(actual.len())]),
                    hex::encode(actual.get(8..).unwrap_or(&[]))
                ),
                io::ErrorKind::InvalidData,
            ));
        }
        suppress_access(&file).map_err(|error| {
            failed(
                "access suppression after reopen",
                error.to_string(),
                error.kind(),
            )
        })?;
        validate_open_type(&file, directory)
            .map_err(|error| failed("type check after reopen", error.to_string(), error.kind()))?;
        Ok((file, reduced))
    }
}

impl HandleSource for WindowedHandles {
    fn len(&self) -> usize {
        WindowedHandles::len(self)
    }
    fn contains_key(&self, index: &usize) -> bool {
        self.contains(*index)
    }
    fn held(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        WindowedHandles::held(self, index)
    }
    fn anchor(&self, _index: usize) -> Option<&File> {
        None
    }
    fn held_writable(&self, index: usize) -> io::Result<Option<HandleRef<'_>>> {
        WindowedHandles::held_writable(self, index)
    }
    fn recorded_identity(&self, index: usize) -> io::Result<Option<Vec<u8>>> {
        Ok(self.identity(index))
    }
}

fn poisoned() -> io::Error {
    invalid("metadata handle window lock poisoned")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_drains_all_remaining_files_and_does_not_reopen_evicted_ones() {
        let opener = tempfile::tempfile().unwrap();
        let mut files = WindowedHandles::new(20, Some(opener), 7, None, false).unwrap();
        for index in 0..20 {
            files
                .insert(index, tempfile::tempfile().unwrap(), [index as u8; 24])
                .unwrap();
        }
        assert_eq!(files.take_open().count(), 7);
        assert_eq!(files.take_open().count(), 0);
    }
}
