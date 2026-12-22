//! Detached VHDX source and private output ownership. This path never
//! accepts a physical disk name as an input or a destination.
use super::{backing_resources::query, *};
use crate::{file_storage, perf};
use std::io::{Read, Seek, SeekFrom};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_SPARSE_FILE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FileRenameInfo, GetDiskFreeSpaceW, GetDriveTypeW,
    GetVolumeInformationByHandleW, SetFileInformationByHandle,
};

mod contents;
mod detached;
mod fresh;
pub use fresh::{FreshImage, PartitionWriter};
mod provider;
pub use contents::ImageLayout;
pub use provider::{Attachment, Geometry};

fn context(phase: &str, path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{phase} {}: {e}", path.display()))
}
fn path_wide(path: &Path) -> io::Result<Vec<u16>> {
    wide(
        path.to_str()
            .ok_or_else(|| invalid("Unicode local path required"))?,
    )
}
fn ordinary_path(path: &Path, image: bool) -> io::Result<()> {
    if !path.is_absolute()
        || !matches!(path.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)))
        || image
            && !path
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("vhdx"))
    {
        return Err(invalid(
            "an absolute local drive path with the requested file type is required",
        ));
    }
    for part in path.components() {
        match part {
            Component::Normal(name) => {
                let name = name
                    .to_str()
                    .ok_or_else(|| invalid("non-Unicode VHDX path"))?;
                if name.contains([':', '*', '?', '"', '<', '>', '|', '\0'])
                    || name.ends_with([' ', '.'])
                {
                    return Err(invalid(
                        "a VHDX path cannot contain streams, wildcards or trailing spaces or dots",
                    ));
                }
            }
            Component::Prefix(_) | Component::RootDir => {}
            _ => return Err(invalid("VHDX path traversal is not allowed")),
        }
    }
    Ok(())
}

/// Keep the ancestry open without delete sharing through publication.
pub struct HostDirectory {
    path: PathBuf,
    parents: Vec<File>,
    volume: String,
    refs: bool,
    cluster: u64,
}
impl HostDirectory {
    pub fn open(path: &Path) -> io::Result<Self> {
        ordinary_path(path, false)?;
        let root = path
            .ancestors()
            .last()
            .ok_or_else(|| invalid("VHDX host root unavailable"))?;
        let drive = path_wide(root)?;
        // SAFETY: terminated absolute root name. Only a local fixed/removable disk may host an image.
        if !matches!(unsafe { GetDriveTypeW(drive.as_ptr()) }, 2 | 3) {
            return Err(invalid("VHDX jobs require a local host volume"));
        }
        let mut parents = Vec::new();
        let ancestors = path.ancestors().collect::<Vec<_>>();
        for parent in ancestors.into_iter().rev() {
            let file = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(parent)
                .map_err(|e| context("holding VHDX directory", parent, e))?;
            let md = file.metadata()?;
            if !md.is_dir() || md.file_attributes() & 0x400 != 0 {
                return Err(invalid(&format!(
                    "redirected or invalid VHDX directory: {}",
                    parent.display()
                )));
            }
            parents.push(file);
        }
        let dir = parents
            .last()
            .ok_or_else(|| invalid("VHDX parent missing"))?;
        let mut fs = [0u16; 32];
        // SAFETY: bounded output and a live directory handle.
        if unsafe {
            GetVolumeInformationByHandleW(
                dir.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let name =
            String::from_utf16_lossy(&fs[..fs.iter().position(|c| *c == 0).unwrap_or(fs.len())]);
        if !name.eq_ignore_ascii_case("ReFS") && !name.eq_ignore_ascii_case("NTFS") {
            return Err(invalid("VHDX host volume must use NTFS or ReFS"));
        }
        let (mut sectors, mut bytes, mut spare, mut total) = (0u32, 0u32, 0u32, 0u32);
        // SAFETY: terminated root and initialized u32 outputs.
        if unsafe {
            GetDiskFreeSpaceW(
                drive.as_ptr(),
                &mut sectors,
                &mut bytes,
                &mut spare,
                &mut total,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let cluster = u64::from(sectors) * u64::from(bytes);
        if !cluster.is_power_of_two() {
            return Err(invalid("host cluster geometry is invalid"));
        }
        let volume = file_storage::final_path_guid(&parents[0])?;
        Ok(Self {
            path: path.to_owned(),
            parents,
            volume,
            refs: name.eq_ignore_ascii_case("ReFS"),
            cluster,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn same_volume(&self, other: &Self) -> bool {
        self.volume.eq_ignore_ascii_case(&other.volume)
    }
    pub fn refs(&self) -> bool {
        self.refs
    }
    pub fn available(&self) -> io::Result<u64> {
        self.revalidate()?;
        crate::resource_native::observe_available_resources(&self.path)
            .map(|o| o.scratch_available_bytes)
    }
    fn revalidate(&self) -> io::Result<()> {
        let current = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&self.path)?;
        let held = self
            .parents
            .last()
            .ok_or_else(|| invalid("VHDX directory owner missing"))?;
        if file_storage::file_id_bytes(&current)? != file_storage::file_id_bytes(held)?
            || file_storage::final_path_guid(&current)? != file_storage::final_path_guid(held)?
        {
            return Err(invalid("VHDX directory or volume identity changed"));
        }
        Ok(())
    }
    fn temporary(&self, role: &str) -> io::Result<PathBuf> {
        self.revalidate()?;
        Ok(self.path.join(format!(
            "ntfs2refs-{}-{role}.partial.vhdx",
            guid_text(&random_guid()?)
        )))
    }
}

fn attributes(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & (0x400 | 0x800 | 0x4000) != 0
        || file_storage::number_of_links(file)? != 1
    {
        return Err(invalid(
            "a single-link, uncompressed, unencrypted VHDX without redirection is required",
        ));
    }
    Ok(())
}
fn backing(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    attributes(&f)?;
    Ok(f)
}

/// The source file stays open without write or delete sharing. Operations
/// that can change a backing file accept only a freshly created PrivateImage.
pub struct Input {
    path: PathBuf,
    dir: HostDirectory,
    file: File,
    geometry: Geometry,
    length: u64,
    host_attributes: u32,
    modified: u64,
}
impl Input {
    pub fn open(path: &Path) -> io::Result<Self> {
        ordinary_path(path, true)?;
        let dir = HostDirectory::open(
            path.parent()
                .ok_or_else(|| invalid("missing input parent"))?,
        )?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|e| context("holding detached VHDX read-only", path, e))?;
        attributes(&file)?;
        let meta = file.metadata()?;
        let geometry = provider::inspect_standalone(path)?;
        let input = Self {
            path: path.to_owned(),
            dir,
            file,
            geometry,
            length: meta.len(),
            host_attributes: meta.file_attributes(),
            modified: meta.last_write_time(),
        };
        input.revalidate()?;
        Ok(input)
    }
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }
    pub fn file_bytes(&self) -> u64 {
        self.length
    }
    pub fn require_detached(&self) -> io::Result<()> {
        self.revalidate()?;
        if provider::inspect_standalone(&self.path)? != self.geometry {
            return Err(invalid(
                "VHDX input identity or geometry changed before publication",
            ));
        }
        Ok(())
    }
    pub fn revalidate(&self) -> io::Result<()> {
        self.dir.revalidate()?;
        let actual = backing(&self.path)?;
        let md = actual.metadata()?;
        if md.len() != self.length
            || md.last_write_time() != self.modified
            || file_storage::file_id_bytes(&actual)? != file_storage::file_id_bytes(&self.file)?
        {
            return Err(invalid("the held VHDX input changed"));
        }
        Ok(())
    }
    pub fn attach_readonly(&self) -> io::Result<Attachment<'_>> {
        self.revalidate()?;
        provider::attach(&self.file, &self.path, &self.geometry, true, None)
    }
    pub fn can_clone_to(&self, dir: &HostDirectory) -> bool {
        dir.refs
            && dir.same_volume(&self.dir)
            && cloneable_file(self.host_attributes, self.length, dir.cluster)
    }
    /// Windows may have to mount NTFS writable even for operations which
    /// only observe its contents. All such writes end in this private child.
    pub fn working_child(&self, dir: &HostDirectory) -> io::Result<PrivateImage> {
        self.revalidate()?;
        let path = dir.temporary("working")?;
        let parent_file = self
            .file
            .try_clone()
            .map_err(|e| context("retaining the VHDX parent", &self.path, e))?;
        let parent = path_wide(&self.path)?;
        let params = CREATE_VIRTUAL_DISK_PARAMETERS_0_1 {
            UniqueId: random_guid()?,
            ParentPath: parent.as_ptr(),
            ParentVirtualStorageType: provider::provider(),
            ..Default::default()
        };
        let mut image = provider::create(path, params, false, &self.geometry, true)?;
        image.parent = Some(parent_file);
        if let Err(error) = self.revalidate() {
            let path = image.path.clone();
            return Err(setup_failure(&path, error, image.discard()));
        }
        Ok(image)
    }
    pub fn copy_to(
        &self,
        dir: &HostDirectory,
        try_clone: bool,
    ) -> io::Result<(PrivateImage, bool)> {
        self.revalidate()?;
        let path = dir.temporary("output")?;
        let dest = OpenOptions::new()
            .write(true)
            .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
            .create_new(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .map_err(|e| context("creating private output", &path, e))?;
        let (id, cloned) = clean_if_failed(&dest, &path, || {
            let mut dest = &dest;
            let mut cloned = false;
            if try_clone && self.can_clone_to(dir) {
                match clone_file(&self.file, dest, self.length, dir.cluster) {
                    Ok(()) => cloned = true,
                    Err(e) if matches!(e.raw_os_error(), Some(1 | 50 | 87 | 4390)) => {
                        dest.set_len(0)?;
                    }
                    Err(e) => return Err(context("cloning VHDX to", &path, e)),
                }
            }
            if !cloned {
                let available = dir.available()?;
                if self.length > available {
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!(
                            "copying {} to {} requires {} bytes with {available} free",
                            self.path.display(),
                            path.display(),
                            self.length
                        ),
                    ));
                }
                let progress = crate::progress::activity(
                    "Copying VHDX to private storage",
                    crate::progress::Unit::Bytes,
                    Some(self.length),
                );
                let mut src = &self.file;
                src.seek(SeekFrom::Start(0))?;
                dest.seek(SeekFrom::Start(0))?;
                let mut buf = vec![0u8; 4 << 20];
                let mut left = self.length;
                while left > 0 {
                    let n = left.min(buf.len() as u64) as usize;
                    src.read_exact(&mut buf[..n])
                        .map_err(|e| context("reading VHDX input", &self.path, e))?;
                    dest.write_all(&buf[..n])
                        .map_err(|e| context("copying VHDX to", &path, e))?;
                    perf::add_bytes(perf::Point::ImageCopy, n as u64);
                    progress.advance(n as u64);
                    left -= n as u64;
                }
            }
            dest.sync_all()?;
            self.revalidate()?;
            Ok((file_storage::file_id_bytes(dest)?, cloned))
        })?;
        drop(dest);
        let staged = PrivateImage::enroll(path, id, Ok(self.geometry.clone()))?;
        Ok((staged, cloned))
    }
}

// The output is an ordinary file. A dynamic VHDX can have large gaps in
// guest allocation without its host file having the sparse attribute.
fn cloneable_file(attributes: u32, length: u64, unit: u64) -> bool {
    attributes & FILE_ATTRIBUTE_SPARSE_FILE == 0
        && length != 0
        && unit.is_power_of_two()
        && length.is_multiple_of(unit)
}

fn clone_file(input: &File, out: &File, length: u64, unit: u64) -> io::Result<()> {
    use windows_sys::Win32::System::Ioctl::{
        DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE,
    };
    // Check again on the held handle before extending the destination.
    if !cloneable_file(input.metadata()?.file_attributes(), length, unit) {
        return Err(io::Error::from_raw_os_error(50));
    }
    let batch = (u32::MAX as u64 / unit) * unit;
    if batch == 0 {
        return Err(invalid("unaligned ReFS clone request"));
    }
    out.set_len(length)?;
    let progress = crate::progress::activity(
        "Cloning VHDX blocks",
        crate::progress::Unit::Bytes,
        Some(length),
    );
    let mut at = 0;
    while at < length {
        let n = (length - at).min(batch);
        let data = DUPLICATE_EXTENTS_DATA {
            FileHandle: input.as_raw_handle(),
            SourceFileOffset: at as i64,
            TargetFileOffset: at as i64,
            ByteCount: n as i64,
        };
        let mut returned = 0;
        // SAFETY: the source is held read-only, the output was just created,
        // and all offsets are within the identical and aligned file lengths.
        if unsafe {
            DeviceIoControl(
                out.as_raw_handle(),
                FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                ptr::from_ref(&data).cast(),
                mem::size_of_val(&data) as u32,
                ptr::null_mut(),
                0,
                &mut returned,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        at += n;
        perf::add_bytes(perf::Point::ImageClone, n);
        progress.advance(n);
    }
    Ok(())
}

pub struct Destination {
    dir: HostDirectory,
    path: PathBuf,
}
impl Destination {
    pub fn new(path: &Path) -> io::Result<Self> {
        ordinary_path(path, true)?;
        let dir = HostDirectory::open(
            path.parent()
                .ok_or_else(|| invalid("missing output directory"))?,
        )?;
        let result = Self {
            dir,
            path: path.to_owned(),
        };
        result.require_absent()?;
        Ok(result)
    }
    pub fn directory(&self) -> &HostDirectory {
        &self.dir
    }
    pub fn require_absent(&self) -> io::Result<()> {
        self.dir.revalidate()?;
        match fs::symlink_metadata(&self.path) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("VHDX output already exists: {}", self.path.display()),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

pub struct PrivateImage {
    file: File,
    parent: Option<File>,
    path: PathBuf,
    geometry: Geometry,
    sealed: Option<(u64, u64)>,
}
/// How often, and how far apart, the exclusive open of a detached private
/// image is tried again: for a minute, as the volume lock before a freeze is.
const FINISH_RETRIES: u32 = 120;
const FINISH_PAUSE: Duration = Duration::from_millis(500);

impl PrivateImage {
    fn enroll(
        path: PathBuf,
        expected: [u8; 24],
        geometry: io::Result<Geometry>,
    ) -> io::Result<Self> {
        let (file, geometry) = geometry
            .and_then(|shape| {
                let file = backing(&path)?;
                if file_storage::file_id_bytes(&file)? != expected {
                    return Err(invalid("new VHDX file identity changed"));
                }
                Ok((file, shape))
            })
            .map_err(|error| {
                // The creator has closed its handle. The path alone never
                // gives us permission to delete what is now at that name.
                let cleanup = Self::reopen_for_finish(&path, expected, None)
                    .and_then(|file| file_storage::mark_delete_on_close(&file));
                setup_failure(&path, error, cleanup)
            })?;
        Ok(Self {
            file,
            path,
            geometry,
            parent: None,
            sealed: None,
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn attach(&self) -> io::Result<Attachment<'_>> {
        if self.sealed.is_some() {
            return Err(invalid("cannot reopen a sealed VHDX for changes"));
        }
        provider::attach(
            &self.file,
            &self.path,
            &self.geometry,
            false,
            self.parent.as_ref(),
        )
    }
    pub fn verify_readonly(&mut self) -> io::Result<Attachment<'_>> {
        // The provider's writable attachment is gone. Deny other writers
        // throughout the final reopen, listing, detachment and host checks.
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&self.path)
            .map_err(|e| context("sealing the verified VHDX", &self.path, e))?;
        attributes(&file)?;
        if self.parent.is_some()
            || file_storage::file_id_bytes(&file)? != file_storage::file_id_bytes(&self.file)?
        {
            return Err(invalid("final image must be the held independent VHDX"));
        }
        let md = file.metadata()?;
        self.sealed = Some((md.len(), md.last_write_time()));
        self.file = file;
        provider::attach(
            &self.file,
            &self.path,
            &self.geometry,
            true,
            self.parent.as_ref(),
        )
    }
    fn own_for_finish(self) -> io::Result<(File, PathBuf)> {
        let id = file_storage::file_id_bytes(&self.file)?;
        let path = self.path;
        drop(self.file);
        let held = Self::reopen_for_finish(&path, id, self.sealed)?;
        Ok((held, path))
    }
    fn reopen_for_finish(
        path: &Path,
        id: [u8; 24],
        sealed: Option<(u64, u64)>,
    ) -> io::Result<File> {
        Self::reopen_within(path, id, sealed, FINISH_RETRIES, FINISH_PAUSE)
    }
    /// Opens the detached image for this process alone, to publish or to
    /// delete it. Anything that has the file open for a moment (an on-access
    /// scanner, the indexer) refuses that with error 5 or 32, and only that
    /// is waited for. The open never shares the file instead, and the
    /// checks below are made once, of the file as it is after the wait: one
    /// that was replaced or written to meanwhile is refused.
    fn reopen_within(
        path: &Path,
        id: [u8; 24],
        sealed: Option<(u64, u64)>,
        retries: u32,
        pause: Duration,
    ) -> io::Result<File> {
        let mut attempts = 0;
        let held = loop {
            match OpenOptions::new()
                .access_mode(FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
            {
                Ok(file) => break file,
                Err(error)
                    if attempts < retries && matches!(error.raw_os_error(), Some(5 | 32)) =>
                {
                    attempts += 1;
                    std::thread::sleep(pause);
                }
                Err(error) => {
                    return Err(context(
                        &format!(
                            "opening for completion, after {attempts} retries, the detached private VHDX"
                        ),
                        path,
                        error,
                    ));
                }
            }
        };
        attributes(&held)?;
        let metadata = held.metadata()?;
        if file_storage::file_id_bytes(&held)? != id
            || sealed.is_some_and(|state| state != (metadata.len(), metadata.last_write_time()))
        {
            return Err(invalid("detached image identity changed"));
        }
        Ok(held)
    }
    pub fn discard(self) -> io::Result<()> {
        let (held, path) = self.own_for_finish()?;
        file_storage::mark_delete_on_close(&held)
            .map_err(|e| context("retiring temporary VHDX", &path, e))
    }
    pub fn publish(self, destination: &Destination) -> io::Result<()> {
        if self.path.parent() != Some(destination.dir.path())
            || self.geometry.kind == 4
            || self.sealed.is_none()
        {
            return Err(invalid(
                "only a standalone VHDX in the output directory can be published",
            ));
        }
        let (file, path) = self.own_for_finish()?;
        clean_if_failed(&file, &path, || {
            destination.require_absent()?;
            file.sync_all()
                .map_err(|e| context("flushing verified VHDX", &path, e))?;
            rename_new(&file, &destination.path)
                .map_err(|e| context("publishing verified VHDX", &destination.path, e))
        })
    }
}

fn setup_failure(path: &Path, error: io::Error, cleanup: io::Result<()>) -> io::Error {
    let error = context("initializing private VHDX", path, error);
    match cleanup {
        Ok(()) => error,
        Err(reason) => io::Error::new(
            error.kind(),
            format!(
                "{error}. Could not retire unpublished image {}: {reason}",
                path.display()
            ),
        ),
    }
}

fn clean_if_failed<T>(
    file: &File,
    path: &Path,
    work: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    match work() {
        Err(error) => match file_storage::mark_delete_on_close(file) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(io::Error::new(
                error.kind(),
                format!(
                    "{error}. Could not retire unpublished image {}: {cleanup}",
                    path.display()
                ),
            )),
        },
        result => result,
    }
}

// The destination must remain absent. FileRenameInfo, with both the root
// and ReplaceIfExists fields zero, renames this exact held object.
fn rename_new(file: &File, path: &Path) -> io::Result<()> {
    let name = path_wide(path)?;
    let bytes = (name.len() - 1) * 2;
    let size = (mem::size_of::<FILE_RENAME_INFO>() + bytes).next_multiple_of(8);
    let mut buffer = vec![0u64; size / 8];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: the zero-filled, aligned buffer has room for the complete
    // header and UTF-16 name. The live handle grants DELETE on our file.
    let ok = unsafe {
        (*info).FileNameLength = bytes as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
            name.len(),
        );
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            info.cast(),
            size as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clone_needs_an_aligned_non_sparse_host_file() {
        for unit in [4096, 65536] {
            assert!(cloneable_file(0x20, 128 << 20, unit));
            assert!(!cloneable_file(
                0x20 | FILE_ATTRIBUTE_SPARSE_FILE,
                128 << 20,
                unit
            ));
            assert!(!cloneable_file(0, unit + 1, unit));
            assert!(!cloneable_file(0, 0, unit));
        }
        assert!(!cloneable_file(0, 4096, 0));
    }

    #[test]
    fn admission_requires_plain_absolute_local_vhdx_names() {
        assert!(ordinary_path(Path::new(r"D:\images\sample.VHDX"), true).is_ok());
        for path in [
            r"D:\test.vhd",
            r"D:test.vhdx",
            r"test.vhdx",
            r"\\server\share\test.vhdx",
            r"\\.\PhysicalDrive1",
            r"\\?\GLOBALROOT\Device\Harddisk0\test.vhdx",
            r"D:\images\..\test.vhdx",
            r"D:\test.vhdx:more.vhdx",
            r"D:\directory. \test.vhdx",
            r"D:\test*.vhdx",
        ] {
            assert!(ordinary_path(Path::new(path), true).is_err(), "{path}");
        }
    }

    #[test]
    fn failed_enrollment_retires_only_the_exact_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.partial.vhdx");
        let original = dir.path().join("original.vhdx");
        for replace in [false, true] {
            fs::write(&path, b"our working file").unwrap();
            let id = file_storage::file_id_bytes(&backing(&path).unwrap()).unwrap();
            if replace {
                fs::rename(&path, &original).unwrap();
                fs::write(&path, b"other file").unwrap();
            }
            let message = PrivateImage::enroll(path.clone(), id, Err(invalid("geometry failure")))
                .err()
                .unwrap()
                .to_string();
            assert!(message.contains("geometry failure") && message.contains("job.partial.vhdx"));
            assert_eq!(message.contains("Could not retire"), replace);
            if replace {
                assert_eq!(fs::read(&path).unwrap(), b"other file");
                assert_eq!(fs::read(&original).unwrap(), b"our working file");
            } else {
                assert!(!path.exists());
            }
        }
    }

    /// What a scanner does: reads the file and shares no deletion.
    fn scanner(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(path)
            .unwrap()
    }

    #[test]
    fn a_detached_image_is_finished_once_a_scanner_lets_go_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.partial.vhdx");
        fs::write(&path, b"finished").unwrap();
        let id = file_storage::file_id_bytes(&backing(&path).unwrap()).unwrap();
        let reading = scanner(&path);
        let held = std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                drop(reading);
            });
            PrivateImage::reopen_for_finish(&path, id, None)
        })
        .unwrap();
        // The open that succeeded is as exclusive as the first try was.
        assert_eq!(
            File::open(&path).unwrap_err().raw_os_error(),
            Some(32),
            "the finished image is shared"
        );
        file_storage::mark_delete_on_close(&held).unwrap();
        drop(held);
        assert!(!path.exists());
    }

    #[test]
    fn an_image_that_stays_in_use_or_changes_meanwhile_is_not_finished() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("job.partial.vhdx");
        fs::write(&path, b"finished").unwrap();
        let state = |file: &File| {
            let data = file.metadata().unwrap();
            (data.len(), data.last_write_time())
        };
        let pause = Duration::from_millis(10);
        let reading = scanner(&path);
        let id = file_storage::file_id_bytes(&reading).unwrap();
        let sealed = Some(state(&reading));
        let error = PrivateImage::reopen_within(&path, id, sealed, 3, pause)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("after 3 retries")
                && error.contains("job.partial.vhdx")
                && error.contains("os error 32"),
            "{error}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"finished");
        // A program that writes to it while it is waited for.
        let error = std::thread::scope(|scope| {
            let path = &path;
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                OpenOptions::new()
                    .append(true)
                    .open(path)
                    .unwrap()
                    .write_all(b"!")
                    .unwrap();
                drop(reading);
            });
            PrivateImage::reopen_within(path, id, sealed, 1000, pause)
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("identity changed"), "{error}");
        // Nothing but a sharing refusal is waited for.
        let gone = dir.path().join("gone.vhdx");
        let error = PrivateImage::reopen_within(&gone, id, None, 1000, pause).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("after 0 retries"), "{error}");
    }

    #[test]
    fn publication_cannot_replace_an_output_created_after_admission() {
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("job.partial.vhdx");
        let final_name = dir.path().join("new.vhdx");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(FILE_GENERIC_WRITE | DELETE)
            .share_mode(0)
            .open(&private)
            .unwrap();
        file.write_all(b"candidate").unwrap();
        fs::write(&final_name, b"existing").unwrap();
        assert!(rename_new(&file, &final_name).is_err());
        assert_eq!(fs::read(&final_name).unwrap(), b"existing");
        let other = dir.path().join("another.vhdx");
        rename_new(&file, &other).unwrap();
        drop(file);
        assert_eq!(fs::read(other).unwrap(), b"candidate");
        assert!(!private.exists());
    }
}
