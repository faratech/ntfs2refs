//! All attachments are scoped to a provider handle. Opening a caller's
//! existing image can request only a read-only attachment.
use super::*;
use crate::drive_inventory::{self, PartitionSelection};

const FIXED: u32 = 2;
const DYNAMIC: u32 = 3;
const DIFFERENCING: u32 = 4;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Geometry {
    pub bytes: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub block_bytes: u32,
    pub(super) kind: u32,
    id: [u8; 16],
}

impl Geometry {
    pub fn fixed(&self) -> bool {
        self.kind == FIXED
    }

    pub(super) fn get(handle: &VirtualHandle) -> io::Result<Self> {
        let size = query(handle, GET_VIRTUAL_DISK_INFO_SIZE)?;
        let kind = query(handle, GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE)?;
        let physical = query(handle, GET_VIRTUAL_DISK_INFO_VHD_PHYSICAL_SECTOR_SIZE)?;
        let id = query(handle, GET_VIRTUAL_DISK_INFO_VIRTUAL_DISK_ID)?;
        let storage = query(handle, GET_VIRTUAL_DISK_INFO_VIRTUAL_STORAGE_TYPE)?;
        if layout::u32_at(&storage, 8)? != VIRTUAL_STORAGE_TYPE_DEVICE_VHDX
            || storage.get(12..28)
                != Some(guid_bytes(&VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT).as_slice())
        {
            return Err(invalid("Microsoft VHDX provider required"));
        }
        let result = Self {
            bytes: layout::u64_at(&size, 8)?,
            logical_sector: layout::u32_at(&size, 28)?,
            block_bytes: layout::u32_at(&size, 24)?,
            physical_sector: layout::u32_at(&physical, 8)?,
            kind: layout::u32_at(&kind, 8)?,
            id: id
                .get(8..24)
                .ok_or_else(|| invalid("VHDX ID absent"))?
                .try_into()
                .unwrap(),
        };
        if result.id == [0; 16]
            || result.bytes == 0
            || result.bytes > i64::MAX as u64
            || !matches!(result.logical_sector, 512 | 4096)
            || !matches!(result.physical_sector, 512 | 4096)
            || result.logical_sector > result.physical_sector
            || !result
                .bytes
                .is_multiple_of(u64::from(result.logical_sector))
        {
            return Err(invalid("VHDX geometry or disk identity is invalid"));
        }
        Ok(result)
    }
    pub fn same_layout(&self, other: &Self) -> bool {
        self.bytes == other.bytes
            && self.logical_sector == other.logical_sector
            && self.physical_sector == other.physical_sector
    }
}
pub(super) fn provider() -> VIRTUAL_STORAGE_TYPE {
    VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    }
}
pub(super) fn create(
    path: PathBuf,
    params: CREATE_VIRTUAL_DISK_PARAMETERS_0_1,
    fixed: bool,
    shape: &Geometry,
    child: bool,
) -> io::Result<PrivateImage> {
    let name = path_wide(&path)?;
    let parameters = CREATE_VIRTUAL_DISK_PARAMETERS {
        Version: CREATE_VIRTUAL_DISK_VERSION_2,
        Anonymous: CREATE_VIRTUAL_DISK_PARAMETERS_0 { Version2: params },
    };
    let flags = if fixed {
        CREATE_VIRTUAL_DISK_FLAG_FULL_PHYSICAL_ALLOCATION
    } else {
        CREATE_VIRTUAL_DISK_FLAG_NONE
    };
    let mut handle = ptr::null_mut();
    // SAFETY: all names are terminated and live through this synchronous
    // call. There is no overwrite flag. Only a new private file is accepted.
    win(unsafe {
        CreateVirtualDisk(
            &provider(),
            name.as_ptr(),
            VIRTUAL_DISK_ACCESS_NONE,
            ptr::null_mut(),
            flags,
            0,
            &parameters,
            ptr::null(),
            &mut handle,
        )
    })
    .map_err(|e| context("creating private VHDX", &path, e))?;
    let handle = owned(handle).map_err(|e| context("opening the newly created VHDX", &path, e))?;
    // Bind cleanup to the backing file while the provider still holds
    // the new disk. Leave an unidentified file alone, naming its path.
    let id = backing(&path)
        .and_then(|file| file_storage::file_id_bytes(&file))
        .map_err(|e| context("identifying newly created VHDX, left in place", &path, e))?;
    let geometry = Geometry::get(&handle).and_then(|geometry| {
        if !shape.same_layout(&geometry)
            || geometry.kind != if child { DIFFERENCING } else { shape.kind }
        {
            return Err(invalid(
                "new Windows image differs from requested VHDX geometry or type",
            ));
        }
        Ok(geometry)
    });
    drop(handle);
    PrivateImage::enroll(path, id, geometry)
}
fn owned(handle: HANDLE) -> io::Result<VirtualHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(invalid("VHDX provider returned no handle"));
    }
    Ok(VirtualHandle(handle))
}
pub(super) fn open(path: &Path, readonly: bool, info_only: bool) -> io::Result<VirtualHandle> {
    let name = path_wide(path)?;
    let p = OPEN_VIRTUAL_DISK_PARAMETERS {
        Version: OPEN_VIRTUAL_DISK_VERSION_2,
        Anonymous: OPEN_VIRTUAL_DISK_PARAMETERS_0 {
            Version2: OPEN_VIRTUAL_DISK_PARAMETERS_0_1 {
                GetInfoOnly: info_only.into(),
                ReadOnly: readonly.into(),
                ..Default::default()
            },
        },
    };
    let flags = if info_only {
        OPEN_VIRTUAL_DISK_FLAG_NO_PARENTS
    } else {
        OPEN_VIRTUAL_DISK_FLAG_NONE
    };
    let mut h = ptr::null_mut();
    // SAFETY: initialized v2 parameters, zero access mask, live terminated
    // name and writable handle slot. This cannot create a missing image.
    win(unsafe {
        OpenVirtualDisk(
            &provider(),
            name.as_ptr(),
            VIRTUAL_DISK_ACCESS_NONE,
            flags,
            &p,
            &mut h,
        )
    })
    .map_err(|e| context("opening Windows VHDX provider for", path, e))?;
    owned(h)
}
pub(super) fn is_loaded(handle: &VirtualHandle) -> io::Result<bool> {
    match layout::u32_at(&query(handle, GET_VIRTUAL_DISK_INFO_IS_LOADED)?, 8)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("invalid VHDX attachment state")),
    }
}
pub(super) fn inspect_standalone(path: &Path) -> io::Result<Geometry> {
    let h = open(path, true, true)?;
    if is_loaded(&h)? {
        return Err(invalid("VHDX is already attached. Detach it first."));
    }
    let kind = layout::u32_at(&query(&h, GET_VIRTUAL_DISK_INFO_PROVIDER_SUBTYPE)?, 8)?;
    if !matches!(kind, FIXED | DYNAMIC) {
        return Err(invalid(
            "standalone fixed or dynamic VHDX required; differencing images are unsupported",
        ));
    }
    Geometry::get(&h)
}

pub(super) fn device_name(handle: &VirtualHandle) -> io::Result<String> {
    let mut name = [0u16; 256];
    let mut size = mem::size_of_val(&name) as u32;
    // SAFETY: name is an initialized output buffer of the indicated size.
    win(unsafe { GetVirtualDiskPhysicalPath(handle.0, &mut size, name.as_mut_ptr()) })?;
    let end = name
        .iter()
        .position(|v| *v == 0)
        .ok_or_else(|| invalid("VHDX provider disk name is unterminated"))?;
    String::from_utf16(&name[..end]).map_err(|_| invalid("invalid VHDX route"))
}
fn number(handle: &VirtualHandle) -> io::Result<u32> {
    let path = device_name(handle)?;
    path.strip_prefix(r"\\.\PhysicalDrive")
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("VHDX provider did not name a disk number"))
}

pub struct Attachment<'a> {
    provider: VirtualHandle,
    backing: &'a File,
    parent: Option<&'a File>,
    pub(super) shape: &'a Geometry,
    disk: u32,
    mounted: bool,
    pub(super) read_only: bool,
}

pub(super) fn attach<'a>(
    file: &'a File,
    path: &Path,
    shape: &'a Geometry,
    read_only: bool,
    parent: Option<&'a File>,
) -> io::Result<Attachment<'a>> {
    if (shape.kind == DIFFERENCING) != parent.is_some() {
        return Err(invalid(
            "only a new child of a held standalone VHDX can be a work image",
        ));
    }
    if file_storage::file_id_bytes(&backing(path)?)? != file_storage::file_id_bytes(file)? {
        return Err(invalid("VHDX path does not name the held backing file"));
    }
    let h = open(path, read_only, false)?;
    if is_loaded(&h)? || Geometry::get(&h)? != *shape {
        return Err(invalid(
            "VHDX is attached or its identity or geometry changed",
        ));
    }
    let p = ATTACH_VIRTUAL_DISK_PARAMETERS {
        Version: ATTACH_VIRTUAL_DISK_VERSION_1,
        ..Default::default()
    };
    let flags = ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER
        | if read_only {
            ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
        } else {
            0
        };
    // SAFETY: v1 parameters and our open provider. No permanent attachment.
    win(unsafe { AttachVirtualDisk(h.0, ptr::null_mut(), flags, 0, &p, ptr::null()) })
        .map_err(|e| context("attaching private VHDX", path, e))?;
    let disk = number(&h)?;
    let result = Attachment {
        provider: h,
        backing: file,
        parent,
        shape,
        disk,
        mounted: true,
        read_only,
    };
    result.verify()?;
    Ok(result)
}

impl Attachment<'_> {
    pub(super) fn backing_id(&self) -> io::Result<[u8; 24]> {
        file_storage::file_id_bytes(self.backing)
    }
    pub fn disk_number(&self) -> u32 {
        self.disk
    }
    pub fn verify(&self) -> io::Result<()> {
        if !self.mounted
            || number(&self.provider)? != self.disk
            || Geometry::get(&self.provider)? != *self.shape
        {
            return Err(invalid("the VHDX attachment or geometry changed"));
        }
        self.open_bound(false).map(drop)
    }
    pub(super) fn open_bound(&self, writable: bool) -> io::Result<File> {
        if writable && self.read_only {
            return Err(invalid("no writes to a read-only VHDX attachment"));
        }
        let file =
            native::device_file(&format!(r"\\.\PhysicalDrive{}", self.disk), writable, false)?;
        require_backing(&file, self.backing, self.parent)?;
        Ok(file)
    }
    pub fn selection(&self, partition: u32) -> io::Result<PartitionSelection> {
        self.verify()?;
        let start = Instant::now();
        loop {
            let inventory = drive_inventory::inventory_drives_readonly()?;
            let result = drive_inventory::resolve_selection(
                &inventory,
                &self.disk.to_string(),
                Some(partition),
            )
            .and_then(|selection| {
                if selection.disk_number != self.disk
                    || selection.partition_number != partition
                    || selection.partition.contains_running_windows == Some(true)
                    || selection.partition.is_system == Some(true)
                {
                    return Err(invalid(
                        "a VHDX selection cannot be a live Windows or system volume",
                    ));
                }
                let current = inventory
                    .disks
                    .iter()
                    .find(|d| d.disk_number == self.disk)
                    .ok_or_else(|| invalid("attached VHDX not in inventory"))?;
                if current.size_bytes != Some(self.shape.bytes)
                    || current.contains_running_windows == Some(true)
                    || current.is_system == Some(true)
                    || inventory.disks.iter().any(|d| {
                        d.disk_number != self.disk
                            && (current.disk_guid.is_some() && d.disk_guid == current.disk_guid
                                || current.mbr_signature.is_some_and(|s| s != 0)
                                    && d.mbr_signature == current.mbr_signature)
                    })
                {
                    return Err(invalid(
                        "VHDX layout or identity conflict with another attached disk",
                    ));
                }
                Ok(selection)
            });
            if result.as_ref().is_ok_and(|s| {
                s.partition
                    .filesystem
                    .as_deref()
                    .is_some_and(|v| !v.is_empty())
            }) || start.elapsed() >= Duration::from_secs(STAGE_PUBLICATION_SECONDS)
            {
                self.verify()?;
                return result.map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "selecting partition {partition} of attached VHDX disk {}: {e}",
                            self.disk
                        ),
                    )
                });
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    pub fn require_work(&self, selection: &PartitionSelection) -> io::Result<()> {
        if self.read_only || selection.disk_number != self.disk {
            return Err(invalid(
                "only this job's writable private VHDX can be a conversion work disk",
            ));
        }
        self.verify()
    }
    pub fn detach(mut self) -> io::Result<()> {
        self.verify()?;
        self.release()
    }
    fn release(&mut self) -> io::Result<()> {
        if self.mounted {
            // SAFETY: this handle attached the disk in this scope.
            win(unsafe { DetachVirtualDisk(self.provider.0, DETACH_VIRTUAL_DISK_FLAG_NONE, 0) })?;
            self.mounted = false;
        }
        Ok(())
    }
}
impl Drop for Attachment<'_> {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

// Resolve the physical handle back to the exact held file. A disk number
// alone is never permission to change that disk.
fn require_backing(disk: &File, held: &File, parent: Option<&File>) -> io::Result<()> {
    let mut words = [0u64; 8192];
    let base = words.as_mut_ptr().cast::<STORAGE_DEPENDENCY_INFO>();
    let mut used = 0;
    // SAFETY: aligned, zeroed, bounded dependency header and payload.
    unsafe {
        (*base).Version = STORAGE_DEPENDENCY_INFO_VERSION_2;
    }
    win(unsafe {
        GetStorageDependencyInformation(
            disk.as_raw_handle(),
            GET_STORAGE_DEPENDENCY_FLAG_DISK_HANDLE | GET_STORAGE_DEPENDENCY_FLAG_HOST_VOLUMES,
            mem::size_of_val(&words) as u32,
            base,
            &mut used,
        )
    })?;
    if used as usize > mem::size_of_val(&words)
        || (used as usize) < mem::size_of::<STORAGE_DEPENDENCY_INFO>()
    {
        return Err(invalid("invalid VHDX storage dependency length"));
    }
    // SAFETY: complete header and at least one native entry above.
    let info = unsafe { &*base };
    let n = info.NumberEntries as usize;
    if info.Version != STORAGE_DEPENDENCY_INFO_VERSION_2
        || n == 0
        || n != if parent.is_some() { 2 } else { 1 }
        || (n - 1) * mem::size_of::<STORAGE_DEPENDENCY_INFO_TYPE_2>()
            + mem::size_of::<STORAGE_DEPENDENCY_INFO>()
            > used as usize
    {
        return Err(invalid(&format!(
            "VHDX dependency chain contains {n} entries, expected {}",
            1 + usize::from(parent.is_some())
        )));
    }
    let text = |p: *const u16| -> io::Result<String> {
        let low = words.as_ptr() as usize;
        let high = low + used as usize;
        if !(low..high).contains(&(p as usize)) || !(p as usize).is_multiple_of(2) {
            return Err(invalid("invalid Windows VHDX dependency string"));
        }
        // SAFETY: the address and length are confined to the returned output.
        let s = unsafe { std::slice::from_raw_parts(p, (high - p as usize) / 2) };
        let end = s
            .iter()
            .position(|c| *c == 0)
            .ok_or_else(|| invalid("unterminated VHDX dependency"))?;
        String::from_utf16(&s[..end]).map_err(|_| invalid("invalid VHDX dependency name"))
    };
    // SAFETY: the checked V2 structure above includes exactly n entries.
    let entries = unsafe {
        std::slice::from_raw_parts(
            ptr::addr_of!(info.Anonymous.Version2Entries).cast::<STORAGE_DEPENDENCY_INFO_TYPE_2>(),
            n,
        )
    };
    // The dependency with level zero can be the parent. Bind every
    // file, independently of the order in which Windows enumerates it.
    let mut found = false;
    let mut parent_found = false;
    for entry in entries {
        if entry.VirtualStorageType.DeviceId != VIRTUAL_STORAGE_TYPE_DEVICE_VHDX
            || guid_bytes(&entry.VirtualStorageType.VendorId)
                != guid_bytes(&VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT)
        {
            return Err(invalid("non-Windows VHDX in attachment dependencies"));
        }
        let name = format!(
            "{}\\{}",
            text(entry.HostVolumeName)?.trim_end_matches('\\'),
            text(entry.DependentVolumeRelativePath)?.trim_start_matches('\\')
        );
        if !found && file_storage::held_at_guid_path(held, &name)? {
            found = true;
        } else if !parent_found
            && let Some(parent) = parent
            && file_storage::held_at_guid_path(parent, &name)?
        {
            parent_found = true;
        } else {
            return Err(invalid(&format!(
                "unexpected VHDX dependency at level {}: {name}",
                entry.AncestorLevel
            )));
        }
    }
    if !found || parent_found != parent.is_some() {
        return Err(invalid(
            "VHDX backing or parent differs from the held files",
        ));
    }
    Ok(())
}
