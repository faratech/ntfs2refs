//! Opaque exact-file object-ID marker observations within the existing Windows
//! physically read-only native collection. No source setters or RM controls.
use crate::{
    attestation::{FileIdentity, NativeRequestDomain},
    general_layout::{GeneralDiskBinding, GeneralDiskLayoutProfile},
    shadow_native::report_memory::{ReportMemoryAccountant, ReportMemoryLease},
};
use serde::Serialize;
use std::{
    fmt,
    fs::{File, OpenOptions},
    io, mem,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    Storage::FileSystem::{
        FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FileIdType, GetFileInformationByHandleEx,
        OpenFileById,
    },
    System::IO::DeviceIoControl,
};

// winioctl.h 10.0.26100.0: CTL_CODE(FILE_DEVICE_FILE_SYSTEM,39,METHOD_BUFFERED,FILE_ANY_ACCESS); FILE_OBJECTID_BUFFER is64 bytes.
const GET_OBJECT_ID: u32 = (9 << 16) | (39 << 2);
fn invalid(s: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s.into())
}
fn u32_at(b: &[u8], at: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        b.get(at..at + 4)
            .ok_or_else(|| invalid("short marker DWORD"))?
            .try_into()
            .unwrap(),
    ))
}
fn u64_at(b: &[u8], at: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        b.get(at..at + 8)
            .ok_or_else(|| invalid("short marker QWORD"))?
            .try_into()
            .unwrap(),
    ))
}

#[derive(Debug, Serialize)]
pub struct WindowsObjectIdQuery {
    pub operation: &'static str,
    pub code_or_class: u32,
    pub succeeded: bool,
    pub native_error: Option<i32>,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Serialize)]
pub struct WindowsObjectIdRow {
    pub identity: FileIdentity,
    pub open_error: Option<i32>,
    pub file_id_before: Option<WindowsObjectIdQuery>,
    pub standard_before: Option<WindowsObjectIdQuery>,
    pub attributes_before: Option<WindowsObjectIdQuery>,
    pub object_id: Option<WindowsObjectIdQuery>,
    pub file_id_after: Option<WindowsObjectIdQuery>,
    pub standard_after: Option<WindowsObjectIdQuery>,
    pub attributes_after: Option<WindowsObjectIdQuery>,
}
#[derive(Debug, Serialize)]
pub struct WindowsObjectIdPass {
    pub volume_open_error: Option<i32>,
    pub volume_extents: Option<WindowsObjectIdQuery>,
    pub ntfs_volume_data: Option<WindowsObjectIdQuery>,
    pub rows: Vec<WindowsObjectIdRow>,
}
#[derive(Debug, Serialize)]
pub struct WindowsObjectIdAudit {
    pub kind: &'static str,
    pub binding: GeneralDiskBinding,
    pub source_inspection_sha256: String,
    pub ntfs_serial: u64,
    pub before: Option<WindowsObjectIdPass>,
    pub after: Option<WindowsObjectIdPass>,
    pub source_write_calls: u64,
    pub payload_read_calls: u64,
    pub rm_mutation_calls: u64,
}
/// Not constructible or deserializable by the application. The same opaque
/// owner retains all raw queries and the shared memory payments.
pub struct VerifiedWindowsObjectIds {
    audit: WindowsObjectIdAudit,
    selected: Vec<(usize, FileIdentity)>,
    _leases: Vec<Box<dyn ReportMemoryLease>>,
}
impl fmt::Debug for VerifiedWindowsObjectIds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedWindowsObjectIds")
            .field("markers", &self.selected.len())
            .finish_non_exhaustive()
    }
}
impl VerifiedWindowsObjectIds {
    pub fn binding(&self) -> &GeneralDiskBinding {
        &self.audit.binding
    }
    pub fn audit(&self) -> &WindowsObjectIdAudit {
        &self.audit
    }
    pub fn len(&self) -> usize {
        self.selected.len()
    }
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }
    pub fn require_identity_scope(
        &self,
        binding: &GeneralDiskBinding,
        inspection_sha256: [u8; 32],
        identity: &FileIdentity,
    ) -> io::Result<()> {
        if binding != &self.audit.binding
            || hex::encode(inspection_sha256) != self.audit.source_inspection_sha256
            || !self.selected.iter().any(|(_, id)| id == identity)
        {
            return Err(invalid(
                "Windows object-ID marker belongs to another actual source/inspection/identity",
            ));
        }
        Ok(())
    }
    pub fn require_raw_object_id_scope(
        &self,
        binding: &GeneralDiskBinding,
        inspection_sha256: [u8; 32],
        identity: &FileIdentity,
        raw: &[u8; 16],
        extended: &[u8; 48],
    ) -> io::Result<()> {
        self.require_identity_scope(binding, inspection_sha256, identity)?;
        for pass in [&self.audit.before, &self.audit.after] {
            let row = pass
                .as_ref()
                .and_then(|pass| pass.rows.iter().find(|row| &row.identity == identity))
                .ok_or_else(|| invalid("Windows object ID has no exact native row"))?;
            let native = bytes(&row.object_id, 64)?;
            if native[..16] != raw[..] || native[16..64] != extended[..] {
                return Err(invalid(
                    "raw Windows object ID/index extended bytes differ from protected native before/after queries",
                ));
            }
        }
        Ok(())
    }
    pub(crate) fn refuse(self: Arc<Self>, error: io::Error) -> io::Error {
        io::Error::other(VerifiedRefusal {
            reason: error.to_string(),
            witness: self,
        })
    }
}
#[derive(Debug)]
struct VerifiedRefusal {
    reason: String,
    witness: Arc<VerifiedWindowsObjectIds>,
}
impl fmt::Display for VerifiedRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Windows object-ID protected collection refused: {}; retained native evidence: {}",
            self.reason,
            serde_json::to_string(self.witness.audit()).map_err(|_| fmt::Error)?
        )
    }
}
impl std::error::Error for VerifiedRefusal {}
pub(crate) struct PendingWindowsObjectIds {
    audit: WindowsObjectIdAudit,
    selected: Vec<(usize, FileIdentity)>,
    leases: Vec<Box<dyn ReportMemoryLease>>,
}
struct Refusal {
    reason: String,
    audit: WindowsObjectIdAudit,
    _leases: Vec<Box<dyn ReportMemoryLease>>,
}
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsObjectIdRefusal")
            .field("reason", &self.reason)
            .field("audit", &self.audit)
            .finish()
    }
}
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Windows object-ID marker observation refused: {}; retained native evidence: {}",
            self.reason,
            serde_json::to_string(&self.audit).map_err(|_| fmt::Error)?
        )
    }
}
impl std::error::Error for Refusal {}
impl PendingWindowsObjectIds {
    pub(crate) fn refuse(self, error: io::Error) -> io::Error {
        io::Error::other(Refusal {
            reason: error.to_string(),
            audit: self.audit,
            _leases: self.leases,
        })
    }
    pub(crate) fn begin(
        binding: &GeneralDiskBinding,
        selectors: &impl NativeRequestDomain,
        payer: &Arc<dyn ReportMemoryAccountant>,
    ) -> io::Result<Self> {
        let header = selectors.header();
        if binding.layout_profile != GeneralDiskLayoutProfile::OfflineWindows
            || header.disk_number != binding.disk_number
            || header.partition_offset != binding.identity.partition_offset
            || header.partition_length != binding.identity.partition_bytes
            || header.volume != format!("{}\\", binding.volume_path()?)
            || header.source_inspection_sha256.len() != 64
        {
            return Err(invalid(
                "actual offline Windows marker source binding required",
            ));
        }
        let base_bytes = (256 * 1024u64)
            .checked_add(payer.lease_heap_bytes())
            .ok_or_else(|| invalid("Windows object-ID marker base RAM overflow"))?;
        let base = payer.reserve(base_bytes)?;
        let mut result = Self {
            audit: WindowsObjectIdAudit {
                kind: "protected-Windows-object-ID-observation-v1",
                binding: binding.clone(),
                source_inspection_sha256: header.source_inspection_sha256.clone(),
                ntfs_serial: header.ntfs_serial,
                before: None,
                after: None,
                source_write_calls: 0,
                payload_read_calls: 0,
                rm_mutation_calls: 0,
            },
            selected: Vec::new(),
            leases: vec![base],
        };
        let selection = (|| -> io::Result<()> {
            for index in 0..selectors.len() {
                if let Some(identity) = selectors.windows_object_id_identity(index)? {
                    if identity != selectors.identity(index)?
                        || identity.record_number < 16
                        || result.selected.last().is_some_and(|(_, previous)| {
                            previous.record_number >= identity.record_number
                        })
                    {
                        return Err(invalid(
                            "Windows object-ID marker selector identity/order differs",
                        ));
                    }
                    // Covers both retained64KiB query replies, all fixed native
                    // identity fields, vector growth and bounded error audit.
                    let retained_bytes = (512 * 1024u64)
                        .checked_add(payer.lease_heap_bytes())
                        .and_then(|bytes| {
                            bytes.checked_add(4 * mem::size_of::<WindowsObjectIdRow>() as u64)
                        })
                        .ok_or_else(|| invalid("Windows object-ID marker retained RAM overflow"))?;
                    let lease = payer.reserve(retained_bytes)?;
                    result.selected.try_reserve(1).map_err(io::Error::other)?;
                    result.leases.try_reserve(1).map_err(io::Error::other)?;
                    result.leases.push(lease);
                    result.selected.push((index, identity));
                }
            }
            Ok(())
        })();
        if let Err(error) = selection {
            return Err(result.refuse(error));
        }
        let (pass, status) = capture(binding, &result.selected, header.ntfs_serial);
        result.audit.before = Some(pass);
        if let Err(error) = status {
            return Err(result.refuse(error));
        }
        Ok(result)
    }
    pub(crate) fn finish(
        mut self,
        selectors: &impl NativeRequestDomain,
    ) -> io::Result<VerifiedWindowsObjectIds> {
        let selection = (|| -> io::Result<()> {
            if selectors.header().source_inspection_sha256 != self.audit.source_inspection_sha256
                || selectors.header().ntfs_serial != self.audit.ntfs_serial
            {
                return Err(invalid(
                    "Windows object-ID marker source changed during collection",
                ));
            }
            let mut count = 0;
            for index in 0..selectors.len() {
                if let Some(id) = selectors.windows_object_id_identity(index)? {
                    if self.selected.get(count) != Some(&(index, id)) {
                        return Err(invalid("Windows object-ID marker selection changed"));
                    }
                    count += 1;
                }
            }
            if count != self.selected.len() {
                return Err(invalid("Windows object-ID marker coverage changed"));
            }
            Ok(())
        })();
        if let Err(error) = selection {
            return Err(self.refuse(error));
        }
        let (pass, status) = capture(&self.audit.binding, &self.selected, self.audit.ntfs_serial);
        self.audit.after = Some(pass);
        if let Err(error) = status {
            return Err(self.refuse(error));
        }
        let before = self.audit.before.as_ref().unwrap();
        let after = self.audit.after.as_ref().unwrap();
        let stable = before.rows.len() == after.rows.len()
            && before.rows.iter().zip(&after.rows).all(|(a, b)| {
                a.identity == b.identity
                    && same(&a.file_id_before, &b.file_id_before)
                    && same(&a.standard_before, &b.standard_before)
                    && same(&a.attributes_before, &b.attributes_before)
                    && same(&a.object_id, &b.object_id)
            });
        if !stable {
            return Err(self.refuse(invalid(
                "Windows object-ID marker native facts changed across complete collection",
            )));
        }
        Ok(VerifiedWindowsObjectIds {
            audit: self.audit,
            selected: self.selected,
            _leases: self.leases,
        })
    }
}
fn same(a: &Option<WindowsObjectIdQuery>, b: &Option<WindowsObjectIdQuery>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a.succeeded == b.succeeded && a.native_error == b.native_error && a.bytes == b.bytes
        }
        _ => false,
    }
}
fn query(file: &File, code: u32, name: &'static str, capacity: usize) -> WindowsObjectIdQuery {
    let mut bytes = vec![0; capacity];
    let mut used = 0;
    // SAFETY: live read-only metadata handle, bounded initialized output,
    // no input and no overlapped operation. All listed controls are queries.
    let success = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            ptr::null(),
            0,
            bytes.as_mut_ptr().cast(),
            capacity as u32,
            &mut used,
            ptr::null_mut(),
        )
    } != 0;
    let mut error = if success {
        None
    } else {
        Some(io::Error::last_os_error().raw_os_error().unwrap_or(31))
    };
    let success = success && (used as usize <= capacity);
    if used as usize > capacity {
        error = Some(13);
        bytes.clear();
    } else {
        bytes.truncate(used as usize);
    }
    bytes.shrink_to_fit();
    WindowsObjectIdQuery {
        operation: name,
        code_or_class: code,
        succeeded: success,
        native_error: error,
        bytes,
    }
}
fn info(file: &File, class: i32, length: usize, name: &'static str) -> WindowsObjectIdQuery {
    // FILE_ID_INFO and FILE_STANDARD_INFO hold 8-byte fields, and Windows
    // refuses an output that is not aligned to them; a byte vector is so
    // aligned only by the allocator's choice. The answer is written into the
    // thread's 8-byte-aligned query buffer and copied out.
    let (succeeded, error, bytes) = crate::query_scratch::with(length, |response| {
        // SAFETY: exact bounded, 8-byte-aligned FILE_*_INFO output and a live
        // no-follow handle; synchronous query, the pointer is not retained.
        let succeeded = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                response.as_mut_ptr().cast(),
                length as u32,
            )
        } != 0;
        if succeeded {
            (true, None, response.to_vec())
        } else {
            let error = io::Error::last_os_error().raw_os_error().unwrap_or(31);
            (false, Some(error), Vec::new())
        }
    });
    WindowsObjectIdQuery {
        operation: name,
        code_or_class: class as u32,
        succeeded,
        native_error: error,
        bytes,
    }
}
fn capture(
    binding: &GeneralDiskBinding,
    selected: &[(usize, FileIdentity)],
    serial: u64,
) -> (WindowsObjectIdPass, io::Result<()>) {
    let mut pass = WindowsObjectIdPass {
        volume_open_error: None,
        volume_extents: None,
        ntfs_volume_data: None,
        rows: Vec::new(),
    };
    let status = (|| -> io::Result<()> {
        let volume = match OpenOptions::new()
            .read(true)
            .share_mode(7)
            .custom_flags(0x02000000)
            .open(binding.volume_path()?)
        {
            Ok(v) => v,
            Err(e) => {
                pass.volume_open_error = e.raw_os_error();
                return Err(e);
            }
        };
        pass.volume_extents = Some(query(
            &volume,
            0x560000,
            "IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS",
            64,
        ));
        pass.ntfs_volume_data = Some(query(&volume, 0x90064, "FSCTL_GET_NTFS_VOLUME_DATA", 128));
        let ext = pass.volume_extents.as_ref().unwrap();
        let ntfs = pass.ntfs_volume_data.as_ref().unwrap();
        if !ext.succeeded
            || !ntfs.succeeded
            || ntfs.bytes.len() < 96
            || u64_at(&ntfs.bytes, 0)? != serial
        {
            return Err(invalid(
                "Windows object-ID marker volume native route/NTFS serial differs",
            ));
        }
        binding.validate_volume_extent(&ext.bytes)?;
        for (_, identity) in selected {
            let mut row = WindowsObjectIdRow {
                identity: identity.clone(),
                open_error: None,
                file_id_before: None,
                standard_before: None,
                attributes_before: None,
                object_id: None,
                file_id_after: None,
                standard_after: None,
                attributes_after: None,
            };
            let descriptor = FILE_ID_DESCRIPTOR {
                dwSize: mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
                Type: FileIdType,
                Anonymous: FILE_ID_DESCRIPTOR_0 {
                    FileId: identity.reference() as i64,
                },
            };
            // SAFETY: exact NTFS file reference, READ_ATTRIBUTES only and no
            // reparse following. No payload read or write rights are requested.
            let handle = unsafe {
                OpenFileById(
                    volume.as_raw_handle(),
                    &descriptor,
                    0x80,
                    7,
                    ptr::null(),
                    0x02200000,
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                let error = io::Error::last_os_error();
                row.open_error = error.raw_os_error();
                pass.rows.push(row);
                return Err(error);
            }
            // SAFETY: unique ownership of the new native file handle.
            let file = unsafe { File::from_raw_handle(handle) };
            row.file_id_before = Some(info(&file, 18, 24, "FileIdInfo"));
            row.standard_before = Some(info(&file, 1, 24, "FileStandardInfo"));
            row.attributes_before = Some(info(&file, 9, 8, "FileAttributeTagInfo"));
            row.object_id = Some(query(&file, GET_OBJECT_ID, "FSCTL_GET_OBJECT_ID", 64));
            row.file_id_after = Some(info(&file, 18, 24, "FileIdInfo"));
            row.standard_after = Some(info(&file, 1, 24, "FileStandardInfo"));
            row.attributes_after = Some(info(&file, 9, 8, "FileAttributeTagInfo"));
            pass.rows.push(row);
            validate_row(pass.rows.last().unwrap(), serial)?;
        }
        Ok(())
    })();
    (pass, status)
}
fn bytes(query: &Option<WindowsObjectIdQuery>, length: usize) -> io::Result<&[u8]> {
    let q = query
        .as_ref()
        .ok_or_else(|| invalid("missing marker query"))?;
    if !q.succeeded || q.native_error.is_some() || q.bytes.len() != length {
        return Err(invalid(format!(
            "Windows object-ID marker query {} failed/changed shape: {:?}",
            q.operation, q.native_error
        )));
    }
    Ok(&q.bytes)
}
fn validate_row(row: &WindowsObjectIdRow, serial: u64) -> io::Result<()> {
    let id = bytes(&row.file_id_before, 24)?;
    let standard = bytes(&row.standard_before, 24)?;
    let attrs = bytes(&row.attributes_before, 8)?;
    // A reparse point may hold an object ID (Windows gave one to an app
    // execution alias, `wt.exe`, 2026-12-06): the handle is the point's own
    // (opened without following it), the object ID is archived and not
    // carried over, and the point is converted by its own policy. Its flag
    // and its tag have to agree.
    let reparse = u32_at(attrs, 0)? & 0x400 != 0;
    if u64_at(id, 0)? != serial
        || u64_at(id, 8)? != row.identity.reference()
        || u64_at(id, 16)? != 0
        || standard[20] != 0
        || reparse != (u32_at(attrs, 4)? != 0)
        || !same(&row.file_id_before, &row.file_id_after)
        || !same(&row.standard_before, &row.standard_after)
        || !same(&row.attributes_before, &row.attributes_after)
    {
        return Err(invalid(
            "Windows object-ID marker native identity/type changed",
        ));
    }
    let _ = bytes(&row.object_id, 64)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{FileIdentity, WindowsObjectIdQuery, WindowsObjectIdRow, info, validate_row};

    fn answer(bytes: &[u8]) -> Option<WindowsObjectIdQuery> {
        Some(WindowsObjectIdQuery {
            operation: "test",
            code_or_class: 0,
            succeeded: true,
            native_error: None,
            bytes: bytes.to_vec(),
        })
    }

    /// The row the 10 TB Windows' run refused on (2026-12-06): `wt.exe`, an
    /// app execution alias (a reparse point, tag 0x8000001B) with an object
    /// ID, its bytes as the protected collection read them.
    fn wt_alias(attributes: [u8; 8]) -> WindowsObjectIdRow {
        let file_id = [
            212, 18, 169, 14, 59, 169, 14, 88, 230, 143, 2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let standard = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut object_id = [0u8; 64];
        object_id[..48].copy_from_slice(&[
            250, 51, 221, 250, 230, 240, 241, 17, 133, 30, 255, 204, 100, 40, 203, 82, 140, 109,
            25, 48, 56, 90, 45, 65, 191, 33, 207, 125, 211, 213, 234, 104, 250, 51, 221, 250, 230,
            240, 241, 17, 133, 30, 255, 204, 100, 40, 203, 82,
        ]);
        WindowsObjectIdRow {
            identity: FileIdentity {
                record_number: 167_910,
                sequence_number: 2,
            },
            open_error: None,
            file_id_before: answer(&file_id),
            standard_before: answer(&standard),
            attributes_before: answer(&attributes),
            object_id: answer(&object_id),
            file_id_after: answer(&file_id),
            standard_after: answer(&standard),
            attributes_after: answer(&attributes),
        }
    }
    const SERIAL: u64 = 6_345_194_996_125_733_588;

    #[test]
    fn a_reparse_point_with_an_object_id_is_observed_when_its_flag_and_tag_agree() {
        // ARCHIVE | REPARSE_POINT, IO_REPARSE_TAG_APPEXECLINK.
        validate_row(&wt_alias([32, 4, 0, 0, 27, 0, 0, 128]), SERIAL).unwrap();
        // A plain file: neither the flag nor a tag.
        validate_row(&wt_alias([32, 0, 0, 0, 0, 0, 0, 0]), SERIAL).unwrap();
    }

    #[test]
    fn a_reparse_flag_without_a_tag_or_a_tag_without_the_flag_is_refused() {
        for attributes in [[32, 4, 0, 0, 0, 0, 0, 0], [32, 0, 0, 0, 27, 0, 0, 128]] {
            let error = validate_row(&wt_alias(attributes), SERIAL).unwrap_err();
            assert!(
                error.to_string().contains("identity/type changed"),
                "{error}"
            );
        }
        // Another volume's file, and one whose attributes moved meanwhile.
        assert!(validate_row(&wt_alias([32, 4, 0, 0, 27, 0, 0, 128]), SERIAL + 1).is_err());
        let mut moved = wt_alias([32, 4, 0, 0, 27, 0, 0, 128]);
        moved.attributes_after = answer(&[32, 0, 0, 0, 0, 0, 0, 0]);
        assert!(validate_row(&moved, SERIAL).is_err());
    }

    #[test]
    fn each_information_class_is_answered_in_full_from_the_aligned_buffer() {
        let path =
            std::env::temp_dir().join(format!("n2r-object-ids-info-{}.tmp", std::process::id()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        for (class, length) in [(18, 24), (1, 24), (9, 8)] {
            let query = info(&file, class, length, "test");
            assert!(query.succeeded, "class {class}: {:?}", query.native_error);
            assert_eq!(query.native_error, None);
            assert_eq!(query.bytes.len(), length, "class {class}");
        }
        // FILE_STANDARD_INFO.NumberOfLinks: the answer itself, copied out.
        let standard = info(&file, 1, 24, "test").bytes;
        assert_eq!(u32::from_le_bytes(standard[16..20].try_into().unwrap()), 1);
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}
