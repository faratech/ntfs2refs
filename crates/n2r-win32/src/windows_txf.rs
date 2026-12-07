//! Opaque exact-file TxF marker observations within the existing Windows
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

// winioctl.h 10.0.26100.0: CTL_CODE(FILE_DEVICE_FILE_SYSTEM,82/91/92,
// METHOD_BUFFERED,FILE_READ_DATA). Official output layouts are48/16 bytes.
const QUERY_RM: u32 = (9 << 16) | (1 << 14) | (82 << 2);
const GET_METADATA: u32 = (9 << 16) | (1 << 14) | (91 << 2);
const GET_VERSION: u32 = (9 << 16) | (1 << 14) | (92 << 2);
const MAX_REPLY: usize = 65536;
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
pub struct WindowsTxfQuery {
    pub operation: &'static str,
    pub code_or_class: u32,
    pub succeeded: bool,
    pub native_error: Option<i32>,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Serialize)]
pub struct WindowsTxfMarkerRow {
    pub identity: FileIdentity,
    pub open_error: Option<i32>,
    pub file_id_before: Option<WindowsTxfQuery>,
    pub standard_before: Option<WindowsTxfQuery>,
    pub attributes_before: Option<WindowsTxfQuery>,
    pub metadata: Option<WindowsTxfQuery>,
    pub version: Option<WindowsTxfQuery>,
    pub resource_manager: Option<WindowsTxfQuery>,
    pub file_id_after: Option<WindowsTxfQuery>,
    pub standard_after: Option<WindowsTxfQuery>,
    pub attributes_after: Option<WindowsTxfQuery>,
}
#[derive(Debug, Serialize)]
pub struct WindowsTxfPass {
    pub volume_open_error: Option<i32>,
    pub volume_extents: Option<WindowsTxfQuery>,
    pub ntfs_volume_data: Option<WindowsTxfQuery>,
    pub rows: Vec<WindowsTxfMarkerRow>,
}
#[derive(Debug, Serialize)]
pub struct WindowsTxfAudit {
    pub kind: &'static str,
    pub binding: GeneralDiskBinding,
    pub source_inspection_sha256: String,
    pub ntfs_serial: u64,
    pub before: Option<WindowsTxfPass>,
    pub after: Option<WindowsTxfPass>,
    pub source_write_calls: u64,
    pub payload_read_calls: u64,
    pub rm_mutation_calls: u64,
}
/// Not constructible or deserializable by the application. The same opaque
/// owner retains all raw queries and the shared memory payments.
pub struct VerifiedWindowsTxfMarkers {
    audit: WindowsTxfAudit,
    selected: Vec<(usize, FileIdentity)>,
    _leases: Vec<Box<dyn ReportMemoryLease>>,
}
impl fmt::Debug for VerifiedWindowsTxfMarkers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedWindowsTxfMarkers")
            .field("markers", &self.selected.len())
            .finish_non_exhaustive()
    }
}
impl VerifiedWindowsTxfMarkers {
    pub fn binding(&self) -> &GeneralDiskBinding {
        &self.audit.binding
    }
    pub fn audit(&self) -> &WindowsTxfAudit {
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
                "Windows TxF marker belongs to another actual source/inspection/identity",
            ));
        }
        Ok(())
    }
    pub fn require_raw_marker_scope(
        &self,
        binding: &GeneralDiskBinding,
        inspection_sha256: [u8; 32],
        identity: &FileIdentity,
        raw: &[u8; 56],
    ) -> io::Result<()> {
        self.require_identity_scope(binding, inspection_sha256, identity)?;
        for pass in [&self.audit.before, &self.audit.after] {
            let row = pass
                .as_ref()
                .and_then(|pass| pass.rows.iter().find(|row| &row.identity == identity))
                .ok_or_else(|| invalid("Windows TxF raw marker has no exact native row"))?;
            let metadata = bytes(&row.metadata, 48)?;
            if metadata[..8] != raw[16..24]
                || metadata[8..16] != [0; 8]
                || metadata[32..40] != raw[24..32]
            {
                return Err(invalid(
                    "raw Windows TxF marker ID/LSN differs from protected native before/after queries",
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
    witness: Arc<VerifiedWindowsTxfMarkers>,
}
impl fmt::Display for VerifiedRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Windows TxF protected collection refused: {}; retained native evidence: {}",
            self.reason,
            evidence(self.witness.audit())
        )
    }
}
impl std::error::Error for VerifiedRefusal {}
pub(crate) struct PendingWindowsTxfMarkers {
    audit: WindowsTxfAudit,
    selected: Vec<(usize, FileIdentity)>,
    leases: Vec<Box<dyn ReportMemoryLease>>,
}
struct Refusal {
    reason: String,
    audit: WindowsTxfAudit,
    _leases: Vec<Box<dyn ReportMemoryLease>>,
}
impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsTxfRefusal")
            .field("reason", &self.reason)
            .field("audit", &self.audit)
            .finish()
    }
}
impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Windows TxF marker observation refused: {}; retained native evidence: {}",
            self.reason,
            evidence(&self.audit)
        )
    }
}
impl std::error::Error for Refusal {}
impl PendingWindowsTxfMarkers {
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
            .ok_or_else(|| invalid("Windows TxF marker base RAM overflow"))?;
        let base = payer.reserve(base_bytes)?;
        let mut result = Self {
            audit: WindowsTxfAudit {
                kind: "protected-Windows-TxF-marker-observation-v1",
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
                if let Some(identity) = selectors.windows_txf_metadata_identity(index)? {
                    if identity != selectors.identity(index)?
                        || (identity.record_number != 5 && identity.record_number < 16)
                        || result.selected.last().is_some_and(|(_, previous)| {
                            previous.record_number >= identity.record_number
                        })
                    {
                        return Err(invalid(
                            "Windows TxF marker selector identity/order differs",
                        ));
                    }
                    let lease = payer.reserve(marker_bytes(payer.lease_heap_bytes()))?;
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
    ) -> io::Result<VerifiedWindowsTxfMarkers> {
        let selection = (|| -> io::Result<()> {
            if selectors.header().source_inspection_sha256 != self.audit.source_inspection_sha256
                || selectors.header().ntfs_serial != self.audit.ntfs_serial
            {
                return Err(invalid(
                    "Windows TxF marker source changed during collection",
                ));
            }
            let mut count = 0;
            for index in 0..selectors.len() {
                if let Some(id) = selectors.windows_txf_metadata_identity(index)? {
                    if self.selected.get(count) != Some(&(index, id)) {
                        return Err(invalid("Windows TxF marker selection changed"));
                    }
                    count += 1;
                }
            }
            if count != self.selected.len() {
                return Err(invalid("Windows TxF marker coverage changed"));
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
                    && same(&a.metadata, &b.metadata)
                    && same(&a.version, &b.version)
                    && same(&a.resource_manager, &b.resource_manager)
            });
        if !stable {
            return Err(self.refuse(invalid(
                "Windows TxF marker native facts changed across complete collection",
            )));
        }
        Ok(VerifiedWindowsTxfMarkers {
            audit: self.audit,
            selected: self.selected,
            _leases: self.leases,
        })
    }
}
/// How much of an unexpected resource-manager answer a row keeps.
const RM_KEPT: usize = 256;

/// What one marker keeps for as long as the witness lives: its row in each
/// of the two passes (the row, its eight answers, 176 bytes in all, and the
/// start of a resource-manager answer, each in an allocation of its own),
/// its place in the selection and its lease, with room for those two
/// vectors to grow. The 64 KiB the resource-manager query is given is one
/// buffer at a time, in the base lease. It was 512 KiB a marker, which
/// 28,199 markers made 14 GB on a machine with 8 (2026-12-06).
fn marker_bytes(lease_heap: u64) -> u64 {
    const ANSWERS: u64 = 2 * (24 + 24 + 8) + 48 + 16;
    const QUERIES: u64 = 9;
    // The heap's header and rounding for one allocation.
    const ALLOCATION: u64 = 32;
    let row = mem::size_of::<WindowsTxfMarkerRow>() as u64
        + ANSWERS
        + RM_KEPT as u64
        + QUERIES * ALLOCATION;
    2 * row
        + 3 * mem::size_of::<(usize, FileIdentity)>() as u64
        + 3 * mem::size_of::<Box<dyn ReportMemoryLease>>() as u64
        + lease_heap
        + ALLOCATION
}

/// At most this many failing rows are named in a refusal.
const NAMED_FAILURES: usize = 20;

/// The rows of a pass that are not as `validate_row` requires, as
/// `FILE n: reason`, and how many there are.
fn failures(pass: &WindowsTxfPass, serial: u64) -> (Vec<String>, usize) {
    let mut named = Vec::new();
    let mut count = 0;
    for row in &pass.rows {
        let reason = match row.open_error {
            Some(code) => io::Error::from_raw_os_error(code).to_string(),
            None => match validate_row(row, serial) {
                Ok(()) => continue,
                Err(error) => error.to_string(),
            },
        };
        count += 1;
        if named.len() < NAMED_FAILURES {
            named.push(format!("FILE {}: {reason}", row.identity.record_number));
        }
    }
    (named, count)
}

/// What a refusal shows of the audit: its scope, how many rows each pass
/// observed, and the rows that failed (the first `NAMED_FAILURES`) whole.
/// Every row of a Windows volume's audit on one line was tens of megabytes.
fn evidence(audit: &WindowsTxfAudit) -> String {
    fn failing(pass: &Option<WindowsTxfPass>, serial: u64) -> Vec<&WindowsTxfMarkerRow> {
        pass.iter()
            .flat_map(|pass| &pass.rows)
            .filter(|row| row.open_error.is_some() || validate_row(row, serial).is_err())
            .take(NAMED_FAILURES)
            .collect()
    }
    let failing = |pass| failing(pass, audit.ntfs_serial);
    serde_json::json!({
        "kind": audit.kind,
        "binding": audit.binding,
        "source_inspection_sha256": audit.source_inspection_sha256,
        "ntfs_serial": audit.ntfs_serial,
        "rows_before": audit.before.as_ref().map(|pass| pass.rows.len()),
        "rows_after": audit.after.as_ref().map(|pass| pass.rows.len()),
        "failing_rows_before": failing(&audit.before),
        "failing_rows_after": failing(&audit.after),
    })
    .to_string()
}

fn same(a: &Option<WindowsTxfQuery>, b: &Option<WindowsTxfQuery>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => {
            a.succeeded == b.succeeded && a.native_error == b.native_error && a.bytes == b.bytes
        }
        _ => false,
    }
}
fn query(file: &File, code: u32, name: &'static str, capacity: usize) -> WindowsTxfQuery {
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
    WindowsTxfQuery {
        operation: name,
        code_or_class: code,
        succeeded: success,
        native_error: error,
        bytes,
    }
}
fn info(file: &File, class: i32, length: usize, name: &'static str) -> WindowsTxfQuery {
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
    WindowsTxfQuery {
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
) -> (WindowsTxfPass, io::Result<()>) {
    let mut pass = WindowsTxfPass {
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
                "Windows TxF marker volume native route/NTFS serial differs",
            ));
        }
        binding.validate_volume_extent(&ext.bytes)?;
        pass.rows
            .try_reserve_exact(selected.len())
            .map_err(io::Error::other)?;
        // Every row is observed, so that a refusal names all that fail and
        // not the first alone (one restart for each, 2026-12-06).
        for (_, identity) in selected {
            let mut row = WindowsTxfMarkerRow {
                identity: identity.clone(),
                open_error: None,
                file_id_before: None,
                standard_before: None,
                attributes_before: None,
                metadata: None,
                version: None,
                resource_manager: None,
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
            // SAFETY: exact NTFS file reference; READ_DATA is required only by
            // the three official metadata FSCTLs, never consumed as payload.
            let handle = unsafe {
                OpenFileById(
                    volume.as_raw_handle(),
                    &descriptor,
                    0x81,
                    7,
                    ptr::null(),
                    0x02200000,
                )
            };
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                row.open_error = Some(io::Error::last_os_error().raw_os_error().unwrap_or(31));
                pass.rows.push(row);
                continue;
            }
            // SAFETY: unique ownership of the new native file handle.
            let file = unsafe { File::from_raw_handle(handle) };
            row.file_id_before = Some(info(&file, 18, 24, "FileIdInfo"));
            row.standard_before = Some(info(&file, 1, 24, "FileStandardInfo"));
            row.attributes_before = Some(info(&file, 9, 8, "FileAttributeTagInfo"));
            row.metadata = Some(query(
                &file,
                GET_METADATA,
                "FSCTL_TXFS_GET_METADATA_INFO",
                48,
            ));
            row.version = Some(query(
                &file,
                GET_VERSION,
                "FSCTL_TXFS_GET_TRANSACTED_VERSION",
                16,
            ));
            let mut resource_manager = query(
                &file,
                QUERY_RM,
                "FSCTL_TXFS_QUERY_RM_INFORMATION",
                MAX_REPLY,
            );
            // An answer here is a refusal (`validate_row`): its start is
            // kept as evidence, not 64 KiB of it for every such row.
            resource_manager.bytes.truncate(RM_KEPT);
            resource_manager.bytes.shrink_to_fit();
            row.resource_manager = Some(resource_manager);
            row.file_id_after = Some(info(&file, 18, 24, "FileIdInfo"));
            row.standard_after = Some(info(&file, 1, 24, "FileStandardInfo"));
            row.attributes_after = Some(info(&file, 9, 8, "FileAttributeTagInfo"));
            pass.rows.push(row);
        }
        Ok(())
    })();
    let status = status.and_then(|()| all_rows_valid(&pass, serial));
    (pass, status)
}

/// `Ok` where every row of the pass is as `validate_row` requires; else the
/// rows that are not, named.
fn all_rows_valid(pass: &WindowsTxfPass, serial: u64) -> io::Result<()> {
    let (named, count) = failures(pass, serial);
    if count == 0 {
        return Ok(());
    }
    let more = match count - named.len() {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    Err(invalid(format!(
        "{count} of {} object(s) with a TxF marker are not as the converter requires: {}{more}",
        pass.rows.len(),
        named.join("; ")
    )))
}
fn bytes(query: &Option<WindowsTxfQuery>, length: usize) -> io::Result<&[u8]> {
    let q = query
        .as_ref()
        .ok_or_else(|| invalid("missing marker query"))?;
    if !q.succeeded || q.native_error.is_some() || q.bytes.len() != length {
        return Err(invalid(format!(
            "Windows TxF marker query {} failed/changed shape: {:?}",
            q.operation, q.native_error
        )));
    }
    Ok(&q.bytes)
}
fn validate_row(row: &WindowsTxfMarkerRow, serial: u64) -> io::Result<()> {
    let id = bytes(&row.file_id_before, 24)?;
    let standard = bytes(&row.standard_before, 24)?;
    let attrs = bytes(&row.attributes_before, 8)?;
    if u64_at(id, 0)? != serial
        || u64_at(id, 8)? != row.identity.reference()
        || u64_at(id, 16)? != 0
        || standard[20] != 0
        || u32_at(attrs, 0)? & 0x400 != 0
        || u32_at(attrs, 4)? != 0
        || !same(&row.file_id_before, &row.file_id_after)
        || !same(&row.standard_before, &row.standard_after)
        || !same(&row.attributes_before, &row.attributes_after)
    {
        return Err(invalid("Windows TxF marker native identity/type changed"));
    }
    let metadata = bytes(&row.metadata, 48)?;
    let version = bytes(&row.version, 16)?;
    if metadata[16..32] != [0; 16]
        || u32_at(metadata, 40)? != 0
        || u32_at(version, 0)? != 0xffff_fffe
        || u32_at(version, 4)? != 0
        || version[8..16] != [0; 8]
    {
        return Err(invalid(
            "Windows TxF marker has an active transaction or version/miniversion state",
        ));
    }
    let rm = row
        .resource_manager
        .as_ref()
        .ok_or_else(|| invalid("missing exact-file RM query"))?;
    let expected = if row.identity.record_number == 5 {
        6801
    } else {
        6803
    };
    if rm.succeeded || rm.native_error != Some(expected) || !rm.bytes.is_empty() {
        return Err(invalid(
            "Windows TxF marker is not an exact non-RM file or protected inactive default root",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        FileIdentity, WindowsTxfMarkerRow, WindowsTxfPass, WindowsTxfQuery, all_rows_valid, info,
        marker_bytes, mem, validate_row,
    };

    const SERIAL: u64 = 6_345_194_996_125_733_588;

    fn answer(bytes: &[u8]) -> Option<WindowsTxfQuery> {
        Some(WindowsTxfQuery {
            operation: "test",
            code_or_class: 0,
            succeeded: true,
            native_error: None,
            bytes: bytes.to_vec(),
        })
    }

    /// A user file's marker row as Windows answers it: no transaction, the
    /// resource-manager query refused with 6803 and no bytes.
    fn marker(record: u64) -> WindowsTxfMarkerRow {
        let identity = FileIdentity {
            record_number: record,
            sequence_number: 1,
        };
        let mut file_id = SERIAL.to_le_bytes().to_vec();
        file_id.extend(identity.reference().to_le_bytes());
        file_id.extend([0; 8]);
        let mut standard = [0u8; 24];
        standard[16] = 1;
        let mut version = [0u8; 16];
        version[..4].copy_from_slice(&0xffff_fffeu32.to_le_bytes());
        WindowsTxfMarkerRow {
            identity,
            open_error: None,
            file_id_before: answer(&file_id),
            standard_before: answer(&standard),
            attributes_before: answer(&[32, 0, 0, 0, 0, 0, 0, 0]),
            metadata: answer(&[0; 48]),
            version: answer(&version),
            resource_manager: Some(WindowsTxfQuery {
                operation: "test",
                code_or_class: 0,
                succeeded: false,
                native_error: Some(6803),
                bytes: Vec::new(),
            }),
            file_id_after: answer(&file_id),
            standard_after: answer(&standard),
            attributes_after: answer(&[32, 0, 0, 0, 0, 0, 0, 0]),
        }
    }

    /// 28,199 markers were 14 GB of reservation on a machine with 8
    /// (2026-12-06): a marker is paid for by what its two rows keep.
    #[test]
    fn a_marker_is_paid_for_by_what_it_keeps() {
        let row = marker(40);
        validate_row(&row, SERIAL).unwrap();
        let answers: usize = [
            &row.file_id_before,
            &row.standard_before,
            &row.attributes_before,
            &row.metadata,
            &row.version,
            &row.resource_manager,
            &row.file_id_after,
            &row.standard_after,
            &row.attributes_after,
        ]
        .iter()
        .map(|query| query.as_ref().unwrap().bytes.len())
        .sum();
        assert_eq!(answers, 176);
        // With the start of an unexpected resource-manager answer kept too.
        let kept = mem::size_of::<WindowsTxfMarkerRow>() + answers + super::RM_KEPT;
        assert!(2 * kept as u64 <= marker_bytes(0));
        assert!(28_199 * marker_bytes(32) < 128 << 20);
    }

    #[test]
    fn every_failing_row_is_named_up_to_twenty() {
        let pass = |rows| WindowsTxfPass {
            volume_open_error: None,
            volume_extents: None,
            ntfs_volume_data: None,
            rows,
        };
        // A marker on a reparse point, and a file that did not open.
        let reparse = |record| {
            let mut row = marker(record);
            let attributes = [32, 4, 0, 0, 27, 0, 0, 128];
            (row.attributes_before, row.attributes_after) =
                (answer(&attributes), answer(&attributes));
            row
        };
        let mut unopened = marker(77);
        unopened.open_error = Some(5);
        let five = pass(vec![
            marker(40),
            reparse(41),
            marker(42),
            unopened,
            marker(78),
        ]);
        let error = all_rows_valid(&five, SERIAL).unwrap_err().to_string();
        assert!(error.starts_with("2 of 5 object(s)"), "{error}");
        assert!(
            error.contains("FILE 41: ") && error.contains("FILE 77: ") && !error.contains(" more"),
            "{error}"
        );
        let many = pass((0..25).map(|n| reparse(100 + n)).collect());
        let error = all_rows_valid(&many, SERIAL).unwrap_err().to_string();
        assert_eq!(error.matches("FILE ").count(), 20, "{error}");
        assert!(error.ends_with(" and 5 more"), "{error}");
        all_rows_valid(&pass(vec![marker(40), marker(41)]), SERIAL).unwrap();
    }

    #[test]
    fn each_information_class_is_answered_in_full_from_the_aligned_buffer() {
        let path = std::env::temp_dir().join(format!("n2r-txf-info-{}.tmp", std::process::id()));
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
