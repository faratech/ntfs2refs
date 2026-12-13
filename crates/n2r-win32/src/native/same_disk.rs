//! Working storage on the source's own disk: a conversion where there is no
//! second disk.
//!
//! Every route excludes its source by taking the source's whole disk offline
//! and read-only (`set_attributes`), and checks that exclusion throughout:
//! the disk's attributes are the run's record of whether the source may be
//! written. Where the working storage (run folder, shadow, journal) is a
//! partition of that same disk, the disk has to stay online. The source alone
//! is excluded then, and its exclusion stands in for the disk's attributes,
//! on that disk only:
//!
//! - offline (1, 3): the partition's GPT read-only attribute is set on the
//!   disk alone, Windows' own view left writable for the run's writes (a
//!   start after a cut reads the disk, and whatever opens the half-converted
//!   source then mounts it read-only, #359), and the source's volume is
//!   locked and dismounted, and this
//!   process holds the lock: an open is refused ("The device is not ready")
//!   and nothing mounts it. A volume that something did mount refuses raw
//!   writes (the lab found "Access is denied"), so a mount is never written
//!   over.
//! - read-only (2, 3): the source partition's GPT read-only attribute. Its
//!   file system then mounts read-only (2), which the run's observations and
//!   the verification of a converted volume read through, and refuses every
//!   write. The attribute is on disk, as the disk's own read-only attribute
//!   is, and survives a restart; the run's comparisons of the partition table
//!   read past it (`normalize_layout`), as they read past the disk's
//!   attributes. (IOCTL_VOLUME_SET_GPT_ATTRIBUTES with RevertOnClose was not
//!   reverted when its handle closed: the lab left a source read-only.)
//!
//! The attributes are kept in a record on the working partition, written
//! through to disk before a transition is reported, as Windows persists a
//! disk's own attributes: a run that is cut off finds them as it left them.
//! The disk's real attributes stay 0 throughout.
//!
//! Only in a recovery environment (WinRE, WinPE), where nothing else runs
//! that could open the source: [`activate`] refuses elsewhere.
use super::*;
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, sync::OnceLock};

const RECORD_KIND: &str = "same-disk-source-exclusion-v1";
/// IOCTL_DISK_GET_PARTITION_INFO_EX.
const PARTITION_INFO: u32 = 0x0007_0048;
/// GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY.
const GPT_READ_ONLY: u64 = 0x1000_0000_0000_0000;

/// Commit an already flushed replacement in the same directory. WinRE
/// cannot flush a directory handle directly.
pub fn replace_record(next: &std::path::Path, record: &std::path::Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    if next.parent() != record.parent() || next == record {
        return Err(invalid(
            "record replacement requires distinct sibling paths",
        ));
    }
    let wide = |path: &std::path::Path| -> io::Result<Vec<u16>> {
        let mut text: Vec<u16> = path.as_os_str().encode_wide().collect();
        if text.contains(&0) {
            return Err(invalid("NUL in record path"));
        }
        text.push(0);
        Ok(text)
    };
    let (from, to) = (wide(next)?, wide(record)?);
    // SAFETY: both strings are NUL-terminated and live through the call.
    if unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
/// Where a GPT partition's attributes are in PARTITION_INFORMATION_EX (and
/// in each entry of DRIVE_LAYOUT_INFORMATION_EX).
const GPT_ATTRIBUTES: usize = 64;

/// The handle that holds the source's volume locked while it is offline
/// (1, 3). A dismounted volume that something opens is mounted again, and
/// NTFS writes its log as it mounts (the lab found the source's $LogFile
/// changed between its inspection and its collection). It goes when the
/// source comes online, or with this process.
static HELD_LOCK: std::sync::Mutex<Option<File>> = std::sync::Mutex::new(None);
/// Moves on whenever the lock is let go: a lock taken up later for an
/// earlier state is not kept.
static LOCK_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Keeps `volume`, which holds the source's volume locked and dismounted,
/// for as long as the source is offline: an isolation hands over its own
/// lock instead of closing it. Answers it back where no same-disk run is
/// active, for the caller to close.
pub(crate) fn hold_lock(volume: File) -> Option<File> {
    if active().is_none() {
        return Some(volume);
    }
    *HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner()) = Some(volume);
    None
}

/// Lets go of the lock this process holds on the source, if any: before
/// another process (the converter, its recovery) takes it.
pub fn release_lock() {
    LOCK_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    drop(HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner()).take());
}

/// Before a caller that holds the source's volume locked (an isolation, a
/// recovery's exclusion) takes it offline: this process keeps a handle of
/// the same lock, which the transition sets the source's attributes
/// through and which outlives the caller's own. Nothing where no same-disk
/// run is active, or for another disk.
pub(crate) fn lend_lock(disk_number: u32, volume: &File) -> io::Result<()> {
    if active().is_some_and(|exclusion| exclusion.disk_number == disk_number) {
        let shared = volume.try_clone()?;
        *HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner()) = Some(shared);
    }
    Ok(())
}

fn holding_lock() -> bool {
    HELD_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_some()
}

/// The source and the working partition, on one disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SameDiskExclusion {
    pub disk_number: u32,
    /// `\\?\Volume{...}` of the source.
    pub source_volume: String,
    /// The source's partition number on its disk.
    pub source_partition: u32,
    pub source_offset: u64,
    /// The source partition's length when the run began. The run shrinks
    /// the partition to ReFS's whole units before anything else (by less
    /// than 64 MiB, its start unchanged), so the partition is known by its
    /// start and by being no longer than this ([`Self::is_source`]).
    pub source_bytes: u64,
    pub working_offset: u64,
    pub working_bytes: u64,
    /// The run's other partitions on the disk (its FAT32 boot partition),
    /// as (offset, bytes).
    pub boot_partitions: Vec<(u64, u64)>,
    /// The record of the source's attributes, on the working partition
    /// (where the record itself is read from, not in it).
    #[serde(skip)]
    pub record: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    schema_version: u32,
    kind: String,
    exclusion: SameDiskExclusion,
    attributes: u64,
}

static ACTIVE: OnceLock<SameDiskExclusion> = OnceLock::new();

impl SameDiskExclusion {
    /// Whether a partition at `offset` of `bytes` is the run's source: at
    /// its start, and as long as recorded or shorter by the run's own
    /// shrink to ReFS's whole units.
    pub fn is_source(&self, offset: u64, bytes: u64) -> bool {
        offset == self.source_offset
            && bytes <= self.source_bytes
            && self.source_bytes - bytes < 64 << 20
    }

    fn validate(&self) -> io::Result<()> {
        let source_end = self
            .source_offset
            .checked_add(self.source_bytes)
            .ok_or_else(|| invalid("source extent overflow"))?;
        let working_end = self
            .working_offset
            .checked_add(self.working_bytes)
            .ok_or_else(|| invalid("working extent overflow"))?;
        if self.source_bytes == 0
            || self.working_bytes == 0
            || !(source_end <= self.working_offset || working_end <= self.source_offset)
        {
            return Err(invalid(
                "the working partition overlaps the source, or one of them is empty",
            ));
        }
        for &(offset, bytes) in &self.boot_partitions {
            let end = offset
                .checked_add(bytes)
                .ok_or_else(|| invalid("boot partition extent overflow"))?;
            if bytes == 0 || !(source_end <= offset || end <= self.source_offset) {
                return Err(invalid("a run partition overlaps the source, or is empty"));
            }
        }
        if !self.source_volume.starts_with("\\\\?\\Volume{") {
            return Err(invalid("the source is named by its volume GUID path"));
        }
        Ok(())
    }

    fn read_record(path: &std::path::Path) -> io::Result<Record> {
        let bytes = fs::read(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "reading the source's exclusion record {}: {error}",
                    path.display()
                ),
            )
        })?;
        let record: Record = serde_json::from_slice(&bytes).map_err(|error| {
            invalid(&format!(
                "the source's exclusion record {} is not one: {error}",
                path.display()
            ))
        })?;
        if record.schema_version != 1
            || record.kind != RECORD_KIND
            || record.attributes & !(OFFLINE | READ_ONLY) != 0
        {
            return Err(invalid(&format!(
                "the source's exclusion record {} is not one of this version",
                path.display()
            )));
        }
        Ok(record)
    }

    fn read(&self) -> io::Result<u64> {
        let record = Self::read_record(&self.record)?;
        let mut theirs = record.exclusion;
        theirs.record = self.record.clone();
        if theirs != *self {
            return Err(invalid(&format!(
                "the source's exclusion record {} is of another source",
                self.record.display()
            )));
        }
        Ok(record.attributes)
    }

    /// Written to a new file, flushed, then put in the record's place, so
    /// that a cut leaves the old record or the new one.
    fn write(&self, attributes: u64) -> io::Result<()> {
        let record = Record {
            schema_version: 1,
            kind: RECORD_KIND.to_owned(),
            exclusion: self.clone(),
            attributes,
        };
        let next = self.record.with_extension("json.next");
        {
            let mut file = fs::File::create(&next)?;
            std::io::Write::write_all(&mut file, &serde_json::to_vec_pretty(&record)?)?;
            file.sync_all()?;
        }
        replace_record(&next, &self.record)
    }

    /// Locks and dismounts the source's volume and keeps the lock. Answers
    /// whether it did: where this process's own caller holds the lock
    /// already (an isolation that dismounted the volume through it), an open
    /// is refused, and `patient` false takes that as the lock it is. A
    /// patient one waits up to 20 s for others' handles to close.
    fn dismount(&self, patient: bool, events: &mut Vec<NativeEvent>) -> io::Result<bool> {
        let volume = match device_file(&self.source_volume, true, false) {
            Ok(volume) => volume,
            Err(error)
                if !patient && matches!(error.raw_os_error(), Some(5) | Some(21) | Some(32)) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let mut attempts = 0;
        loop {
            match control(&volume, "same-disk-lock-source", LOCK, &[], 0, events) {
                Ok(_) => break,
                Err(error) if !patient && matches!(error.raw_os_error(), Some(5) | Some(32)) => {
                    return Ok(false);
                }
                Err(error)
                    if attempts < 40 && matches!(error.raw_os_error(), Some(5) | Some(32)) =>
                {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                Err(error) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!("the source volume could not be locked to dismount it: {error}"),
                    ));
                }
            }
        }
        control(
            &volume,
            "same-disk-dismount-source",
            DISMOUNT,
            &[],
            0,
            events,
        )?;
        *HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner()) = Some(volume);
        Ok(true)
    }

    /// Sets or clears the source partition's GPT read-only attribute: through
    /// the held lock's handle where there is one (other opens are refused
    /// while the volume is locked), else through the volume.
    fn set_read_only(&self, read_only: bool, events: &mut Vec<NativeEvent>) -> io::Result<bool> {
        let held = HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let own;
        let partition = match held.as_ref() {
            Some(locked) => locked,
            None => {
                own = device_file(&self.source_volume, true, false)?;
                &own
            }
        };
        let info = control(
            partition,
            "same-disk-source-partition",
            PARTITION_INFO,
            &[],
            144,
            events,
        )?;
        if info.len() != 144
            || layout::u32_at(&info, 0)? != 1
            || layout::u64_at(&info, 8)? != self.source_offset
            || !self.is_source(self.source_offset, layout::u64_at(&info, 16)?)
        {
            return Err(invalid(
                "the source's partition is not the GPT partition recorded",
            ));
        }
        let Some(input) = read_only_setter(&info, read_only)? else {
            return Ok(false);
        };
        control_set_gpt_partition(partition, "same-disk-source-read-only", &input, events)?;
        Ok(true)
    }

    /// Dismounts the source's file system where one is mounted, so that the
    /// next open mounts it under the partition's attribute as it is now.
    fn remount(&self, events: &mut Vec<NativeEvent>) {
        if let Ok(volume) = device_file(&self.source_volume, false, false) {
            let _ = control(
                &volume,
                "same-disk-remount-source",
                DISMOUNT,
                &[],
                0,
                events,
            );
        }
    }
}

/// The SET_PARTITION_INFORMATION_EX that gives a GPT partition, as
/// PARTITION_INFORMATION_EX `info` has it, the read-only attribute or takes
/// it away, with everything else as it was; none where it has that already.
fn read_only_setter(info: &[u8], read_only: bool) -> io::Result<Option<[u8; 120]>> {
    if info.len() != 144 || layout::u32_at(info, 0)? != 1 {
        return Err(invalid("not a GPT partition's information"));
    }
    // The GPT part from byte 32: its type (16 bytes), its ID (16), and then
    // its attributes, at byte 64.
    let attributes = layout::u64_at(info, GPT_ATTRIBUTES)?;
    let wanted = if read_only {
        attributes | GPT_READ_ONLY
    } else {
        attributes & !GPT_READ_ONLY
    };
    if wanted == attributes {
        return Ok(None);
    }
    // SET_PARTITION_INFORMATION_EX: the style, then the same GPT part from
    // byte 8.
    let mut input = [0u8; 120];
    input[..4].copy_from_slice(&1u32.to_le_bytes());
    input[8..120].copy_from_slice(&info[32..144]);
    let at = 8 + GPT_ATTRIBUTES - 32;
    input[at..at + 8].copy_from_slice(&wanted.to_le_bytes());
    Ok(Some(input))
}

/// Takes the source's lock once the caller that holds it now has let it go,
/// within a minute: the source is read-only by then, so the open that takes
/// it mounts its file system read-only, and nothing is written.
fn lock_when_free(exclusion: &'static SameDiskExclusion) {
    let generation = LOCK_GENERATION.load(std::sync::atomic::Ordering::SeqCst);
    let _ = std::thread::Builder::new()
        .name("n2r-same-disk-lock".into())
        .spawn(move || {
            for _ in 0..6000 {
                std::thread::sleep(std::time::Duration::from_millis(10));
                if LOCK_GENERATION.load(std::sync::atomic::Ordering::SeqCst) != generation
                    || holding_lock()
                {
                    return;
                }
                let mut events = Vec::new();
                let Ok(volume) = device_file(&exclusion.source_volume, true, false) else {
                    continue;
                };
                lab_trace_source_head("lock-when-free-opened");
                if control(&volume, "same-disk-lock-source", LOCK, &[], 0, &mut events).is_err() {
                    continue;
                }
                lab_trace_source_head("lock-when-free-locked");
                let _ = control(
                    &volume,
                    "same-disk-dismount-source",
                    DISMOUNT,
                    &[],
                    0,
                    &mut events,
                );
                let mut held = HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner());
                if LOCK_GENERATION.load(std::sync::atomic::Ordering::SeqCst) == generation
                    && held.is_none()
                {
                    *held = Some(volume);
                }
                return;
            }
        });
}

/// Laboratory only (a run with a hold armed, #359): writes to standard error
/// the SHA-256 of the source's bytes 8192 to 12287 (an NTFS volume's MFT
/// mirror), read through the raw disk, with where the run is, so that a
/// write to the source between two points is bracketed.
pub fn lab_trace_source_head(at: &str) {
    if crate::lab_hold::armed().is_none() && std::env::var_os(LAB_TRACE).is_none() {
        return;
    }
    let Some(exclusion) = active() else {
        return;
    };
    let line = lab_head_of(exclusion.disk_number, exclusion.source_offset, at);
    lab_trace_line(&line);
}

/// Laboratory: the environment variable that has a process trace the head
/// of a same-disk source; its value, where not empty, is a file the lines
/// are added to (a recovery's own process, started by the session).
pub const LAB_TRACE: &str = "N2R_LAB_TRACE_SOURCE";

/// Laboratory: this process, and the processes it starts from now on,
/// trace to the file at `path`.
pub fn lab_trace_to(path: &std::path::Path) {
    // SAFETY: called once, from the session's main thread, before it starts
    // any process or thread that reads the environment.
    unsafe { std::env::set_var(LAB_TRACE, path) };
}

/// Laboratory: one trace line, to the file `LAB_TRACE` names, else to
/// standard error.
pub fn lab_trace_line(line: &str) {
    if let Some(path) = std::env::var_os(LAB_TRACE).filter(|path| !path.is_empty()) {
        use std::io::Write;
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{line}");
            let _ = file.sync_all();
            return;
        }
    }
    eprintln!("{line}");
}

/// Laboratory: the trace line for the head of the partition at
/// `source_offset` of disk `disk_number` (bytes 8192 to 12287, an NTFS
/// volume's MFT mirror), read through the raw disk, at `at`.
pub fn lab_head_of(disk_number: u32, source_offset: u64, at: &str) -> String {
    let read = (|| -> io::Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let mut disk = fs::OpenOptions::new()
            .read(true)
            .share_mode(7)
            .open(format!("\\\\.\\PhysicalDrive{disk_number}"))?;
        disk.seek(SeekFrom::Start(source_offset + 8192))?;
        let mut bytes = vec![0u8; 4096];
        disk.read_exact(&mut bytes)?;
        Ok(bytes)
    })();
    let text = match read {
        Ok(bytes) => {
            let zero = bytes.iter().all(|b| *b == 0);
            let digest = <sha2::Sha256 as sha2::Digest>::digest(&bytes);
            format!(
                "sha256={}{}",
                hex::encode(digest),
                if zero { " (zeros)" } else { "" }
            )
        }
        Err(error) => format!("unreadable: {error}"),
    };
    format!("lab-source-head: {at} pid={} {text}", std::process::id())
}

/// Starts the same-disk exclusion for this process. Only in a recovery
/// environment. A record already there for the same source (a run cut off,
/// started again) keeps its attributes; a new one starts at 0, the source
/// online and writable as found; one of another source is refused.
pub fn activate(exclusion: SameDiskExclusion) -> io::Result<()> {
    exclusion.validate()?;
    if !offline_environment::in_recovery_environment() {
        return Err(invalid(
            "working storage on the source's own disk is used only in a recovery environment, where nothing else opens the source",
        ));
    }
    if exclusion.record.exists() {
        exclusion.read()?;
    } else {
        exclusion.write(0)?;
    }
    install(exclusion)
}

/// Takes up the exclusion a run recorded at `record` (its recovery, in the
/// same recovery environment or after a restart).
pub fn resume(record: &std::path::Path) -> io::Result<()> {
    if !offline_environment::in_recovery_environment() {
        return Err(invalid(
            "working storage on the source's own disk is used only in a recovery environment, where nothing else opens the source",
        ));
    }
    let mut exclusion = SameDiskExclusion::read_record(record)?.exclusion;
    exclusion.record = record.to_path_buf();
    exclusion.validate()?;
    install(exclusion)
}

fn install(exclusion: SameDiskExclusion) -> io::Result<()> {
    if let Some(active) = ACTIVE.get() {
        if *active != exclusion {
            return Err(invalid("another same-disk exclusion is already active"));
        }
        return Ok(());
    }
    ACTIVE
        .set(exclusion)
        .map_err(|_| invalid("another same-disk exclusion is already active"))
}

/// Where the source was left offline (a run cut off), dismounts it again
/// and holds it locked: the disk has just come online with the working
/// partition, and nothing may mount a source that may be half written.
/// Then the source partition's read-only attribute is as the record has it
/// ([`read_only_before_online`] set it). Answers its attributes.
pub fn settle() -> io::Result<u64> {
    let exclusion = active().ok_or_else(|| invalid("no same-disk exclusion is active"))?;
    let attributes = exclusion.read()?;
    let mut events = Vec::new();
    lab_trace_source_head("settle-before");
    if attributes & OFFLINE != 0 {
        exclusion.dismount(true, &mut events)?;
    }
    lab_trace_source_head("settle-locked");
    // As the record has it in Windows' view: writable where the run writes
    // (offline alone), read-only where it does not. On the disk read-only in
    // every offline state (`set_attributes_of`).
    let changed = exclusion.set_read_only(attributes & READ_ONLY != 0, &mut events)?;
    if attributes & OFFLINE != 0 && attributes & READ_ONLY == 0 {
        read_only_on_disk_only(exclusion.disk_number, exclusion.source_offset, true)?;
    }
    lab_trace_source_head("settle-attribute-set");
    if changed && attributes & OFFLINE == 0 {
        exclusion.remount(&mut events);
    }
    Ok(attributes)
}

/// As [`settle`], but the source partition's read-only attribute stays as
/// it is: for a process that lets the lock go to the recovery, which takes
/// it and then sets the attribute through it. A volume mounted in between
/// mounts read-only.
pub fn settle_keeping_read_only() -> io::Result<u64> {
    let exclusion = active().ok_or_else(|| invalid("no same-disk exclusion is active"))?;
    let attributes = exclusion.read()?;
    if attributes & OFFLINE != 0 {
        exclusion.dismount(true, &mut Vec::new())?;
    }
    Ok(attributes)
}

/// IOCTL_DISK_GET_DRIVE_LAYOUT_EX and
/// IOCTL_DISK_UPDATE_PROPERTIES.
const GET_LAYOUT: u32 = 0x0007_0050;
const UPDATE_PROPERTIES: u32 = 0x0007_0140;

/// Gives the partition at `source_offset` of disk `disk_number`, still
/// offline, the GPT read-only attribute, or takes it away, through the
/// disk's partition table. Answers whether it changed anything.
fn set_read_only_in_layout(
    disk_number: u32,
    source_offset: u64,
    read_only: bool,
) -> io::Result<bool> {
    let disk = device_file(&format!("\\\\.\\PhysicalDrive{disk_number}"), true, true)?;
    let mut events = Vec::new();
    // A disk that arrives under the environment's SAN policy is offline and
    // read-only; its table is written with the disk offline and writable.
    let attributes = attributes_raw(&disk, &mut events)?;
    if attributes & READ_ONLY != 0 {
        set_attributes(&disk, attributes & !READ_ONLY, &mut events)?;
    }
    let mut table = control(
        &disk,
        "same-disk-layout",
        GET_LAYOUT,
        &[],
        65536,
        &mut events,
    )?;
    if !mark_in_table(&mut table, source_offset, read_only)? {
        return Ok(false);
    }
    control_set_gpt_layout(
        &disk,
        "same-disk-source-read-only-in-layout",
        &table,
        &mut events,
    )?;
    control(
        &disk,
        "same-disk-update-properties",
        UPDATE_PROPERTIES,
        &[],
        0,
        &mut events,
    )?;
    Ok(true)
}

/// Gives the partition at `source_offset` of the GPT layout `table`
/// (DRIVE_LAYOUT_INFORMATION_EX) the read-only attribute, or takes it away,
/// with every entry marked to be written and the table cut to its count.
/// Answers whether the attribute changed; an error where no partition
/// starts there.
/// CRC-32 (IEEE), as the GPT's header and entry array carry it.
fn gpt_crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320u32 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Sets or clears the read-only attribute of the GPT entry whose partition
/// starts at `source_offset`, in a GPT given as `header` (one sector, from
/// LBA 1 or the backup) and `entries` (its whole array): the entry, the
/// array's CRC and the header's CRC. Answers whether it changed.
fn mark_on_disk_gpt(
    header: &mut [u8],
    entries: &mut [u8],
    sector: u64,
    source_offset: u64,
    read_only: bool,
) -> io::Result<bool> {
    if header.len() < 92 || &header[..8] != b"EFI PART" {
        return Err(invalid("not a GPT header"));
    }
    let header_size = layout::u32_at(header, 12)? as usize;
    let count = layout::u32_at(header, 80)? as usize;
    let size = layout::u32_at(header, 84)? as usize;
    if !(92..=header.len()).contains(&header_size) || size < 128 || entries.len() < count * size {
        return Err(invalid("GPT header geometry differs"));
    }
    let first_lba = source_offset / sector;
    let mut changed = false;
    let mut found = false;
    for at in (0..count * size).step_by(size) {
        if layout::u64_at(entries, at + 32)? == first_lba && entries[at..at + 16] != [0; 16] {
            found = true;
            let current = layout::u64_at(entries, at + 48)?;
            let wanted = if read_only {
                current | GPT_READ_ONLY
            } else {
                current & !GPT_READ_ONLY
            };
            if wanted != current {
                entries[at + 48..at + 56].copy_from_slice(&wanted.to_le_bytes());
                changed = true;
            }
        }
    }
    if !found {
        return Err(invalid("no GPT entry starts where the source does"));
    }
    let array_crc = gpt_crc32(&entries[..count * size]);
    header[88..92].copy_from_slice(&array_crc.to_le_bytes());
    header[16..20].copy_from_slice(&[0; 4]);
    let header_crc = gpt_crc32(&header[..header_size]);
    header[16..20].copy_from_slice(&header_crc.to_le_bytes());
    Ok(changed)
}

/// Sets the source partition's read-only attribute in the GPT on the disk
/// (primary and backup), leaving Windows' own view of the partition as it
/// is: the run, writing the source through the disk, is not held back, and
/// a start after a cut reads the attribute from the disk, so whatever opens
/// the half-converted source then mounts it read-only (#359: the recovery
/// environment opens it as it starts, before anything of the run). Partition
/// changes made through Windows later write its own view over this, which
/// is what every way out of the offline state does.
fn read_only_on_disk_only(disk_number: u32, source_offset: u64, read_only: bool) -> io::Result<()> {
    let disk = device_file(&format!("\\\\.\\PhysicalDrive{disk_number}"), true, false)?;
    read_only_on_disk_through_mode(&disk, source_offset, read_only, false)
}

/// [`read_only_on_disk_only`] through an open handle of the disk: the run's
/// own, which holds the disk exclusively while it writes it, so that a
/// second writer is refused (lab ns35: os error 32). The handle may be
/// unbuffered or overlapped: every transfer is whole sectors from
/// sector-aligned memory.
fn read_only_on_disk_through_mode(
    disk: &File,
    source_offset: u64,
    read_only: bool,
    overlapped: bool,
) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut events = Vec::new();
    // IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: BytesPerSector at byte 20.
    let geometry = super::control_mode(
        disk,
        "same-disk-geometry",
        0x0007_00A0,
        &[],
        256,
        overlapped,
        &mut events,
    )?;
    let sector = u64::from(layout::u32_at(&geometry, 20)?);
    if !(512..=4096).contains(&sector) {
        return Err(invalid("disk sector size differs"));
    }
    // Memory aligned to 4096 bytes, as an unbuffered handle requires.
    struct Aligned {
        storage: Vec<u8>,
        start: usize,
        length: usize,
    }
    impl Aligned {
        fn new(length: usize) -> Self {
            let storage = vec![0u8; length + 4096];
            let start = storage.as_ptr().align_offset(4096);
            Self {
                storage,
                start,
                length,
            }
        }
        fn bytes(&mut self) -> &mut [u8] {
            &mut self.storage[self.start..self.start + self.length]
        }
    }
    let read = |offset: u64, length: usize| -> io::Result<Aligned> {
        let mut buffer = Aligned::new(length);
        let got = if overlapped {
            super::overlapped_read_at(disk, buffer.bytes(), offset)?
        } else {
            disk.seek_read(buffer.bytes(), offset)?
        };
        if got != length {
            return Err(invalid("short read of the GPT"));
        }
        Ok(buffer)
    };
    let write = |buffer: &mut Aligned, offset: u64| -> io::Result<()> {
        let put = if overlapped {
            super::overlapped_write_at(disk, buffer.bytes(), offset)?
        } else {
            disk.seek_write(buffer.bytes(), offset)?
        };
        if put != buffer.length {
            return Err(invalid("short write of the GPT"));
        }
        Ok(())
    };
    const MAX_GPT_ENTRY_ARRAY_BYTES: u64 = 16 * 1024 * 1024;
    let mut primary = read(sector, sector as usize)?;
    if primary.bytes().len() < 92 || &primary.bytes()[..8] != b"EFI PART" {
        return Err(invalid("primary GPT header signature differs"));
    }
    let primary_header_size = layout::u32_at(primary.bytes(), 12)? as usize;
    if !(92..=primary.bytes().len()).contains(&primary_header_size) {
        return Err(invalid("primary GPT header size differs"));
    }
    let alternate = layout::u64_at(primary.bytes(), 32)?;
    let alternate_offset = alternate
        .checked_mul(sector)
        .ok_or_else(|| invalid("backup GPT header offset overflow"))?;
    let mut headers = vec![(1u64, primary)];
    headers.push((alternate, read(alternate_offset, sector as usize)?));
    let mut any_changed = false;
    for (header_lba, header) in &mut headers {
        if header.bytes().len() < 92 || &header.bytes()[..8] != b"EFI PART" {
            return Err(invalid("GPT header signature differs"));
        }
        let entries_lba = layout::u64_at(header.bytes(), 72)?;
        let entries_offset = entries_lba
            .checked_mul(sector)
            .ok_or_else(|| invalid("GPT entry array offset overflow"))?;
        let header_offset = header_lba
            .checked_mul(sector)
            .ok_or_else(|| invalid("GPT header offset overflow"))?;
        let array = u64::from(layout::u32_at(header.bytes(), 80)?)
            .checked_mul(u64::from(layout::u32_at(header.bytes(), 84)?))
            .ok_or_else(|| invalid("GPT entry array size overflow"))?;
        let array_bytes = array
            .div_ceil(sector)
            .checked_mul(sector)
            .ok_or_else(|| invalid("GPT entry array aligned size overflow"))?;
        if array_bytes == 0 || array_bytes > MAX_GPT_ENTRY_ARRAY_BYTES {
            return Err(invalid("GPT entry array size out of bounds"));
        }
        let array_len = usize::try_from(array_bytes)
            .map_err(|_| invalid("GPT entry array exceeds address space"))?;
        let mut entries = read(entries_offset, array_len)?;
        if mark_on_disk_gpt(
            header.bytes(),
            entries.bytes(),
            sector,
            source_offset,
            read_only,
        )? {
            write(&mut entries, entries_offset)?;
            write(header, header_offset)?;
            any_changed = true;
        }
    }
    if any_changed {
        disk.sync_all()?;
    }
    Ok(())
}

fn mark_in_table(table: &mut Vec<u8>, source_offset: u64, read_only: bool) -> io::Result<bool> {
    if table.len() < 48 || layout::u32_at(table, 0)? != 1 {
        return Err(invalid("the disk of a same-disk run has no GPT"));
    }
    let count = layout::u32_at(table, 4)? as usize;
    let end = 48 + count * 144;
    if table.len() < end {
        return Err(invalid(
            "the disk's partition table is shorter than its count",
        ));
    }
    table.truncate(end);
    let mut found = None;
    for at in (48..end).step_by(144) {
        table[at + 28] = 1; // RewritePartition
        if layout::u64_at(table, at + 8)? == source_offset && layout::u64_at(table, at + 16)? != 0 {
            found = Some(at);
        }
    }
    let at =
        found.ok_or_else(|| invalid("no partition of the disk starts where the source does"))?;
    let current = layout::u64_at(table, at + GPT_ATTRIBUTES)?;
    let wanted = if read_only {
        current | GPT_READ_ONLY
    } else {
        current & !GPT_READ_ONLY
    };
    if wanted == current {
        return Ok(false);
    }
    table[at + GPT_ATTRIBUTES..at + GPT_ATTRIBUTES + 8].copy_from_slice(&wanted.to_le_bytes());
    Ok(true)
}

/// The number of the disk whose GPT disk GUID is `guid`, found by reading
/// each disk's partition table through its own device: no volume is
/// opened, so none is mounted. In a recovery environment started from the
/// source's own disk, that disk is online from the start (it is the boot
/// disk, which the SAN policy does not take offline), and opening one of its
/// volumes mounts a half-converted source (#359).
pub fn disk_by_guid(guid: &str) -> io::Result<u32> {
    let wanted = layout::guid_bytes(guid)?;
    for number in 0..64u32 {
        let Ok(disk) = device_file(&format!("\\\\.\\PhysicalDrive{number}"), false, false) else {
            continue;
        };
        let mut events = Vec::new();
        let Ok(table) = control(
            &disk,
            "same-disk-find-layout",
            GET_LAYOUT,
            &[],
            65536,
            &mut events,
        ) else {
            continue;
        };
        if table.len() >= 24 && layout::u32_at(&table, 0)? == 1 && table[8..24] == wanted[..] {
            return Ok(number);
        }
    }
    Err(invalid(&format!(
        "no attached disk has the GPT disk GUID {guid}"
    )))
}

/// The disk's own attributes (offline 1, read-only 2), for a trace.
pub fn disk_attributes(disk_number: u32) -> io::Result<u64> {
    let disk = device_file(&format!("\\\\.\\PhysicalDrive{disk_number}"), false, false)?;
    attributes_raw(&disk, &mut Vec::new())
}

/// Before the disk of a same-disk run comes online in a recovery
/// environment: the source partition gets the GPT read-only attribute, so
/// that whatever mounts it as the disk arrives mounts it read-only and
/// writes nothing. A run cut off while it wrote the source leaves its old
/// boot sector there; NTFS mounted that half-written volume as the disk came
/// online, wrote its MFT mirror, and the recovery found bytes that were
/// neither old nor new (lab ns20-c-cut-midranges). Its recovery takes the
/// attribute back to its record ([`settle`]); a new start, to writable
/// ([`writable_again`]).
pub fn read_only_before_online(disk_number: u32, source_offset: u64) -> io::Result<bool> {
    if !offline_environment::in_recovery_environment() {
        return Err(invalid(
            "the source's attribute is set before its volumes are opened only in a recovery environment",
        ));
    }
    // An online disk's table is written as it is; an offline one is first
    // made writable (`set_read_only_in_layout`).
    set_read_only_in_layout(disk_number, source_offset, true)
}

/// A new start (no recovery pending): the source partition is writable
/// again. Where its volume was found (`volume`, `\\.\C:`), through the
/// volume, as the run's own transitions change it, and its file system,
/// mounted read-only as the disk came online, is dismounted so that the next
/// open mounts it writable; else through the disk's partition table.
pub fn writable_again(
    disk_number: u32,
    source_offset: u64,
    volume: Option<&str>,
) -> io::Result<()> {
    let Some(volume) = volume else {
        set_read_only_in_layout(disk_number, source_offset, false)?;
        return Ok(());
    };
    let mut events = Vec::new();
    let file = device_file(volume, true, false)?;
    let info = control(
        &file,
        "same-disk-source-partition",
        PARTITION_INFO,
        &[],
        144,
        &mut events,
    )?;
    if info.len() != 144 || layout::u64_at(&info, 8)? != source_offset {
        return Err(invalid(
            "the Windows volume found is not on the partition recorded",
        ));
    }
    if let Some(input) = read_only_setter(&info, false)? {
        control_set_gpt_partition(&file, "same-disk-source-writable", &input, &mut events)?;
        control(
            &file,
            "same-disk-remount-source",
            DISMOUNT,
            &[],
            0,
            &mut events,
        )?;
    }
    // And on the disk, where an earlier start left it read-only there alone
    // (`read_only_on_disk_only`).
    read_only_on_disk_only(disk_number, source_offset, false)
}

/// What a run leaves free on a working volume with `free` bytes free: a
/// quarter, up to 16 GiB, for the Windows and the programs that share it.
/// The working partition of a same-disk run was made for the run alone, in
/// a recovery environment where nothing else writes to it: a sixty-fourth,
/// up to 512 MiB, for its file system's own metadata. Every floor a run
/// keeps on its working volume is this one: the run's own reserve, the
/// shadow's creation and its backing's growth. (A quarter kept 7.5 GB of
/// the lab's 29 GB working partition out of reach, and its same-disk
/// conversions stopped short of working storage with 12.7 GB free.)
pub fn working_floor(free: u64) -> u64 {
    if active().is_some() {
        (free / 64).min(512 << 20)
    } else {
        (free / 4).min(16 << 30)
    }
}

/// The active same-disk exclusion, if any.
pub fn active() -> Option<&'static SameDiskExclusion> {
    ACTIVE.get()
}

/// Whether a working partition of `disk_number` at this extent is the one
/// the active same-disk exclusion keeps the source apart from: on that disk
/// only, that extent only.
pub fn independent_working_partition(disk_number: u32, offset: u64, bytes: u64) -> bool {
    active().is_some_and(|exclusion| {
        exclusion.disk_number == disk_number
            && exclusion.working_offset == offset
            && exclusion.working_bytes == bytes
    })
}

/// Whether the partition of `disk_number` at this extent is one of the
/// run's own (its working or boot partition) beside a same-disk source:
/// neither a sibling to exclude nor one the source's layout forbids.
pub fn run_partition(disk_number: u32, offset: u64, bytes: u64) -> bool {
    active().is_some_and(|exclusion| {
        exclusion.disk_number == disk_number
            && (exclusion.working_offset == offset && exclusion.working_bytes == bytes
                || exclusion.boot_partitions.contains(&(offset, bytes)))
    })
}

/// Whether the disk of `disk_number` is that of an active same-disk run.
pub fn is_same_disk(disk_number: u32) -> bool {
    active().is_some_and(|exclusion| exclusion.disk_number == disk_number)
}

/// The disk number of an open disk handle.
fn disk_number_of_mode(
    file: &File,
    overlapped: bool,
    events: &mut Vec<NativeEvent>,
) -> io::Result<u32> {
    let device = super::control_mode(
        file,
        "same-disk-device-number",
        DEVICE,
        &[],
        12,
        overlapped,
        events,
    )?;
    if device.len() != 12 {
        return Err(invalid("storage device number differs"));
    }
    layout::u32_at(&device, 4)
}

/// The source's attributes where `file` is the disk of the active exclusion.
pub(super) fn attributes_of(file: &File, events: &mut Vec<NativeEvent>) -> Option<io::Result<u64>> {
    attributes_of_mode(file, false, events)
}

pub(super) fn attributes_of_mode(
    file: &File,
    overlapped: bool,
    events: &mut Vec<NativeEvent>,
) -> Option<io::Result<u64>> {
    let exclusion = active()?;
    match disk_number_of_mode(file, overlapped, events) {
        Ok(number) if number == exclusion.disk_number => Some(exclusion.read()),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    }
}

/// The transition of the source's attributes where `file` is the disk of
/// the active exclusion: the source's volume, then the record.
pub(super) fn set_attributes_of_mode(
    file: &File,
    value: u64,
    overlapped: bool,
    events: &mut Vec<NativeEvent>,
) -> Option<io::Result<()>> {
    let exclusion = active()?;
    match disk_number_of_mode(file, overlapped, events) {
        Ok(number) if number == exclusion.disk_number => {}
        Ok(_) => return None,
        Err(error) => return Some(Err(error)),
    }
    Some((|| {
        let real = super::attributes_raw_mode(file, overlapped, events)?;
        if real != 0 {
            return Err(invalid(&format!(
                "the disk of a same-disk run has to stay online and writable; it has attributes {real:#x}"
            )));
        }
        let read_only = value & READ_ONLY != 0;
        lab_trace_source_head(&format!("attributes-{value}-before"));
        if value & OFFLINE != 0 {
            // Read-only first where it is to be: a lock taken up later then
            // mounts nothing writable.
            if read_only {
                exclusion.set_read_only(true, events)?;
            }
            if !holding_lock() && !exclusion.dismount(false, events)? {
                lab_trace_source_head("lock-when-free-spawned");
                lock_when_free(exclusion);
            }
            if !read_only {
                // Writable for the run, which writes the source through the
                // disk; the partition's read-only attribute holds such writes
                // back too (lab ns33: "Incorrect function").
                exclusion.set_read_only(false, events)?;
            }
            // On the disk, read-only in every offline state: a start after a
            // cut reads the attribute from the disk, and whatever opens the
            // half-converted source then mounts it read-only (#359: the
            // recovery environment opens it as it starts, before anything
            // of the run, and NTFS rewrote its MFT mirror). Offline and
            // read-only, Windows wrote it to the disk itself, and the run may
            // hold the disk exclusively by then (ns34: os error 32).
            if !read_only {
                read_only_on_disk_through_mode(file, exclusion.source_offset, true, overlapped)?;
            }
        } else {
            // Through the lock while it is held: the volume is not opened,
            // so not mounted, before its attribute is as it is to be.
            // And on the disk, where it was read-only alone: Windows writes
            // its view only where that changes, so a writable view is made
            // read-only and writable again, through Windows (the run's own
            // exclusive handle on the disk refuses a second writer, lab
            // ns34: "being used by another process").
            if !read_only {
                exclusion.set_read_only(true, events)?;
            }
            exclusion.set_read_only(read_only, events)?;
            release_lock();
            exclusion.remount(events);
        }
        exclusion.write(value)
    })())
}

/// A partition table read from the disk of an active same-disk run, with the
/// source's GPT read-only attribute taken out: it is the source's exclusion
/// state (as a disk's attributes are), not its layout, which the run
/// compares byte for byte throughout. Only that bit of that partition.
pub(crate) fn normalize_layout(disk_number: u32, layout_bytes: &mut [u8]) {
    let Some(exclusion) = active().filter(|e| e.disk_number == disk_number) else {
        return;
    };
    if layout_bytes.len() < 48 || layout::u32_at(layout_bytes, 0).ok() != Some(1) {
        return;
    }
    let mut at = 48;
    while at + 144 <= layout_bytes.len() {
        // RewritePartition: Windows answers it set for a partition whose
        // attributes changed since the disk was last read, a report of the
        // change rather than of the layout.
        layout_bytes[at + 28] = 0;
        if let (Ok(offset), Ok(bytes)) = (
            layout::u64_at(layout_bytes, at + 8),
            layout::u64_at(layout_bytes, at + 16),
        ) && exclusion.is_source(offset, bytes)
        {
            if let Ok(attributes) = layout::u64_at(layout_bytes, at + 64) {
                layout_bytes[at + 64..at + 72]
                    .copy_from_slice(&(attributes & !GPT_READ_ONLY).to_le_bytes());
            }
        }
        at += 144;
    }
}

/// The disk attributes reply (IOCTL_DISK_GET_DISK_ATTRIBUTES, 16 bytes) for
/// the source volume of an active same-disk run, at `offset` on its disk:
/// its attributes, from the record. The working partition on the same disk
/// keeps the disk's own.
pub(crate) fn virtualize_attributes(disk_number: u32, offset: u64, reply: &mut [u8]) {
    if let Some(exclusion) =
        active().filter(|e| e.disk_number == disk_number && e.source_offset == offset)
    {
        if let (Ok(attributes), true) = (exclusion.read(), reply.len() == 16) {
            reply[8..16].copy_from_slice(&attributes.to_le_bytes());
        }
    }
}

/// The attributes of the source of an active same-disk run at `offset` of
/// disk `disk_number`, for an observation that would read them from the
/// disk; none for any other volume. Where it answers, the volume's own
/// IOCTL_DISK_IS_WRITABLE stands for the disk's: the partition's read-only
/// attribute makes the volume answer "write protected" (19) as a read-only
/// disk does, and the disk itself stays writable for the working partition.
pub(crate) fn source_attributes(disk_number: u32, offset: u64) -> Option<io::Result<u64>> {
    active()
        .filter(|e| e.disk_number == disk_number && e.source_offset == offset)
        .map(|exclusion| exclusion.read())
}

/// Whether working storage on `journal` stands apart from the data disk of
/// `data`, as every route requires of its journal and run records: on
/// another disk, or, in an active same-disk run whose source `data` is, on
/// its working partition.
pub fn apart(
    data: &crate::general_layout::GeneralDiskBinding,
    journal: &crate::general_layout::GeneralDiskBinding,
) -> io::Result<bool> {
    let same_number = data.disk_number == journal.disk_number;
    let same_guid = layout::guid_bytes(&data.identity.disk_guid)?
        == layout::guid_bytes(&journal.identity.disk_guid)?;
    if !same_number && !same_guid {
        return Ok(true);
    }
    Ok(same_number
        && same_guid
        && active().is_some_and(|exclusion| {
            exclusion.disk_number == data.disk_number
                && exclusion.is_source(
                    data.identity.partition_offset,
                    data.identity.partition_bytes,
                )
                && exclusion.working_offset == journal.identity.partition_offset
                && exclusion.working_bytes == journal.identity.partition_bytes
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exclusion() -> SameDiskExclusion {
        SameDiskExclusion {
            disk_number: 0,
            source_volume: r"\\?\Volume{11111111-2222-3333-4444-555555555555}".into(),
            source_partition: 3,
            source_offset: 316 << 20,
            source_bytes: 27 << 30,
            working_offset: (316 << 20) + (27 << 30),
            working_bytes: 33 << 30,
            boot_partitions: vec![((316 << 20) + (60 << 30), 1 << 30)],
            record: PathBuf::from("record.json"),
        }
    }

    #[test]
    fn the_on_disk_gpt_entry_and_its_checksums_follow_the_attribute() {
        let sector = 512u64;
        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[80..84].copy_from_slice(&4u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        let mut entries = vec![0u8; 512];
        for (i, first) in [2048u64, 616_448].into_iter().enumerate() {
            let at = i * 128;
            entries[at] = 1; // a type GUID that is not empty
            entries[at + 32..at + 40].copy_from_slice(&first.to_le_bytes());
        }
        assert!(mark_on_disk_gpt(&mut header, &mut entries, sector, 616_448 * 512, true).unwrap());
        assert_eq!(layout::u64_at(&entries, 128 + 48).unwrap(), GPT_READ_ONLY);
        assert_eq!(layout::u64_at(&entries, 48).unwrap(), 0);
        assert_eq!(
            layout::u32_at(&header, 88).unwrap(),
            gpt_crc32(&entries[..4 * 128])
        );
        let stored = layout::u32_at(&header, 16).unwrap();
        let mut zeroed = header.clone();
        zeroed[16..20].copy_from_slice(&[0; 4]);
        assert_eq!(stored, gpt_crc32(&zeroed[..92]));
        // Already so: nothing changes; taken away again.
        assert!(!mark_on_disk_gpt(&mut header, &mut entries, sector, 616_448 * 512, true).unwrap());
        assert!(mark_on_disk_gpt(&mut header, &mut entries, sector, 616_448 * 512, false).unwrap());
        assert!(mark_on_disk_gpt(&mut header, &mut entries, sector, 5 << 20, true).is_err());
        // The CRC of a known string.
        assert_eq!(gpt_crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn the_source_alone_is_marked_read_only_in_the_table() {
        // A GPT table of two partitions, with 16 bytes of slack after them.
        let mut table = vec![0u8; 48 + 2 * 144 + 16];
        table[..4].copy_from_slice(&1u32.to_le_bytes());
        table[4..8].copy_from_slice(&2u32.to_le_bytes());
        for (i, (offset, bytes, attributes)) in [
            (1u64 << 20, 100u64 << 20, 0u64),
            (316 << 20, 27 << 30, 0x8000_0000_0000_0000),
        ]
        .into_iter()
        .enumerate()
        {
            let at = 48 + i * 144;
            table[at..at + 4].copy_from_slice(&1u32.to_le_bytes());
            table[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
            table[at + 16..at + 24].copy_from_slice(&bytes.to_le_bytes());
            table[at + 64..at + 72].copy_from_slice(&attributes.to_le_bytes());
        }
        assert!(mark_in_table(&mut table, 316 << 20, true).unwrap());
        assert_eq!(table.len(), 48 + 2 * 144);
        let attributes = |table: &[u8], i: usize| layout::u64_at(table, 48 + i * 144 + 64).unwrap();
        assert_eq!(attributes(&table, 1), 0x9000_0000_0000_0000);
        assert_eq!(attributes(&table, 0), 0);
        assert!(table[48 + 28] == 1 && table[48 + 144 + 28] == 1);
        // Already so: nothing to write. Then taken away, the other bit kept.
        assert!(!mark_in_table(&mut table, 316 << 20, true).unwrap());
        assert!(mark_in_table(&mut table, 316 << 20, false).unwrap());
        assert_eq!(attributes(&table, 1), 0x8000_0000_0000_0000);
        // No partition there.
        assert!(mark_in_table(&mut table, 5 << 20, true).is_err());
        // Not GPT.
        let mut mbr = table.clone();
        mbr[..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(mark_in_table(&mut mbr, 316 << 20, true).is_err());
    }

    #[test]
    fn the_run_partitions_lie_beside_the_source() {
        assert!(exclusion().validate().is_ok());
        let mut overlapping = exclusion();
        overlapping.working_offset -= 4096;
        assert!(overlapping.validate().is_err());
        let mut boot_inside = exclusion();
        boot_inside.boot_partitions = vec![(1 << 30, 1 << 20)];
        assert!(boot_inside.validate().is_err());
        let mut by_letter = exclusion();
        by_letter.source_volume = "C:".into();
        assert!(by_letter.validate().is_err());
    }

    #[test]
    fn the_read_only_setter_changes_the_attributes_and_nothing_else() {
        // PARTITION_INFORMATION_EX of a GPT partition: style 1, offset,
        // length, number, then type, ID, attributes (0), name.
        let mut info = vec![0u8; 144];
        info[0] = 1;
        info[8..16].copy_from_slice(&(316u64 << 20).to_le_bytes());
        info[16..24].copy_from_slice(&(27u64 << 30).to_le_bytes());
        info[24] = 3;
        info[32..48].copy_from_slice(&[0xa2; 16]);
        info[48..64].copy_from_slice(&[0x5c; 16]);
        for (i, unit) in "Basic data partition".encode_utf16().enumerate() {
            info[72 + 2 * i..74 + 2 * i].copy_from_slice(&unit.to_le_bytes());
        }
        let input = read_only_setter(&info, true).unwrap().unwrap();
        // Type and ID as they were, the attributes the read-only bit only
        // (the lab's eighth run wrote it into the name), the name as it was.
        assert_eq!(input[..4], 1u32.to_le_bytes());
        assert_eq!(input[8..40], info[32..64]);
        assert_eq!(input[40..48], GPT_READ_ONLY.to_le_bytes());
        assert_eq!(input[48..120], info[72..144]);
        let mut set = info.clone();
        set[64..72].copy_from_slice(&GPT_READ_ONLY.to_le_bytes());
        assert!(read_only_setter(&set, true).unwrap().is_none());
        let cleared = read_only_setter(&set, false).unwrap().unwrap();
        assert_eq!(cleared[40..48], [0; 8]);
        assert_eq!(cleared[48..120], info[72..144]);
    }

    #[test]
    fn the_source_is_known_after_its_shrink_to_whole_units() {
        let ours = exclusion();
        assert!(ours.is_source(ours.source_offset, ours.source_bytes));
        assert!(ours.is_source(ours.source_offset, ours.source_bytes - 13_631_488));
        assert!(!ours.is_source(ours.source_offset, ours.source_bytes + 4096));
        assert!(!ours.is_source(ours.source_offset, ours.source_bytes - (64 << 20)));
        assert!(!ours.is_source(ours.working_offset, ours.source_bytes));
    }

    #[test]
    fn the_record_keeps_the_attributes_of_its_own_source() {
        let directory = tempfile::tempdir().unwrap();
        let mut ours = exclusion();
        ours.record = directory.path().join("same-disk-exclusion.json");
        ours.write(OFFLINE | READ_ONLY).unwrap();
        assert_eq!(ours.read().unwrap(), OFFLINE | READ_ONLY);
        ours.write(OFFLINE).unwrap();
        assert_eq!(ours.read().unwrap(), OFFLINE);
        let mut other = ours.clone();
        other.source_bytes += 4096;
        assert!(other.read().is_err());
    }
}
