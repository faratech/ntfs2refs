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
//! - offline (1, 3): the source's volume is locked and dismounted. Nothing
//!   mounts it again unless something opens it; a volume that something did
//!   mount refuses raw writes (the lab found "Access is denied"), so a mount
//!   is never written over.
//! - read-only (2, 3): no raw write; online and read-only (2) mounts its
//!   file system read-only, which the verification of a converted volume
//!   reads through. The volume is made read-only for as long as this process
//!   holds it so (IOCTL_VOLUME_SET_GPT_ATTRIBUTES with RevertOnClose), not in
//!   the GPT, whose bytes the run compares throughout.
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
/// IOCTL_VOLUME_SET_GPT_ATTRIBUTES.
const VOLUME_SET_GPT_ATTRIBUTES: u32 = 0x0056_0034;
/// GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY.
const GPT_READ_ONLY: u64 = 0x1000_0000_0000_0000;

/// The handle that holds the source read-only while it is online and
/// read-only (2): the attribute goes when it closes.
static HELD_READ_ONLY: std::sync::Mutex<Option<File>> = std::sync::Mutex::new(None);

/// The handle that holds the source's volume locked while it is offline
/// (1, 3). A dismounted volume that something opens is mounted again, and
/// NTFS writes its log as it mounts (the lab found the source's $LogFile
/// changed between its inspection and its collection); while the lock is
/// held, an open is refused ("The device is not ready") and nothing mounts.
/// It goes when the source comes online, or with this process.
static HELD_LOCK: std::sync::Mutex<Option<File>> = std::sync::Mutex::new(None);

/// Keeps `volume`, which holds the source's volume locked and dismounted,
/// for as long as the source is offline: the isolation hands over its own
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
    drop(HELD_LOCK.lock().unwrap_or_else(|p| p.into_inner()).take());
}

/// The source and the working partition, on one disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SameDiskExclusion {
    pub disk_number: u32,
    /// `\\?\Volume{...}` of the source.
    pub source_volume: String,
    pub source_offset: u64,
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
        // MoveFileEx with write-through returns once the rename is on disk
        // (a directory's own flush needs write access Windows does not give
        // a directory handle: "Access is denied" in the environment).
        use std::os::windows::ffi::OsStrExt;
        let wide = |path: &std::path::Path| -> Vec<u16> {
            path.as_os_str().encode_wide().chain(Some(0)).collect()
        };
        let (from, to) = (wide(&next), wide(&self.record));
        // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH.
        // SAFETY: two terminated paths that outlive the call.
        let moved = unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                0x1 | 0x8,
            )
        };
        if moved == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Locks and dismounts the source's volume, and lets the lock go.
    /// Where this process already holds the lock (the isolation that called
    /// for the transition), its own handle has dismounted the volume.
    /// `patient` waits up to 20 s for others' handles to close; otherwise
    /// a lock already held (by this process's own isolation, which has
    /// dismounted the volume through it) is taken as that.
    fn dismount(&self, patient: bool, events: &mut Vec<NativeEvent>) -> io::Result<()> {
        let volume = match device_file(&self.source_volume, true, false) {
            Ok(volume) => volume,
            // Locked by this process's own isolation, which dismounted it: an open
            // is refused ("The device is not ready" where the lock holds it).
            Err(error)
                if !patient && matches!(error.raw_os_error(), Some(5) | Some(21) | Some(32)) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let mut attempts = 0;
        loop {
            match control(&volume, "same-disk-lock-source", LOCK, &[], 0, events) {
                Ok(_) => break,
                Err(error) if !patient && matches!(error.raw_os_error(), Some(5) | Some(32)) => {
                    return Ok(());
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
        Ok(())
    }

    /// The source's volume read-only while this process holds it so; its
    /// file system mounts again, read-only, on the next open.
    fn hold_read_only(&self, events: &mut Vec<NativeEvent>) -> io::Result<()> {
        let volume = device_file(&self.source_volume, true, false)?;
        let mut input = [0u8; 16];
        input[..8].copy_from_slice(&GPT_READ_ONLY.to_le_bytes());
        input[8] = 1; // RevertOnClose
        control(
            &volume,
            "same-disk-source-read-only",
            VOLUME_SET_GPT_ATTRIBUTES,
            &input,
            0,
            events,
        )?;
        let _ = control(
            &volume,
            "same-disk-remount-source",
            DISMOUNT,
            &[],
            0,
            events,
        );
        *HELD_READ_ONLY.lock().unwrap_or_else(|p| p.into_inner()) = Some(volume);
        Ok(())
    }
}

/// Lets go of the read-only hold, if any: the volume is writable again for
/// whoever mounts it next.
fn release_read_only() {
    drop(
        HELD_READ_ONLY
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take(),
    );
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
/// Answers its attributes.
pub fn settle() -> io::Result<u64> {
    let exclusion = active().ok_or_else(|| invalid("no same-disk exclusion is active"))?;
    let attributes = exclusion.read()?;
    if attributes & OFFLINE != 0 {
        exclusion.dismount(true, &mut Vec::new())?;
    }
    Ok(attributes)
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
fn disk_number_of(file: &File, events: &mut Vec<NativeEvent>) -> io::Result<u32> {
    let device = control(file, "same-disk-device-number", DEVICE, &[], 12, events)?;
    if device.len() != 12 {
        return Err(invalid("storage device number differs"));
    }
    layout::u32_at(&device, 4)
}

/// The source's attributes where `file` is the disk of the active exclusion.
pub(super) fn attributes_of(file: &File, events: &mut Vec<NativeEvent>) -> Option<io::Result<u64>> {
    let exclusion = active()?;
    match disk_number_of(file, events) {
        Ok(number) if number == exclusion.disk_number => Some(exclusion.read()),
        Ok(_) => None,
        Err(error) => Some(Err(error)),
    }
}

/// The transition of the source's attributes where `file` is the disk of
/// the active exclusion: the source's volume, then the record.
pub(super) fn set_attributes_of(
    file: &File,
    value: u64,
    events: &mut Vec<NativeEvent>,
) -> Option<io::Result<()>> {
    let exclusion = active()?;
    match disk_number_of(file, events) {
        Ok(number) if number == exclusion.disk_number => {}
        Ok(_) => return None,
        Err(error) => return Some(Err(error)),
    }
    Some((|| {
        let real = attributes_raw(file, events)?;
        if real != 0 {
            return Err(invalid(&format!(
                "the disk of a same-disk run has to stay online and writable; it has attributes {real:#x}"
            )));
        }
        release_read_only();
        if value & OFFLINE != 0 {
            // Already held (offline before, and offline again): kept.
            if HELD_LOCK
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .is_none()
            {
                exclusion.dismount(false, events)?;
            }
        } else if value & READ_ONLY != 0 {
            release_lock();
            exclusion.hold_read_only(events)?;
        } else {
            release_lock();
        }
        exclusion.write(value)
    })())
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
                && exclusion.source_offset == data.identity.partition_offset
                && exclusion.source_bytes == data.identity.partition_bytes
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
            source_offset: 316 << 20,
            source_bytes: 27 << 30,
            working_offset: (316 << 20) + (27 << 30),
            working_bytes: 33 << 30,
            boot_partitions: vec![((316 << 20) + (60 << 30), 1 << 30)],
            record: PathBuf::from("record.json"),
        }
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
