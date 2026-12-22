//! Quiesce only the live, unlettered ReFS working volume of an ended run.
//! A preparation pin further restricts which image may be closed. A record
//! or a disk number alone never authorizes the operation.
use super::*;
use crate::drive_inventory::{self, DiskInventory, DriveInventory, PartitionInventory};

const MSR: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
const DATA: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";

/// The partition the converter makes for its shadow, by its type, name and
/// place on the disk.
fn is_shadow_partition(disk: &DiskInventory, part: &PartitionInventory) -> bool {
    part.partition_type_guid.as_deref() == Some(DATA)
        && part.gpt_name.as_deref() == Some("n2r-shadow")
        && part.offset_bytes == Some(OFFSET)
        && part.size_bytes.is_some()
        && part.size_bytes.and_then(|n| n.checked_add(MARGIN)) == disk.size_bytes
}

fn is_unowned(disk: &DiskInventory, part: &PartitionInventory) -> bool {
    part.disk_number == disk.disk_number
        && part.mount_paths.is_empty()
        && part.is_system != Some(true)
        && part.contains_running_windows != Some(true)
}

/// Whether the shadow the preparation record pins is online and read-only: a
/// run that ended while it observed its frozen shadow leaves it so (#537).
/// The volume may not have been published yet and is not asked for; the pin
/// identifies the disk and its partition, and is checked by the caller.
fn left_in_observation(disk: &DiskInventory) -> io::Result<bool> {
    if disk.offline != Some(false) || disk.read_only != Some(true) {
        return Ok(false);
    }
    if disk.contains_running_windows != Some(false) || disk.is_system == Some(true) {
        return Err(invalid("cannot exclude the Windows disk"));
    }
    if let Some(part) = disk.partitions.iter().find(|part| !is_unowned(disk, part)) {
        return Err(invalid(&format!(
            "partition {} of the read-only working disk {} has a mount point or unexpected owner (mount paths {:?})",
            part.partition_number, disk.disk_number, part.mount_paths
        )));
    }
    Ok(true)
}

#[derive(Debug)]
enum Unformatted<'a> {
    /// Anything else: left to [`working_partition`] and its refusals.
    No,
    /// The shadow's partition is there and Windows has not published its
    /// volume yet.
    NoVolume,
    /// Its volume holds no file system Windows recognizes.
    Volume(&'a PartitionInventory),
}

/// A run that ended between partitioning its working disk and the end of
/// format.com (#536). Only that is recognized: the converter's own partition
/// beside at most a reserved one, no file system, no label, no mount path,
/// and the volume's only complaint that it is not formatted.
fn unformatted<'a>(disk: &'a DiskInventory, inventory: &DriveInventory) -> Unformatted<'a> {
    const ERROR_UNRECOGNIZED_VOLUME: i32 = 1005;
    if disk.contains_running_windows != Some(false)
        || disk.is_system == Some(true)
        || disk.offline != Some(false)
        || disk.read_only != Some(false)
        || !disk.errors.is_empty()
        || disk.partition_style.as_deref() != Some("GPT")
    {
        return Unformatted::No;
    }
    let mut target = None;
    for part in &disk.partitions {
        if part.partition_type_guid.as_deref() == Some(MSR) && part.volume_guid_paths.is_empty() {
            continue;
        }
        if target.is_some()
            || !is_unowned(disk, part)
            || !is_shadow_partition(disk, part)
            || part.filesystem.is_some()
            || part.label.is_some()
        {
            return Unformatted::No;
        }
        target = Some(part);
    }
    let Some(part) = target else {
        return Unformatted::No;
    };
    let mut volumes = inventory
        .volumes
        .iter()
        .filter(|v| v.extents.iter().any(|e| e.disk_number == disk.disk_number));
    match (part.volume_guid_paths.as_slice(), volumes.next()) {
        ([], None) => Unformatted::NoVolume,
        ([path], Some(volume))
            if volumes.next().is_none()
                && volume.volume_guid_path.eq_ignore_ascii_case(path)
                && volume.mount_paths.is_empty()
                && volume.filesystem.is_none()
                && volume.label.is_none()
                && volume.extents.len() == 1
                && Some(volume.extents[0].offset_bytes) == part.offset_bytes
                && Some(volume.extents[0].length_bytes) == part.size_bytes
                && !volume.errors.is_empty()
                && volume.errors.iter().all(|error| {
                    error.os_error == Some(ERROR_UNRECOGNIZED_VOLUME)
                        && !error.enumeration_incomplete
                }) =>
        {
            Unformatted::Volume(part)
        }
        _ => Unformatted::No,
    }
}

fn working_partition(disk: &DiskInventory) -> io::Result<Option<&PartitionInventory>> {
    if disk.contains_running_windows != Some(false) || disk.is_system == Some(true) {
        return Err(invalid("cannot exclude the Windows disk"));
    }
    // There can be a short interval after attach but before the partition
    // has been created. There is no filesystem to close in that case.
    if disk.offline == Some(true) {
        return Ok(None);
    }
    if disk.offline != Some(false) || disk.read_only != Some(false) || !disk.errors.is_empty() {
        return Err(invalid("unknown or protected working disk state"));
    }
    if disk.partition_style.as_deref() == Some("RAW") && disk.partitions.is_empty() {
        return Ok(None);
    }
    if disk.partition_style.as_deref() != Some("GPT") {
        return Err(invalid("expected a GPT working disk"));
    }
    let mut target = None;
    for part in &disk.partitions {
        if !is_unowned(disk, part) {
            return Err(invalid(
                "working partition has a mount point or unexpected owner",
            ));
        }
        if part.partition_type_guid.as_deref() == Some(MSR) && part.volume_guid_paths.is_empty() {
            continue;
        }
        if target.is_some()
            || !is_shadow_partition(disk, part)
            || part.volume_guid_paths.len() != 1
            || part.filesystem.as_deref() != Some("ReFS")
            || part.label.as_deref() != Some("n2r-retained-shadow")
        {
            return Err(invalid(&format!(
                "unexpected working partition {} on disk {} (name {:?}, filesystem {:?}, label {:?}, {} volume paths)",
                part.partition_number,
                disk.disk_number,
                part.gpt_name,
                part.filesystem,
                part.label,
                part.volume_guid_paths.len()
            )));
        }
        target = Some(part);
    }
    Ok(target)
}

pub(super) struct WorkingImage {
    backing: retirement::OwnedBacking,
    number: u32,
    id: [u8; 16],
    frozen: Option<GeneralDiskBinding>,
}

fn identifier(handle: &RecoveryHandle) -> io::Result<[u8; 16]> {
    let id = query(handle, GET_VIRTUAL_DISK_INFO_VIRTUAL_DISK_ID)?;
    id.get(8..24)
        .and_then(|bytes| bytes.try_into().ok())
        .filter(|id| *id != [0; 16])
        .ok_or_else(|| invalid("working image provider ID is missing"))
}

impl WorkingImage {
    pub(super) fn prepare(
        path: &Path,
        name: &[u16],
        expected: Option<&GeneralDiskBinding>,
    ) -> io::Result<Self> {
        let backing = retirement::OwnedBacking::enroll(path)?;
        let handle = open_left_behind(name, LeftBehindOpen::Query)?;
        let number = handle.physical_number()?;
        let id = identifier(&handle)?;
        let frozen = dismount(&handle, &backing, number, &id, expected).map_err(|error| {
            operation_error(&format!("preparing disk {number} for detach"), error)
        })?;
        Ok(Self {
            backing,
            number,
            id,
            frozen,
        })
    }

    pub(super) fn verify_detach_handle(&self, handle: &RecoveryHandle) -> io::Result<()> {
        self.backing.observe()?;
        if handle.physical_number()? != self.number || identifier(handle)? != self.id {
            return Err(invalid("working image changed before provider detach"));
        }
        if let Some(binding) = &self.frozen {
            verify(handle, &self.id, binding)?;
            require_frozen(binding)?;
        }
        Ok(())
    }
}

fn require_frozen(binding: &GeneralDiskBinding) -> io::Result<()> {
    let state = native::observe_general_disk_state_readonly(binding.clone(), &mut Vec::new())?;
    if state.disk_attributes != 3 {
        return Err(invalid("working image lost its offline, read-only binding"));
    }
    Ok(())
}

fn check_preparation(
    expected: &GeneralDiskBinding,
    number: u32,
    mounted: Option<&GeneralDiskBinding>,
) -> io::Result<()> {
    expected.validate()?;
    if expected.disk_number != number
        || expected.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::DedicatedData
        || mounted.is_some_and(|observed| observed != expected)
    {
        return Err(invalid(
            "working image differs from the pinned preparation shadow",
        ));
    }
    Ok(())
}

/// The disk `number` in a new inventory, never the Windows disk.
fn working_disk_in(inventory: &DriveInventory, number: u32) -> io::Result<&DiskInventory> {
    let mut matches = inventory.disks.iter().filter(|d| d.disk_number == number);
    let disk = matches
        .next()
        .ok_or_else(|| invalid("working disk disappeared"))?;
    if matches.next().is_some() || native::current_windows_disk(&mut Vec::new())? == number {
        return Err(invalid("ambiguous or system disk for working image"));
    }
    Ok(disk)
}

fn exposes_volume(inventory: &DriveInventory, number: u32) -> bool {
    inventory
        .volumes
        .iter()
        .any(|v| v.extents.iter().any(|e| e.disk_number == number))
}

/// The binding of a working partition without a file system, from its GPT
/// identity and the provider's geometry. Its volume is found by the extents,
/// as the run itself finds it before it formats it.
fn bind_unformatted(
    provider: &RecoveryHandle,
    disk: &DiskInventory,
    part: &PartitionInventory,
) -> io::Result<GeneralDiskBinding> {
    let size = query(provider, GET_VIRTUAL_DISK_INFO_SIZE)?;
    let physical = query(provider, GET_VIRTUAL_DISK_INFO_VHD_PHYSICAL_SECTOR_SIZE)?;
    let (Some(disk_guid), Some(partition_guid), Some(partition_bytes)) =
        (&disk.disk_guid, &part.partition_guid, part.size_bytes)
    else {
        return Err(invalid("unformatted working partition has no GPT identity"));
    };
    let binding = GeneralDiskBinding {
        layout_profile: Default::default(),
        disk_number: disk.disk_number,
        // Replaced by the volume whose extents are this partition.
        volume_guid: partition_guid.clone(),
        identity: PartitionIdentity {
            disk_guid: disk_guid.clone(),
            partition_guid: partition_guid.clone(),
            partition_number: part.partition_number,
            disk_bytes: layout::u64_at(&size, 8)?,
            partition_offset: OFFSET,
            partition_bytes,
            logical_sector_bytes: layout::u32_at(&size, 28)?,
            physical_sector_bytes: layout::u32_at(&physical, 8)?,
        },
    };
    native::rediscover_general_volume(binding, &mut Vec::new())
}

/// Waits until Windows no longer has a volume on the frozen working disk.
fn wait_until_closed(
    provider: &RecoveryHandle,
    binding: &GeneralDiskBinding,
    number: u32,
    root: &str,
) -> io::Result<()> {
    let mut wait = native::PublicationWait::begin_for(STAGE_PUBLICATION_SECONDS);
    loop {
        require_frozen(binding)?;
        if provider.physical_number()? != number {
            return Err(invalid("working image changed disks after freeze"));
        }
        let after = drive_inventory::inventory_drives_readonly()?;
        if !after.volumes.is_empty()
            && !exposes_volume(&after, number)
            && !after
                .volumes
                .iter()
                .any(|volume| volume.volume_guid_path.eq_ignore_ascii_case(root))
        {
            return Ok(());
        }
        if !wait.pause() {
            return Err(invalid(&format!(
                "volume {root} still present after the working disk went offline"
            )));
        }
    }
}

fn dismount(
    provider: &RecoveryHandle,
    backing: &retirement::OwnedBacking,
    number: u32,
    id: &[u8; 16],
    expected: Option<&GeneralDiskBinding>,
) -> io::Result<Option<GeneralDiskBinding>> {
    backing.observe()?;
    let mut inventory = drive_inventory::inventory_drives_readonly()?;
    if let Some(pin) = expected
        && left_in_observation(working_disk_in(&inventory, number)?)?
    {
        check_preparation(pin, number, None)?;
        verify(provider, id, pin)?;
        backing.observe()?;
        if provider.physical_number()? != number {
            return Err(invalid("working image changed disks before protection"));
        }
        // As the observation itself ends. Nothing can have been written
        // through a read-only disk, so there is no volume to flush or lock.
        set_missing_protection(number, pin, Protects::PinnedPreparation)
            .map_err(|e| operation_error("freeze the shadow left online and read-only", e))?;
        wait_until_closed(provider, pin, number, &(pin.volume_path()? + "\\"))?;
        return Ok(Some(pin.clone()));
    }
    if expected.is_none() {
        // Windows publishes the volume of a new partition by itself, whether
        // or not the run that made it still exists.
        let mut wait = native::PublicationWait::begin_for(STAGE_PUBLICATION_SECONDS);
        while matches!(
            unformatted(working_disk_in(&inventory, number)?, &inventory),
            Unformatted::NoVolume
        ) {
            if !wait.pause() {
                if provider.physical_number()? != number || inventory.volumes.is_empty() {
                    return Err(invalid("working disk changed while its volume was awaited"));
                }
                // No volume, so nothing is mounted, as on a RAW disk.
                return Ok(None);
            }
            inventory = drive_inventory::inventory_drives_readonly()?;
        }
        let disk = working_disk_in(&inventory, number)?;
        if let Unformatted::Volume(part) = unformatted(disk, &inventory) {
            let root = &part.volume_guid_paths[0];
            let frozen = bind_unformatted(provider, disk, part).and_then(|binding| {
                verify(provider, id, &binding)?;
                backing.observe()?;
                if provider.physical_number()? != number {
                    return Err(invalid("working image changed disks before lock"));
                }
                native::GeneralFrozenPartition::isolate(binding.clone(), &mut Vec::new())?;
                Ok(binding)
            });
            let binding = frozen.map_err(|e| {
                operation_error(
                    &format!(
                        "freeze the unformatted working volume {root} (if format.com still runs on it, run `ntfs2refs --list` again when it has ended)"
                    ),
                    e,
                )
            })?;
            wait_until_closed(provider, &binding, number, root)?;
            return Ok(Some(binding));
        }
    }
    let disk = working_disk_in(&inventory, number)?;
    let Some(part) = working_partition(disk)? else {
        if provider.physical_number()? != number
            || inventory.volumes.is_empty()
            || exposes_volume(&inventory, number)
        {
            return Err(invalid("working disk changed or still exposes a volume"));
        }
        if let Some(pin) = expected {
            // An intent is published only after formatting. A RAW or
            // partly created disk cannot belong to this cancellation.
            check_preparation(pin, number, None)?;
            verify(provider, id, pin)?;
            // Offline and writable where the run ended in its trust-label
            // repair; otherwise already frozen.
            set_missing_protection(number, pin, Protects::PinnedPreparation)
                .map_err(|e| operation_error("freeze the shadow left offline and writable", e))?;
            require_frozen(pin)?;
            return Ok(Some(pin.clone()));
        }
        return Ok(None);
    };
    let root = &part.volume_guid_paths[0];
    let observed = discovery::discover(root, discovery::Role::Shadow)
        .map_err(|e| operation_error(&format!("rediscover {root}"), e))?;
    let binding = &observed.binding;
    if let Some(pin) = expected {
        check_preparation(pin, number, Some(binding))?;
    }
    if binding.disk_number != number
        || binding.identity.partition_number != part.partition_number
        || Some(&binding.identity.disk_guid) != disk.disk_guid.as_ref()
        || Some(&binding.identity.partition_guid) != part.partition_guid.as_ref()
        || binding.identity.partition_offset != OFFSET
        || Some(binding.identity.partition_bytes) != part.size_bytes
        || binding.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::DedicatedData
        || observed.filesystem != "ReFS"
        || observed.label != "n2r-retained-shadow"
    {
        return Err(invalid("working volume identity changed before lock"));
    }
    verify(provider, id, binding)?;
    backing.observe()?;
    if provider.physical_number()? != number {
        return Err(invalid("working image changed disks before lock"));
    }
    // A locked dismount alone lets Windows mount the filesystem again
    // before provider detach. Use the same guarded freeze as retirement
    // of a newly created shadow. No provider retry can skip this step.
    let frozen = native::GeneralFrozenPartition::isolate(binding.clone(), &mut Vec::new())
        .map_err(|e| operation_error(&format!("freeze working ReFS volume {root}"), e))?;
    drop(frozen);
    wait_until_closed(provider, binding, number, root)?;
    Ok(Some(observed.binding))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn working_disk() -> DiskInventory {
        let part = PartitionInventory {
            disk_number: 4,
            partition_number: 2,
            partition_style: "GPT".into(),
            offset_bytes: Some(OFFSET),
            size_bytes: Some(2 << 30),
            partition_guid: None,
            partition_type_guid: Some(DATA.into()),
            gpt_name: Some("n2r-shadow".into()),
            mbr_type: None,
            mbr_active: None,
            service_partition: None,
            volume_guid_paths: vec!["test-volume".into()],
            mount_paths: vec![],
            filesystem: Some("ReFS".into()),
            label: Some("n2r-retained-shadow".into()),
            volume_serial: None,
            bitlocker: None,
            read_only: Some(false),
            offline: Some(false),
            contains_running_windows: Some(false),
            is_system: None,
            unsupported_reason: None,
        };
        DiskInventory {
            disk_number: 4,
            device_path: "test".into(),
            size_bytes: Some((2 << 30) + MARGIN),
            partition_style: Some("GPT".into()),
            disk_guid: None,
            mbr_signature: None,
            read_only: Some(false),
            offline: Some(false),
            contains_running_windows: Some(false),
            is_system: None,
            partitions: vec![part],
            errors: vec![],
        }
    }

    #[test]
    fn cancellation_requires_the_pinned_working_volume_before_lock() {
        let pin = GeneralDiskBinding {
            disk_number: 4,
            volume_guid: "11111111-2222-3333-4444-555555555555".into(),
            layout_profile: Default::default(),
            identity: layout::PartitionIdentity {
                disk_guid: "11111111-2222-3333-4444-666666666666".into(),
                partition_guid: "11111111-2222-3333-4444-777777777777".into(),
                partition_number: 2,
                disk_bytes: (2 << 30) + MARGIN,
                partition_bytes: 2 << 30,
                partition_offset: OFFSET,
                logical_sector_bytes: 512,
                physical_sector_bytes: 4096,
            },
        };
        check_preparation(&pin, 4, Some(&pin)).unwrap();
        check_preparation(&pin, 4, None).unwrap();
        assert!(check_preparation(&pin, 3, None).is_err());
        let changes: &[fn(&mut GeneralDiskBinding)] = &[
            |b| b.disk_number += 1,
            |b| b.volume_guid = b.identity.partition_guid.clone(),
            |b| b.identity.partition_number += 1,
            |b| b.identity.disk_guid = b.volume_guid.clone(),
            |b| b.identity.partition_guid = b.volume_guid.clone(),
            |b| b.identity.partition_bytes -= 4096,
        ];
        for change in changes {
            let mut other = pin.clone();
            change(&mut other);
            assert!(check_preparation(&pin, 4, Some(&other)).is_err());
        }
        let mut shared = pin;
        shared.layout_profile = crate::general_layout::GeneralDiskLayoutProfile::SharedData;
        assert!(check_preparation(&shared, 4, Some(&shared)).is_err());
    }

    #[test]
    fn only_a_single_unlettered_working_volume_can_be_locked() {
        let mut disk = working_disk();
        assert_eq!(
            working_partition(&disk).unwrap().unwrap().partition_number,
            2
        );
        disk.partitions.push(disk.partitions[0].clone());
        assert!(working_partition(&disk).is_err());
        disk.partitions[1].partition_type_guid = Some(MSR.into());
        assert!(working_partition(&disk).is_err());
        disk.partitions[1].volume_guid_paths.clear();
        assert!(working_partition(&disk).unwrap().is_some());
        disk.partitions.remove(0);
        assert!(working_partition(&disk).unwrap().is_none());
        disk.partitions.clear();
        disk.partition_style = Some("RAW".into());
        assert!(working_partition(&disk).unwrap().is_none());
    }

    #[test]
    fn only_the_pinned_observation_state_is_taken_for_one() {
        let mut disk = working_disk();
        assert!(!left_in_observation(&disk).unwrap());
        disk.read_only = Some(true);
        assert!(left_in_observation(&disk).unwrap());
        // Without a pin the same disk is still refused.
        assert!(working_partition(&disk).is_err());
        // The volume may not have been published yet.
        disk.partitions[0].volume_guid_paths.clear();
        disk.partitions[0].filesystem = None;
        disk.partitions[0].label = None;
        assert!(left_in_observation(&disk).unwrap());
        for state in [None, Some(true)] {
            let mut other = disk.clone();
            other.offline = state;
            assert!(!left_in_observation(&other).unwrap());
        }
        let refused: &[fn(&mut DiskInventory)] = &[
            |d| d.contains_running_windows = None,
            |d| d.contains_running_windows = Some(true),
            |d| d.is_system = Some(true),
            |d| d.partitions[0].mount_paths.push("D:\\".into()),
            |d| d.partitions[0].is_system = Some(true),
            |d| d.partitions[0].contains_running_windows = Some(true),
            |d| d.partitions[0].disk_number = 6,
        ];
        for (i, change) in refused.iter().enumerate() {
            let mut other = disk.clone();
            change(&mut other);
            assert!(left_in_observation(&other).is_err(), "accepted change {i}");
        }
    }

    #[test]
    fn only_one_missing_bit_of_a_pinned_shadow_is_set() {
        let admitted = |protects: Protects| {
            (0..8)
                .filter(|attributes| protects.admits(*attributes))
                .collect::<Vec<u64>>()
        };
        // Neither bit: a mounted, writable volume needs the guarded dismount.
        assert_eq!(admitted(Protects::PinnedPreparation), [1, 2]);
        assert_eq!(admitted(Protects::ReadOnlyAttachment), [0, 1, 2]);
    }

    fn unformatted_disk() -> (DiskInventory, DriveInventory) {
        let mut disk = working_disk();
        disk.partitions[0].filesystem = None;
        disk.partitions[0].label = None;
        let volume = drive_inventory::VolumeInventory {
            volume_guid_path: "test-volume".into(),
            mount_paths: vec![],
            filesystem: None,
            label: None,
            filesystem_read_only: None,
            volume_serial: None,
            contains_running_windows: Some(false),
            extents: vec![drive_inventory::VolumeExtent {
                disk_number: 4,
                offset_bytes: OFFSET,
                length_bytes: 2 << 30,
            }],
            errors: vec![drive_inventory::InventoryError {
                scope: "test-volume".into(),
                operation: "filesystem/label".into(),
                os_error: Some(1005),
                message: "unrecognized".into(),
                enumeration_incomplete: false,
            }],
        };
        let inventory = DriveInventory {
            schema_version: 1,
            disks: vec![],
            volumes: vec![volume],
            logical_drive_roots: vec![],
            errors: vec![],
            enumeration_complete: true,
            source_authorized: false,
            mutation_authorized: false,
        };
        (disk, inventory)
    }

    #[test]
    fn a_working_partition_that_was_never_formatted_is_recognized() {
        let (mut disk, mut inventory) = unformatted_disk();
        assert!(matches!(
            unformatted(&disk, &inventory),
            Unformatted::Volume(part) if std::ptr::eq(part, &disk.partitions[0])
        ));
        // It has no file system to close through the ordinary route.
        assert!(working_partition(&disk).is_err());
        // The reserved partition beside it changes nothing.
        let mut reserved = disk.partitions[0].clone();
        reserved.partition_type_guid = Some(MSR.into());
        reserved.volume_guid_paths.clear();
        disk.partitions.insert(0, reserved);
        assert!(matches!(
            unformatted(&disk, &inventory),
            Unformatted::Volume(part) if std::ptr::eq(part, &disk.partitions[1])
        ));
        inventory.volumes.clear();
        disk.partitions[1].volume_guid_paths.clear();
        assert!(matches!(
            unformatted(&disk, &inventory),
            Unformatted::NoVolume
        ));
    }

    #[test]
    fn nothing_else_is_taken_for_an_unformatted_working_partition() {
        let changes: &[fn(&mut DiskInventory, &mut DriveInventory)] = &[
            |d, _| d.contains_running_windows = None,
            |d, _| d.is_system = Some(true),
            |d, _| d.offline = None,
            |d, _| d.read_only = Some(true),
            |d, _| d.partition_style = Some("MBR".into()),
            |d, _| d.size_bytes = Some(3 << 30),
            |d, _| d.partitions[0].gpt_name = Some("data".into()),
            |d, _| d.partitions[0].offset_bytes = Some(1 << 20),
            |d, _| d.partitions[0].partition_type_guid = Some(MSR.into()),
            |d, _| d.partitions[0].mount_paths.push("D:\\".into()),
            |d, _| d.partitions[0].filesystem = Some("NTFS".into()),
            |d, _| d.partitions[0].label = Some("user".into()),
            |d, _| d.partitions.push(d.partitions[0].clone()),
            |d, _| d.partitions[0].volume_guid_paths = vec!["another".into()],
            |d, _| d.partitions[0].volume_guid_paths.clear(),
            |_, i| i.volumes[0].errors.clear(),
            |_, i| i.volumes[0].errors[0].os_error = Some(5),
            |_, i| i.volumes[0].errors[0].os_error = None,
            |_, i| i.volumes[0].errors[0].enumeration_incomplete = true,
            |_, i| {
                let mut denied = i.volumes[0].errors[0].clone();
                denied.os_error = Some(5);
                i.volumes[0].errors.push(denied);
            },
            |_, i| i.volumes[0].filesystem = Some("ReFS".into()),
            |_, i| i.volumes[0].mount_paths.push("C:\\work\\".into()),
            |_, i| i.volumes[0].extents[0].length_bytes -= 4096,
            |_, i| i.volumes.push(i.volumes[0].clone()),
            |_, i| i.volumes.clear(),
        ];
        for (i, change) in changes.iter().enumerate() {
            let (mut disk, mut inventory) = unformatted_disk();
            change(&mut disk, &mut inventory);
            assert!(
                matches!(unformatted(&disk, &inventory), Unformatted::No),
                "accepted change {i}"
            );
        }
    }

    #[test]
    fn unknown_and_reassigned_working_devices_are_left_alone() {
        let changes: &[fn(&mut DiskInventory)] = &[
            |d| d.contains_running_windows = None,
            |d| d.contains_running_windows = Some(true),
            |d| d.is_system = Some(true),
            |d| d.disk_number = 6,
            |d| d.size_bytes = Some(3 << 30),
            |d| d.offline = None,
            |d| d.read_only = Some(true),
            |d| d.partition_style = Some("MBR".into()),
            |d| d.partitions[0].mount_paths.push("D:\\".into()),
            |d| d.partitions[0].filesystem = Some("NTFS".into()),
            |d| d.partitions[0].gpt_name = None,
            |d| d.partitions[0].label = Some("user".into()),
            |d| d.partitions[0].offset_bytes = Some(1 << 20),
            |d| d.partitions[0].volume_guid_paths.clear(),
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut disk = working_disk();
            change(&mut disk);
            assert!(working_partition(&disk).is_err(), "accepted change {i}");
        }
    }
}
