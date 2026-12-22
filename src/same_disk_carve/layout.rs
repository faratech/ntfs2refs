//! The working partition must occupy exactly the end of the original
//! donor. Hold the GPT identities across a restart. Disk and partition
//! numbers are looked up again immediately before each DiskPart operation.
use super::*;
use n2r_win32::drive_inventory::{DriveInventory, PartitionInventory, inventory_drives_readonly};

const MIB: u64 = 1 << 20;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    disk: String,
    donor: String,
    offset: u64,
    pub(super) original_bytes: u64,
    pub(crate) bytes: u64,
    working: Option<String>,
}

#[derive(Debug)]
pub(super) struct Located {
    pub disk: u32,
    pub donor: u32,
    pub shrunk: bool,
    pub working: Option<PartitionInventory>,
}

impl Layout {
    pub(crate) fn plan(letter: char, requested: u64) -> Result<Self> {
        let inventory = inventory_drives_readonly()?;
        let source =
            n2r_win32::drive_inventory::resolve_selection(&inventory, &letter.to_string(), None)?;
        let donor = source.partition;
        ensure!(
            donor.contains_running_windows == Some(true),
            "the donor {letter}: is not the running Windows volume"
        );
        let original_bytes = donor.size_bytes.context("donor partition size missing")?;
        let bytes = shrink_mb(original_bytes, requested.div_ceil(MIB))
            .checked_mul(MIB)
            .context("aligned working partition size overflow")?;
        let layout = Self {
            disk: source
                .disk_guid
                .context("same-disk working storage requires a GPT disk")?,
            donor: donor
                .partition_guid
                .context("donor partition GUID missing")?,
            offset: donor
                .offset_bytes
                .context("donor partition offset missing")?,
            original_bytes,
            bytes,
            working: None,
        };
        layout.locate(&inventory, letter)?;
        Ok(layout)
    }

    fn start(&self) -> Result<u64> {
        ensure!(
            self.bytes > 0 && self.bytes.is_multiple_of(MIB) && self.bytes < self.original_bytes,
            "working storage does not fit the donor partition"
        );
        self.offset
            .checked_add(self.original_bytes - self.bytes)
            .context("working partition offset overflow")
    }

    fn locate(&self, inventory: &DriveInventory, letter: char) -> Result<Located> {
        let start = self.start()?;
        let end = start
            .checked_add(self.bytes)
            .context("working partition end overflow")?;
        let mut disks = inventory
            .disks
            .iter()
            .filter(|d| d.disk_guid.as_ref() == Some(&self.disk));
        let disk = disks.next().context("the working disk is missing")?;
        ensure!(
            disks.next().is_none() && disk.errors.is_empty(),
            "the working disk identity or layout is ambiguous"
        );
        let mut donors = disk
            .partitions
            .iter()
            .filter(|p| p.partition_guid.as_ref() == Some(&self.donor));
        let donor = donors
            .next()
            .context("the original donor partition is missing")?;
        ensure!(
            donors.next().is_none()
                && donor.offset_bytes == Some(self.offset)
                && donor.contains_running_windows == Some(true)
                && donor
                    .mount_paths
                    .iter()
                    .any(|path| path.eq_ignore_ascii_case(&format!("{letter}:\\"))),
            "the donor on disk {} no longer matches Windows under {letter}:",
            disk.disk_number
        );
        let shrunk = donor.size_bytes == Some(self.original_bytes - self.bytes);
        ensure!(
            shrunk || donor.size_bytes == Some(self.original_bytes),
            "unexpected donor size on disk {} partition {}",
            disk.disk_number,
            donor.partition_number
        );
        let mut working = None;
        for part in &disk.partitions {
            if std::ptr::eq(part, donor) {
                continue;
            }
            let offset = part
                .offset_bytes
                .context("unknown partition offset on working disk")?;
            let size = part
                .size_bytes
                .context("unknown partition length on working disk")?;
            let limit = offset
                .checked_add(size)
                .context("working disk partition end overflow")?;
            if offset >= end || limit <= start {
                ensure!(
                    self.working.is_none() || self.working != part.partition_guid,
                    "the working partition moved on disk {}",
                    disk.disk_number
                );
                continue;
            }
            // Made by a run that ended before it recorded the GUID, or by
            // somebody in the space that run had freed: nothing tells them
            // apart, so it is not taken away.
            ensure!(
                self.working.is_some() || offset != start || size != self.bytes,
                "partition {} of disk {} is where a run was about to make its working partition, and nothing records whose it is. Nothing was removed. If it is not yours, delete it in Disk Management; Windows then takes the space back at its next start, or `ntfs2refs --give-back-working-storage` does it at once",
                part.partition_number,
                disk.disk_number
            );
            ensure!(
                shrunk
                    && working.is_none()
                    && offset == start
                    && size == self.bytes
                    && self.working.is_some()
                    && part.partition_guid == self.working
                    && part.partition_number != donor.partition_number
                    && part.partition_number != 0,
                "disk {} partition {} does not match the working partition at offset {start}. No partition will be removed",
                disk.disk_number,
                part.partition_number
            );
            working = Some(part.clone());
        }
        Ok(Located {
            disk: disk.disk_number,
            donor: donor.partition_number,
            shrunk,
            working,
        })
    }

    pub(super) fn observe(&self, letter: char) -> Result<Located> {
        self.locate(&inventory_drives_readonly()?, letter)
            .with_context(|| {
                format!(
                    "checking the working partition of {letter}: on GPT disk {}",
                    self.disk
                )
            })
    }

    /// Ask for the exact byte range and keep the GUID this creation returns:
    /// the caller records it before [`Self::format`], so that a run ended in
    /// between leaves a partition that is known as its own.
    pub(super) fn create(&mut self, letter: char) -> Result<()> {
        let observed = self.observe(letter)?;
        ensure!(
            observed.shrunk && observed.working.is_none(),
            "the planned shrink of {letter}: was not observed"
        );
        let start = self.start()?;
        let disk = observed.disk;
        let guid = crate::running_windows::tool(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "$ErrorActionPreference='Stop'; (New-Partition -DiskNumber {disk} -Offset {start} -Size {}).Guid",
                    self.bytes
                ),
            ],
        )?;
        let guid = guid.trim().trim_matches(['{', '}']).to_ascii_lowercase();
        ensure!(
            !guid.is_empty(),
            "creating the working partition on disk {disk} at {start} returned no GUID"
        );
        self.working = Some(guid);
        Ok(())
    }

    pub(super) fn format(&self, letter: char, working_letter: char) -> Result<()> {
        let start = self.start()?;
        let observed = self.observe(letter)?;
        let disk = observed.disk;
        let part = observed
            .working
            .context("the new working partition is missing before format")?;
        ensure!(
            part.mount_paths.is_empty() && part.filesystem.is_none(),
            "the new working partition is already mounted or formatted"
        );
        diskpart(&format!(
            "select disk {}\r\nselect partition {}\r\nformat fs=ntfs quick label={WORKING_LABEL}\r\nassign letter={working_letter}\r\n",
            observed.disk, part.partition_number
        )).with_context(|| format!("formatting the working partition on disk {disk} at {start} as {working_letter}:"))?;
        Ok(())
    }

    pub(super) fn volume(&self, donor: char, letter: char) -> Result<String> {
        let part = self
            .observe(donor)?
            .working
            .context("the recorded working partition is absent")?;
        ensure!(
            part.filesystem.as_deref() == Some("NTFS")
                && part.label.as_deref() == Some(WORKING_LABEL)
                && part.volume_guid_paths.len() == 1
                && part
                    .mount_paths
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&format!("{letter}:\\"))),
            "the volume at {letter}: is not the run's NTFS working partition"
        );
        Ok(part.volume_guid_paths[0].clone())
    }

    /// Also used after a failed create or format. An unrelated letter or
    /// an unrecognized partition in the freed space is never deleted.
    pub(super) fn remove_and_restore(&self, donor: char) -> Result<()> {
        let mut found = self.observe(donor)?;
        if let Some(part) = found.working {
            diskpart(&format!(
                "select disk {}\r\nselect partition {}\r\ndelete partition override\r\n",
                found.disk, part.partition_number
            ))
            .with_context(|| {
                format!(
                    "removing the working partition {} from disk {}",
                    part.partition_number, found.disk
                )
            })?;
            found = self.observe(donor)?;
            ensure!(
                found.working.is_none(),
                "the working partition is still present on disk {}",
                found.disk
            );
        }
        if found.shrunk {
            diskpart(&format!(
                "select disk {}\r\nselect partition {}\r\nextend size={}\r\n",
                found.disk,
                found.donor,
                self.bytes / MIB
            ))
            .with_context(|| format!("returning the working space to {donor}:"))?;
            ensure!(
                !self.observe(donor)?.shrunk,
                "{donor}: has not regained its original size"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> (Layout, DriveInventory) {
        let mut inventory = crate::running_windows::tests::data_inventory();
        let disk = &mut inventory.disks[0];
        disk.partitions[0].contains_running_windows = Some(true);
        let layout = Layout {
            disk: "disk-b".into(),
            donor: "partition-1".into(),
            offset: 1 << 30,
            original_bytes: 2 << 30,
            bytes: 1 << 30,
            working: Some("partition-2".into()),
        };
        (layout, inventory)
    }

    #[test]
    fn only_the_created_partition_at_the_exact_tail_of_the_donor_matches() {
        let (mut layout, mut inventory) = example();
        let found = layout.locate(&inventory, 'C').unwrap();
        assert!(found.shrunk);
        assert_eq!(found.working.unwrap().partition_number, 2);
        assert!(layout.locate(&inventory, 'D').is_err());
        // The same letter on a different partition never suffices.
        layout.working = None;
        let said = layout.locate(&inventory, 'C').unwrap_err().to_string();
        assert!(said.contains("partition 2 of disk 2"), "{said}");
        assert!(said.contains("Nothing was removed"), "{said}");
        layout.working = Some("unknown".to_owned());
        assert!(layout.locate(&inventory, 'C').is_err());
        layout.working = Some("partition-2".to_owned());
        inventory.disks[0].partitions[1].offset_bytes = Some((2 << 30) + MIB);
        assert!(layout.locate(&inventory, 'C').is_err());
        inventory.disks[0].partitions[1].offset_bytes = Some(2 << 30);
        inventory.disks[0].partitions[1].size_bytes = Some(MIB);
        assert!(layout.locate(&inventory, 'C').is_err());
    }

    #[test]
    fn a_partial_return_distinguishes_an_empty_gap_from_a_restored_donor() {
        let (layout, mut inventory) = example();
        inventory.disks[0].partitions.pop();
        let gap = layout.locate(&inventory, 'C').unwrap();
        assert!(gap.shrunk && gap.working.is_none());
        inventory.disks[0].partitions[0].size_bytes = Some(layout.original_bytes);
        assert!(!layout.locate(&inventory, 'C').unwrap().shrunk);
        inventory.disks.push(inventory.disks[0].clone());
        assert!(layout.locate(&inventory, 'C').is_err());
    }

    #[test]
    fn alignment_is_part_of_the_space_to_check() {
        let requested = 14u64 << 30;
        let size = (64u64 << 30) + 63 * MIB;
        let actual = shrink_mb(size, requested / MIB) * MIB;
        assert_eq!(actual, requested + 63 * MIB);
        let source = Source {
            volume: size,
            in_use: 0,
            records: 100_000,
        };
        let free = requested + keep_free(source, requested);
        assert!(free - actual < keep_free(source, actual));
    }
}
