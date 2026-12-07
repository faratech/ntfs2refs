//! Object IDs of a data volume's files and directories, which a conversion
//! records and does not carry over.
//!
//! Windows gives a file an object ID when a shortcut to it is made (link
//! tracking), so a volume that has been used has them. ReFS has no object
//! IDs: there is nowhere to put one on the target. A Windows boot volume's
//! are accounted for by `boot_alias::WindowsObjectIdDomain`, with what
//! Windows itself answers for each file. For a data volume the raw volume is
//! its own witness: every `$OBJECT_ID` attribute has exactly its entry in
//! the `$Extend\$ObjId` index and every entry its attribute. What was on the
//! source stays in the run's records, so a link can be traced afterwards.

use crate::ntfs_inspect::{
    AttributeInventory, FileInventory, MetadataRole, PagedInspection,
    paged_storage::{SourceRamLease, SourceScratch},
    record_store::{RecordStorePin, SortedRecordStore},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

/// The record-store purpose of the archive.
pub(crate) const PURPOSE: [u8; 8] = *b"DATOID01";

/// One object ID that is not carried over, as the source held it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObjectIdNotCarried {
    pub record_number: u64,
    pub sequence_number: u16,
    pub source_attribute: AttributeInventory,
    /// The index key: the 16-byte object ID.
    pub index_key_hex: String,
    /// The index value: the file reference, then the birth volume, birth
    /// object and domain IDs.
    pub index_value_hex: String,
}

pub(crate) fn key(record: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&record.to_be_bytes());
    key
}

/// Whether `file` is an ordinary file or directory of the volume: the only
/// kind whose object ID this disposition covers.
pub(crate) fn ordinary(file: &FileInventory) -> bool {
    file.record_number >= 16
        && file.sequence_number != 0
        && file.base_file_reference == 0
        && !file.is_metadata
        && file.metadata_role == MetadataRole::OutsideExtendCandidate
        && file.metadata_role_issue.is_none()
}

/// Who holds an object ID. Only these have a disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holder {
    /// `$Volume`: the volume's own identity.
    Volume,
    /// The root directory: Windows gives it one when a shortcut points at
    /// the drive (a Windows 11 volume's `C:\`, 2026-12-06).
    Root,
    /// An ordinary file or directory.
    Ordinary,
}

/// The holder of `file`'s object ID: `None` without one, `Err` with why an
/// object ID there has no disposition.
pub(crate) fn holder(file: &FileInventory) -> Option<Result<Holder, &'static str>> {
    file.attributes
        .iter()
        .any(|attribute| attribute.type_code == 0x40)
        .then(|| {
            if file.record_number == 3 {
                Ok(Holder::Volume)
            } else if file.record_number == 5 {
                if file.is_directory
                    && file.sequence_number != 0
                    && file.base_file_reference == 0
                    && file.metadata_role == MetadataRole::ReservedSystemRecord
                    && file.metadata_role_issue.is_none()
                {
                    Ok(Holder::Root)
                } else {
                    Err("the root directory's record is not in the form the converter reads")
                }
            } else if ordinary(file) {
                Ok(Holder::Ordinary)
            } else if file.record_number < 16 {
                Err("it is one of NTFS's own files")
            } else if file.base_file_reference != 0 {
                Err("it is an extension record")
            } else if file.metadata_role == MetadataRole::ExtendDescendantCandidate {
                Err("it is inside $Extend")
            } else {
                Err("its place on the volume is not resolved")
            }
        })
}

/// Whether `file`'s object ID is one that is archived and not carried over:
/// an ordinary file's or directory's, or the root directory's.
pub(crate) fn archived(file: &FileInventory) -> bool {
    matches!(holder(file), Some(Ok(Holder::Root | Holder::Ordinary)))
}

/// Requires `file`'s object ID to be one that is archived ([`archived`]);
/// else says which file holds one that is not, and why.
pub(crate) fn require_archived(source: &PagedInspection, file: &FileInventory) -> Result<()> {
    let why = match holder(file) {
        Some(Ok(Holder::Root | Holder::Ordinary)) => return Ok(()),
        Some(Ok(Holder::Volume)) => "it is the volume's own",
        Some(Err(why)) => why,
        None => "it has no object-ID attribute",
    };
    let path = crate::ntfs_admission::paged::refused_object_path(source, file)
        .map(|path| format!("\\{}", path.join("\\")))
        .unwrap_or_else(|| "its path is not known".to_owned());
    anyhow::bail!(
        "MFT record {} ({path}) has an object ID that the converter neither carries over nor keeps in its records: {why}",
        file.record_number
    )
}

/// The verified, archived object IDs of one inspected data volume. Made only
/// by the internal-index verification, after every index entry and every
/// attribute has been matched; it cannot be rebuilt from a serialized pin.
pub struct DataObjectIds {
    entries: SortedRecordStore,
    source_inspection_sha256: String,
    _scratch: SourceScratch,
    _owner_ram: SourceRamLease,
}

impl DataObjectIds {
    pub(crate) fn from_verified_archive(
        source: &PagedInspection,
        pin: &RecordStorePin,
        scratch: &SourceScratch,
    ) -> Result<Self> {
        ensure!(
            !source.is_windows_conversion(),
            "a Windows boot volume's object IDs have their own disposition"
        );
        let entries = SortedRecordStore::open(pin, scratch)?;
        ensure!(pin.purpose == PURPOSE, "object-ID archive of another kind");
        let owner_ram = scratch.lease_ram(std::mem::size_of::<Self>() as u64 + 16384)?;
        Ok(Self {
            entries,
            source_inspection_sha256: source.canonical_sha256()?,
            _scratch: scratch.clone(),
            _owner_ram: owner_ram,
        })
    }

    /// How many files and directories have an object ID that is not carried over.
    pub fn len(&self) -> u64 {
        self.entries.len()
    }

    pub(crate) fn revalidate(&self) -> Result<()> {
        self.entries.revalidate()
    }

    /// Whether `file`'s object ID is one this disposition verified and
    /// archived. A file without an object ID is not accounted; one whose
    /// attribute is not exactly what was archived is an error.
    pub(crate) fn accounted(&self, source: &PagedInspection, file: &FileInventory) -> Result<bool> {
        let mut attributes = file.attributes.iter().filter(|a| a.type_code == 0x40);
        let Some(attribute) = attributes.next() else {
            return Ok(false);
        };
        if attributes.next().is_some() || !archived(file) {
            return Ok(false);
        }
        ensure!(
            !source.is_windows_conversion()
                && source.canonical_sha256()? == self.source_inspection_sha256,
            "object-ID disposition belongs to another source inspection"
        );
        let Some(row) = self
            .entries
            .find::<ObjectIdNotCarried>(key(file.record_number))?
        else {
            return Ok(false);
        };
        let raw = crate::boot_alias::windows_object_id_bytes(attribute)
            .with_context(|| format!("object ID of MFT record {}", file.record_number))?;
        let indexed = hex::decode(&row.index_value_hex)?;
        let reference = file.record_number | (u64::from(file.sequence_number) << 48);
        ensure!(
            row.record_number == file.record_number
                && row.sequence_number == file.sequence_number
                && row.source_attribute == *attribute
                && row.index_key_hex == hex::encode(raw)
                && indexed.len() == 56
                && indexed[..8] == reference.to_le_bytes(),
            "the object ID of MFT record {} differs from the one archived for it",
            file.record_number
        );
        Ok(true)
    }

    pub(crate) fn audit(&self) -> serde_json::Value {
        serde_json::json!({
            "kind": "data-volume-object-IDs-not-carried-over-v1",
            "source_inspection_sha256": self.source_inspection_sha256,
            "records": self.entries.pin(),
            "objects": self.entries.len(),
            "policy": "every raw object-ID attribute and its $Extend\\$ObjId index entry are matched and archived; the ReFS target has no object IDs",
            "target_object_ids_preserved": false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs_inspect::MetadataRoleIssue;

    fn file(record: u64, directory: bool, role: &str, object_ids: usize) -> FileInventory {
        serde_json::from_value(serde_json::json!({
            "record_number": record, "sequence_number": 1, "hard_link_count": 1,
            "is_directory": directory, "is_metadata": role != "outside_extend_candidate",
            "metadata_role": role, "base_file_reference": 0,
            "names": [], "standard_information": null, "streams": [],
            "attributes": (0..object_ids).map(|_| serde_json::json!({
                "type_code": 0x40, "instance": 0, "name_utf16": [], "flags": 0,
                "resident": true, "logical_size": 16, "initialized_size": 16,
                "allocated_size": 16, "lowest_vcn": 0, "extents": [],
                "resident_sha256": null, "resident_metadata_hex": null
            })).collect::<Vec<_>>()
        }))
        .unwrap()
    }

    /// The root directory's object ID (a Windows 11 volume's `C:\`,
    /// 2026-12-06) is archived like a file's; `$Volume`'s is the volume's.
    #[test]
    fn the_volume_the_root_and_ordinary_objects_hold_object_ids() {
        assert_eq!(
            holder(&file(40, false, "outside_extend_candidate", 0)),
            None
        );
        assert_eq!(
            holder(&file(3, false, "reserved_system_record", 1)),
            Some(Ok(Holder::Volume))
        );
        let root = file(5, true, "reserved_system_record", 1);
        assert_eq!(holder(&root), Some(Ok(Holder::Root)));
        assert!(archived(&root));
        for ordinary in [
            file(40, false, "outside_extend_candidate", 1),
            file(41, true, "outside_extend_candidate", 1),
        ] {
            assert_eq!(holder(&ordinary), Some(Ok(Holder::Ordinary)));
            assert!(archived(&ordinary));
        }
        assert!(!archived(&file(3, false, "reserved_system_record", 1)));
        assert!(!archived(&file(40, false, "outside_extend_candidate", 0)));
    }

    #[test]
    fn an_object_id_anywhere_else_has_no_disposition_and_says_why() {
        let why = |file: &FileInventory| holder(file).unwrap().unwrap_err();
        // A root that is not a directory, or whose place is not proven.
        assert!(why(&file(5, false, "reserved_system_record", 1)).contains("root directory"));
        let mut root = file(5, true, "reserved_system_record", 1);
        root.metadata_role_issue = Some(MetadataRoleIssue::InvalidRootAnchor);
        assert!(why(&root).contains("root directory"));
        assert!(why(&file(5, true, "unresolved", 1)).contains("root directory"));
        let mut root = file(5, true, "reserved_system_record", 1);
        root.sequence_number = 0;
        assert!(why(&root).contains("root directory"));
        // NTFS's own files other than `$Volume` and the root.
        for record in [0, 9, 11, 15] {
            assert!(why(&file(record, false, "reserved_system_record", 1)).contains("NTFS's own"));
        }
        // An extension record, a member of `$Extend`, an unresolved place.
        let mut extension = file(40, false, "outside_extend_candidate", 1);
        extension.base_file_reference = 39;
        assert!(why(&extension).contains("extension record"));
        assert!(why(&file(40, false, "extend_descendant_candidate", 1)).contains("$Extend"));
        assert!(why(&file(40, false, "unresolved", 1)).contains("not resolved"));
        let mut issue = file(40, false, "outside_extend_candidate", 1);
        issue.metadata_role_issue = Some(MetadataRoleIssue::MissingParent);
        assert!(holder(&issue).unwrap().is_err());
    }
}
