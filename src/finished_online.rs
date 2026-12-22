//! The record that a finished volume goes online (#550).
//!
//! The last step of a conversion, and of a rollback, puts the volume online
//! and writable. From then on Windows may change any of its bytes, so a
//! recovery that comes after must not hold them to the journal; it only puts
//! back what was still missing, such as a drive letter. It knows that step
//! by the disk being online. A recovery environment starts every disk
//! offline, and there a run cut off just after the step looked like one cut
//! off before it: recovery compared bytes that ReFS had changed since, and
//! stopped.
//!
//! The record is written between the last check of the volume's bytes and the
//! step itself, beside the recovery publication, and names the publication
//! by its checksum. It is asked only in a recovery environment and only
//! beside a journal that is itself at its end.
use crate::selected_journal::SelectedLifecycle;
use anyhow::{Context, Result, ensure};
use n2r_win32::general_layout::GeneralDiskBinding;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const RECORD_NAME: &str = "finished-online.json";
const RECORD_KIND: &str = "ntfs2refs-finished-online-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishedOnline {
    schema_version: u32,
    kind: String,
    /// The SHA-256 of the run's recovery publication.
    publication_sha256: String,
    source: GeneralDiskBinding,
    /// The file system the volume went online with.
    filesystem: String,
    grants_authority: bool,
}

impl FinishedOnline {
    fn new(
        publication_sha256: [u8; 32],
        source: &GeneralDiskBinding,
        lifecycle: SelectedLifecycle,
    ) -> Result<Self> {
        let filesystem = match lifecycle {
            SelectedLifecycle::Handoff => "ReFS",
            SelectedLifecycle::Aborted => "NTFS",
            other => anyhow::bail!("a volume does not go online for good at {other:?}"),
        };
        Ok(Self {
            schema_version: 1,
            kind: RECORD_KIND.into(),
            publication_sha256: hex::encode(publication_sha256),
            source: source.clone(),
            filesystem: filesystem.into(),
            grants_authority: false,
        })
    }
}

pub(crate) fn record_path(publication: &Path) -> Result<PathBuf> {
    Ok(publication
        .parent()
        .context("the recovery publication has no directory")?
        .join(RECORD_NAME))
}

/// Whether this run recorded that its volume goes online in this lifecycle.
/// No record is no, and so is one that is not whole: the step is taken only
/// after the record is on the disk, and without it recovery compares the
/// volume's bytes as before. One of another run or ending is refused.
pub(crate) fn recorded(
    path: &Path,
    publication_sha256: [u8; 32],
    source: &GeneralDiskBinding,
    lifecycle: SelectedLifecycle,
) -> Result<bool> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "recovery: reading the record that the volume went online {}",
                    path.display()
                )
            });
        }
    };
    let Ok(record) = serde_json::from_slice::<FinishedOnline>(&bytes) else {
        return Ok(false);
    };
    ensure!(
        record == FinishedOnline::new(publication_sha256, source, lifecycle)?,
        "the record that the volume went online {} belongs to another run, source or ending",
        path.display()
    );
    Ok(true)
}

/// Records the step, on the disk before this returns.
pub(crate) fn record(
    path: &Path,
    publication_sha256: [u8; 32],
    source: &GeneralDiskBinding,
    lifecycle: SelectedLifecycle,
) -> Result<()> {
    if recorded(path, publication_sha256, source, lifecycle)? {
        return Ok(());
    }
    let record = FinishedOnline::new(publication_sha256, source, lifecycle)?;
    crate::verify_first::write_through(path, &serde_json::to_vec_pretty(&record)?).with_context(
        || {
            format!(
                "recording in {} that the finished volume goes online; it is left offline",
                path.display()
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use n2r_win32::layout::PartitionIdentity;

    fn source(partition: u32) -> GeneralDiskBinding {
        GeneralDiskBinding {
            layout_profile: Default::default(),
            disk_number: 1,
            volume_guid: "33333333-3333-3333-3333-333333333333".into(),
            identity: PartitionIdentity {
                disk_guid: "11111111-1111-1111-1111-111111111111".into(),
                partition_guid: "22222222-2222-2222-2222-222222222222".into(),
                partition_number: partition,
                disk_bytes: 8 << 30,
                partition_offset: 1 << 20,
                partition_bytes: 4 << 30,
                logical_sector_bytes: 512,
                physical_sector_bytes: 4096,
            },
        }
    }

    #[test]
    fn the_record_answers_for_its_own_run_and_ending_only() {
        use SelectedLifecycle::{Aborted, ApplyIntent, Handoff};
        let dir = tempfile::tempdir().unwrap();
        let path = record_path(&dir.path().join("recovery-envelope.json")).unwrap();
        for ending in [Handoff, Aborted] {
            let _ = std::fs::remove_file(&path);
            assert!(!recorded(&path, [1; 32], &source(2), ending).unwrap());
            record(&path, [1; 32], &source(2), ending).unwrap();
            record(&path, [1; 32], &source(2), ending).unwrap();
            assert!(recorded(&path, [1; 32], &source(2), ending).unwrap());
            assert!(recorded(&path, [2; 32], &source(2), ending).is_err());
            assert!(recorded(&path, [1; 32], &source(3), ending).is_err());
        }
        // NTFS went online: that says nothing of a converted volume.
        assert!(recorded(&path, [1; 32], &source(2), Handoff).is_err());
        assert!(record(&path, [1; 32], &source(2), Handoff).is_err());
        // Before its end a run's volume does not go online for good.
        std::fs::remove_file(&path).unwrap();
        assert!(record(&path, [1; 32], &source(2), ApplyIntent).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn a_record_that_is_not_whole_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RECORD_NAME);
        for bytes in [&b""[..], b"{"] {
            std::fs::write(&path, bytes).unwrap();
            assert!(!recorded(&path, [1; 32], &source(2), SelectedLifecycle::Handoff).unwrap());
            record(&path, [1; 32], &source(2), SelectedLifecycle::Handoff).unwrap();
            assert!(recorded(&path, [1; 32], &source(2), SelectedLifecycle::Handoff).unwrap());
        }
    }
}
