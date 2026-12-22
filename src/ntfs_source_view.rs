//! Explicit persisted-source policy over native observations. Strict raw/native
//! discrepancies remain available separately. A replay is conditional evidence;
//! only the actual frozen-device observer can bind it to an unchanged source.
use crate::{
    ntfs_attestation,
    ntfs_inspect::{FileInventory, NtfsInspection},
    ntfs_namespace_attestation::{self, ProjectedDirectory},
    ntfs_stream_attestation::Check,
};
use anyhow::{Context, Result, ensure};
use n2r_win32::attestation::{Report, Snapshot};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Serialize)]
pub struct TimestampView {
    /// Creation, access, modification and metadata-change FILETIMEs, unchanged.
    pub stored: [u64; 4],
    pub native_before: [u64; 4],
    pub native_after: [u64; 4],
    pub cached_access_differs: bool,
    pub preservation_authority: &'static str,
}
#[derive(Debug, Serialize)]
pub struct DirectoryView {
    pub check: Check,
    pub projection: Option<ProjectedDirectory>,
}
#[derive(Debug, Serialize)]
pub struct ObjectView {
    pub record_number: u64,
    pub sequence_number: u16,
    pub metadata: Check,
    pub timestamps: Option<TimestampView>,
    pub directory: Option<DirectoryView>,
    pub security: Option<SecurityView>,
}

#[derive(Debug, Serialize)]
pub struct SecurityView {
    pub stored_sha256: String,
    pub api_descriptor_hex: String,
    pub api_matches_stored: bool,
    pub api_stable: bool,
    pub target_must_reproduce_both_views: bool,
}

pub fn check_security_views(
    sd: &[u8],
    before: &Snapshot,
    after: &Snapshot,
) -> Result<SecurityView> {
    check_security_views_with_limit(
        sd,
        before,
        after,
        crate::ntfs_security::MAX_DESCRIPTOR_BYTES as u64,
    )
}

pub fn check_security_views_with_limit(
    sd: &[u8],
    before: &Snapshot,
    after: &Snapshot,
    maximum: u64,
) -> Result<SecurityView> {
    for snapshot in [before, after] {
        let kernel = snapshot
            .kernel_security
            .as_ref()
            .context("kernel security view absent")?;
        ensure!(
            kernel.native_error.is_none()
                && ntfs_attestation::same_security_with_limit(sd, &kernel.bytes, maximum)?,
            "stored/kernel security semantics differ"
        );
        ensure!(
            snapshot.security_error.is_none(),
            "API security query failed"
        );
        ntfs_attestation::check_descriptor_with_limit(&snapshot.security, maximum)?;
    }
    ensure!(
        ntfs_attestation::same_security_with_limit(&before.security, &after.security, maximum)?,
        "API security projection changed"
    );
    Ok(SecurityView {
        stored_sha256: hex::encode(Sha256::digest(sd)),
        api_descriptor_hex: hex::encode(&before.security),
        api_matches_stored: ntfs_attestation::same_security_with_limit(
            sd,
            &before.security,
            maximum,
        )?,
        api_stable: true,
        target_must_reproduce_both_views: true,
    })
}
#[derive(Debug, Serialize)]
pub struct Analysis {
    profile: &'static str,
    source_inspection_sha256: String,
    canonical_native_sha256: String,
    /// Only filled by the live observer after its actual-device/hash checks.
    frozen_source_sha256: Option<String>,
    pub objects: Vec<ObjectView>,
    pub all_user_views_compatible: bool,
    source_admitted: bool,
    execution_authorized: bool,
}
impl Analysis {
    pub(crate) fn bind_frozen_source(&mut self, hash: &str) {
        self.frozen_source_sha256 = Some(hash.into());
    }
    pub(crate) fn binds_live(&self, inspection: &str) -> bool {
        self.source_inspection_sha256 == inspection && self.frozen_source_sha256.is_some()
    }
    pub(crate) fn binds_live_source(&self, inspection: &str, source: &str) -> bool {
        self.source_inspection_sha256 == inspection
            && self.frozen_source_sha256.as_deref() == Some(source)
    }
}
fn query(s: &Snapshot, class: i32) -> Result<&[u8]> {
    let mut found = s.queries.iter().filter(|q| q.class == class);
    let q = found.next().context("missing source-view metadata query")?;
    ensure!(
        found.next().is_none() && q.native_error.is_none(),
        "duplicate/refused source-view query"
    );
    Ok(&q.bytes)
}
/// Validate both complete metadata views. Access time is not rewritten or
/// compared to a substitute value: all three observed/persisted values are
/// recorded and all other metadata must remain stable and match the raw model.
pub fn check_metadata(
    f: &FileInventory,
    serial: u64,
    sd: &[u8],
    before: &Snapshot,
    after: &Snapshot,
) -> Result<TimestampView> {
    check_metadata_with_limit(
        f,
        serial,
        sd,
        before,
        after,
        crate::ntfs_security::MAX_DESCRIPTOR_BYTES as u64,
    )
}

pub fn check_metadata_with_limit(
    f: &FileInventory,
    serial: u64,
    sd: &[u8],
    before: &Snapshot,
    after: &Snapshot,
    maximum_security_bytes: u64,
) -> Result<TimestampView> {
    check_metadata_with_link_counter_hint(
        f,
        serial,
        sd,
        before,
        after,
        maximum_security_bytes,
        false,
    )
}

/// Windows' metadata of `f` held to the frozen source, wherever it is
/// checked: by the comparison of the two, and again by the projection of a
/// run that evaluates every object again (a thorough run, a diagnosis). An
/// object this run makes plain from its copy is held to the view the filter
/// that owns it gives Windows (`plain_projection::observed_view`: WOF hides
/// its reparse point), every other object to its raw record.
///
/// `windows_paths`: the paged Windows owner has already closed the complete
/// raw I30 join, so the raw FILE link counter is a hint; native before/after
/// canonical counts still have to match.
pub(crate) fn check_observed_metadata(
    f: &FileInventory,
    serial: u64,
    sd: &[u8],
    before: &Snapshot,
    after: &Snapshot,
    maximum_security_bytes: u64,
    windows_paths: bool,
) -> Result<TimestampView> {
    let view = crate::plain_projection::observed_view(f)?;
    check_metadata_with_link_counter_hint(
        view.as_ref().unwrap_or(f),
        serial,
        sd,
        before,
        after,
        maximum_security_bytes,
        windows_paths,
    )
}

fn check_metadata_with_link_counter_hint(
    f: &FileInventory,
    serial: u64,
    sd: &[u8],
    before: &Snapshot,
    after: &Snapshot,
    maximum_security_bytes: u64,
    header_is_hint: bool,
) -> Result<TimestampView> {
    let (a, b) = if header_is_hint {
        (
            ntfs_attestation::check_non_security_snapshot_windows(f, serial, before)?,
            ntfs_attestation::check_non_security_snapshot_windows(f, serial, after)?,
        )
    } else {
        (
            ntfs_attestation::check_non_security_snapshot(f, serial, before)?,
            ntfs_attestation::check_non_security_snapshot(f, serial, after)?,
        )
    };
    check_security_views_with_limit(sd, before, after, maximum_security_bytes)?;
    let si = f
        .standard_information
        .as_ref()
        .context("stored timestamps absent")?;
    let stored = [
        si.creation_time,
        si.access_time,
        si.modification_time,
        si.mft_change_time,
    ];
    for times in [a, b] {
        ensure!(
            [times[0], times[2], times[3]] == [stored[0], stored[2], stored[3]],
            "creation, modification or metadata-change time differs"
        );
    }
    for s in [before, after] {
        let k = s
            .kernel_security
            .as_ref()
            .context("kernel security view absent")?;
        ensure!(
            k.native_error.is_none()
                && ntfs_attestation::same_security_with_limit(
                    sd,
                    &k.bytes,
                    maximum_security_bytes
                )?,
            "stored/kernel security semantics differ"
        );
        ntfs_attestation::check_reparse_snapshot(f, s)?;
        if !f.is_directory {
            let stream = f
                .streams
                .iter()
                .find(|s| s.name_utf16.is_empty())
                .context("default stream absent")?;
            if !stream.resident {
                let compressed = crate::ntfs_compression::is_lznt1(stream.flags);
                let expected_allocation = if stream.flags == 0x8000 || compressed {
                    if compressed {
                        let mut attrs = f
                            .attributes
                            .iter()
                            .filter(|a| a.type_code == 0x80 && a.name_utf16 == stream.name_utf16);
                        let attr = attrs.next().context("compressed DATA attribute absent")?;
                        ensure!(
                            attrs.next().is_none(),
                            "compressed DATA attribute ambiguous"
                        );
                        // The raw allocation header describes logical allocation;
                        // Windows reports the physically compressed allocation.
                        let physical = stream
                            .extents
                            .iter()
                            .filter(|extent| extent.physical_offset.is_some())
                            .try_fold(0u64, |sum, extent| {
                                sum.checked_add(extent.length)
                                    .context("compressed physical allocation overflow")
                            })?;
                        ensure!(
                            attr.total_allocated_size == Some(physical),
                            "compressed physical allocation header differs"
                        );
                    }
                    stream
                        .extents
                        .iter()
                        .filter(|extent| extent.physical_offset.is_some())
                        .try_fold(0u64, |sum, extent| {
                            sum.checked_add(extent.length)
                                .context("physical allocation overflow")
                        })?
                } else {
                    stream.allocated_size
                };
                let observed_allocation = u64::from_le_bytes(query(s, 1)?[..8].try_into().unwrap());
                ensure!(
                    observed_allocation == expected_allocation
                        || crate::plain_projection::allocation_held_by_copy(
                            f.record_number,
                            f.sequence_number,
                            &stream.name_utf16
                        ),
                    "FileStandardInfo reports {observed_allocation} allocated bytes, expected {expected_allocation}"
                );
            }
        }
    }
    for class in [0, 1, 9, 18] {
        let x = query(before, class)?;
        let y = query(after, class)?;
        let stable = if class == 0 {
            x[..8] == y[..8] && x[16..] == y[16..]
        } else {
            x == y
        };
        ensure!(
            stable,
            "metadata changed beyond cached access time (class {class})"
        );
    }
    Ok(TimestampView {
        stored,
        native_before: a,
        native_after: b,
        cached_access_differs: a[1] != stored[1] || b[1] != stored[1],
        preservation_authority: "persisted STANDARD_INFORMATION after freeze; requires actual unchanged read-only source",
    })
}

/// Replay-compatible diagnostic. This constructor never establishes an actual
/// device freeze and its result alone cannot satisfy an admission gate.
pub fn diagnose(raw: &NtfsInspection, inspection_pin: &str, native: &Report) -> Result<Analysis> {
    // Validate the entire request, native route/protection and identity set.
    // Per-object strict failures remain in this independent comparison.
    let _strict = ntfs_attestation::compare(raw, inspection_pin, native)?;
    ensure!(
        matches!(native.schema_version, 5..=14),
        "source-view policy requires native schema 5 through 12"
    );
    let security = raw
        .security_reconciliation
        .as_ref()
        .context("stored security absent")?;
    let namespace = native
        .namespace
        .as_ref()
        .context("native namespace absent")?;
    let mut objects = vec![];
    for f in &raw.files {
        if crate::ntfs_admission::internal_role(raw, f).is_some() {
            continue;
        }
        let mut timestamps = None;
        let mut security_view = None;
        let mut metadata = Check::from((|| {
            let observed = native
                .files
                .iter()
                .find(|o| {
                    o.identity.record_number == f.record_number
                        && o.identity.sequence_number == f.sequence_number
                })
                .context("native identity missing")?;
            ensure!(
                observed.open_error.is_none(),
                "native object open refused: {:?}",
                observed.open_error
            );
            let binding = security
                .bindings
                .iter()
                .find(|b| {
                    b.record_number == f.record_number && b.sequence_number == f.sequence_number
                })
                .context("stored descriptor binding missing")?;
            let sd = security
                .descriptors
                .iter()
                .find(|d| d.descriptor.sha256 == binding.descriptor_sha256)
                .context("stored descriptor missing")?;
            timestamps = Some(check_metadata(
                f,
                raw.geometry.serial_number,
                &hex::decode(&sd.descriptor.relative_hex)?,
                observed
                    .before
                    .as_ref()
                    .context("native before snapshot absent")?,
                observed
                    .after
                    .as_ref()
                    .context("native after snapshot absent")?,
            )?);
            security_view = Some(check_security_views(
                &hex::decode(&sd.descriptor.relative_hex)?,
                observed
                    .before
                    .as_ref()
                    .context("native before snapshot absent")?,
                observed
                    .after
                    .as_ref()
                    .context("native after snapshot absent")?,
            )?);
            Ok(())
        })());
        if metadata.matched {
            metadata.detail = "stored/kernel metadata matches and the API projection is stable; target must preserve both descriptor views and the recorded stored FILETIMEs".into();
        }
        let directory = if f.is_directory {
            let mut projection = None;
            let mut check = Check::from((|| {
                ensure!(
                    raw.namespace_reconciliation.as_ref().is_some_and(
                        |n| n.status == crate::ntfs_namespace::Status::ConsistentRawModel
                    ),
                    "raw namespace inconsistent"
                );
                let n = namespace
                    .files
                    .iter()
                    .find(|n| {
                        n.identity.record_number == f.record_number
                            && n.identity.sequence_number == f.sequence_number
                    })
                    .context("native directory identity missing")?;
                projection = Some(ntfs_namespace_attestation::check_projected_directory(
                    raw, f, n,
                )?);
                Ok(())
            })());
            if check.matched {
                check.detail = "native names and identities match with explicitly recorded reserved-object visibility".into();
            }
            Some(DirectoryView { check, projection })
        } else {
            None
        };
        objects.push(ObjectView {
            record_number: f.record_number,
            sequence_number: f.sequence_number,
            metadata,
            timestamps,
            directory,
            security: security_view,
        });
    }
    Ok(Analysis {
        profile: "frozen-ntfs-persisted-view-v2",
        source_inspection_sha256: inspection_pin.into(),
        canonical_native_sha256: hex::encode(Sha256::digest(serde_json::to_vec(native)?)),
        frozen_source_sha256: None,
        all_user_views_compatible: !objects.is_empty()
            && objects.iter().all(|o| {
                o.metadata.matched && o.directory.as_ref().is_none_or(|d| d.check.matched)
            }),
        objects,
        source_admitted: false,
        execution_authorized: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntfs_inspect::{
        AttributeInventory, Extent, LogicalHashStatus, MetadataRole, NameInventory,
        StandardInformation, StreamInventory,
    };
    use n2r_win32::attestation::{Query, SecurityQuery};

    const SERIAL: u64 = 0x1122_3344_5566_7788;

    fn stream(name: &str, flags: u16, logical: u64) -> StreamInventory {
        StreamInventory {
            name: name.to_owned(),
            name_utf16: name.encode_utf16().collect(),
            resident: false,
            flags,
            logical_size: logical,
            initialized_size: logical,
            allocated_size: 4096,
            extents: vec![],
            resident_sha256: None,
            logical_sha256: Some("00".repeat(16)),
            logical_hash_status: LogicalHashStatus::Complete,
        }
    }

    fn attribute(type_code: u32, name: &str, flags: u16, logical: u64) -> AttributeInventory {
        AttributeInventory {
            type_code,
            instance: 0,
            name_utf16: name.encode_utf16().collect(),
            flags,
            resident: false,
            logical_size: logical,
            initialized_size: logical,
            allocated_size: 4096,
            lowest_vcn: 0,
            compression_unit: 0,
            total_allocated_size: None,
            extents: vec![Extent {
                logical_offset: 0,
                physical_offset: Some(8192),
                length: 4096,
            }],
            resident_sha256: None,
            resident_metadata_hex: None,
        }
    }

    /// A file `compact /exe` left as WOF writes it on the disk: its reparse
    /// point (16 bytes of data), an unnamed stream of 4096 bytes that is
    /// sparse, and WofCompressedData; REPARSE_POINT, SPARSE_FILE and ARCHIVE.
    fn wof_file() -> FileInventory {
        let mut point = n2r_win32::reparse_layout::IO_REPARSE_TAG_WOF
            .to_le_bytes()
            .to_vec();
        point.extend_from_slice(&16u16.to_le_bytes());
        point.extend_from_slice(&0u16.to_le_bytes());
        for value in [1u32, 2, 1, 0] {
            point.extend_from_slice(&value.to_le_bytes());
        }
        let wof = n2r_win32::reparse_layout::WOF_COMPRESSED_DATA;
        FileInventory {
            record_number: 41,
            sequence_number: 1,
            hard_link_count: 1,
            is_directory: false,
            is_metadata: false,
            metadata_role: MetadataRole::OutsideExtendCandidate,
            metadata_role_issue: None,
            base_file_reference: 0,
            names: vec![NameInventory {
                name: "wt.exe".into(),
                name_utf16: "wt.exe".encode_utf16().collect(),
                namespace: 1,
                parent_record_number: 5,
                parent_sequence_number: 5,
            }],
            standard_information: Some(StandardInformation {
                creation_time: 134_000_000_000_000_001,
                access_time: 134_000_000_000_000_002,
                modification_time: 134_000_000_000_000_003,
                mft_change_time: 134_000_000_000_000_004,
                file_attributes: 0x620,
                security_id: None,
            }),
            streams: vec![stream("", 0x8000, 4096), stream(wof, 0, 1000)],
            attributes: vec![
                attribute(0x80, "", 0x8000, 4096),
                attribute(0x80, wof, 0, 1000),
                attribute(0xc0, "", 0, point.len() as u64),
            ],
            extended_attributes: None,
            reparse: Some(n2r_win32::reparse_layout::Point { buffer: point }),
        }
    }

    /// Windows' view of `file` with WOF attached: no reparse point, ARCHIVE
    /// only (the lab's listing of a `compact /exe` file shows 0x20).
    fn windows_view(file: &FileInventory, sd: &[u8]) -> Snapshot {
        let si = file.standard_information.as_ref().unwrap();
        let mut basic = vec![0; 40];
        for (i, time) in [
            si.creation_time,
            si.access_time,
            si.modification_time,
            si.mft_change_time,
        ]
        .into_iter()
        .enumerate()
        {
            basic[i * 8..i * 8 + 8].copy_from_slice(&time.to_le_bytes());
        }
        basic[32..36].copy_from_slice(&0x20u32.to_le_bytes());
        let mut standard = vec![0; 24];
        standard[..8].copy_from_slice(&4096u64.to_le_bytes());
        standard[8..16].copy_from_slice(&4096u64.to_le_bytes());
        standard[16..20].copy_from_slice(&1u32.to_le_bytes());
        let mut id = vec![0; 24];
        id[..8].copy_from_slice(&SERIAL.to_le_bytes());
        id[8..16].copy_from_slice(
            &(file.record_number | u64::from(file.sequence_number) << 48).to_le_bytes(),
        );
        let mut tag = vec![0; 8];
        tag[..4].copy_from_slice(&0x20u32.to_le_bytes());
        Snapshot {
            extended_attributes: Some(Default::default()),
            extended_attributes_error: None,
            reparse: None,
            directory_case_sensitivity: None,
            queries: [(0, basic), (1, standard), (18, id), (9, tag)]
                .into_iter()
                .map(|(class, bytes)| Query {
                    class,
                    bytes,
                    native_error: None,
                })
                .collect(),
            security: sd.to_vec(),
            security_error: None,
            kernel_security: Some(SecurityQuery {
                bytes: sd.to_vec(),
                native_error: None,
            }),
        }
    }

    /// The thin-clone rehearsal of a Windows volume (Dec 7): every object
    /// matched in the comparison, and a diagnosis, which evaluates each
    /// object again in the projection, stopped there with "native reparse
    /// tag/attribute differs from raw source": the projection held a WOF
    /// file made plain to its raw record, the comparison to WOF's view.
    #[test]
    fn a_file_made_plain_is_held_to_its_filters_view_wherever_it_is_checked() {
        let mut sd = vec![0; 40];
        sd[0] = 1;
        sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
        sd[4..8].copy_from_slice(&20u32.to_le_bytes());
        sd[16..20].copy_from_slice(&32u32.to_le_bytes());
        sd[20..32].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        sd[32] = 2;
        sd[34..36].copy_from_slice(&8u16.to_le_bytes());
        let file = wof_file();
        let windows = windows_view(&file, &sd);
        let limit = crate::ntfs_security::MAX_DESCRIPTOR_BYTES as u64;
        // Held to its raw record, Windows' view of it differs: WOF hides
        // the reparse point.
        let raw = check_metadata_with_link_counter_hint(
            &file, SERIAL, &sd, &windows, &windows, limit, true,
        )
        .unwrap_err();
        assert!(
            raw.to_string()
                .contains("native reparse tag/attribute differs from raw source"),
            "{raw:#}"
        );
        let _held = crate::plain_projection::COPY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let run = tempfile::tempdir().unwrap();
        let contents = vec![7u8; 4096];
        n2r_win32::plain_copy::arm(
            &run.path().join(n2r_win32::plain_copy::DIRECTORY),
            vec![n2r_win32::plain_copy::PlainCopyRequest {
                key: crate::plain_projection::copy_key(&file),
                bytes: contents.len() as u64,
                through: n2r_win32::plain_copy::PlainRead::Filter,
            }],
        )
        .unwrap();
        n2r_win32::plain_copy::take_armed_with(|_| Ok(&contents[..])).unwrap();
        crate::plain_consent::take_plain_on_this_thread(true);
        // Made plain from its copy, it is held to WOF's view, by the
        // comparison and by the projection alike, and Windows' view is that.
        let observed = check_observed_metadata(&file, SERIAL, &sd, &windows, &windows, limit, true);
        // A Windows that showed the reparse point WOF hides would not be.
        let mut shown = windows.clone();
        for query in &mut shown.queries {
            if query.class == 9 {
                query.bytes[..4].copy_from_slice(&0x620u32.to_le_bytes());
                query.bytes[4..8]
                    .copy_from_slice(&n2r_win32::reparse_layout::IO_REPARSE_TAG_WOF.to_le_bytes());
            }
        }
        let not_hidden = check_observed_metadata(&file, SERIAL, &sd, &shown, &shown, limit, true);
        crate::plain_consent::take_plain_on_this_thread(false);
        n2r_win32::plain_copy::remove(run.path()).unwrap();
        let timestamps = observed.unwrap();
        assert_eq!(timestamps.stored, timestamps.native_before);
        assert!(not_hidden.is_err());
    }
}
