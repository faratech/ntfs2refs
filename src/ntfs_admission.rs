//! One conservative source decision over existing independent reconciliations.
//! This report is not a certificate and cannot arm an executor. Frozen-device,
//! backup/log and target-preservation evidence must precede that capability.
use crate::{
    ntfs_attestation::Comparison,
    ntfs_inspect::{self as ntfs, AttributeInventory, FileInventory, MetadataRole},
    ntfs_namespace, ntfs_security,
};
#[cfg(windows)]
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
#[cfg(windows)]
pub(crate) mod paged;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const PROFILE: &str = "existing-data-tree-v1";
pub const ORDINARY_PROFILE: &str = "ordinary-data-tree-v2";
/// Source sparse metadata can be modeled before the native sparse graph is
/// connected; that does not make a sparse source eligible for conversion.

/// The DATA-stream names both file systems take, preserved as their exact
/// UTF-16: 1 to 255 units, without NUL, `\`, `/` or `:` ([MS-FSCC] 2.1.5.3).
/// The rest of what a file's name may not hold is allowed in a stream's:
/// control characters (`\u{5}SummaryInformation`, which Windows itself
/// writes), `< > " | ? *`, and a space or a dot at the end. Every stream is
/// opened by a path below `\\?\`, which nothing normalizes.
pub fn valid_named_stream_name(name: &[u16]) -> bool {
    (1..=255).contains(&name.len())
        && String::from_utf16(name).is_ok_and(|text| !text.contains(['\0', '\\', '/', ':']))
}

/// Encoded bytes are never retained as ReFS payload. This recognizes only a
/// fully mapped NTFS stream whose logical reader can decode the source form.
pub(crate) fn compressed_stream_supported(
    raw: &ntfs::NtfsInspection,
    file: &FileInventory,
    stream: &ntfs::StreamInventory,
) -> bool {
    compressed_stream_supported_with_geometry(&raw.geometry, file, stream)
}

pub(crate) fn compressed_stream_supported_with_geometry(
    geometry: &ntfs::NtfsGeometry,
    file: &FileInventory,
    stream: &ntfs::StreamInventory,
) -> bool {
    if !crate::ntfs_compression::is_lznt1(stream.flags) {
        return false;
    }
    let mut attributes = file.attributes.iter().filter(|attribute| {
        attribute.type_code == 0x80 && attribute.name_utf16 == stream.name_utf16
    });
    let Some(attribute) = attributes.next() else {
        return false;
    };
    attributes.next().is_none()
        && attribute.resident == stream.resident
        && attribute.flags == stream.flags
        && attribute.logical_size == stream.logical_size
        && attribute.initialized_size == stream.initialized_size
        && attribute.allocated_size == stream.allocated_size
        && attribute.extents == stream.extents
        && crate::ntfs_compression::supported(attribute, geometry).is_ok()
}
pub const MAX_FILES: usize = 128;
pub const MAX_DIRECTORIES: usize = 32;
pub const MAX_LOGICAL_BYTES: u64 = 256 * 1024 * 1024;
/// Canonical default-plus-named DATA stream identities across the whole tree.
pub const MAX_DATA_STREAMS: usize = 16_384;

/// Explicit source/tree budgets, independent of journal format or capacity.
/// Selecting a larger profile supplies no native evidence or certificate.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceProfile {
    #[default]
    AlphaV1,
    ExperimentalLargeTreeV1,
    ExperimentalStreamingTreeV2,
    ExperimentalObjectEnvelopeV3(Option<n2r_win32::tree_resources::CountAdmission>),
    ResourceBoundedV4(Option<n2r_win32::tree_resources::SourceResourceAdmission>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceLimits {
    pub maximum_files: usize,
    /// Includes the root directory.
    pub maximum_directories: usize,
    pub maximum_logical_bytes: u64,
    pub maximum_stream_bytes: u64,
}

impl ResourceProfile {
    /// Source allocation units are independent of the ReFS target's. A run
    /// that does not lie on the target's cluster boundaries cannot stay where
    /// it is: the stream plan copies such a stream instead of retaining it.
    /// Every sector, file-record and index-record size the boot sector can
    /// state and the readers can walk is admitted
    /// ([`ntfs::supports_record_geometry`]).
    pub fn supports_source_geometry(self, geometry: &ntfs::NtfsGeometry) -> bool {
        ntfs::supports_record_geometry(geometry)
            && match self {
                Self::AlphaV1 => geometry.cluster_size == 4096,
                Self::ExperimentalLargeTreeV1
                | Self::ExperimentalStreamingTreeV2
                | Self::ExperimentalObjectEnvelopeV3(_)
                | Self::ResourceBoundedV4(_) => {
                    crate::ntfs_index::supports_cluster_size(geometry.cluster_size)
                }
            }
    }

    pub const fn native_profile(self) -> Option<n2r_win32::attestation::ResourceProfile> {
        match self {
            Self::AlphaV1 => None,
            Self::ExperimentalLargeTreeV1 => {
                Some(n2r_win32::attestation::ResourceProfile::ExperimentalLargeTreeV1)
            }
            Self::ExperimentalStreamingTreeV2 => {
                Some(n2r_win32::attestation::ResourceProfile::ExperimentalStreamingTreeV2)
            }
            Self::ExperimentalObjectEnvelopeV3(admission) => Some(
                n2r_win32::attestation::ResourceProfile::ExperimentalObjectEnvelopeV3(admission),
            ),
            Self::ResourceBoundedV4(admission) => Some(
                n2r_win32::attestation::ResourceProfile::ResourceBoundedV4(admission),
            ),
        }
    }

    pub fn limits(self) -> ResourceLimits {
        match self {
            Self::AlphaV1 => ResourceLimits {
                maximum_files: MAX_FILES,
                maximum_directories: MAX_DIRECTORIES,
                maximum_logical_bytes: MAX_LOGICAL_BYTES,
                maximum_stream_bytes: MAX_LOGICAL_BYTES,
            },
            Self::ExperimentalLargeTreeV1 => ResourceLimits {
                maximum_files: 1024,
                maximum_directories: 256,
                maximum_logical_bytes: 4 * 1024 * 1024 * 1024,
                maximum_stream_bytes: 4 * 1024 * 1024 * 1024,
            },
            Self::ExperimentalStreamingTreeV2 => ResourceLimits {
                maximum_files: 1024,
                maximum_directories: 256,
                maximum_logical_bytes: n2r_win32::general_layout::MAX_EXPERIMENTAL_PARTITION_BYTES,
                maximum_stream_bytes: n2r_win32::general_layout::MAX_EXPERIMENTAL_PARTITION_BYTES,
            },
            Self::ExperimentalObjectEnvelopeV3(admission) => ResourceLimits {
                maximum_files: match admission {
                    Some(a) => a.files as usize,
                    None => n2r_win32::tree_resources::RAW_IDENTITIES,
                },
                maximum_directories: match admission {
                    Some(a) => a.directories as usize,
                    None => n2r_win32::tree_resources::RAW_IDENTITIES,
                },
                maximum_logical_bytes: n2r_win32::general_layout::MAX_EXPERIMENTAL_PARTITION_BYTES,
                maximum_stream_bytes: n2r_win32::general_layout::MAX_EXPERIMENTAL_PARTITION_BYTES,
            },
            Self::ResourceBoundedV4(admission) => {
                let Some(admission) = admission.filter(|value| value.validate().is_ok()) else {
                    return ResourceLimits {
                        maximum_files: 0,
                        maximum_directories: 0,
                        maximum_logical_bytes: 0,
                        maximum_stream_bytes: 0,
                    };
                };
                ResourceLimits {
                    maximum_files: usize::try_from(admission.files).unwrap_or(0),
                    maximum_directories: usize::try_from(admission.directories).unwrap_or(0),
                    maximum_logical_bytes: i64::MAX as u64,
                    maximum_stream_bytes: i64::MAX as u64,
                }
            }
        }
    }

    pub const fn ordinary_admission_profile(self) -> &'static str {
        match self {
            Self::AlphaV1 => ORDINARY_PROFILE,
            Self::ExperimentalLargeTreeV1 => "ordinary-data-tree-large-v1",
            Self::ExperimentalStreamingTreeV2 => "ordinary-data-tree-streaming-v2",
            Self::ExperimentalObjectEnvelopeV3(_) => "ordinary-data-tree-object-envelope-v3",
            Self::ResourceBoundedV4(_) => "ordinary-data-tree-resource-bounded-v4",
        }
    }

    pub const fn ordinary_shadow_profile(self) -> &'static str {
        match self {
            Self::AlphaV1 => "native-ordinary-tree-shadow-v2",
            Self::ExperimentalLargeTreeV1 => "native-ordinary-tree-shadow-large-v1",
            Self::ExperimentalStreamingTreeV2 => "native-ordinary-tree-shadow-streaming-v2",
            Self::ExperimentalObjectEnvelopeV3(_) => {
                "native-ordinary-tree-shadow-object-envelope-v3"
            }
            Self::ResourceBoundedV4(_) => "native-ordinary-tree-shadow-resource-bounded-v4",
        }
    }

    pub const fn is_streaming(self) -> bool {
        matches!(
            self,
            Self::ExperimentalStreamingTreeV2
                | Self::ExperimentalObjectEnvelopeV3(_)
                | Self::ResourceBoundedV4(_)
        )
    }
    pub const fn is_envelope(self) -> bool {
        matches!(self, Self::ExperimentalObjectEnvelopeV3(_))
    }
    pub fn maximum_objects(self) -> usize {
        match self {
            Self::ResourceBoundedV4(Some(admission)) if admission.validate().is_ok() => admission
                .objects()
                .ok()
                .and_then(|value| usize::try_from(value).ok())
                .unwrap_or(0),
            Self::ResourceBoundedV4(_) => 0,
            Self::ExperimentalObjectEnvelopeV3(Some(a)) if a.requires_paged_metadata() => {
                (a.object_slots as usize).min(n2r_win32::tree_resources::RAW_IDENTITIES)
            }
            Self::ExperimentalObjectEnvelopeV3(None) => n2r_win32::tree_resources::RAW_IDENTITIES,
            Self::ExperimentalObjectEnvelopeV3(Some(_)) => n2r_win32::tree_resources::OBJECT_SLOTS,
            _ => self.limits().maximum_files + self.limits().maximum_directories,
        }
    }
    pub fn count_admission(
        self,
    ) -> anyhow::Result<Option<n2r_win32::tree_resources::CountAdmission>> {
        Ok(self
            .native_profile()
            .map(n2r_win32::attestation::ResourceProfile::count_admission)
            .transpose()?
            .flatten())
    }
    /// Resource facts are not write authority. Fresh source admission also
    /// requires the actual complete raw/native page owners from the same lease.
    pub fn resource_admission(
        self,
    ) -> Result<Option<n2r_win32::tree_resources::SourceResourceAdmission>> {
        Ok(self
            .native_profile()
            .map(n2r_win32::attestation::ResourceProfile::resource_admission)
            .transpose()?
            .flatten())
    }
    /// Only complete reconciled frozen-source facts select the file/directory
    /// allocation of the existing object envelope. The descriptor is not authority.
    pub(crate) fn admit_inspection(
        self,
        raw: &ntfs::NtfsInspection,
        pin: &str,
    ) -> anyhow::Result<Self> {
        self.admit_inspection_mode(raw, pin, false)
    }

    /// Only the owning pipeline that actually constructs from authenticated
    /// pages may choose this version. It is not a deserializable authority flag.
    pub(crate) fn admit_inspection_paged(
        self,
        raw: &ntfs::NtfsInspection,
        pin: &str,
    ) -> anyhow::Result<Self> {
        self.admit_inspection_mode(raw, pin, true)
    }

    fn admit_inspection_mode(
        self,
        raw: &ntfs::NtfsInspection,
        pin: &str,
        paged: bool,
    ) -> anyhow::Result<Self> {
        if !self.is_envelope() {
            return Ok(self);
        }
        ntfs::validate_record_coverage(raw)?;
        anyhow::ensure!(
            raw.files.len() <= n2r_win32::tree_resources::RAW_IDENTITIES
                && has_unique_sorted_records(raw)
                && matches!(
                    raw.allocation_reconciliation.as_ref().map(|r| &r.status),
                    Some(ntfs::AllocationReconciliationStatus::ConsistentRawModel)
                )
                && matches!(
                    raw.namespace_reconciliation.as_ref().map(|r| &r.status),
                    Some(ntfs_namespace::Status::ConsistentRawModel)
                ),
            "tree counts require complete reconciled source facts"
        );
        anyhow::ensure!(
            raw.schema_version == 1
                && matches!(
                    raw.security_reconciliation.as_ref().map(|r| &r.status),
                    Some(ntfs_security::Status::ConsistentRawModel)
                ),
            "tree counts require complete source security reconciliation"
        );
        let mut files = 0usize;
        let mut dirs = 0usize;
        let mut streams = 0usize;
        for f in &raw.files {
            if internal_role(raw, f).is_some() {
                continue;
            }
            anyhow::ensure!(
                user_paths(raw, f).is_some(),
                "tree count source namespace is unresolved"
            );
            if f.is_directory {
                dirs += 1;
            } else {
                files += 1;
            }
            // A directory's streams are its named ones, counted as
            // `TreeCounts` counts them.
            streams = streams
                .checked_add(f.streams.len())
                .ok_or_else(|| anyhow::anyhow!("stream count overflow"))?;
        }
        let bytes: [u8; 32] = hex::decode(pin)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("source inspection pin length differs"))?;
        let admitted = if let Self::ExperimentalObjectEnvelopeV3(Some(previous)) = self {
            previous.validate_tree(files, dirs, streams)?;
            anyhow::ensure!(
                previous.source_inspection_sha256 == bytes
                    && previous.raw_identities as usize == raw.files.len(),
                "supplied count admission differs from current complete source"
            );
            previous
        } else if paged {
            n2r_win32::tree_resources::CountAdmission::new_paged(
                bytes,
                raw.files.len(),
                files,
                dirs,
                streams,
            )?
        } else {
            n2r_win32::tree_resources::CountAdmission::new(
                bytes,
                raw.files.len(),
                files,
                dirs,
                streams,
            )?
        };
        admitted.validate_inspection_bytes(raw)?;
        Ok(Self::ExperimentalObjectEnvelopeV3(Some(admitted)))
    }
}

/// Windows-generated root transaction metadata is an internal replacement
/// obligation, not an ordinary user stream. Recognition alone never admits
/// its loss or proves an idle TxF resource manager.
pub(crate) fn recognized_root_txf(attribute: &AttributeInventory) -> bool {
    attribute.type_code == 0x100
        && attribute.name_utf16 == [36, 84, 88, 70, 95, 68, 65, 84, 65]
        && attribute.resident
        && attribute.logical_size == 56
        && attribute.initialized_size == 56
        && attribute.allocated_size == 56
        && attribute.flags == 0
        && attribute.compression_unit == 0
        && attribute.lowest_vcn == 0
        && attribute.extents.is_empty()
}

fn accounted_internal_txf_blocker(
    raw: &ntfs::NtfsInspection,
    blocker: &ntfs::InspectionBlocker,
) -> bool {
    if blocker.code != "unsupported_attribute"
        || blocker.message != "Attribute type 0x100 needs a preservation policy"
    {
        return false;
    }
    let Some(record_number) = blocker.file_record_number else {
        return false;
    };
    let Some(file) = raw
        .files
        .iter()
        .find(|file| file.record_number == record_number)
    else {
        return false;
    };
    let role_matches = record_number == 5
        || internal_role(raw, file).as_deref() == Some("$Extend\\$RmMetadata\\$Txf");
    role_matches
        && file
            .attributes
            .iter()
            .filter(|attribute| {
                attribute.type_code == 0x100
                    && attribute.name_utf16 == [36, 84, 88, 70, 95, 68, 65, 84, 65]
            })
            .count()
            == 1
        && file
            .attributes
            .iter()
            .any(|attribute| recognized_root_txf(attribute))
        && file
            .attributes
            .iter()
            .filter(|attribute| attribute.type_code == 0x100)
            .all(recognized_root_txf)
}

fn accounted_empty_badclus_blocker(
    raw: &ntfs::NtfsInspection,
    blocker: &ntfs::InspectionBlocker,
) -> bool {
    if blocker.code != "logical_stream_hash_unavailable"
        || blocker.file_record_number != Some(8)
        || blocker.message
            != "DATA attribute 1 has no complete logical hash: UnsupportedBadClusterMetadata"
    {
        return false;
    }
    let Some(file) = raw.files.iter().find(|file| file.record_number == 8) else {
        return false;
    };
    if internal_role(raw, file).as_deref() != Some("$BadClus") || file.streams.len() != 2 {
        return false;
    }
    let Some(unnamed) = file
        .streams
        .iter()
        .find(|stream| stream.name_utf16.is_empty())
    else {
        return false;
    };
    let Some(bad) = file
        .streams
        .iter()
        .find(|stream| stream.name_utf16 == [36, 66, 97, 100])
    else {
        return false;
    };
    unnamed.resident
        && unnamed.logical_size == 0
        && unnamed.extents.is_empty()
        && unnamed.logical_hash_status == ntfs::LogicalHashStatus::Complete
        && !bad.resident
        && bad.flags == 0
        && raw
            .geometry
            .total_clusters
            .checked_mul(u64::from(raw.geometry.cluster_size))
            == Some(bad.logical_size)
        && bad.initialized_size == 0
        && bad.allocated_size == bad.logical_size
        && bad.logical_hash_status == ntfs::LogicalHashStatus::UnsupportedBadClusterMetadata
        && bad.extents.len() == 1
        && bad.extents[0].logical_offset == 0
        && bad.extents[0].physical_offset.is_none()
        && bad.extents[0].length == bad.logical_size
}

fn unresolved_codes(
    raw: &ntfs::NtfsInspection,
    backups: bool,
    clean_log: bool,
    short_name_policy: bool,
    volume_identity: Option<&crate::ntfs_internal::VerifiedIndexes>,
) -> Vec<String> {
    raw.blockers
        .iter()
        .filter(|blocker| {
            !matches!(
                blocker.code.as_str(),
                "security_descriptors_unresolved"
                    | "directory_indexes_unverified"
                    | "allocation_ownership_unverified"
            ) && !(blocker.code == "backup_boot_unverified" && backups)
                && !(blocker.code == "journal_state_unverified" && clean_log)
                && !(blocker.code == "volume_state_flags"
                    && short_name_policy
                    && raw.volume_flags == Some(0x80))
                && !accounted_internal_txf_blocker(raw, blocker)
                && !accounted_empty_badclus_blocker(raw, blocker)
                && !(blocker.code == "object_id"
                    && blocker.file_record_number == Some(3)
                    && volume_identity.is_some_and(|proof| proof.covers_volume_object_id(raw, 3)))
        })
        .map(|blocker| blocker.code.clone())
        .collect()
}

/// Bind a non-deserializable restart proof from actual source reads. This
/// clears only the restart-page diagnostic and its duplicate raw blocker;
/// full transaction replay and internal replacement remain separate gates.
pub(crate) fn bind_clean_log(
    assessment: &mut Assessment,
    raw: &ntfs::NtfsInspection,
    proof: &crate::ntfs_log::VerifiedRestart,
) -> bool {
    if !proof.binds(raw) || !proof.restart.candidate_clean_dismount {
        return false;
    }
    let policy_bound = raw.volume_flags == Some(0x80)
        && assessment
            .gates
            .iter()
            .any(|gate| gate.code == "volume_policy_flags" && gate.satisfied);
    let unresolved = unresolved_codes(
        raw,
        assessment.backup_evidence.is_some(),
        true,
        policy_bound,
        None,
    );
    for gate in &mut assessment.gates {
        if gate.code == "log_restart_pages" {
            gate.satisfied = true;
            gate.detail = "both clean-flagged NTFS restart copies passed structural checks on the frozen source; full log replay remains unproven".into();
        } else if gate.code == "remaining_inspection_refusals" {
            gate.satisfied = unresolved.is_empty();
            gate.detail = format!(
                "unresolved inspection checks after frozen log proof: {unresolved:?}; internal replacement obligations remain separate"
            );
        }
    }
    true
}

/// The controlled Windows 11 differential established 0x0080 as the
/// short-name-disable policy. Only an opaque live observer bound to the
/// unchanged frozen source can apply that interpretation to admission.
#[cfg(windows)]
pub(crate) fn bind_short_name_policy(
    assessment: &mut Assessment,
    raw: &ntfs::NtfsInspection,
    observed: &n2r_win32::GeneralLiveNtfsObservation,
) -> bool {
    let native = observed.report();
    let Some(policy) = observed.txf() else {
        return false;
    };
    let policy = &policy.observation;
    if raw.volume_flags != Some(0x80)
        || raw.dirty != Some(false)
        || !crate::ntfs_version::reads_text(raw.volume_version.as_deref())
        || native.request.source_inspection_sha256 != assessment.source_inspection_sha256
        || !assessment
            .source_view
            .as_ref()
            .is_some_and(|view| view.binds_live(&assessment.source_inspection_sha256))
        || !assessment
            .gates
            .iter()
            .any(|gate| gate.code == "frozen_device_basis" && gate.satisfied)
        || raw
            .files
            .iter()
            .any(|file| file.names.iter().any(|name| name.namespace == 2))
        || policy.schema_version != 2
        || !n2r_win32::windows_build::supported(policy.windows_version)
        || !policy.short_name_state_stable
        || !policy
            .persistent_state_before
            .as_ref()
            .zip(policy.persistent_state_after.as_ref())
            .is_some_and(|(before, after)| {
                [before, after].into_iter().all(|state| {
                    state.queried_flags_valid
                        && state.requested_flag_mask == 1
                        && state.requested_version == 1
                        && state.short_name_creation_disabled
                })
            })
    {
        return false;
    }
    let clean_log = assessment
        .gates
        .iter()
        .any(|gate| gate.code == "log_restart_pages" && gate.satisfied);
    let unresolved = unresolved_codes(
        raw,
        assessment.backup_evidence.is_some(),
        clean_log,
        true,
        None,
    );
    for gate in &mut assessment.gates {
        if gate.code == "volume_policy_flags" {
            gate.satisfied = true;
            gate.detail = "raw 0x0080 agrees with stable native disabled short-name policy on the bound frozen source; no DOS-only aliases are present; other volume-state bits remain refused".into();
        } else if gate.code == "remaining_inspection_refusals" {
            gate.satisfied = unresolved.is_empty();
            gate.detail = format!(
                "unresolved inspection checks after native short-name policy binding: {unresolved:?}; internal replacement obligations remain separate"
            );
        }
    }
    true
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    PreserveSupportedUserSemantics,
    RecognizedFilesystemInternal,
    Reject,
}
#[derive(Debug, Serialize)]
pub struct ObjectDecision {
    pub record_number: u64,
    pub sequence_number: u16,
    pub disposition: Disposition,
    pub role: String,
    pub issues: Vec<String>,
}
#[derive(Debug, Serialize)]
pub struct Gate {
    pub code: String,
    pub satisfied: bool,
    pub detail: String,
}

/// What the `clean_volume` gate requires, as a refusal says it.
pub(crate) const CLEAN_VOLUME_REQUIREMENT: &str = "the volume is marked dirty, or is not NTFS version 1.2, 3.0 or 3.1: run `chkdsk <drive>: /f`, let it finish, and convert then";

/// What the `volume_policy_flags` gate requires, as a refusal says it.
pub(crate) const VOLUME_FLAGS_REQUIREMENT: &str = "the volume carries state flags the converter does not take over (a pending chkdsk or upgrade), or 8.3 short-name creation is enabled on it: run `chkdsk <drive>: /f`, and turn short-name creation off with `fsutil 8dot3name set <drive>: 1`";

/// What a run says of directories that are marked case-sensitive and hold
/// no two names that differ only by case. `example` is one of them, and
/// `carry` whether this run sets the mark on the new volume, with the
/// reason where it does not.
pub(crate) fn case_mark_note(
    marked: u64,
    example: Option<&str>,
    carry: n2r_win32::directory_case::CaseMarkCarry,
) -> String {
    use n2r_win32::directory_case::CaseMarkCarry;
    let found = format!(
        "{marked} director{} marked case-sensitive{} (WSL and Git mark the directories they make). None holds two names that differ only by case",
        if marked == 1 { "y is" } else { "ies are" },
        example
            .map(|path| format!(", for example {path}"))
            .unwrap_or_default()
    );
    match carry {
        CaseMarkCarry::Carried => format!(
            "{found}. The converter sets the mark on the same directories of the new volume as it makes them, and reads it back; the directories are listed in the run's records."
        ),
        CaseMarkCarry::NotCarried(why) => format!(
            "{found}, so every name stays reachable. The converter does not set the mark on the new volume; the directories are listed in the run's records. {}",
            why.sentence()
        ),
    }
}

/// What the `native_directory_case_sensitivity` gate requires, as a refusal
/// says it: Windows has to answer for every directory, with flags the
/// converter knows.
pub(crate) fn case_answer_requirement(unanswered: u64, directories: u64) -> String {
    format!(
        "Windows did not say whether {unanswered} of {directories} directories are case-sensitive, or gave flags for them that the converter does not know (it knows 0, an ordinary directory, and 1, one marked case-sensitive)"
    )
}

/// Why one of NTFS's own indexes (`$Extend\$Quota`, `$ObjId`, `$Reparse`)
/// cannot be replaced by what ReFS keeps, as a refusal says it.
pub(crate) fn index_refusal_cause(role: &str) -> &'static str {
    if role.ends_with("$Quota") {
        "disk quotas are in use on a volume that holds a Windows (enabled, or with entries for users), where only quota management off with unlimited defaults is taken over: turn quota management off (`fsutil quota disable <drive>:`) and delete the quota entries, then convert (a data volume's quotas are recorded and not carried over)"
    } else if role.ends_with("$ObjId") {
        "the volume's object-ID index is not in a form the converter takes over"
    } else {
        "the volume's reparse-point index does not match its reparse points: run `chkdsk <drive>: /f`"
    }
}

/// The objects the objects gate fails for: those the preservation policy does
/// not admit, and those that Windows does not show as the raw volume holds
/// them. Every one is written to the comparison pages with its reasons; the
/// first few of each kind are also kept here, so that the refusal itself can
/// say which objects it is about.
#[derive(Debug, Default)]
pub(crate) struct RefusedObjects {
    count: u64,
    first: Vec<String>,
    differing: u64,
    differing_first: Vec<String>,
}

impl RefusedObjects {
    /// How many objects of each kind a message spells out.
    const NAMED: usize = 12;

    fn named(record_number: u64, path: Option<&[String]>, reasons: &[String]) -> String {
        let place = match path {
            Some(components) => format!("\\{}", components.join("\\")),
            None => "(path not resolved)".to_owned(),
        };
        format!("MFT record {record_number} {place}: {}", reasons.join("; "))
    }

    pub(crate) fn note(&mut self, record_number: u64, path: Option<&[String]>, issues: &[String]) {
        self.count = self.count.saturating_add(1);
        if self.first.len() < Self::NAMED {
            self.first.push(Self::named(record_number, path, issues));
        }
    }

    /// An object that Windows does not show as the raw volume holds it:
    /// `differences` names each view that differs and what was found.
    pub(crate) fn note_difference(
        &mut self,
        record_number: u64,
        path: Option<&[String]>,
        differences: &[String],
    ) {
        self.differing = self.differing.saturating_add(1);
        if self.differing_first.len() < Self::NAMED {
            self.differing_first
                .push(Self::named(record_number, path, differences));
        }
    }

    /// The objects the preservation policy does not admit, as a sentence of
    /// its own: `None` when there are none. `rest` says where the ones that
    /// are not spelled out can be found.
    pub(crate) fn outside_policy(&self, rest: &str) -> Option<String> {
        if self.count == 0 {
            return None;
        }
        let mut text = format!(
            "{} object{} outside what this converter preserves: {}",
            self.count,
            if self.count == 1 { " is" } else { "s are" },
            self.first.join(" | ")
        );
        let unnamed = self.count - self.first.len() as u64;
        if unnamed > 0 {
            text.push_str(&format!(" | and {unnamed} more{rest}"));
        }
        Some(text)
    }

    /// The detail of the objects gate: what it requires and, when objects
    /// were refused, which and why.
    pub(crate) fn detail(&self, requirement: &str) -> String {
        const RECORDED: &str = "each recorded with its reasons in source-comparison.data.pages";
        let mut text = requirement.to_owned();
        if let Some(outside) = self.outside_policy(&format!(", {RECORDED}")) {
            text.push_str("; ");
            text.push_str(&outside);
        }
        if self.differing != 0 {
            text.push_str(&format!(
                "; Windows does not show {} object{} as the raw volume holds {}: {}",
                self.differing,
                if self.differing == 1 { "" } else { "s" },
                if self.differing == 1 { "it" } else { "them" },
                self.differing_first.join(" | ")
            ));
            let unnamed = self.differing - self.differing_first.len() as u64;
            if unnamed > 0 {
                text.push_str(&format!(" | and {unnamed} more, {RECORDED}"));
            }
        }
        text
    }
}

/// A source refusal: the gates that failed and, for each, what it requires
/// and found. A list of gate codes alone does not say what to change.
pub(crate) fn source_refusal<'a>(route: &str, failed: impl Iterator<Item = &'a Gate>) -> String {
    let failed: Vec<&Gate> = failed.collect();
    let codes: Vec<&str> = failed.iter().map(|gate| gate.code.as_str()).collect();
    let mut text = format!("{route} source evidence refused: {codes:?}");
    for gate in failed
        .iter()
        .filter(|gate| !only_a_consequence(&gate.code, &codes))
    {
        text.push_str(&format!("\n  {}: {}", gate.code, gate.detail));
    }
    text
}

/// Whether a failed gate is failed only because another one is. The
/// replacement of NTFS's internal files is admitted when every other
/// obligation has closed, and the directories' case flags are admitted with
/// it: beside a real cause, the two sentences only obscure it.
fn only_a_consequence(code: &str, failed: &[&str]) -> bool {
    const DEPENDENT: [&str; 2] = [
        "internal_replacement_state",
        "native_directory_case_sensitivity",
    ];
    DEPENDENT.contains(&code) && failed.iter().any(|other| !DEPENDENT.contains(other))
}

/// What a run counts of the tree it converts: its files, directories, data
/// streams and their logical bytes. Every place that counts them (the
/// check, the admission the native observation pins, the frozen source's
/// gates, the memory estimate) counts them here, so that they agree: the
/// frozen admission holds its counts to the pinned ones exactly. A
/// directory's streams are its named ones, and they are counted with it
/// (`DIRECTORY_STREAMS_CARRIED`); the frozen gates once counted only a
/// file's, and a volume with a directory stream was refused with
/// `resource_limits` although the check had admitted it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TreeCounts {
    pub(crate) files: u64,
    pub(crate) directories: u64,
    pub(crate) streams: u64,
    pub(crate) logical_bytes: u64,
    /// The runs of the streams' data on the volume (extents with a place):
    /// placement holds a slot for each (`run_memory::ledger_needed`).
    pub(crate) runs: u64,
}

impl TreeCounts {
    /// Count one user file or directory (not an internal one).
    pub(crate) fn add(&mut self, file: &FileInventory) -> anyhow::Result<()> {
        use anyhow::Context as _;
        if file.is_directory {
            self.directories = self
                .directories
                .checked_add(1)
                .context("directory count overflow")?;
        } else {
            self.files = self.files.checked_add(1).context("file count overflow")?;
        }
        self.streams = self
            .streams
            .checked_add(u64::try_from(file.streams.len())?)
            .context("stream count overflow")?;
        for stream in &file.streams {
            self.logical_bytes = self
                .logical_bytes
                .checked_add(stream.logical_size)
                .context("logical total overflow")?;
            // Placement places the whole clusters of a stream (its length
            // rounded down to the target's 4 KiB): the runs that start
            // there. A file under a cluster has none.
            let prefix = stream.logical_size / 4096 * 4096;
            let placed = stream
                .extents
                .iter()
                .filter(|extent| extent.physical_offset.is_some() && extent.logical_offset < prefix)
                .count();
            self.runs = self
                .runs
                .checked_add(u64::try_from(placed)?)
                .context("run count overflow")?;
        }
        Ok(())
    }

    /// The `resource_limits` gate: the counts are exactly those the run's
    /// admission was made for, there is a file to convert, and the bytes
    /// fit a signed size.
    pub(crate) fn fit(self, admission: n2r_win32::tree_resources::SourceResourceAdmission) -> bool {
        admission
            .validate_tree(self.files, self.directories, self.streams)
            .is_ok()
            && self.files > 0
            && self.logical_bytes <= i64::MAX as u64
    }

    /// What the `resource_limits` gate requires, and what it found.
    pub(crate) fn limits_detail(
        self,
        admission: n2r_win32::tree_resources::SourceResourceAdmission,
    ) -> String {
        format!(
            "the volume holds no file at all (an empty volume is formatted, not converted), or its counts of files, directories and streams do not fit what was reserved for this run: counted {} file(s), {} directories and {} data stream(s); reserved for {}, {} and {}",
            self.files,
            self.directories,
            self.streams,
            admission.files,
            admission.directories,
            admission.data_streams
        )
    }
}

/// The two source gates that close only with the others: the replacement
/// of NTFS's internal files (`internal_replacement_state`), when every
/// independent obligation has closed, and the directories' case flags
/// (`native_directory_case_sensitivity`), which need it where the volume
/// has internal directories. Returned in that order.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DependentGateInputs {
    /// Internal indexes, transactions, backups and log bind the source.
    pub(crate) internal_bound: bool,
    pub(crate) clean: bool,
    pub(crate) policy_flags: bool,
    pub(crate) source_objects: bool,
    pub(crate) resource_counts: bool,
    pub(crate) unresolved: u64,
    /// User directories, as counted by [`TreeCounts`].
    pub(crate) directories: u64,
    /// Every directory record, internal ones included.
    pub(crate) raw_directories: u64,
    pub(crate) internal_directories: u64,
    /// User directories whose case flags Windows answered as the raw volume.
    pub(crate) user_case_matched: u64,
}

pub(crate) fn dependent_gates(inputs: DependentGateInputs) -> (bool, bool) {
    let replacement_ready = inputs.internal_bound
        && inputs.clean
        && inputs.policy_flags
        && inputs.source_objects
        && inputs.resource_counts
        && inputs.unresolved == 0;
    let case = inputs.directories > 0
        && inputs.user_case_matched == inputs.directories
        && (inputs.internal_directories == 0 || replacement_ready)
        && inputs.raw_directories == inputs.directories + inputs.internal_directories;
    (replacement_ready, case)
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    fn directory_with_stream(name: &str, flags: u16) -> FileInventory {
        FileInventory {
            record_number: 40,
            sequence_number: 1,
            hard_link_count: 1,
            is_directory: true,
            is_metadata: false,
            metadata_role: MetadataRole::OutsideExtendCandidate,
            metadata_role_issue: None,
            base_file_reference: 0,
            names: vec![],
            standard_information: None,
            streams: vec![ntfs::StreamInventory {
                name: name.to_owned(),
                name_utf16: name.encode_utf16().collect(),
                resident: true,
                flags,
                logical_size: 5,
                initialized_size: 5,
                allocated_size: 8,
                extents: vec![],
                resident_sha256: None,
                logical_sha256: None,
                logical_hash_status: Default::default(),
            }],
            attributes: vec![],
            extended_attributes: None,
            reparse: None,
        }
    }

    /// The lab's `dirstream` volume, as the gates see it: the root, a
    /// directory with a named stream, one with a stream of about 1 MiB,
    /// and a file.
    fn dirstream_tree() -> Vec<FileInventory> {
        let mut root = directory_with_stream("note", 0);
        root.streams.clear();
        let small = directory_with_stream("note", 0);
        let mut large = directory_with_stream("large", 0);
        large.streams[0].logical_size = 1_115_200;
        let mut file = directory_with_stream("", 0);
        file.is_directory = false;
        file.streams[0].logical_size = 100_000;
        vec![root, small, large, file]
    }

    fn count(tree: &[FileInventory]) -> TreeCounts {
        let mut counts = TreeCounts::default();
        for file in tree {
            counts.add(file).unwrap();
        }
        counts
    }

    fn admission_for(counts: TreeCounts) -> n2r_win32::tree_resources::SourceResourceAdmission {
        n2r_win32::tree_resources::SourceResourceAdmission::new(
            [7; 32],
            64,
            64,
            counts.files,
            counts.directories,
            counts.streams,
            n2r_win32::tree_resources::ResourceBudget {
                schema_version: 1,
                ram_bytes: 64 << 20,
                scratch_bytes: 256 << 20,
                page_bytes: 65536,
                max_row_bytes: 65536,
                retained_index_bytes: 4 << 20,
                handle_slots: 1024,
            },
        )
        .unwrap()
    }

    /// The frozen gates of that volume where everything else closed and it
    /// has internal directories (`$Extend` and the like), as every NTFS
    /// volume does: resource_limits, internal_replacement_state and
    /// native_directory_case_sensitivity.
    fn frozen_gates(counts: TreeCounts, pinned: TreeCounts) -> (bool, bool, bool) {
        let resource_counts = counts.fit(admission_for(pinned));
        let (replacement, case) = dependent_gates(DependentGateInputs {
            internal_bound: true,
            clean: true,
            policy_flags: true,
            source_objects: true,
            resource_counts,
            unresolved: 0,
            directories: counts.directories,
            raw_directories: counts.directories + 2,
            internal_directories: 2,
            user_case_matched: counts.directories,
        });
        (resource_counts, replacement, case)
    }

    /// A cloud folder as the lab's `cloud` volume has it: a directory with a
    /// cloud reparse point and the given named streams.
    fn cloud_folder(streams: &[&str]) -> FileInventory {
        placeholder_folder(0x9000_701a, streams)
    }

    /// A folder with a placeholder's reparse point of `tag`.
    fn placeholder_folder(tag: u32, streams: &[&str]) -> FileInventory {
        let mut point = tag.to_le_bytes().to_vec();
        point.extend_from_slice(&8u16.to_le_bytes());
        point.extend_from_slice(&0u16.to_le_bytes());
        point.extend_from_slice(b"provider");
        pointed_folder(point, streams)
    }

    /// A plain resident attribute with `value`.
    fn attribute(type_code: u32, name: &str, value: &[u8]) -> AttributeInventory {
        AttributeInventory {
            type_code,
            instance: 0,
            name_utf16: name.encode_utf16().collect(),
            flags: 0,
            resident: true,
            logical_size: value.len() as u64,
            initialized_size: value.len() as u64,
            allocated_size: value.len().next_multiple_of(8) as u64,
            lowest_vcn: 0,
            compression_unit: 0,
            total_allocated_size: None,
            extents: vec![],
            resident_sha256: Some(n2r_win32::content_digest::of(value)),
            resident_metadata_hex: (type_code == 0xc0).then(|| hex::encode(value)),
        }
    }

    /// A folder with the reparse point `point` and the given named streams.
    fn pointed_folder(point: Vec<u8>, streams: &[&str]) -> FileInventory {
        let mut folder = directory_with_stream("x", 0);
        folder.record_number = 38;
        folder.streams = streams
            .iter()
            .map(|name| {
                let mut stream = directory_with_stream(name, 0).streams.remove(0);
                stream.logical_size = 29;
                stream.initialized_size = 29;
                stream
            })
            .collect();
        folder.attributes = std::iter::once(attribute(0xc0, "", &point))
            .chain(streams.iter().map(|name| attribute(0x80, name, &[7; 29])))
            .collect();
        folder.standard_information = Some(ntfs::StandardInformation {
            creation_time: 1,
            modification_time: 2,
            mft_change_time: 3,
            access_time: 4,
            // ARCHIVE | REPARSE_POINT; NTFS keeps no DIRECTORY bit here.
            file_attributes: 0x420,
            security_id: None,
        });
        folder.reparse = Some(n2r_win32::reparse_layout::Point { buffer: point });
        folder
    }

    /// What admission says of an object, less the SACL condition a test
    /// object without a descriptor always has.
    fn admission_issues(f: &FileInventory) -> Vec<String> {
        let geometry = ntfs::NtfsGeometry {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
            cluster_size: 4096,
            total_sectors: 1 << 20,
            volume_size: 512 << 20,
            total_clusters: 1 << 17,
            mft_lcn: 4,
            mftmirr_lcn: 8,
            file_record_size: 1024,
            index_record_size: 4096,
            serial_number: 1,
        };
        user_issues_with_context_alias_scope(
            f,
            true,
            &geometry,
            true,
            false,
            None,
            None,
            16,
            false,
            false,
            false,
            false,
            |_| true,
        )
        .into_iter()
        .filter(|issue| !issue.contains("SACL"))
        .collect()
    }

    /// An ordinary file as admission reads one, with the given name, and
    /// nothing admission would refuse.
    fn named_file(name: &str) -> FileInventory {
        let mut file = directory_with_stream("", 0);
        file.is_directory = false;
        file.names = vec![ntfs::NameInventory {
            name: name.to_owned(),
            name_utf16: name.encode_utf16().collect(),
            namespace: 1,
            parent_record_number: 5,
            parent_sequence_number: 5,
        }];
        file.standard_information = Some(ntfs::StandardInformation {
            creation_time: 1,
            modification_time: 2,
            mft_change_time: 3,
            access_time: 4,
            file_attributes: 0x20,
            security_id: None,
        });
        file
    }

    /// The check before the freeze and the admission at it ask the same
    /// policy, so both name the file. It was found when the new tree was
    /// built, once the volume was offline (#553).
    #[test]
    fn a_name_neither_file_system_takes_is_refused_by_the_policy_and_no_other() {
        for name in ["r\u{81}sum\u{82}.txt", "\u{7f}", "\u{9f}", "a.", "con"] {
            assert_eq!(
                admission_issues(&named_file(name)),
                Vec::<String>::new(),
                "{name:?}"
            );
        }
        for (name, why) in [
            (
                "bell\u{7}.txt",
                "a control character in the name (\"bell\\u{7}.txt\")",
            ),
            ("last\u{1f}", "a control character in the name"),
            ("what?", "neither file system takes"),
        ] {
            let issues = admission_issues(&named_file(name));
            assert_eq!(issues.len(), 1, "{name:?}: {issues:?}");
            assert!(
                issues[0].contains(why) && issues[0].contains("rename it"),
                "{issues:?}"
            );
        }
        // One of several names is enough; a short name is not carried over
        // as a name, and is dealt with on its own.
        let mut linked = named_file("good.txt");
        linked.names.extend(named_file("bad\u{1}").names);
        assert_eq!(admission_issues(&linked).len(), 1);
        linked.names[1].namespace = 2;
        assert!(
            admission_issues(&linked)
                .iter()
                .all(|issue| issue.starts_with("it has an 8.3 short name")),
        );
        // The root is named `.` on every volume.
        let mut root = named_file(".");
        root.record_number = 5;
        root.is_directory = true;
        root.streams.clear();
        assert_eq!(admission_issues(&root), Vec::<String>::new());
    }

    /// A small file marked sparse has its bytes in its MFT record, with the
    /// mark (#575). It is admitted like any small file, and so is a small
    /// named stream; other marks there are not.
    #[test]
    fn a_small_file_marked_sparse_is_admitted() {
        let marked = |name: &str, mark: u16, change: &dyn Fn(&mut AttributeInventory)| {
            let mut file = named_file("small.txt");
            let mut data = attribute(0x80, name, &[7; 5]);
            data.flags = mark;
            data.allocated_size = data.logical_size;
            change(&mut data);
            let mut stream = directory_with_stream(name, 0).streams.remove(0);
            stream.flags = mark;
            stream.logical_size = data.logical_size;
            stream.initialized_size = data.initialized_size;
            stream.allocated_size = data.allocated_size;
            if name.is_empty() {
                file.streams.clear();
            }
            file.streams.push(stream);
            file.attributes = vec![data];
            admission_issues(&file)
        };
        for name in ["", "stream"] {
            assert_eq!(marked(name, 0x8000, &|_| {}), Vec::<String>::new());
            for mark in [0x4000, 0xc000, 0x8002] {
                assert_ne!(marked(name, mark, &|_| {}), Vec::<String>::new());
            }
            // Forms NTFS does not write there.
            assert_ne!(
                marked(name, 0x8000, &|data| data.compression_unit = 4),
                Vec::<String>::new()
            );
            assert_ne!(
                marked(name, 0x8000, &|data| data.initialized_size = 3),
                Vec::<String>::new()
            );
        }
    }

    /// The names Windows' own programs and others give streams (#554), on a
    /// file and on a directory, and what neither file system takes in one.
    #[test]
    fn a_stream_name_both_file_systems_take_is_admitted() {
        let with_stream = |name: &str, directory: bool| {
            let mut file = named_file("report.doc");
            file.is_directory = directory;
            if directory {
                file.streams.clear();
            }
            let mut stream = directory_with_stream("", 0).streams.remove(0);
            stream.name = name.to_owned();
            stream.name_utf16 = name.encode_utf16().collect();
            file.streams.push(stream);
            file.attributes = std::iter::once(attribute(0x80, name, &[7; 5])).collect();
            file
        };
        let longest = "s".repeat(255);
        for name in [
            "\u{5}SummaryInformation",
            "\u{5}DocumentSummaryInformation",
            "a<b>c",
            "\"quoted\"",
            "x|y?z*",
            "trailing ",
            "trailing.",
            "\u{1f}\u{7f}\u{81}",
            "con",
            longest.as_str(),
        ] {
            assert!(valid_named_stream_name(
                &name.encode_utf16().collect::<Vec<_>>()
            ));
            for directory in [false, true] {
                assert_eq!(
                    admission_issues(&with_stream(name, directory)),
                    Vec::<String>::new(),
                    "{name:?} directory={directory}"
                );
            }
        }
        for name in ["a:b", "a/b", "a\\b", "nul\0", &"s".repeat(256)] {
            assert!(!valid_named_stream_name(
                &name.encode_utf16().collect::<Vec<_>>()
            ));
            for directory in [false, true] {
                assert!(
                    !admission_issues(&with_stream(name, directory)).is_empty(),
                    "{name:?} directory={directory}"
                );
            }
        }
        assert!(!valid_named_stream_name(&[]));
        assert!(!valid_named_stream_name(&[0xd800]));
        // Two names that differ only by case are still one name too many.
        let mut twice = with_stream("Note\u{5}", false);
        twice.streams.push({
            let mut stream = twice.streams[1].clone();
            stream.name = "nOTE\u{5}".into();
            stream.name_utf16 = "nOTE\u{5}".encode_utf16().collect();
            stream
        });
        assert!(!admission_issues(&twice).is_empty());
    }

    #[test]
    fn a_time_no_new_file_can_be_given_is_refused_by_the_policy_and_named() {
        type Set = fn(&mut ntfs::StandardInformation, u64);
        let times: [(&str, Set); 4] = [
            ("creation time", |si, time| si.creation_time = time),
            ("last access time", |si, time| si.access_time = time),
            ("last write time", |si, time| si.modification_time = time),
            ("change time", |si, time| si.mft_change_time = time),
        ];
        for (what, set) in times {
            for time in [0, i64::MAX as u64, u64::MAX] {
                let mut file = named_file("file");
                set(file.standard_information.as_mut().unwrap(), time);
                let issues = admission_issues(&file);
                assert_eq!(issues.len(), 1, "{what} {time:#x}: {issues:?}");
                assert!(
                    issues[0].starts_with(&format!("its {what} is not one"))
                        && issues[0].contains(&format!("{time:#x}")),
                    "{issues:?}"
                );
            }
            let mut file = named_file("file");
            set(
                file.standard_information.as_mut().unwrap(),
                i64::MAX as u64 - 1,
            );
            assert_eq!(admission_issues(&file), Vec::<String>::new());
        }
    }

    /// The lab (reference-b, MFT records 38 and 41): a sync root's folder,
    /// with the Cloud Files API's own stream, and a folder placeholder in
    /// it. A run that takes them plain settles every condition admission
    /// reports of them (the cloud point, the stream's attribute, the
    /// directory stream); one that does not refuses them by name.
    #[test]
    fn a_cloud_folder_made_plain_settles_its_point_and_the_apis_own_stream() {
        let identity = "${3D0CE612-FDEE-43f7-8ACA-957BEC0CCBA0}.SyncRootIdentity";
        let sync_root = cloud_folder(&[identity]);
        let folder = cloud_folder(&[]);
        let other = cloud_folder(&["note"]);
        crate::plain_consent::take_plain_on_this_thread(true);
        let taken = (
            admission_issues(&sync_root),
            admission_issues(&folder),
            admission_issues(&other),
            crate::plain_projection::placeholder_of(&sync_root)
                .unwrap()
                .is_some_and(|placeholder| placeholder.directory),
        );
        crate::plain_consent::take_plain_on_this_thread(false);
        assert!(taken.0.is_empty(), "{:?}", taken.0);
        assert!(taken.1.is_empty(), "{:?}", taken.1);
        assert!(taken.3);
        // Any other named stream on a cloud folder is not the API's: refused.
        assert!(
            taken
                .2
                .iter()
                .any(|issue| issue.contains("cloud placeholder")),
            "{:?}",
            taken.2
        );
        // Not taken plain (a Windows boot volume, say): refused by name.
        let refused = admission_issues(&sync_root);
        assert!(
            refused
                .iter()
                .any(|issue| issue.contains("cloud placeholder"))
                && refused
                    .iter()
                    .any(|issue| issue.contains("named data stream")),
            "{refused:?}"
        );
    }

    /// A ProjFS virtualization root and its placeholders: taken plain, their
    /// point (the root's marker) is settled as a cloud one's; refused by
    /// name where nothing is taken plain.
    #[test]
    fn a_projfs_placeholder_is_settled_as_a_cloud_one() {
        let root = placeholder_folder(n2r_win32::plain_ledger::PROJFS_TAG, &[]);
        let mut file = placeholder_folder(n2r_win32::plain_ledger::PROJFS_TAG, &[]);
        file.record_number = 39;
        file.is_directory = false;
        file.streams = directory_with_stream("", 0).streams;
        // A ProjFS folder has no stream of the Cloud Files API's.
        let with_stream = placeholder_folder(
            n2r_win32::plain_ledger::PROJFS_TAG,
            &["${3D0CE612-FDEE-43f7-8ACA-957BEC0CCBA0}.SyncRootIdentity"],
        );
        crate::plain_consent::take_plain_on_this_thread(true);
        let taken = (
            admission_issues(&root),
            admission_issues(&file),
            admission_issues(&with_stream),
            crate::plain_projection::placeholder_of(&root)
                .unwrap()
                .map(|p| p.family),
        );
        crate::plain_consent::take_plain_on_this_thread(false);
        assert!(taken.0.is_empty(), "{:?}", taken.0);
        assert!(taken.1.is_empty(), "{:?}", taken.1);
        assert!(!taken.2.is_empty());
        assert_eq!(
            taken.3,
            Some(n2r_win32::plain_ledger::PlaceholderFamily::Projfs)
        );
        let refused = admission_issues(&root);
        assert!(
            refused
                .iter()
                .any(|issue| issue.contains("ProjFS placeholder")),
            "{refused:?}"
        );
    }

    /// A Single Instance Storage link (SI_REPARSE_BUFFER version 5, its
    /// unnamed stream all holes): admitted where it is taken plain, refused
    /// by name where it is not, and of another layout refused either way.
    #[test]
    fn a_sis_link_is_admitted_only_where_it_is_expanded() {
        let link = |version: u32| {
            let mut point = n2r_win32::reparse_layout::IO_REPARSE_TAG_SIS
                .to_le_bytes()
                .to_vec();
            point.extend_from_slice(&64u16.to_le_bytes());
            point.extend_from_slice(&0u16.to_le_bytes());
            point.extend_from_slice(&version.to_le_bytes());
            point.extend_from_slice(&0u32.to_le_bytes());
            point.extend_from_slice(&[0x5a; 16]);
            point.extend_from_slice(&1u64.to_le_bytes());
            point.extend_from_slice(&(39u64 | 1 << 48).to_le_bytes());
            point.extend_from_slice(&(70u64 | 1 << 48).to_le_bytes());
            point.extend_from_slice(&[0; 16]);
            let mut file = pointed_folder(point, &[]);
            file.record_number = 39;
            file.is_directory = false;
            file.streams = vec![
                serde_json::from_value(serde_json::json!({
                    "name": "", "name_utf16": [], "resident": false, "flags": 0x8000,
                    "logical_size": 8192, "initialized_size": 8192, "allocated_size": 8192,
                    "extents": [{"logical_offset": 0, "physical_offset": null, "length": 8192}],
                    "resident_sha256": null,
                }))
                .unwrap(),
            ];
            if let Some(information) = file.standard_information.as_mut() {
                information.file_attributes = 0x620;
            }
            file
        };
        let clean = link(5);
        crate::plain_consent::take_plain_on_this_thread(true);
        let taken = (
            admission_issues(&clean),
            crate::plain_projection::sis_taken(&clean),
            crate::plain_projection::of_file(&clean)
                .unwrap()
                .map(|t| t.kind),
        );
        crate::plain_consent::take_plain_on_this_thread(false);
        assert!(taken.0.is_empty(), "{:?}", taken.0);
        assert!(taken.1);
        assert_eq!(
            taken.2,
            Some(n2r_win32::plain_ledger::PlainKind::SisExpanded)
        );
        let refused = admission_issues(&clean);
        assert!(
            refused
                .iter()
                .any(|issue| issue.contains("Single Instance Storage link")),
            "{refused:?}"
        );
        // Version 4: its point is not one this build reads.
        assert!(crate::ntfs_reparse::file_point(&link(4)).is_err());
    }

    /// A file a hierarchical storage manager moved to its store (both HSM
    /// tags), OFFLINE: admitted where it is taken plain (`hsm_recalled`),
    /// refused by name where it is not. A folder with the tag is refused
    /// either way: a manager moves files.
    #[test]
    fn a_storage_managers_file_is_admitted_only_where_it_is_recalled() {
        for tag in n2r_win32::plain_ledger::HSM_TAGS {
            let mut file = placeholder_folder(tag, &[]);
            file.record_number = 39;
            file.is_directory = false;
            file.streams = directory_with_stream("", 0).streams;
            if let Some(information) = file.standard_information.as_mut() {
                // ARCHIVE | REPARSE_POINT | OFFLINE.
                information.file_attributes = 0x1420;
            }
            let folder = placeholder_folder(tag, &[]);
            crate::plain_consent::take_plain_on_this_thread(true);
            let taken = (
                admission_issues(&file),
                admission_issues(&folder),
                crate::plain_projection::of_file(&file)
                    .unwrap()
                    .map(|t| t.kind),
            );
            crate::plain_consent::take_plain_on_this_thread(false);
            assert!(taken.0.is_empty(), "{tag:#x}: {:?}", taken.0);
            assert!(
                taken
                    .1
                    .iter()
                    .any(|issue| issue.contains("storage manager's placeholder")),
                "{tag:#x}: {:?}",
                taken.1
            );
            assert_eq!(
                taken.2,
                Some(n2r_win32::plain_ledger::PlainKind::HsmRecalled)
            );
            let refused = admission_issues(&file);
            assert!(
                refused
                    .iter()
                    .any(|issue| issue.contains("storage manager's placeholder")
                        && issue.contains("recall the file through it")),
                "{tag:#x}: {refused:?}"
            );
        }
    }

    /// The lab (cl3-down-leave-out, MFT record 42): a placeholder file left
    /// out has no copy, and Windows' view of it at the freeze is not asked
    /// for one; one made plain is.
    #[test]
    fn a_left_out_placeholder_is_not_made_from_a_copy() {
        let mut file = cloud_folder(&[]);
        file.record_number = 0x7e57_0042;
        file.is_directory = false;
        file.streams = directory_with_stream("", 0).streams;
        crate::plain_consent::take_plain_on_this_thread(true);
        let copied = crate::plain_projection::placeholder_copied(&file);
        n2r_win32::plain_ledger::declare(
            n2r_win32::plain_ledger::DeclaredDrops::from_ledger(
                &n2r_win32::plain_ledger::PlainLedger {
                    kind: n2r_win32::plain_ledger::LEDGER_KIND.into(),
                    agreed_list_sha256: String::new(),
                    frozen_list_sha256: String::new(),
                    source_inspection_sha256: String::new(),
                    rows: vec![n2r_win32::plain_ledger::LedgerRow {
                        kind: n2r_win32::plain_ledger::PlainKind::CloudLeftOut,
                        paths: vec!["\\c\\absent.bin".into()],
                        record_number: file.record_number,
                        sequence_number: file.sequence_number,
                        before: Default::default(),
                        after: Default::default(),
                        witness: "raw".into(),
                        plain_copy: None,
                        efs: None,
                        cloud: None,
                        left_out: Some(n2r_win32::plain_ledger::LedgerLeftOut {
                            directory: false,
                            streams: 1,
                            bytes: 5,
                        }),
                        sis: None,
                        dropped_streams: Vec::new(),
                        recorded_streams: Vec::new(),
                    }],
                },
            )
            .unwrap(),
        );
        let left_out = crate::plain_projection::placeholder_copied(&file);
        let view = crate::plain_projection::observed_view(&file);
        n2r_win32::plain_ledger::declare(Default::default());
        crate::plain_consent::take_plain_on_this_thread(false);
        assert!(copied && !left_out);
        // Compared as the raw record holds it, with no copy asked for.
        assert!(matches!(view, Ok(None)), "{view:?}");
    }

    /// The lab (cl4-down-leave-out, records 44, 46, 47): a placeholder file
    /// wholly on the volume, whose copy holds exactly its raw contents, is
    /// the raw stream as Windows sees it, which a run that verifies once need
    /// not have Windows read; a copy that differs from the raw stream is not.
    #[test]
    fn a_copy_that_is_the_raw_stream_needs_no_second_read() {
        let mut file = cloud_folder(&[]);
        file.record_number = 0x7e57_0044;
        file.is_directory = false;
        file.streams = directory_with_stream("", 0).streams;
        let bytes = b"the file's contents";
        file.streams[0].logical_size = bytes.len() as u64;
        file.streams[0].logical_sha256 = Some(n2r_win32::content_digest::of(bytes));
        file.streams[0].logical_hash_status = ntfs::LogicalHashStatus::Complete;
        let _held = crate::plain_projection::COPY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let run = tempfile::tempdir().unwrap();
        n2r_win32::plain_copy::arm(
            &run.path().join(n2r_win32::plain_copy::DIRECTORY),
            vec![n2r_win32::plain_copy::PlainCopyRequest {
                key: crate::plain_projection::copy_key(&file),
                bytes: bytes.len() as u64,
                through: n2r_win32::plain_copy::PlainRead::Filter,
            }],
        )
        .unwrap();
        n2r_win32::plain_copy::take_armed_with(|_| Ok(&bytes[..])).unwrap();
        crate::plain_consent::take_plain_on_this_thread(true);
        let same = crate::plain_projection::copy_is_the_raw_stream(&file, &file.streams[0]);
        let mut changed = file.clone();
        changed.streams[0].logical_sha256 = Some(n2r_win32::content_digest::of(b"other"));
        let differs =
            crate::plain_projection::copy_is_the_raw_stream(&changed, &changed.streams[0]);
        crate::plain_consent::take_plain_on_this_thread(false);
        let not_taken = crate::plain_projection::copy_is_the_raw_stream(&file, &file.streams[0]);
        n2r_win32::plain_copy::remove(run.path()).unwrap();
        assert!(same && !differs && !not_taken);
    }

    /// The lab (dd1, n12-chkdsk-7): below System Volume Information's
    /// folders lie Data Deduplication's chunk store and chkdsk's logs. Such
    /// an object is not carried over; the folder, its files and its
    /// immediate folders are, and a hard link out of it is refused. The
    /// chunk store is not carried only where no deduplicated file needs it.
    #[test]
    fn what_is_below_the_folders_of_system_volume_information_is_not_carried() {
        let mut file = directory_with_stream("x", 0);
        file.record_number = 77;
        let path = |parts: &[&str]| {
            parts
                .iter()
                .map(|part| (*part).to_owned())
                .collect::<Vec<_>>()
        };
        let system = "System Volume Information";
        for carried in [
            path(&["a.txt"]),
            path(&[system]),
            path(&[system, "IndexerVolumeGuid"]),
            path(&[system, "Chkdsk"]),
        ] {
            assert_eq!(system_not_carried(&[carried], &file), Ok(false));
        }
        let log = path(&["system volume information", "Chkdsk", "Chkdsk20261126.log"]);
        assert_eq!(system_not_carried(&[log.clone()], &file), Ok(true));
        let split = system_not_carried(&[log.clone(), path(&["x", "log"])], &file).unwrap_err();
        assert!(split.contains("cannot be carried in part"), "{split}");
        // Not the chunk store: never asked about deduplicated files.
        assert_eq!(
            chunk_store_issue(&[log], &file, || unreachable!()).unwrap(),
            None
        );
        let chunk = path(&[system, "Dedup", "ChunkStore", "x.ccc"]);
        assert_eq!(
            chunk_store_issue(&[chunk.clone()], &file, || Ok(false)).unwrap(),
            None
        );
        let issue = chunk_store_issue(&[chunk], &file, || Ok(true))
            .unwrap()
            .unwrap();
        assert!(
            issue.contains("chunk store")
                && issue.contains("Start-DedupJob -Type Unoptimization")
                && issue.contains("MFT record 77"),
            "{issue}"
        );
    }

    /// Which objects may be below System Volume Information's folders is
    /// found from their parents' places, each directory placed once.
    #[test]
    fn the_objects_below_the_folders_of_system_volume_information_are_found_by_their_parents() {
        struct Files(Vec<FileInventory>);
        impl crate::ntfs_inspect::RootFileDomain for Files {
            fn header(&self) -> &crate::ntfs_inspect::SourceHeader {
                unreachable!("not asked")
            }
            fn file_count(&self) -> u64 {
                self.0.len() as u64
            }
            fn file(&self, ordinal: u64) -> Result<FileInventory> {
                Ok(self.0[ordinal as usize].clone())
            }
            fn find_record(
                &self,
                number: u64,
                sequence: Option<u16>,
            ) -> Result<Option<FileInventory>> {
                Ok(self
                    .0
                    .iter()
                    .find(|file| {
                        file.record_number == number
                            && sequence.is_none_or(|wanted| wanted == file.sequence_number)
                    })
                    .cloned())
            }
            fn allocated_record(&self, _number: u64) -> Result<bool> {
                Ok(true)
            }
            fn extension_record(&self, _number: u64) -> Result<bool> {
                Ok(false)
            }
            fn revalidate(&self) -> Result<()> {
                Ok(())
            }
        }
        let object = |record: u64, parent: u64, name: &str, directory: bool| {
            let mut file = directory_with_stream("", 0);
            file.record_number = record;
            file.is_directory = directory;
            file.names = vec![ntfs::NameInventory {
                name: name.to_owned(),
                name_utf16: name.encode_utf16().collect(),
                namespace: 1,
                parent_record_number: parent,
                parent_sequence_number: 1,
            }];
            file
        };
        let files = Files(vec![
            object(30, 5, "System Volume Information", true),
            object(31, 30, "Chkdsk", true),
            object(32, 31, "Chkdsk20261126.log", false),
            object(33, 31, "deep", true),
            object(34, 33, "note.txt", false),
            object(35, 5, "docs", true),
            object(36, 35, "a.txt", false),
            object(37, 30, "tracking.log", false),
            object(38, 35, "System Volume Information", true),
            object(39, 38, "x", true),
            object(40, 39, "y", false),
        ]);
        let mut system = crate::plain_projection::SystemFolders::new(&files, false);
        let below: Vec<u64> = files
            .0
            .iter()
            .filter(|file| system.may_be_below(file).unwrap())
            .map(|file| file.record_number)
            .collect();
        // The folder, its own file and its folder are not; nothing outside
        // it is, whatever a folder there is called.
        assert_eq!(below, [32, 33, 34]);
    }

    /// A Windows volume's System Restore caches, two folders down in System
    /// Volume Information, have 8.3 names beside their long ones (a
    /// Windows 11 volume's thin-clone rehearsal, 2026-12-07: they stopped
    /// its conversion as the new tree was made). They are found below the
    /// folders by the Windows route's paths, which the data route's refuse.
    #[test]
    fn a_windows_objects_short_name_does_not_hide_it_below_the_system_folders() {
        struct Files(Vec<FileInventory>);
        impl crate::ntfs_inspect::RootFileDomain for Files {
            fn header(&self) -> &crate::ntfs_inspect::SourceHeader {
                unreachable!("not asked")
            }
            fn file_count(&self) -> u64 {
                self.0.len() as u64
            }
            fn file(&self, ordinal: u64) -> Result<FileInventory> {
                Ok(self.0[ordinal as usize].clone())
            }
            fn find_record(
                &self,
                number: u64,
                sequence: Option<u16>,
            ) -> Result<Option<FileInventory>> {
                Ok(self
                    .0
                    .iter()
                    .find(|file| {
                        file.record_number == number
                            && sequence.is_none_or(|wanted| wanted == file.sequence_number)
                    })
                    .cloned())
            }
            fn allocated_record(&self, _number: u64) -> Result<bool> {
                Ok(true)
            }
            fn extension_record(&self, _number: u64) -> Result<bool> {
                Ok(false)
            }
            fn revalidate(&self) -> Result<()> {
                Ok(())
            }
        }
        let name = |parent: u64, name: &str, namespace: u8| ntfs::NameInventory {
            name: name.to_owned(),
            name_utf16: name.encode_utf16().collect(),
            namespace,
            parent_record_number: parent,
            parent_sequence_number: 1,
        };
        let object = |record: u64, names: Vec<ntfs::NameInventory>, directory: bool| {
            let mut file = directory_with_stream("", 0);
            file.record_number = record;
            file.is_directory = directory;
            file.hard_link_count = names.len() as u16;
            file.names = names;
            file
        };
        let cache = "{41739780-1bfc-4009-866a-92030c054e7a}_OnDiskSnapshotProp";
        let files = Files(vec![
            // The root, which a path is walked up to.
            object(5, vec![name(5, ".", 3)], true),
            object(30, vec![name(5, "System Volume Information", 3)], true),
            object(31, vec![name(30, "SPP", 3)], true),
            object(
                32,
                vec![name(31, "OnlineMetadataCache", 1), name(31, "ONLINE~1", 2)],
                true,
            ),
            object(33, vec![name(32, cache, 1), name(32, "{41739~1", 2)], false),
            object(
                34,
                vec![name(30, "IndexerVolumeGuid", 1), name(30, "INDEXE~1", 2)],
                false,
            ),
        ]);
        let mut windows = crate::plain_projection::SystemFolders::new(&files, true);
        let found: Vec<(u64, Option<Vec<Vec<String>>>)> = files
            .0
            .iter()
            .map(|file| (file.record_number, windows.not_carried(file).unwrap()))
            .collect();
        let path = |parts: &[&str]| parts.iter().map(|part| (*part).to_owned()).collect();
        assert_eq!(
            found,
            [
                (5, None),
                (30, None),
                (31, None),
                (
                    32,
                    Some(vec![path(&[
                        "System Volume Information",
                        "SPP",
                        "OnlineMetadataCache"
                    ])])
                ),
                (
                    33,
                    Some(vec![path(&[
                        "System Volume Information",
                        "SPP",
                        "OnlineMetadataCache",
                        cache
                    ])])
                ),
                (34, None),
            ]
        );
    }

    /// The checked source readers take a directory's named stream: the lab's
    /// dirstream run was refused in payload supply planning with "plain
    /// standalone file required".
    #[test]
    fn the_source_supplies_a_directorys_named_stream() {
        let note: Vec<u16> = "note".encode_utf16().collect();
        let directory = directory_with_stream("note", 0);
        assert!(ntfs::supplies_data_stream(&directory, &note));
        // A directory has no unnamed stream to supply.
        assert!(!ntfs::supplies_data_stream(&directory, &[]));
        let mut file = directory_with_stream("", 0);
        file.is_directory = false;
        assert!(ntfs::supplies_data_stream(&file, &[]));
        assert!(ntfs::supplies_data_stream(&file, &note));
        // An extension record supplies nothing itself, file or directory.
        let mut extension = directory_with_stream("note", 0);
        extension.base_file_reference = 40;
        assert!(!ntfs::supplies_data_stream(&extension, &note));
        file.base_file_reference = 40;
        assert!(!ntfs::supplies_data_stream(&file, &[]));
    }

    #[test]
    fn a_directorys_named_streams_are_counted_with_the_tree() {
        let counts = count(&dirstream_tree());
        assert_eq!(
            counts,
            TreeCounts {
                files: 1,
                directories: 3,
                streams: 3,
                logical_bytes: 1_115_200 + 5 + 100_000,
                runs: counts.runs,
            }
        );
    }

    #[test]
    fn a_volume_with_directory_streams_passes_the_frozen_gates_it_was_refused_by() {
        let tree = dirstream_tree();
        // What the native observation pinned: every stream, a directory's
        // named ones included.
        let pinned = count(&tree);
        // What the frozen gates counted before: a file's streams only. The
        // lab's run was refused with all three gates.
        let mut files_only = pinned;
        files_only.streams = 1;
        files_only.logical_bytes = 100_000;
        assert_eq!(frozen_gates(files_only, pinned), (false, false, false));
        assert!(files_only.limits_detail(admission_for(pinned)).contains(
            "counted 1 file(s), 3 directories and 1 data stream(s); reserved for 1, 3 and 3"
        ),);
        // Counted alike, as every place now counts them: all three hold.
        assert_eq!(frozen_gates(count(&tree), pinned), (true, true, true));
        // The two dependent gates still fail with any other gate, and the
        // case gate with a directory whose case Windows did not answer.
        let (_, case) = dependent_gates(DependentGateInputs {
            resource_counts: true,
            user_case_matched: pinned.directories - 1,
            directories: pinned.directories,
            raw_directories: pinned.directories,
            ..DependentGateInputs::default()
        });
        assert!(!case);
        assert_eq!(
            dependent_gates(DependentGateInputs {
                internal_bound: true,
                clean: true,
                policy_flags: true,
                source_objects: false,
                resource_counts: true,
                directories: pinned.directories,
                raw_directories: pinned.directories + 2,
                internal_directories: 2,
                user_case_matched: pinned.directories,
                unresolved: 0,
            }),
            (false, false)
        );
    }

    #[test]
    fn a_directorys_named_stream_is_admitted_and_the_root_and_reparse_ones_refused() {
        let directory = directory_with_stream("note", 0);
        // As shipped: a plain named stream on an ordinary directory passes.
        assert!(directory_streams_carried());
        assert_eq!(
            directory_stream_issue(
                &directory,
                true,
                false,
                16,
                directory_streams_carried(),
                |_| true
            ),
            None
        );
        // Turned off, it is refused by name, with what to do.
        assert_eq!(
            directory_stream_issue(&directory, true, false, 16, false, |_| true).as_deref(),
            Some(DIRECTORY_STREAM_REFUSAL)
        );
        // The root directory's stream stays refused, by name.
        let mut root = directory_with_stream("note", 0);
        root.record_number = 5;
        assert_eq!(
            directory_stream_issue(&root, true, false, 16, true, |_| true).as_deref(),
            Some(ROOT_STREAM_REFUSAL)
        );
        // Not carried either: compressed, unnamed, on a reparse point, on a
        // system object, beyond the stream bound, or one whose source
        // evidence does not hold.
        for (file, ordinary, reparse, maximum, evidence) in [
            (directory_with_stream("note", 1), true, false, 16, true),
            (directory_with_stream("", 0), true, false, 16, true),
            (directory_with_stream("note", 0), true, true, 16, true),
            (directory_with_stream("note", 0), false, false, 16, true),
            (directory_with_stream("note", 0), true, false, 0, true),
            (directory_with_stream("note", 0), true, false, 16, false),
        ] {
            assert!(
                directory_stream_issue(
                    &file,
                    ordinary,
                    reparse,
                    maximum,
                    directory_streams_carried(),
                    |_| evidence
                )
                .is_some_and(|issue| issue.contains("named data stream")),
                "{:?} ordinary={ordinary} reparse={reparse}",
                file.streams[0]
            );
        }
        // A directory without streams, and a file, are not its business.
        let mut plain = directory_with_stream("note", 0);
        plain.streams.clear();
        assert_eq!(
            directory_stream_issue(&plain, true, false, 16, false, |_| true),
            None
        );
        let mut file = directory_with_stream("note", 0);
        file.is_directory = false;
        assert_eq!(
            directory_stream_issue(&file, true, false, 16, false, |_| true),
            None
        );
    }

    #[test]
    fn refused_file_attributes_are_named() {
        assert_eq!(file_attribute_names(0x100), "TEMPORARY");
        assert_eq!(file_attribute_names(0x1100), "TEMPORARY, OFFLINE");
        assert!(file_attribute_names(0x4000).starts_with("ENCRYPTED (decrypt"));
        // A bit without a name is still shown.
        assert_eq!(file_attribute_names(0x1000_0100), "TEMPORARY, 0x10000000");
        assert!(SHORT_NAME_REMEDY.contains("fsutil 8dot3name strip"));
    }

    #[test]
    fn a_refusal_names_the_refused_objects_and_their_reasons() {
        let requirement = "every transferred user object passes the preservation policy";
        let mut refused = RefusedObjects::default();
        assert_eq!(refused.detail(requirement), requirement);

        refused.note(
            39561,
            Some(&["shape".to_owned(), "folder".to_owned()]),
            &["directory data streams exceed the profile".to_owned()],
        );
        refused.note(7, None, &["first".to_owned(), "second".to_owned()]);
        let detail = refused.detail(requirement);
        assert!(detail.starts_with(requirement), "{detail}");
        assert!(detail.contains("2 objects are outside"), "{detail}");
        assert!(
            detail.contains(
                "MFT record 39561 \\shape\\folder: directory data streams exceed the profile"
            ),
            "{detail}"
        );
        assert!(
            detail.contains("MFT record 7 (path not resolved): first; second"),
            "{detail}"
        );

        // Only the first few are spelled out; the rest are counted.
        for record in 100..120 {
            refused.note(record, None, &["reason".to_owned()]);
        }
        let detail = refused.detail(requirement);
        assert!(detail.contains("22 objects are outside"), "{detail}");
        assert!(detail.contains("and 10 more"), "{detail}");
        assert!(!detail.contains("MFT record 119"), "{detail}");
    }

    #[test]
    fn the_case_mark_is_announced_and_an_unanswered_directory_is_refused() {
        use n2r_win32::directory_case::{CaseMarkCarry, WhyNotCarried};
        let windows_11 = CaseMarkCarry::NotCarried(WhyNotCarried::Windows {
            version: [10, 0, 26300],
            server: false,
        });
        let one = case_mark_note(1, Some("\\src\\linux"), windows_11);
        assert!(
            one.starts_with("1 directory is marked case-sensitive, for example \\src\\linux (WSL"),
            "{one}"
        );
        assert!(
            one.contains("does not set the mark")
                && one.contains("two names that differ only by case")
                && one.contains("listed in the run's records")
                // Why not, and where it is set.
                && one.contains("this is Windows 10.0.26300")
                && one.contains("Windows Server 2025 (build 26100)")
                // Not something to send a user to: see docs/feature-matrix.md.
                && !one.contains("fsutil"),
            "{one}"
        );
        let many = case_mark_note(2412, None, windows_11);
        assert!(
            many.starts_with("2412 directories are marked case-sensitive (WSL"),
            "{many}"
        );
        let on_windows = case_mark_note(
            1,
            None,
            CaseMarkCarry::NotCarried(WhyNotCarried::WindowsVolume),
        );
        assert!(
            on_windows.contains("does not set the mark")
                && on_windows.contains("data volumes only"),
            "{on_windows}"
        );
        // A marked root: the same words a harness reads, and why.
        let root = case_mark_note(2, Some("\\"), CaseMarkCarry::Carried.with_source_root(true));
        assert!(
            root.contains("The converter does not set the mark on the new volume")
                && root.contains("root directory is itself marked")
                && root.contains("listed in the run's records"),
            "{root}"
        );
        // Where it is carried over, the note says so and gives no reason
        // for the opposite.
        let carried = case_mark_note(3, Some("\\src"), CaseMarkCarry::Carried);
        assert!(
            carried.starts_with("3 directories are marked case-sensitive, for example \\src (WSL")
                && carried.contains("sets the mark on the same directories of the new volume")
                && carried.contains("reads it back")
                && carried.contains("listed in the run's records")
                && !carried.contains("does not set")
                && !carried.contains("bugcheck"),
            "{carried}"
        );

        let unanswered = case_answer_requirement(3, 40);
        assert!(unanswered.contains("3 of 40 directories"), "{unanswered}");
        assert!(!unanswered.contains("setCaseSensitiveInfo"), "{unanswered}");
    }

    #[test]
    fn a_refusal_names_the_objects_windows_shows_differently() {
        let requirement = "Windows has to see it as the raw volume does";
        let mut refused = RefusedObjects::default();
        refused.note_difference(
            41,
            Some(&["tree".to_owned(), "sparse.bin".to_owned()]),
            &["contents: native allocated ranges differ".to_owned()],
        );
        let detail = refused.detail(requirement);
        assert_eq!(
            detail,
            "Windows has to see it as the raw volume does; Windows does not show 1 object as the raw volume holds it: MFT record 41 \\tree\\sparse.bin: contents: native allocated ranges differ"
        );

        // Both kinds are given, each with its own count.
        refused.note(7, None, &["reason".to_owned()]);
        for record in 100..114 {
            refused.note_difference(record, None, &["streams: differ".to_owned()]);
        }
        let detail = refused.detail(requirement);
        assert!(detail.contains("1 object is outside"), "{detail}");
        assert!(
            detail.contains("Windows does not show 15 objects as the raw volume holds them"),
            "{detail}"
        );
        assert!(detail.contains("and 3 more"), "{detail}");
        assert!(!detail.contains("MFT record 113"), "{detail}");
    }

    #[test]
    fn a_source_refusal_gives_each_failed_gate_with_its_detail() {
        let gates = [
            Gate {
                code: "objects".into(),
                satisfied: false,
                detail:
                    "1 object is outside what this converter preserves: MFT record 5 \\x: reason"
                        .into(),
            },
            Gate {
                code: "internal_replacement_state".into(),
                satisfied: false,
                detail: "only after all independent source obligations close".into(),
            },
        ];
        let text = source_refusal("resource", gates.iter());
        let mut lines = text.lines();
        assert_eq!(
            lines.next(),
            Some("resource source evidence refused: [\"objects\", \"internal_replacement_state\"]")
        );
        assert_eq!(
            lines.next(),
            Some(
                "  objects: 1 object is outside what this converter preserves: MFT record 5 \\x: reason"
            )
        );
        // The dependent gate is named in the list and not explained: it
        // failed because the other did.
        assert_eq!(lines.next(), None);
        let alone = source_refusal("resource", gates[1..].iter());
        let mut lines = alone.lines();
        lines.next();
        assert_eq!(
            lines.next(),
            Some(
                "  internal_replacement_state: only after all independent source obligations close"
            )
        );
        assert_eq!(lines.next(), None);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InternalReplacement {
    pub record_number: u64,
    pub sequence_number: u16,
    pub role: String,
    pub action: &'static str,
}

/// Created only after the independent internal-index, transaction-freeze and
/// source-state obligations have bound. The diagnostic replacement rows alone
/// cannot exclude an object from directory-case admission.
pub(crate) struct BoundInternalReplacements {
    inspection_sha256: String,
    replacements: Vec<InternalReplacement>,
}
impl BoundInternalReplacements {
    fn binds(&self, raw: &ntfs::NtfsInspection) -> bool {
        serde_json::to_vec(raw)
            .is_ok_and(|bytes| hex::encode(Sha256::digest(bytes)) == self.inspection_sha256)
    }
    pub(crate) fn into_replacements(self) -> Vec<InternalReplacement> {
        self.replacements
    }
}

#[derive(Debug, Serialize)]
pub struct DirectoryCaseIdentity {
    pub record_number: u64,
    pub sequence_number: u16,
}

/// Admission scope is separate from the complete raw case-query diagnostics.
/// A transferred directory always requires actual stable zero flags. Only an
/// independently bound replacement can remove an internal directory from this
/// obligation; its Unknown/error observation remains in the comparison.
#[derive(Debug, Serialize)]
pub struct DirectoryCaseAdmission {
    pub raw_directories: usize,
    pub required_directories: Vec<DirectoryCaseIdentity>,
    pub matched_required_directories: usize,
    pub replaced_internal_directories: Vec<InternalReplacement>,
    pub internal_replacement_proof_bound: bool,
    pub all_required_directories_case_insensitive: bool,
    pub issues: Vec<String>,
}

fn directory_case_admission(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    replacements: Option<&BoundInternalReplacements>,
) -> Option<DirectoryCaseAdmission> {
    let evidence = comparison.directory_case_sensitivity.as_ref()?;
    let raw_ids: BTreeSet<_> = raw
        .files
        .iter()
        .filter(|file| file.is_directory)
        .map(|file| (file.record_number, file.sequence_number))
        .collect();
    let observed_ids: BTreeSet<_> = evidence
        .directories
        .iter()
        .map(|row| (row.record_number, row.sequence_number))
        .collect();
    let replacements = replacements.filter(|proof| {
        proof.binds(raw) && proof.inspection_sha256 == comparison.source_inspection_sha256
    });
    let mut scope = DirectoryCaseAdmission {
        raw_directories: raw_ids.len(),
        required_directories: Vec::new(),
        matched_required_directories: 0,
        replaced_internal_directories: Vec::new(),
        internal_replacement_proof_bound: replacements.is_some(),
        all_required_directories_case_insensitive: false,
        issues: Vec::new(),
    };
    if !has_unique_sorted_records(raw)
        || evidence.raw_directories != raw_ids.len()
        || evidence.directories.len() != raw_ids.len()
        || observed_ids.len() != evidence.directories.len()
        || observed_ids != raw_ids
    {
        scope
            .issues
            .push("complete uniquely identified raw directory-case coverage is missing".into());
    }
    for file in raw.files.iter().filter(|file| file.is_directory) {
        // This is the same exact internal-object recognition used by Tree
        // derivation, now additionally backed by the opaque replacement proof.
        let replacement = replacements.and_then(|proof| {
            proof.replacements.iter().find(|replacement| {
                replacement.record_number == file.record_number
                    && replacement.sequence_number == file.sequence_number
                    && internal_role(raw, file).as_deref() == Some(replacement.role.as_str())
            })
        });
        if let Some(replacement) = replacement {
            scope
                .replaced_internal_directories
                .push(replacement.clone());
            continue;
        }
        scope.required_directories.push(DirectoryCaseIdentity {
            record_number: file.record_number,
            sequence_number: file.sequence_number,
        });
        let row = evidence.directories.iter().find(|row| {
            row.record_number == file.record_number && row.sequence_number == file.sequence_number
        });
        if row.is_some_and(|row| {
            row.matched
                && row.before_flags == Some(0)
                && row.after_flags == Some(0)
                && row.issues.is_empty()
        }) {
            scope.matched_required_directories += 1;
        } else {
            scope.issues.push(format!(
                "directory {}/{} requires successful same-identity before/after zero case flags: {:?}{}",
                file.record_number,
                file.sequence_number,
                row,
                if internal_role(raw, file).is_some() {
                    "; independently validated exact internal replacement proof is not bound"
                } else {
                    ""
                }
            ));
        }
    }
    scope.all_required_directories_case_insensitive = !scope.required_directories.is_empty()
        && scope.issues.is_empty()
        && scope.matched_required_directories == scope.required_directories.len();
    Some(scope)
}

pub(crate) fn bind_directory_case_admission(
    assessment: &mut Assessment,
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    replacements: Option<&BoundInternalReplacements>,
) {
    let scope = directory_case_admission(raw, comparison, replacements);
    for gate in &mut assessment.gates {
        if gate.code == "native_directory_case_sensitivity" {
            gate.satisfied = scope
                .as_ref()
                .is_some_and(|scope| scope.all_required_directories_case_insensitive);
            gate.detail = format!(
                "every transferred directory requires successful same-identity before/after FileCaseSensitiveInfo flags zero; exact proof-backed internal replacements alone are excluded; required={}, matched={}, replaced={}, replacement_proof_bound={}, issues={:?}; complete raw Unknown/error observations are retained",
                scope
                    .as_ref()
                    .map_or(0, |scope| scope.required_directories.len()),
                scope
                    .as_ref()
                    .map_or(0, |scope| scope.matched_required_directories),
                scope
                    .as_ref()
                    .map_or(0, |scope| scope.replaced_internal_directories.len()),
                scope
                    .as_ref()
                    .is_some_and(|scope| scope.internal_replacement_proof_bound),
                scope.as_ref().map(|scope| &scope.issues),
            );
        }
    }
    assessment.directory_case_admission = scope;
}

/// Account only for a reread, cross-indexed filesystem-internal volume ID.
/// User object IDs are never covered by this replacement policy.
pub(crate) fn bind_internal_volume_identity(
    assessment: &mut Assessment,
    raw: &ntfs::NtfsInspection,
    indexes: &crate::ntfs_internal::VerifiedIndexes,
) -> bool {
    if !indexes.covers_volume_object_id(raw, 3) {
        return false;
    }
    let clean_log = assessment
        .gates
        .iter()
        .any(|g| g.code == "log_restart_pages" && g.satisfied);
    let short_names = assessment
        .gates
        .iter()
        .any(|g| g.code == "volume_policy_flags" && g.satisfied);
    let unresolved = unresolved_codes(
        raw,
        assessment.backup_evidence.is_some(),
        clean_log,
        short_names,
        Some(indexes),
    );
    for gate in &mut assessment.gates {
        if gate.code == "remaining_inspection_refusals" {
            gate.satisfied = unresolved.is_empty();
            gate.detail = format!(
                "unresolved inspection checks: {unresolved:?}; sole reread $Volume identity is recorded for explicit filesystem-internal replacement; user object IDs remain refused"
            );
        }
    }
    true
}

/// Replace NTFS runtime structures with the native-created ReFS structures
/// only after their source-state obligations have actual bound evidence.
pub(crate) fn bind_internal_replacement(
    assessment: &mut Assessment,
    raw: &ntfs::NtfsInspection,
    indexes: &crate::ntfs_internal::VerifiedIndexes,
    transactions: &crate::ntfs_transactions::VerifiedTransactions,
) -> Option<BoundInternalReplacements> {
    let inspection_sha256 = hex::encode(Sha256::digest(serde_json::to_vec(raw).ok()?));
    let required = [
        "clean_volume",
        "raw_allocation",
        "raw_namespace",
        "raw_mft_record_coverage",
        "raw_security",
        "objects",
        "native_identity_coverage",
        "native_volume_allocation",
        "source_backups",
        "log_restart_pages",
        "remaining_inspection_refusals",
        "frozen_device_basis",
    ];
    let missing_gates: Vec<_> = required
        .iter()
        .filter(|code| {
            !assessment
                .gates
                .iter()
                .any(|g| g.code == **code && g.satisfied)
        })
        .copied()
        .collect();
    if assessment.source_inspection_sha256 != inspection_sha256
        || !indexes.binds(raw)
        || !indexes.replacement_supported
        || !transactions.binds(raw)
        || !missing_gates.is_empty()
    {
        for gate in &mut assessment.gates {
            if gate.code == "internal_replacement_state" {
                gate.satisfied = false;
                gate.detail = format!(
                    "exact internal replacement proof is incomplete: inspection_pin_matches={}, indexes_bound={}, index_replacement_supported={}, transactions_bound={}, missing_source_gates={missing_gates:?}",
                    assessment.source_inspection_sha256 == inspection_sha256,
                    indexes.binds(raw),
                    indexes.replacement_supported,
                    transactions.binds(raw),
                );
            }
        }
        return None;
    }
    let mut replacements = Vec::new();
    for object in &assessment.objects {
        if object.disposition != Disposition::RecognizedFilesystemInternal {
            continue;
        }
        let file = raw.files.iter().find(|f| {
            f.record_number == object.record_number && f.sequence_number == object.sequence_number
        })?;
        if internal_role(raw, file).as_deref() != Some(object.role.as_str()) {
            return None;
        }
        let action = match object.role.as_str() {
            "$Volume" if indexes.covers_volume_object_id(raw, 3) => {
                "replace_filesystem_internal_volume_identity"
            }
            "$Extend\\$ObjId" if indexes.internal_volume_object_id().is_some() => {
                "replace_ntfs_internal_volume_identity_index"
            }
            "$LogFile" | "$Extend\\$UsnJrnl" => "start_new_filesystem_journal_epoch",
            "$Extend\\$RmMetadata\\$Repair" => "replace_ntfs_runtime_diagnostics",
            role if role.starts_with("$Extend\\$RmMetadata") || role == "$Extend\\$Deleted" => {
                "replace_idle_default_transaction_metadata"
            }
            _ => "replace_with_native_refs_structure",
        };
        replacements.push(InternalReplacement {
            record_number: object.record_number,
            sequence_number: object.sequence_number,
            role: object.role.clone(),
            action,
        });
    }
    for gate in &mut assessment.gates {
        if gate.code == "internal_replacement_state" {
            gate.satisfied = true;
            gate.detail = "frozen allocation/namespace/security, backup/restart copies, verified internal object/reparse index state, disabled default quotas and the observed default-RM freeze agree; a sole NTFS volume identity is recorded for explicit replacement and user object IDs remain refused".into();
        }
    }
    Some(BoundInternalReplacements {
        inspection_sha256,
        replacements,
    })
}
#[derive(Debug, Serialize)]
pub struct Assessment {
    pub schema_version: u32,
    pub profile: String,
    pub source_inspection_sha256: String,
    pub objects: Vec<ObjectDecision>,
    pub gates: Vec<Gate>,
    pub user_files: usize,
    pub user_directories: usize,
    pub user_logical_bytes: u64,
    pub source_admitted: bool,
    pub certificate_issued: bool,
    pub execution_authorized: bool,
    pub backup_evidence: Option<crate::ntfs_backup::VerifiedBackups>,
    pub source_view: Option<crate::ntfs_source_view::Analysis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory_case_admission: Option<DirectoryCaseAdmission>,
}
fn reference(f: &FileInventory) -> u64 {
    f.record_number | (u64::from(f.sequence_number) << 48)
}
/// The inspector emits this canonical order. Admission and tree derivation
/// check it once, rather than rebuilding a record map for each file name.
pub(crate) fn has_unique_sorted_records(raw: &ntfs::NtfsInspection) -> bool {
    raw.files.iter().all(|file| file.record_number < 1 << 48)
        && raw
            .files
            .windows(2)
            .all(|pair| pair[0].record_number < pair[1].record_number)
}

fn file_by_reference(raw: &ntfs::NtfsInspection, id: u64) -> Option<&FileInventory> {
    let number = id & 0x0000_ffff_ffff_ffff;
    let index = raw
        .files
        .binary_search_by_key(&number, |file| file.record_number)
        .ok()?;
    let file = &raw.files[index];
    // Full sequence identity remains mandatory. The adjacent checks also
    // refuse duplicate records locally; the callers' one-time order check
    // and physical-record coverage gate reject all other duplicate forms.
    if reference(file) != id
        || index
            .checked_sub(1)
            .is_some_and(|i| raw.files[i].record_number == number)
        || raw
            .files
            .get(index + 1)
            .is_some_and(|f| f.record_number == number)
    {
        return None;
    }
    Some(file)
}
/// The one name of a file with one link: its only name, or the Win32 name of
/// a Win32/DOS pair, the 8.3 short name Windows makes beside a long one in
/// the same directory where short-name creation is on (as it is on an NTFS
/// 1.2 volume, which has no flag turning it off: the TxF log containers
/// Windows makes there get one, lab n12-image-5). Any other set of names is
/// not one link.
pub(crate) fn sole_name(f: &FileInventory) -> Option<&ntfs::NameInventory> {
    match f.names.as_slice() {
        [only] => Some(only),
        [a, b] => {
            let (long, short) = match (a.namespace, b.namespace) {
                (1, 2) => (a, b),
                (2, 1) => (b, a),
                _ => return None,
            };
            (long.parent_record_number == short.parent_record_number
                && long.parent_sequence_number == short.parent_sequence_number)
                .then_some(long)
        }
        _ => None,
    }
}
/// Whether a file has one link: one name, or a Win32/DOS pair ([`sole_name`]),
/// and the link count its record states for that.
pub(crate) fn has_one_link(f: &FileInventory) -> bool {
    sole_name(f).is_some() && usize::from(f.hard_link_count) == f.names.len()
}
pub(crate) fn path(raw: &ntfs::NtfsInspection, f: &FileInventory) -> Option<Vec<String>> {
    let mut cursor = f;
    let mut components = vec![];
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(reference(cursor)) || components.len() > 16 {
            return None;
        }
        if cursor.record_number == 5 {
            components.reverse();
            return Some(components);
        }
        let name = sole_name(cursor)?;
        if !matches!(name.namespace, 0 | 1 | 3) {
            return None;
        }
        components.push(String::from_utf16(&name.name_utf16).ok()?);
        cursor = file_by_reference(
            raw,
            name.parent_record_number | (u64::from(name.parent_sequence_number) << 48),
        )?;
        if !cursor.is_directory {
            return None;
        }
    }
}
/// Every addressable name of one ordinary source identity. Directories keep a
/// single parent; files may have multiple non-DOS links. The raw namespace must
/// already reconcile each name with its directory index, and callers must
/// have checked `has_unique_sorted_records` once. This resolves names, not
/// native target support or conversion authority.
pub(crate) fn user_paths(
    raw: &ntfs::NtfsInspection,
    f: &FileInventory,
) -> Option<Vec<Vec<String>>> {
    if !raw
        .namespace_reconciliation
        .as_ref()
        .is_some_and(|n| n.status == ntfs_namespace::Status::ConsistentRawModel)
        || f.names.is_empty()
        || usize::from(f.hard_link_count) != f.names.len()
        || f.names
            .iter()
            .any(|name| !matches!(name.namespace, 0 | 1 | 3))
        || (f.is_directory && f.names.len() != 1)
    {
        return None;
    }
    fn directory_path(raw: &ntfs::NtfsInspection, mut current: u64) -> Option<Vec<String>> {
        let mut components = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(current) || components.len() > 16 {
                return None;
            }
            let directory = file_by_reference(raw, current)?;
            if !directory.is_directory
                || directory.hard_link_count != 1
                || directory.names.len() != 1
            {
                return None;
            }
            let name = &directory.names[0];
            if !matches!(name.namespace, 0 | 1 | 3) {
                return None;
            }
            let parent = name.parent_record_number | (u64::from(name.parent_sequence_number) << 48);
            if directory.record_number == 5 {
                if name.name_utf16 != [u16::from(b'.')] || parent != current {
                    return None;
                }
                components.reverse();
                return Some(components);
            }
            components.push(String::from_utf16(&name.name_utf16).ok()?);
            current = parent;
        }
    }
    if f.is_directory {
        return Some(vec![directory_path(raw, reference(f))?]);
    }
    let mut paths = Vec::with_capacity(f.names.len());
    for name in &f.names {
        let parent = name.parent_record_number | (u64::from(name.parent_sequence_number) << 48);
        let mut components = directory_path(raw, parent)?;
        components.push(String::from_utf16(&name.name_utf16).ok()?);
        if components.len() > 16 {
            return None;
        }
        paths.push(components);
    }
    // Prefer the shallowest name, then exact component order. One-name trees
    // keep the previous canonical path and serialization unchanged.
    paths.sort_by(|left, right| (left.len(), left).cmp(&(right.len(), right)));
    if paths.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    Some(paths)
}
/// Exact role/name/ancestry recognition, never `is_metadata` as an exemption.
/// Recognition only identifies the replacement obligation; it does not prove
/// clean state, permit dropping allocations, or authorize replacement.
pub fn internal_role(raw: &ntfs::NtfsInspection, f: &FileInventory) -> Option<String> {
    internal_role_with_path(f, || path(raw, f))
}

/// The prefix of a container of the default resource manager's TxF log.
pub(crate) const TXF_LOG_CONTAINER: &str = "$Extend\\$RmMetadata\\$TxfLog\\$TxfLogContainer";

/// Whether `path` names a container of the default resource manager's TxF
/// log: its prefix and a 20-digit number. A newly installed Windows has
/// containers 1 and 2; CLFS numbers them on as the log cycles, and a
/// Windows 11 volume in use for a while had 4 and 9 (2026-12-05).
pub(crate) fn is_txf_log_container(path: &str) -> bool {
    path.strip_prefix(TXF_LOG_CONTAINER)
        .is_some_and(|number| number.len() == 20 && number.bytes().all(|b| b.is_ascii_digit()))
}

/// Shared exact identity/attribute rules. Only path lookup differs between the
/// historical inline inventory and the complete paged source domain.
fn internal_role_with_path(
    f: &FileInventory,
    source_path: impl FnOnce() -> Option<Vec<String>>,
) -> Option<String> {
    if crate::ntfs_reparse::file_point(f).ok()?.is_some() {
        return None;
    }
    // Recognized NTFS internals are replaced, not recreated as user objects.
    // Their names/roles cannot authorize dropping otherwise valid EA metadata.
    if !crate::ntfs_extended_attributes::file_set(f)
        .ok()?
        .is_empty()
    {
        return None;
    }
    if f.base_file_reference != 0 || f.metadata_role_issue.is_some() {
        return None;
    }
    // Reserved records 12 to 15, and 11 nameless: NTFS 1.2's, which has no
    // $Extend (on 3.x, a nameless record 11 has a role issue and is refused
    // above).
    if (12..16).contains(&f.record_number) || (f.record_number == 11 && f.names.is_empty()) {
        return (f.metadata_role == MetadataRole::ReservedSystemRecord
            && f.names.is_empty()
            && f.streams.iter().all(|s| {
                s.name_utf16.is_empty()
                    && s.resident
                    && s.logical_size == 0
                    && s.initialized_size == 0
                    && s.allocated_size == 0
                    && s.extents.is_empty()
                    && s.flags == 0
            })
            && f.hard_link_count == 0
            && !f.is_directory
            && f.attributes.iter().all(|a| {
                matches!(a.type_code, 0x10 | 0x50 | 0x80)
                    && a.resident
                    && a.name_utf16.is_empty()
                    && a.flags == 0
            }))
        .then(|| "reserved_mft_slot".into());
    }
    let p = source_path()?;
    // NTFS 1.2's record 9: $Quota, which NT 4.0 formats and never fills.
    // Recognized only empty; anything in it is refused as an unknown object.
    if f.record_number == 9 && p == ["$Quota"] {
        return (f.metadata_role == MetadataRole::ReservedSystemRecord
            && !f.is_directory
            && f.streams
                .iter()
                .all(|s| s.name_utf16.is_empty() && s.logical_size == 0 && s.extents.is_empty())
            && f.attributes
                .iter()
                .all(|a| matches!(a.type_code, 0x10 | 0x30 | 0x50 | 0x80)))
        .then(|| "$Quota".into());
    }
    let canonical = match f.record_number {
        0 => "$MFT",
        1 => "$MFTMirr",
        2 => "$LogFile",
        3 => "$Volume",
        4 => "$AttrDef",
        6 => "$Bitmap",
        7 => "$Boot",
        8 => "$BadClus",
        9 => "$Secure",
        10 => "$UpCase",
        11 => "$Extend",
        _ => "",
    };
    if !canonical.is_empty() {
        return (f.metadata_role == MetadataRole::ReservedSystemRecord
            && p == [canonical]
            && f.is_directory == (f.record_number == 11))
            .then(|| canonical.into());
    }
    if f.metadata_role != MetadataRole::ExtendDescendantCandidate {
        return None;
    }
    let joined = p.join("\\");
    if is_txf_log_container(&joined) {
        return (!f.is_directory).then_some(joined);
    }
    let directory = match joined.as_str() {
        "$Extend\\$Quota"
        | "$Extend\\$ObjId"
        | "$Extend\\$Reparse"
        | "$Extend\\$UsnJrnl"
        | "$Extend\\$RmMetadata\\$Repair"
        | "$Extend\\$RmMetadata\\$TxfLog\\$Tops"
        | "$Extend\\$RmMetadata\\$TxfLog\\$TxfLog.blf" => false,
        "$Extend\\$RmMetadata"
        | "$Extend\\$Deleted"
        | "$Extend\\$RmMetadata\\$TxfLog"
        | "$Extend\\$RmMetadata\\$Txf" => true,
        _ => return None,
    };
    (f.is_directory == directory).then_some(joined)
}
pub(crate) fn user_issues(raw: &ntfs::NtfsInspection, f: &FileInventory) -> Vec<String> {
    user_issues_profile(raw, f, false)
}
pub(crate) fn ordinary_user_issues(raw: &ntfs::NtfsInspection, f: &FileInventory) -> Vec<String> {
    user_issues_profile(raw, f, true)
}
fn user_issues_profile(
    raw: &ntfs::NtfsInspection,
    f: &FileInventory,
    ordinary: bool,
) -> Vec<String> {
    let paths = if ordinary
        || f.streams
            .iter()
            .any(|s| !s.name_utf16.is_empty() || s.flags == 0x8000)
    {
        user_paths(raw, f)
    } else {
        None
    };
    let names_supported = if ordinary {
        paths.is_some()
    } else {
        path(raw, f).is_some() && f.hard_link_count == 1
    };
    let system_volume_information = paths.as_ref().is_some_and(|paths| {
        paths.iter().any(|path| {
            path.first()
                .is_some_and(|name| name.eq_ignore_ascii_case("System Volume Information"))
        })
    });
    let descriptor = raw.security_reconciliation.as_ref().and_then(|s| {
        let binding = s.bindings.iter().find(|b| {
            b.record_number == f.record_number && b.sequence_number == f.sequence_number
        })?;
        s.descriptors
            .iter()
            .find(|d| d.descriptor.sha256 == binding.descriptor_sha256)
    });
    user_issues_with_context(
        f,
        ordinary,
        &raw.geometry,
        names_supported,
        system_volume_information,
        descriptor,
        None,
        n2r_win32::stream_layout::MAX_STREAMS,
        |stream| {
            crate::ntfs_attestation::source_stream_evidence_valid(raw, f, stream).unwrap_or(false)
        },
    )
}

/// Shared per-object preservation policy. The caller supplies already selected
/// path/security/source evidence; this function never invents an inventory or
/// grants admission from those diagnostic facts.
pub(crate) fn user_issues_with_context(
    f: &FileInventory,
    ordinary: bool,
    geometry: &ntfs::NtfsGeometry,
    names_supported: bool,
    system_volume_information: bool,
    descriptor: Option<&ntfs_security::DescriptorRecord>,
    descriptor_maximum: Option<u64>,
    maximum_streams: usize,
    source_evidence_valid: impl FnMut(&ntfs::StreamInventory) -> bool,
) -> Vec<String> {
    user_issues_with_context_alias_scope(
        f,
        ordinary,
        geometry,
        names_supported,
        system_volume_information,
        descriptor,
        descriptor_maximum,
        maximum_streams,
        false,
        false,
        false,
        false,
        source_evidence_valid,
    )
}

/// What to do about 8.3 short names on a data volume. ReFS has none, and
/// Windows has the tool that removes them.
pub const SHORT_NAME_REMEDY: &str = "remove the volume's short names with `fsutil 8dot3name strip /s /f <drive>:\\` and turn their creation off with `fsutil 8dot3name set <drive>: 1`, then convert (a program that stored a path in its short form will no longer find it). Or convert without `--short-names refuse` (the default, or `--short-names drop`), which leaves the short names behind and keeps a list of them";

/// Whether `path` is below the immediate folders of System Volume
/// Information.
fn below_system_folders(path: &[String]) -> bool {
    path.len() > 2
        && path[0].eq_ignore_ascii_case(n2r_win32::plain_ledger::SYSTEM_VOLUME_INFORMATION)
}

/// Whether a data volume's conversion carries an object with these names
/// over. Of System Volume Information it makes that folder, its own files
/// and the folders directly below it
/// (`shadow_native::private_tree::system_payloads`); an object below those
/// folders (a chkdsk log, Data Deduplication's chunk store) is Windows' own
/// and is not carried over (`system_volume_information_not_carried`): it is
/// recorded in the run's records and left out of the new tree. Nothing
/// outside that folder is affected.
///
/// `Ok(true)`: every name is below those folders, and the object is not
/// carried. `Ok(false)`: none is. An object with names on both sides (a
/// hard link out of them) cannot be half carried, and is refused by name.
pub(crate) fn system_not_carried(
    paths: &[Vec<String>],
    file: &FileInventory,
) -> std::result::Result<bool, String> {
    let below = paths
        .iter()
        .filter(|path| below_system_folders(path))
        .count();
    match below {
        0 => Ok(false),
        n if n == paths.len() => Ok(true),
        _ => Err(format!(
            "it has names below the folders of System Volume Information, which are not carried over, and names elsewhere (MFT record {}: {}): it cannot be carried in part. Remove the hard links that leave that folder, and convert then",
            file.record_number,
            paths
                .iter()
                .map(|path| format!("\\{}", path.join("\\")))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Data Deduplication's chunk store, below System Volume Information\Dedup,
/// is not carried over only where no file of the volume needs it: where
/// every deduplicated file is made plain (`dedup_rehydrated`). Otherwise
/// such an object is refused by name, with the remedy. `deduplicated_remain`
/// says whether a deduplicated file that is not made plain is on the
/// volume; it is asked only of an object of the chunk store.
pub(crate) fn chunk_store_issue(
    paths: &[Vec<String>],
    file: &FileInventory,
    deduplicated_remain: impl FnOnce() -> Result<bool>,
) -> Result<Option<String>> {
    let Some(store) = paths
        .iter()
        .find(|path| below_system_folders(path) && path[1].eq_ignore_ascii_case("Dedup"))
    else {
        return Ok(None);
    };
    if !deduplicated_remain()? {
        return Ok(None);
    }
    Ok(Some(format!(
        "it is \\{} (MFT record {}), in Data Deduplication's chunk store, which files of this volume that are not made plain still need. Convert from a Windows Server that has Data Deduplication and agree to their list, or rehydrate the volume first with `Start-DedupJob -Type Unoptimization -Volume <drive>:`, then `Disable-DedupVolume -Volume <drive>:`, and convert then",
        store.join("\\"),
        file.record_number,
    )))
}

/// Why an object is refused for attributes the converter does not carry over.
pub(crate) fn attributes_not_carried(bits: u32) -> String {
    format!(
        "it has file attributes the converter does not carry over: {}",
        file_attribute_names(bits)
    )
}

/// The names of Win32 file-attribute bits, for a refusal.
pub fn file_attribute_names(bits: u32) -> String {
    const NAMES: [(u32, &str); 14] = [
        (0x40, "DEVICE"),
        (0x80, "NORMAL"),
        (0x100, "TEMPORARY"),
        (0x200, "SPARSE_FILE"),
        (0x400, "REPARSE_POINT"),
        (0x800, "COMPRESSED"),
        (0x1000, "OFFLINE"),
        (0x4000, "ENCRYPTED (decrypt the file with `cipher /d`)"),
        (0x8000, "INTEGRITY_STREAM"),
        (0x2_0000, "NO_SCRUB_DATA"),
        (0x4_0000, "RECALL_ON_OPEN"),
        (0x8_0000, "PINNED"),
        (0x10_0000, "UNPINNED"),
        (0x40_0000, "RECALL_ON_DATA_ACCESS"),
    ];
    let mut names: Vec<String> = NAMES
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, name)| (*name).to_owned())
        .collect();
    let unnamed = NAMES.iter().fold(bits, |rest, (bit, _)| rest & !bit);
    if unnamed != 0 {
        names.push(format!("{unnamed:#x}"));
    }
    names.join(", ")
}

/// Whether named data streams on directories are carried over: each is
/// made as the same named stream of the same directory on the new volume,
/// with its data, so the listing stays identical. ReFS 3.14 takes a named
/// stream on a directory (`dir:stream`; seen on the host's ReFS volume, a
/// 1 MiB one included), and the planner, the constructor, the supply and
/// the read-back carry them as they carry a file's. On since the lab's
/// `dirstream` cases converted with identical listings and passed their
/// acceptance (`ds3-dirstream-minimal`, `ds3-dirstream-lived-in`: a
/// directory with a 31-byte stream, and one with a stream of 1,115,200
/// bytes that ends inside a cluster). The root directory's streams, a
/// reparse directory's, and those that are not plain stay refused
/// ([`directory_stream_issue`]). Turned off, every directory with a named
/// stream is refused by name again ([`DIRECTORY_STREAM_REFUSAL`]).
pub const DIRECTORY_STREAMS_CARRIED: bool = true;

/// See [`DIRECTORY_STREAMS_CARRIED`]; a function, so that the paths it
/// guards are compiled and tested either way.
pub(crate) fn directory_streams_carried() -> bool {
    DIRECTORY_STREAMS_CARRIED
}

/// The refusal of a directory with a named data stream while they are not
/// carried over.
pub const DIRECTORY_STREAM_REFUSAL: &str = "it is a directory with a named data stream, which the converter does not carry over: remove the stream before converting";

/// The refusal of a named data stream on the volume's root directory, which
/// is not carried over even where other directories' streams are.
pub const ROOT_STREAM_REFUSAL: &str = "it is the root directory, and it has a named data stream, which the converter does not carry over on the root: remove the stream before converting";

/// Why a directory's named data streams cannot be carried over, if they
/// cannot: every one has to be named, plain (not encrypted, compressed or
/// sparse), on an ordinary directory that is not a reparse point, and
/// within what a file's named streams are held to.
pub(crate) fn directory_stream_issue(
    f: &FileInventory,
    ordinary: bool,
    reparse_point: bool,
    maximum_streams: usize,
    carried: bool,
    mut source_evidence_valid: impl FnMut(&ntfs::StreamInventory) -> bool,
) -> Option<String> {
    if !f.is_directory || f.streams.is_empty() {
        return None;
    }
    if !carried {
        return Some(DIRECTORY_STREAM_REFUSAL.into());
    }
    // The new root is made by Windows when it formats the volume, and is
    // never made beside its streams; the lab has not shown one carried.
    if f.record_number == 5 {
        return Some(ROOT_STREAM_REFUSAL.into());
    }
    let mut exact_names = BTreeSet::new();
    let mut folded_names = BTreeSet::new();
    let carried = ordinary
        && !reparse_point
        && f.streams.len() <= maximum_streams
        && f.streams.iter().all(|s| {
            !s.name_utf16.is_empty()
                && valid_named_stream_name(&s.name_utf16)
                && exact_names.insert(s.name_utf16.clone())
                && String::from_utf16(&s.name_utf16)
                    .is_ok_and(|name| folded_names.insert(name.to_uppercase()))
                && s.flags == 0
                && s.initialized_size <= s.logical_size
                && source_evidence_valid(s)
        });
    (!carried).then(|| {
        "it is a directory with a named data stream that the converter does not carry over (an unnamed one, one that is encrypted, compressed or sparse, one on a reparse point, or names outside what it handles)"
            .into()
    })
}

/// What an attribute the converter refuses is, where that says more than
/// its type number.
fn attribute_meaning(file: &FileInventory, attribute: &ntfs::AttributeInventory) -> &'static str {
    if attribute.flags & 0x4000 != 0 {
        " (the data is encrypted with EFS: decrypt the file with `cipher /d`, or move it off the volume)"
    } else if attribute.type_code == 0x40 {
        " (an object ID that the volume's object-ID index does not account for)"
    } else if attribute.type_code == 0x100 {
        " (a logged utility stream: EFS keys or transaction data)"
    } else if attribute.type_code == 0x80 && file.is_directory {
        " (a named data stream on a directory)"
    } else {
        ""
    }
}

/// Why one of the object's own names is not carried over, if one is not: a
/// name the raw volume holds and neither file system takes (another system
/// can write one to NTFS). The construction of the new tree holds every
/// component of a path to the same rule, once the volume is frozen; said
/// here, the check before the freeze says it too. A name of a folder above
/// the object is that folder's own, and an 8.3 short name is not carried
/// over as a name. The root's name is `.`.
fn name_refusal(f: &FileInventory) -> Option<String> {
    if f.record_number == 5 {
        return None;
    }
    f.names.iter().filter(|n| n.namespace != 2).find_map(|n| {
        let name = String::from_utf16(&n.name_utf16).ok()?;
        (!n2r_win32::shadow_names::valid_unicode_component(&name)).then(|| {
            format!(
                "it has {} ({name:?}), which the converter does not carry over: rename it",
                n2r_win32::shadow_names::component_refusal(&name)
            )
        })
    })
}

/// Why an object's stored times cannot be given to the new object, if one
/// cannot: Windows takes a zero in `FILE_BASIC_INFO` as "leave this time as
/// it is", and nothing above the signed range as a time.
pub(crate) fn stored_time_refusal(si: &ntfs::StandardInformation) -> Option<String> {
    [
        ("creation time", si.creation_time, "CreationTime"),
        ("last access time", si.access_time, "LastAccessTime"),
        ("last write time", si.modification_time, "LastWriteTime"),
        // Windows sets this one itself, with any change to the others.
        ("change time", si.mft_change_time, "LastWriteTime"),
    ]
    .into_iter()
    .find(|(_, time, _)| *time == 0 || *time >= i64::MAX as u64)
    .map(|(what, time, property)| {
        format!(
            "its {what} is not one a new file can be given (the stored value is {time:#x}): set it, for example with PowerShell's `(Get-Item -Force -LiteralPath <path>).{property} = Get-Date`"
        )
    })
}

/// The true alias scope is supplied only after a held WindowsAliasDomain has
/// conserved this record's DOS paths. Ordinary data callers use the wrapper.
pub(crate) fn user_issues_with_context_alias_scope(
    f: &FileInventory,
    ordinary: bool,
    geometry: &ntfs::NtfsGeometry,
    names_supported: bool,
    system_volume_information: bool,
    descriptor: Option<&ntfs_security::DescriptorRecord>,
    descriptor_maximum: Option<u64>,
    maximum_streams: usize,
    windows_alias_paths_preserved: bool,
    default_storage_hint_normalization: bool,
    verified_windows_txf_metadata: bool,
    verified_windows_object_id_disposition: bool,
    mut source_evidence_valid: impl FnMut(&ntfs::StreamInventory) -> bool,
) -> Vec<String> {
    let mut issues = vec![];
    if f.metadata_role_issue.is_some()
        || !matches!(
            f.metadata_role,
            MetadataRole::OutsideExtendCandidate | MetadataRole::ReservedSystemRecord
        )
        || (f.record_number < 16 && f.record_number != 5)
    {
        issues.push(
            "it is an NTFS-internal object in a state the converter does not take over".into(),
        );
    }
    if ordinary {
        issues.extend(name_refusal(f));
        issues.extend(
            f.standard_information
                .as_ref()
                .and_then(stored_time_refusal),
        );
    }
    let ea_supported = ordinary && crate::ntfs_extended_attributes::file_set(f).is_ok();
    let reparse = if ordinary {
        crate::ntfs_reparse::file_point(f).ok().flatten()
    } else {
        None
    };
    if let Some(point) = reparse
        .as_ref()
        .filter(|point| point.tag() == n2r_win32::reparse_layout::IO_REPARSE_TAG_WOF)
    {
        // A file WOF keeps compressed is never recreated as such. A data
        // volume's is made a plain file once its list is agreed
        // (`wof_expanded`); anywhere else, or of another shape, it is
        // refused by name, with the remedy.
        if !(ordinary && crate::plain_projection::wof_taken(f)) {
            issues.push(format!(
                "it is a file WOF keeps compressed{}",
                n2r_win32::reparse_layout::unsupported_tag_meaning(point.tag())
            ));
        }
    } else if let Some((point, family)) = reparse.as_ref().and_then(|point| {
        n2r_win32::plain_ledger::PlaceholderFamily::of_tag(point.tag())
            .map(|family| (point, family))
    }) {
        // A provider's placeholder (cloud files, ProjFS) is never recreated
        // as such. A data volume's is made a plain file once its list is
        // agreed (`cloud_placeholder_plain`, `projfs_placeholder_plain`);
        // anywhere else, or of another shape, it is refused by name, with
        // the remedy.
        if !(ordinary && crate::plain_projection::placeholder_taken(f)) {
            issues.push(format!(
                "it is a {} placeholder{}",
                family.name(),
                n2r_win32::reparse_layout::unsupported_tag_meaning(point.tag())
            ));
        }
    } else if let Some(point) = reparse
        .as_ref()
        .filter(|point| point.tag() == n2r_win32::reparse_layout::IO_REPARSE_TAG_DEDUP)
    {
        // A deduplicated file is never recreated as such: a data volume's is
        // made a plain file from what the dedup filter reads, once its list is
        // agreed (`dedup_rehydrated`), where this Windows has the filter.
        if !(ordinary && crate::plain_projection::dedup_taken(f)) {
            issues.push(
                if crate::plain_projection::dedup_file(f)
                    .ok()
                    .flatten()
                    .is_some()
                    && !crate::plain_projection::dedup_readable()
                {
                    format!(
                        "it is a file Data Deduplication has optimized, and {}",
                        crate::plain_projection::DEDUP_FILTER_REMEDY
                    )
                } else {
                    format!(
                        "it is a file Data Deduplication has optimized{}",
                        n2r_win32::reparse_layout::unsupported_tag_meaning(point.tag())
                    )
                },
            );
        }
    } else if let Some(point) = reparse
        .as_ref()
        .filter(|point| point.tag() == n2r_win32::reparse_layout::IO_REPARSE_TAG_SIS)
    {
        // A Single Instance Storage link is never recreated as such. A data
        // volume's, of the one shape read exactly, is made a plain file from
        // its common store file once its list is agreed (`sis_expanded`);
        // anywhere else, or of another shape, it is refused by name.
        if !(ordinary && crate::plain_projection::sis_taken(f)) {
            issues.push(format!(
                "it is a Single Instance Storage link{}",
                n2r_win32::reparse_layout::unsupported_tag_meaning(point.tag())
            ));
        }
    } else if let Some(point) = &reparse {
        if (point.tag() == 0xa0000003 && !f.is_directory)
            || (!f.is_directory && (f.streams.len() != 1 || f.streams[0].logical_size != 0))
            // Extended attributes beside a reparse point are what the
            // Windows Subsystem for Linux keeps owner and mode in; with any
            // other kind of point they are not something Windows makes, but
            // for the kernel's own (code integrity's caches, App Control's
            // origin claims on a link run as a program: rustup's), which a
            // Windows volume's projection leaves behind as it does for any
            // file. What is left is what counts.
            || (!n2r_win32::reparse_layout::is_wsl_tag(point.tag())
                && if windows_alias_paths_preserved {
                    crate::ntfs_extended_attributes::windows_target_projection(f)
                        .map_or(true, |(target, _)| !target.is_empty())
                } else {
                    crate::ntfs_extended_attributes::file_set(f).is_ok_and(|ea| !ea.is_empty())
                })
        {
            issues.push(
                "its reparse point is of a kind the converter does not recreate, or comes with data or extended attributes".into(),
            );
        }
    }
    let short_name = f.names.iter().find(|n| n.namespace == 2);
    // A short name is no issue where it is dealt with: a Windows volume's
    // becomes a link, and a run asked to drop them lists it in its records.
    let short_names_accounted =
        windows_alias_paths_preserved || crate::short_name_disposition::dropped();
    if let (false, Some(name)) = (short_names_accounted, short_name) {
        issues.push(format!(
            "it has an 8.3 short name ({}), which ReFS does not have: {}",
            String::from_utf16_lossy(&name.name_utf16),
            SHORT_NAME_REMEDY
        ));
    } else if !names_supported {
        issues.push(
            "its name, or the set of names it has, is one the converter does not recreate (a name that is not valid UTF-16, or a directory with more than one name)"
                .into(),
        );
    }
    // An EFS object this run makes plain: its encrypted DATA and its $EFS
    // attribute are what the plain copy stands for.
    let efs_plain = ordinary && crate::plain_projection::efs_taken(f);
    // A sync root's folder made plain: the Cloud Files API's own stream on
    // it is left off, and declared so in the ledger.
    let cloud_folder = ordinary && f.is_directory && crate::plain_projection::placeholder_taken(f);
    let unsupported_attribute = f.attributes.iter().find(|a| {
        if efs_plain && crate::plain_projection::efs_attribute(a) {
            return false;
        }
        if cloud_folder
            && a.type_code == 0x80
            && String::from_utf16(&a.name_utf16)
                .is_ok_and(|name| n2r_win32::plain_ledger::is_cloud_private_stream(&name))
        {
            return false;
        }
        let plain =
            matches!(a.type_code, 0x10 | 0x30 | 0x50) && a.name_utf16.is_empty() && a.resident;
        let data = a.type_code == 0x80
            && if f.is_directory {
                // A directory's named streams, checked as streams below.
                directory_streams_carried() && ordinary && valid_named_stream_name(&a.name_utf16)
            } else {
                a.name_utf16.is_empty() || (ordinary && valid_named_stream_name(&a.name_utf16))
            };
        let index = f.is_directory
            && matches!(a.type_code, 0x90 | 0xa0 | 0xb0)
            && ntfs_namespace::is_i30(&a.name_utf16);
        let root_txf = f.record_number == 5 && f.is_directory && recognized_root_txf(a);
        let windows_txf = windows_alias_paths_preserved
            && verified_windows_txf_metadata
            && recognized_root_txf(a);
        // An object ID that its route has accounted for and does not carry
        // over: a Windows volume's by what Windows answered for it, a data
        // volume's by its own index.
        let windows_object_id = verified_windows_object_id_disposition
            && a.type_code == 0x40
            && a.name_utf16.is_empty()
            && a.resident
            && a.flags == 0
            && a.logical_size == 16
            && a.initialized_size == 16
            && a.allocated_size == 16
            && a.lowest_vcn == 0
            && a.compression_unit == 0
            && a.extents.is_empty();
        #[cfg(windows)]
        let default_storage_hint = windows_alias_paths_preserved
            && default_storage_hint_normalization
            && crate::ntfs_storage_class::recognized_default(a);
        #[cfg(not(windows))]
        let default_storage_hint = {
            let _ = default_storage_hint_normalization;
            false
        };
        let ea = ea_supported && matches!(a.type_code, 0xd0 | 0xe0) && a.name_utf16.is_empty();
        let point = reparse.is_some() && a.type_code == 0xc0 && a.name_utf16.is_empty();
        let sparse_data = ordinary
            && data
            && !f.is_directory
            && crate::ntfs_inspect::sparse_data_supported(a, geometry.cluster_size);
        let compressed_data = ordinary
            && data
            && !f.is_directory
            && crate::ntfs_compression::is_lznt1(a.flags)
            && crate::ntfs_compression::supported(a, geometry).is_ok();
        // Resident I30 compression is an inheritance policy marker; the
        // index value still passes the complete raw namespace parser.
        let compressed_directory_policy = ordinary
            && index
            && a.type_code == 0x90
            && a.resident
            && a.flags == 1
            && a.compression_unit == 0
            && a.extents.is_empty()
            && f.standard_information
                .as_ref()
                .is_some_and(|si| si.file_attributes & 0x800 != 0);
        !(plain
            || data
            || index
            || root_txf
            || windows_txf
            || windows_object_id
            || ea
            || point
            || default_storage_hint)
            || ((a.flags != 0 || a.compression_unit != 0)
                && !sparse_data
                && !compressed_data
                && !compressed_directory_policy)
            || a.lowest_vcn != 0
    });
    if f.base_file_reference != 0 {
        issues.push("unsupported or unassembled attribute semantics: an extension record".into());
    } else if let Some(a) = unsupported_attribute {
        issues.push(format!(
            "unsupported or unassembled attribute semantics: attribute type {:#x} {:?}, {}, flags {:#x}, compression unit {}, lowest VCN {}{}",
            a.type_code,
            String::from_utf16_lossy(&a.name_utf16),
            if a.resident { "resident" } else { "nonresident" },
            a.flags,
            a.compression_unit,
            a.lowest_vcn,
            attribute_meaning(f, a)
        ));
    }
    if f.record_number == 5
        && f.attributes
            .iter()
            .filter(|attribute| {
                attribute.type_code == 0x100
                    && attribute.name_utf16 == [36, 84, 88, 70, 95, 68, 65, 84, 65]
            })
            .count()
            > 1
    {
        issues.push("duplicate root transaction metadata".into());
    }
    let has_sparse = f
        .streams
        .iter()
        .any(|s| crate::ntfs_inspect::marked_sparse(s.flags));
    let has_verified_eas = ordinary && crate::ntfs_attestation::has_verified_nonempty_eas(f);
    let carried_attributes = 0x2027
        | if reparse.is_some() { 0x400 } else { 0 }
        | if has_sparse && !f.is_directory {
            0x200
        } else {
            0
        }
        | if has_verified_eas { 0x40000 } else { 0 }
        | if ordinary { 0x800 } else { 0 }
        // TEMPORARY and OFFLINE, which a data-volume run takes off the
        // object once the user agrees to the list that names it
        // (`plain_projection`, `plain_consent`). Refused everywhere else.
        | if ordinary {
            crate::plain_projection::admitted_attributes(reparse.is_some())
        } else {
            0
        }
        | if efs_plain { n2r_win32::plain_ledger::ENCRYPTED } else { 0 }
        // A cloud placeholder made plain: the provider's pin and recall
        // marks and OFFLINE, which the new object is made without.
        | if ordinary && crate::plain_projection::placeholder_taken(f) {
            crate::plain_projection::PLACEHOLDER_CLEARED
        } else {
            0
        };
    match crate::ntfs_file_attributes::project_user(f) {
        Ok(attributes) if attributes.source_attributes & !carried_attributes == 0 => {}
        Ok(attributes) => issues.push(attributes_not_carried(
            attributes.source_attributes & !carried_attributes,
        )),
        Err(error) => issues.push(format!(
            "its standard information is not in a form the converter reads: {error:#}"
        )),
    }
    match descriptor {
        Some(record) if ordinary => {
            let validated = hex::decode(&record.descriptor.relative_hex)
                .ok()
                .and_then(|bytes| {
                    if let Some(maximum) = descriptor_maximum {
                        n2r_win32::security_descriptor::validate_with_limit(&bytes, maximum).ok()
                    } else {
                        n2r_win32::security_descriptor::validate(&bytes).ok()
                    }
                });
            if validated.is_none() {
                issues.push(
                    "its security descriptor cannot be set on the target as it is (larger than one object's working memory, or with an entry type Windows does not take back)"
                        .into(),
                );
            }
        }
        Some(record) if record.descriptor.sacl.state == ntfs_security::AclState::Absent => (),
        _ => issues.push("initial preservation profile requires verified SACL absence".into()),
    }
    if f.streams.iter().any(|stream| !stream.name_utf16.is_empty()) && system_volume_information {
        issues.push("named streams on System Volume Information objects require a separate system-payload implementation".into());
    }
    if has_sparse {
        if system_volume_information {
            issues.push(
                "sparse system-managed streams require a separate system-payload implementation"
                    .into(),
            );
        }
    }
    if f.is_directory {
        // A cloud folder made plain has no named stream but the Cloud Files
        // API's own, which is left off it (a declared drop), not carried.
        if cloud_folder {
        } else if let Some(issue) = directory_stream_issue(
            f,
            ordinary,
            reparse.is_some(),
            maximum_streams,
            directory_streams_carried(),
            &mut source_evidence_valid,
        ) {
            issues.push(issue);
        }
    } else {
        let mut exact_names = BTreeSet::new();
        let mut folded_names = BTreeSet::new();
        let stream_names_valid = !f.streams.is_empty()
            && f.streams.len() <= maximum_streams
            && f.streams.iter().filter(|s| s.name_utf16.is_empty()).count() == 1
            && f.streams.iter().all(|s| {
                (s.name_utf16.is_empty() || (ordinary && valid_named_stream_name(&s.name_utf16)))
                    && exact_names.insert(s.name_utf16.clone())
                    && String::from_utf16(&s.name_utf16)
                        .is_ok_and(|name| folded_names.insert(name.to_uppercase()))
            });
        // An EFS file made plain is supplied from its decrypted copy.
        let efs_plain = ordinary && crate::plain_projection::efs_taken(f);
        if !stream_names_valid
            || (!ordinary && f.streams.len() != 1)
            || f.streams.iter().any(|s| {
                !efs_plain
                    && ((!ordinary && !s.name_utf16.is_empty())
                        || (s.flags != 0
                            && !(ordinary && s.flags == 0x8000)
                            && !(ordinary
                                && compressed_stream_supported_with_geometry(geometry, f, s)))
                        || s.initialized_size > s.logical_size
                        || (!ordinary
                            && (s.resident
                                || s.logical_size == 0
                                || !s.logical_size.is_multiple_of(65536)
                                || s.logical_size != s.initialized_size
                                || s.logical_size != s.allocated_size
                                || s.extents.len() != 1
                                || s.extents[0].logical_offset != 0
                                || s.extents[0].physical_offset.is_none()
                                || s.extents[0].length != s.logical_size))
                        || !source_evidence_valid(s))
            })
        {
            issues.push(
                "one of its data streams is stored in a form the converter does not read (encrypted, or compressed, sparse or named outside what it handles)"
                    .into(),
            );
        }
    }
    issues
}
/// Recompute this decision from pinned raw/native evidence. The CLI does not
/// deserialize a previously successful decision as authority.
pub fn assess(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
) -> Assessment {
    assess_with_backups(raw, comparison, native_schema, None)
}
pub fn assess_with_backups(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
) -> Assessment {
    assess_source_view(raw, comparison, native_schema, backups, None)
}
pub fn assess_ordinary_with_backups(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
) -> Assessment {
    assess_ordinary_with_resource_profile(
        raw,
        comparison,
        native_schema,
        backups,
        ResourceProfile::AlphaV1,
    )
}
/// Resource opt-in changes only bounded diagnostics. It does not supply the
/// matching complete native/target evidence needed for source admission.
pub fn assess_ordinary_with_resource_profile(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
    resources: ResourceProfile,
) -> Assessment {
    assess_source_view_profile(
        raw,
        comparison,
        native_schema,
        backups,
        None,
        true,
        resources,
    )
}
/// The opaque live observer is the only caller supplying a frozen-bound view.
/// Replay diagnostics cannot remove strict native object refusals.
pub(crate) fn assess_source_view(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
    source_view: Option<crate::ntfs_source_view::Analysis>,
) -> Assessment {
    assess_source_view_profile(
        raw,
        comparison,
        native_schema,
        backups,
        source_view,
        false,
        ResourceProfile::AlphaV1,
    )
}
pub(crate) fn assess_ordinary_source_view(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
    source_view: Option<crate::ntfs_source_view::Analysis>,
) -> Assessment {
    assess_ordinary_source_view_with_resources(
        raw,
        comparison,
        native_schema,
        backups,
        source_view,
        ResourceProfile::AlphaV1,
    )
}
pub(crate) fn assess_ordinary_source_view_with_resources(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
    source_view: Option<crate::ntfs_source_view::Analysis>,
    resources: ResourceProfile,
) -> Assessment {
    assess_source_view_profile(
        raw,
        comparison,
        native_schema,
        backups,
        source_view,
        true,
        resources,
    )
}
fn assess_source_view_profile(
    raw: &ntfs::NtfsInspection,
    comparison: &Comparison,
    native_schema: u32,
    backups: Option<&crate::ntfs_backup::VerifiedBackups>,
    source_view: Option<crate::ntfs_source_view::Analysis>,
    ordinary: bool,
    resources: ResourceProfile,
) -> Assessment {
    let limits = resources.limits();
    let path_index_valid = has_unique_sorted_records(raw);
    let backups = backups.filter(|b| b.binds(raw));
    let view_is_live = source_view
        .as_ref()
        .is_some_and(|v| v.binds_live(&comparison.source_inspection_sha256));
    let mut objects = vec![];
    let mut files = 0;
    let mut directories = 0;
    let mut bytes = 0u64;
    let mut data_streams = 0usize;
    for f in &raw.files {
        let internal = internal_role(raw, f);
        let (disposition, role, mut issues) = if let Some(role) = internal {
            (Disposition::RecognizedFilesystemInternal, role, vec![])
        } else if f.record_number == 5 || f.metadata_role == MetadataRole::OutsideExtendCandidate {
            if f.is_directory {
                directories += 1;
            } else {
                files += 1;
            }
            bytes = f
                .streams
                .iter()
                .try_fold(bytes, |sum, s| sum.checked_add(s.logical_size))
                .unwrap_or(u64::MAX);
            data_streams = data_streams
                .checked_add(f.streams.len())
                .unwrap_or(usize::MAX);
            let issues = if ordinary {
                ordinary_user_issues(raw, f)
            } else {
                user_issues(raw, f)
            };
            let disposition = if issues.is_empty() {
                Disposition::PreserveSupportedUserSemantics
            } else {
                Disposition::Reject
            };
            (disposition, "user_namespace".into(), issues)
        } else {
            (
                Disposition::Reject,
                "unresolved_internal_object".into(),
                vec!["no verified filesystem-internal role/replacement policy".into()],
            )
        };
        if disposition != Disposition::RecognizedFilesystemInternal {
            let view = source_view.as_ref().filter(|_| view_is_live).and_then(|v| {
                v.objects.iter().find(|o| {
                    o.record_number == f.record_number && o.sequence_number == f.sequence_number
                })
            });
            match comparison.files.iter().find(|o| {
                o.record_number == f.record_number && o.sequence_number == f.sequence_number
            }) {
                Some(o) if o.matched || view.is_some_and(|v| v.metadata.matched) => (),
                Some(o) => issues.extend(o.issues.iter().map(|s| format!("native metadata: {s}"))),
                None => issues.push("native metadata identity missing".into()),
            }
            if !comparison.native_logical_data.as_ref().is_some_and(|d| {
                d.audit.matched
                    && d.files.iter().any(|o| {
                        o.record_number == f.record_number
                            && o.sequence_number == f.sequence_number
                            && o.all_requested_stream_evidence_matched
                            && o.check.matched
                    })
            }) {
                issues.push("native logical-data evidence missing or mismatched".into());
            }
            if !comparison.native_streams.as_ref().is_some_and(|s| {
                s.files.iter().any(|o| {
                    o.record_number == f.record_number
                        && o.sequence_number == f.sequence_number
                        && o.check.matched
                })
            }) {
                issues.push("native stream ownership evidence missing or mismatched".into());
            }
            if f.is_directory
                && !comparison.native_namespace.as_ref().is_some_and(|n| {
                    n.directories.iter().any(|o| {
                        o.record_number == f.record_number
                            && o.sequence_number == f.sequence_number
                            && o.check.matched
                    })
                })
                && !view
                    .and_then(|v| v.directory.as_ref())
                    .is_some_and(|d| d.check.matched)
            {
                issues.push("native directory completeness is unresolved".into());
            }
        }
        objects.push(ObjectDecision {
            record_number: f.record_number,
            sequence_number: f.sequence_number,
            disposition: if !issues.is_empty()
                && disposition != Disposition::RecognizedFilesystemInternal
            {
                Disposition::Reject
            } else {
                disposition
            },
            role,
            issues,
        });
    }
    let directory_case_admission = directory_case_admission(raw, comparison, None);
    let mut gates = vec![];
    let mut gate = |code: &str, satisfied: bool, detail: &str| {
        gates.push(Gate {
            code: code.into(),
            satisfied,
            detail: detail.into(),
        })
    };
    let raw_ids: BTreeSet<_> = raw
        .files
        .iter()
        .map(|f| (f.record_number, f.sequence_number))
        .collect();
    let native_ids: BTreeSet<_> = comparison
        .files
        .iter()
        .map(|f| (f.record_number, f.sequence_number))
        .collect();
    gate(
        "native_identity_coverage",
        raw_ids.len() == raw.files.len()
            && native_ids.len() == comparison.files.len()
            && raw_ids == native_ids,
        "missing, duplicate or unexpected native file identities prevent admission",
    );
    gate(
        "geometry",
        resources.supports_source_geometry(&raw.geometry),
        "source geometry must match the selected resource profile; target allocation units remain 4 KiB",
    );
    gate(
        "clean_volume",
        raw.dirty == Some(false)
            && raw.volume_flags.is_some_and(|flags| flags & 1 == 0)
            && crate::ntfs_version::reads_text(raw.volume_version.as_deref()),
        "require NTFS 1.2, 3.0 or 3.1 and a clear on-disk $Volume dirty bit; independent native dirty-state observations are bound by the separate live transaction_freeze gate",
    );
    gate(
        "volume_policy_flags",
        raw.volume_flags == Some(0),
        "nonzero NTFS policy flags require independent native meaning and preservation evidence; 0x0080 is observed on clean Windows 11 lab volumes",
    );
    gate(
        "raw_allocation",
        raw.allocation_reconciliation
            .as_ref()
            .is_some_and(|a| a.status == ntfs::AllocationReconciliationStatus::ConsistentRawModel),
        "every supplied attribute interval and allocation bitmap must reconcile",
    );
    gate(
        "raw_mft_record_coverage",
        path_index_valid && ntfs::validate_record_coverage(raw).is_ok(),
        "canonical files must be uniquely ordered and every allocated physical record must be a canonical file or a uniquely bound extension",
    );
    gate(
        "raw_namespace",
        raw.namespace_reconciliation
            .as_ref()
            .is_some_and(|n| n.status == ntfs_namespace::Status::ConsistentRawModel),
        "all raw indexes, names, references and reachability must reconcile",
    );
    gate(
        "raw_security",
        raw.security_reconciliation
            .as_ref()
            .is_some_and(|s| s.status == ntfs_security::Status::ConsistentRawModel),
        "all stored security descriptors and object bindings must resolve",
    );
    gate(
        "native_profile",
        (matches!(native_schema, 5..=7)
            || (native_schema == 13 && resources.native_profile().is_none()))
            && comparison.native_namespace.is_some()
            && comparison.native_logical_data.is_some(),
        "older replay reports do not supply complete native namespace/logical-data evidence",
    );
    gate(
        "native_volume_allocation",
        comparison
            .native_streams
            .as_ref()
            .is_some_and(|s| s.bitmap.matched),
        "the full native bitmap must match; per-user stream checks also bind the physical retrieval base",
    );
    if matches!(native_schema, 13 | 14) {
        gate(
            "native_directory_case_sensitivity",
            directory_case_admission
                .as_ref()
                .is_some_and(|scope| scope.all_required_directories_case_insensitive),
            "every raw directory requires actual stable zero case flags until exact independently validated internal replacements are bound; role recognition alone cannot narrow the case obligation",
        );
    }
    gate(
        "objects",
        !objects.is_empty() && objects.iter().all(|o| o.disposition != Disposition::Reject),
        "every allocated object needs an explicit supported or recognized-internal disposition",
    );
    gate(
        "resource_limits",
        files > 0
            && files <= limits.maximum_files
            && directories <= limits.maximum_directories
            && files
                .checked_add(directories)
                .is_some_and(|n| n <= resources.maximum_objects())
            && data_streams <= MAX_DATA_STREAMS
            && bytes <= limits.maximum_logical_bytes,
        "limit ordinary files/directories, 16,384 total DATA streams and logical bytes; no automatic budget widening",
    );
    gate(
        "source_backups",
        backups.is_some(),
        "verify the backup boot sector and all four mirrored MFT records through actual source reads",
    );
    gate(
        "log_restart_pages",
        false,
        "read and reconcile both $LogFile restart pages from the frozen device; clean flags alone do not prove complete log recovery",
    );
    let unresolved = unresolved_codes(raw, backups.is_some(), false, false, None);
    let internal_txf_count = raw
        .blockers
        .iter()
        .filter(|blocker| accounted_internal_txf_blocker(raw, blocker))
        .count();
    let empty_badclus_count = raw
        .blockers
        .iter()
        .filter(|blocker| accounted_empty_badclus_blocker(raw, blocker))
        .count();
    gate(
        "remaining_inspection_refusals",
        unresolved.is_empty(),
        &format!(
            "unresolved inspection checks: {unresolved:?}; exact internal TxF replacements still pending: {internal_txf_count}; empty internal $BadClus streams accounted: {empty_badclus_count}"
        ),
    );
    gate(
        "internal_replacement_state",
        false,
        "role recognition is not clean log, backup, transaction, quota/object-id or replacement-state validation",
    );
    gate(
        "security_timestamp_preservation",
        false,
        "native security projections and persisted/cache timestamp views need a qualified target round trip",
    );
    gate(
        "frozen_device_basis",
        false,
        "capture and revalidate the actual device after lock/flush and persistent exclusion; a JSON flag is insufficient",
    );
    if resources != ResourceProfile::AlphaV1 {
        gate(
            "native_resource_profile_support",
            false,
            "matching complete live native attestation for this exact source profile is required; target preservation remains a separate gate",
        );
        gate(
            "target_resource_profile_support",
            false,
            "the same resource profile requires actual protected native target preservation before a certificate can issue",
        );
    }
    Assessment {
        schema_version: 1,
        profile: if ordinary {
            resources.ordinary_admission_profile()
        } else {
            PROFILE
        }
        .into(),
        source_inspection_sha256: comparison.source_inspection_sha256.clone(),
        objects,
        gates,
        user_files: files,
        user_directories: directories,
        user_logical_bytes: bytes,
        source_admitted: false,
        certificate_issued: false,
        execution_authorized: false,
        backup_evidence: backups.cloned(),
        source_view,
        directory_case_admission,
    }
}

/// Bind the expanded source profile only to an opaque native observation of
/// the excluded source. Recompute the comparison and projected source view
/// from the actual report and raw inventory; serialized success flags cannot
/// satisfy this gate. Target preservation remains independently required.
#[cfg(windows)]
pub(crate) fn bind_large_native_profile(
    assessment: &mut Assessment,
    raw: &ntfs::NtfsInspection,
    observed: &n2r_win32::GeneralLiveNtfsObservation,
    expected_source_sha256: &str,
    replacements: Option<&BoundInternalReplacements>,
) -> Result<()> {
    use n2r_win32::attestation::ResourceProfile as NativeProfile;

    let native = observed.report();
    let resources = match native.request.resource_profile {
        Some(NativeProfile::ExperimentalLargeTreeV1) => ResourceProfile::ExperimentalLargeTreeV1,
        Some(NativeProfile::ExperimentalStreamingTreeV2) => {
            ResourceProfile::ExperimentalStreamingTreeV2
        }
        Some(NativeProfile::ExperimentalObjectEnvelopeV3(admission)) => {
            ResourceProfile::ExperimentalObjectEnvelopeV3(admission)
        }
        Some(NativeProfile::ResourceBoundedV4(_)) => {
            anyhow::bail!(
                "resource-bounded source admission requires the actual paged native lease"
            )
        }
        None => anyhow::bail!("expanded source profile requires native resource evidence"),
    };
    let inspection = hex::encode(Sha256::digest(serde_json::to_vec(raw)?));
    ensure!(
        assessment.profile == resources.ordinary_admission_profile()
            && assessment.source_inspection_sha256 == inspection
            && matches!(
                (native.schema_version, native.request.schema_version),
                (11, 3) | (12, 4) | (13, 5) | (14, 6)
            )
            && native.request.resource_profile == resources.native_profile()
            && native.request.source_inspection_sha256 == inspection
            && expected_source_sha256.len() == 64
            && expected_source_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && assessment
                .source_view
                .as_ref()
                .is_some_and(|view| view.binds_live_source(&inspection, expected_source_sha256))
            && assessment
                .gates
                .iter()
                .any(|gate| gate.code == "frozen_device_basis" && gate.satisfied),
        "large native resource profile is not bound to the current frozen source"
    );
    native.validate_resources()?;
    let comparison = crate::ntfs_attestation::compare(raw, &inspection, native)?;
    let mut view = crate::ntfs_source_view::diagnose(raw, &inspection, native)?;
    view.bind_frozen_source(expected_source_sha256);
    ensure!(
        serde_json::to_vec(&view)? == serde_json::to_vec(assessment.source_view.as_ref().unwrap())?,
        "large native source-view evidence differs from the live observation"
    );
    let mut fresh = assess_source_view_profile(
        raw,
        &comparison,
        native.schema_version,
        assessment.backup_evidence.as_ref(),
        Some(view),
        true,
        resources,
    );
    bind_directory_case_admission(&mut fresh, raw, &comparison, replacements);
    ensure!(
        serde_json::to_vec(&fresh.directory_case_admission)?
            == serde_json::to_vec(&assessment.directory_case_admission)?,
        "large native directory-case scope differs from the bound replacement proof and fresh raw observations"
    );
    let objects_match =
        serde_json::to_vec(&fresh.objects)? == serde_json::to_vec(&assessment.objects)?;
    let failed_gates: Vec<_> = [
        "native_identity_coverage",
        "native_volume_allocation",
        "native_directory_case_sensitivity",
        "objects",
        "resource_limits",
    ]
    .iter()
    .filter_map(
        |code| match fresh.gates.iter().find(|gate| gate.code == *code) {
            Some(gate) if gate.satisfied => None,
            Some(gate) => Some((*code, gate.detail.as_str())),
            None => Some((*code, "gate absent")),
        },
    )
    .collect();
    let rejected_objects: Vec<_> = fresh
        .objects
        .iter()
        .filter(|object| object.disposition == Disposition::Reject || !object.issues.is_empty())
        .collect();
    let logical_audit = comparison
        .native_logical_data
        .as_ref()
        .map(|data| &data.audit);
    ensure!(
        objects_match
            && failed_gates.is_empty()
            && comparison.native_namespace.is_some()
            && logical_audit.is_some_and(|audit| audit.matched),
        "large native resource evidence does not completely reconcile with source objects: objects_match={objects_match}; failed_gates={failed_gates:?}; namespace_present={}; logical_audit={logical_audit:?}; rejected_objects_total={}; first_rejected_objects={:?}",
        comparison.native_namespace.is_some(),
        rejected_objects.len(),
        &rejected_objects[..rejected_objects.len().min(24)]
    );
    ensure!(
        ["native_profile", "native_resource_profile_support"]
            .iter()
            .all(|code| assessment
                .gates
                .iter()
                .filter(|gate| gate.code == *code && !gate.satisfied)
                .count()
                == 1)
            && [
                "security_timestamp_preservation",
                "target_resource_profile_support"
            ]
            .iter()
            .all(|code| assessment
                .gates
                .iter()
                .filter(|gate| gate.code == *code && !gate.satisfied)
                .count()
                == 1),
        "large native or independent target-preservation gates differ"
    );
    let mut native_gate = false;
    let mut resource_gate = false;
    for gate in &mut assessment.gates {
        if gate.code == "native_profile" {
            gate.satisfied = true;
            gate.detail = format!(
                "schema-{} live native namespace and logical-data observations were independently reconciled against the frozen source",
                native.schema_version
            );
            native_gate = true;
        } else if gate.code == "native_resource_profile_support" {
            gate.satisfied = true;
            gate.detail = "the exact schema-3 large-resource request, schema-8 native evidence, resource accounting and user-object coverage match the bound frozen source; target preservation is still required".into();
            resource_gate = true;
        }
    }
    ensure!(
        native_gate && resource_gate,
        "large native assessment gates are absent"
    );
    Ok(())
}
