//! What can be known of a data volume before it is frozen.
//!
//! The volume stays online and in use and is only read. The check finds
//! every refusal of a conversion that the NTFS structures and the
//! shadow-copy catalog decide, and estimates what a conversion would take.
//! It admits nothing: a conversion inspects the frozen source again, and
//! what only the frozen source can show is listed as still to be decided.
use crate::run_memory::memory_needed;
use crate::{
    artifact_arena::{ArtifactArena, ArtifactGroup},
    ntfs_admission,
    ntfs_inspect::{
        self, InspectionBlocker, PagedInspection, RootFileDomain, SourceMetadataBudget,
        paged_storage::SourceScratch,
    },
};
use anyhow::{Context, Result, ensure};
use n2r_win32::{
    GeneralPartitionReader,
    discovery::VolumeDiscovery,
    journal_file::GeneralJournalStorageBinding,
    resource_native::AvailableResources,
    tree_resources::{ResourceBudget, SourceResourceAdmission},
};
use std::{fs, path::Path};

/// How long the check waits before each further reading of a volume that
/// did not hold still, in seconds. A reading takes the volume's structures
/// from the disk, and what Windows has changed reaches the disk a few
/// seconds after the change: a volume that was written to a moment ago
/// reads as torn until then, and reading it again at once only finds the
/// same. The lab's volumes, read seconds after files were put on them,
/// failed three readings within a second.
const PAUSES_SECONDS: [u64; 3] = [2, 5, 10];

/// How often the volume is read before the check gives up on a consistent
/// reading: once, and once more after each pause.
const READINGS: u32 = PAUSES_SECONDS.len() as u32 + 1;

/// The pause before the `reading`th reading, counted from 1: none before
/// the first.
fn pause_before(reading: u32) -> u64 {
    (reading as usize)
        .checked_sub(2)
        .and_then(|index| PAUSES_SECONDS.get(index))
        .copied()
        .unwrap_or(0)
}

/// How many unresolved conditions a refusal spells out.
const NAMED_CONDITIONS: usize = 6;

use super::CHECK_DECIDED_WHEN_FROZEN as DECIDED_WHEN_FROZEN;

/// What a conversion would take, as far as the volume's structures say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Estimate {
    pub moves: Option<crate::ntfs_preparation::resource::MoveEnvelope>,
    pub files: u64,
    pub directories: u64,
    pub streams: u64,
    /// The logical length of every data stream.
    pub logical_bytes: u64,
    /// Bytes a conversion leaves where they are, and bytes it writes anew.
    pub stays_bytes: u64,
    pub copied_bytes: u64,
    /// Object IDs, which are kept in the run's records and not carried over.
    pub object_ids: u64,
    /// Free memory a conversion of this many objects needs at least, and
    /// what is free now.
    pub memory_needed_bytes: u64,
    pub memory_free_bytes: u64,
    pub physical_available_bytes: Option<u64>,
    pub commit_available_bytes: Option<u64>,
    /// Free working storage a conversion needs at least, and what is free.
    pub working_needed_bytes: u64,
    pub working_free_bytes: u64,
    /// The volume's file records, its size, its free space, and the free
    /// space the new file system needs on it (`same_disk_carve::room_for_refs`
    /// where file data may stay in the zone; a tenth of it and more without).
    pub records: u64,
    pub volume_bytes: u64,
    pub source_clusters: u64,
    pub volume_free_bytes: u64,
    pub room_needed_bytes: u64,
}

impl Estimate {
    pub(super) fn projected_handles(&self) -> std::io::Result<u64> {
        SourceResourceAdmission::handles_for(self.files, self.directories, self.streams)
    }
    /// The source bitmap scales with NTFS clusters. Placement, metadata
    /// reads and verification scale mainly with ReFS clusters. The 1 and
    /// 5 TiB cross-checks in docs/performance.md separate those costs even
    /// on nearly empty volumes. Neither term affects admission.
    fn seconds(&self, target_cluster_bytes: u64) -> (u64, u64) {
        const CLUSTERS_PER_TIB_AT_4K: u128 = 1 << 28;
        let target_clusters = self.volume_bytes.div_ceil(target_cluster_bytes);
        let geometry_ms = (u128::from(self.source_clusters) * 2_000
            + u128::from(target_clusters) * 9_000)
            / CLUSTERS_PER_TIB_AT_4K;
        // Use wide intermediates even when the independent counts and
        // logical lengths are all at their maximum. Seconds fit in u64.
        let objects = u128::from(self.files) + u128::from(self.directories);
        let work_ms =
            objects * 5 + u128::from(self.logical_bytes) * 45_000 / (1 << 30) + geometry_ms;
        (
            ((20_000 + work_ms) * 6 / 10_000) as u64,
            ((25_000 + work_ms) * 12).div_ceil(10_000) as u64,
        )
    }
}

/// One reading of the volume and what it found.
#[derive(Debug, Default)]
pub(super) struct Report {
    /// What a conversion would refuse, each in the words it would use.
    pub refusals: Vec<String>,
    /// What is not carried over, which a conversion announces and goes on.
    pub notes: Vec<String>,
    pub estimate: Option<Estimate>,
    /// What a conversion makes plain files of, once the list is agreed
    /// (`plain_consent`): not refused, and not converted without consent.
    pub plain: crate::plain_projection::PlainList,
    /// What the Cloud Files API reported of each cloud placeholder of the
    /// list, online; nothing was downloaded to learn it.
    pub cloud: Vec<crate::drive_plain_prefreeze::CloudFinding>,
    /// How long each part of the reading took, in order.
    pub laps: Vec<(&'static str, std::time::Duration)>,
}

/// The parts of a reading, timed one after another.
struct Laps {
    last: std::time::Instant,
    done: Vec<(&'static str, std::time::Duration)>,
}

impl Laps {
    fn start() -> Self {
        Self {
            last: std::time::Instant::now(),
            done: Vec::new(),
        }
    }
    fn end(&mut self, part: &'static str) {
        let now = std::time::Instant::now();
        self.done.push((part, now.duration_since(self.last)));
        self.last = now;
    }
}

pub(super) enum Outcome {
    /// The volume was read consistently.
    Read(Report),
    /// It was not: it changed while it was read, each time. Nothing is
    /// known, and nothing is refused.
    Changing { last: String },
    /// The local allocation failed while reading the source.
    ScratchLimited { reason: String },
}

/// Planning estimate: what a run holds for the volume's file records (the
/// image of the new file system and the run's records,
/// `same_disk_carve::working_bytes`) and two copies of the data it writes
/// anew. Exact space is checked against the actual staging and recovery
/// files.
pub(super) fn working_needed(records: u64, copied_bytes: u64) -> u64 {
    crate::same_disk_carve::working_bytes(
        crate::same_disk_carve::Source {
            in_use: 0,
            volume: 0,
            records,
        },
        crate::same_disk_carve::Working::ImageReleased,
    )
    .saturating_add(copied_bytes.saturating_mul(2))
}

/// The free space the new file system needs on a volume of `volume` bytes
/// with `records` file records.
fn room_needed(volume: u64, records: u64) -> u64 {
    if n2r_win32::zone_policy::data_in_zone() {
        crate::same_disk_carve::room_for_refs(volume, records)
    } else {
        // Everything in the zone it keeps for its metadata moves out.
        (volume / 100 * 11).saturating_add(6 << 30)
    }
}

pub(super) fn file_record_count(source: &VolumeDiscovery) -> Result<u64> {
    n2r_win32::ntfs_preparation::file_records_of(source).with_context(|| {
        format!(
            "counting MFT records on {} (disk {} partition {}) for space planning",
            source.volume_guid_path,
            source.binding.disk_number,
            source.binding.identity.partition_number
        )
    })
}

/// The same minimum is enforced again just before conversion. The clear
/// zone policy only has a planning estimate, so it has no refusal here.
pub(super) fn room_refusal(root: &str, volume: u64, records: u64, free: u64) -> Option<String> {
    let need = room_needed(volume, records);
    (n2r_win32::zone_policy::data_in_zone() && free < need).then(|| format!(
        "{root} has {} free. The new file system needs about {} on a volume of this size with {records} file records. Free space on it.",
        mib(free), mib(need)
    ))
}

fn push_unique(list: &mut Vec<String>, text: &str) {
    if !list.iter().any(|known| known == text) {
        list.push(text.to_owned());
    }
}

/// What a condition the raw inspection reports comes to before the freeze.
#[derive(Debug, PartialEq, Eq)]
enum Condition {
    /// Not a refusal, or one this check reports in another place.
    Settled,
    /// Decided by what only the frozen source shows.
    WhenFrozen,
    /// A conversion would stop for it.
    Refuses,
}

/// The codes a conversion always settles with proofs it makes of the frozen
/// source, or that a reading before the freeze adds of its own.
fn settled_without_the_file(code: &str) -> Option<Condition> {
    match code {
        "preparation_inventory_only"
        | "security_descriptors_unresolved"
        | "directory_indexes_unverified"
        | "allocation_ownership_unverified" => Some(Condition::Settled),
        "backup_boot_unverified" | "journal_state_unverified" => Some(Condition::WhenFrozen),
        // Reported once for the volume, with their number and the remedy.
        "dos_short_name" | "volume_state_flags" | "unsupported_ntfs_version" => {
            Some(Condition::Settled)
        }
        _ => None,
    }
}

fn condition(
    raw: &PagedInspection,
    blocker: &InspectionBlocker,
    indexes: &crate::ntfs_internal::PagedVerifiedIndexes,
) -> Result<Condition> {
    if let Some(known) = settled_without_the_file(&blocker.code) {
        return Ok(known);
    }
    let file = match blocker.file_record_number {
        Some(number) => raw.find_record(number, None)?,
        None => None,
    };
    Ok(match (blocker.code.as_str(), &file) {
        // An EFS object made plain, once its list is agreed.
        (code, Some(file))
            if crate::plain_projection::efs_blocker(code, &blocker.message)
                && crate::plain_projection::efs_taken(file) =>
        {
            Condition::Settled
        }
        // Of an object not carried over (below System Volume Information's
        // folders), about that object alone.
        (code, Some(file))
            if ntfs_admission::paged::blocker_of_object_not_carried(raw, file, code) =>
        {
            Condition::Settled
        }
        ("object_id", _) if blocker.file_record_number == Some(3) => {
            if indexes.covers_volume_object_id_domain(raw, 3) {
                Condition::Settled
            } else {
                Condition::Refuses
            }
        }
        ("object_id", Some(file)) => match indexes.data_object_ids_owned() {
            Some(ids) if ids.accounted(raw, file)? => Condition::Settled,
            _ => Condition::Refuses,
        },
        // The storage-class mark Windows leaves on files, and the marks of
        // the transaction manager: taken over with a witness of the frozen
        // device, in exactly these forms.
        ("unsupported_attribute", Some(file))
            if blocker.message == "Attribute type 0x100 needs a preservation policy" =>
        {
            if file
                .attributes
                .iter()
                .filter(|attribute| attribute.type_code == 0x100)
                .all(|attribute| {
                    crate::ntfs_storage_class::recognized_default(attribute)
                        || ntfs_admission::recognized_root_txf(attribute)
                })
            {
                Condition::WhenFrozen
            } else {
                Condition::Refuses
            }
        }
        // NTFS's own list of bad clusters has no contents to read.
        ("logical_stream_hash_unavailable", Some(file))
            if file.record_number == 8
                && ntfs_admission::paged::internal_role(raw, file)?.as_deref()
                    == Some("$BadClus") =>
        {
            Condition::Settled
        }
        _ => Condition::Refuses,
    })
}

/// The directory NTFS moves a file into when it is deleted while a program
/// still has it open; the file goes when the last handle closes.
const DELETED_ROLE: &str = "$Extend\\$Deleted";

/// A file or directory that was deleted while a program still had it open:
/// every name it has left is in NTFS's directory for those. A volume that
/// is in use can hold some at any moment. A conversion does not meet them,
/// because the volume is taken offline first, which closes every handle;
/// the frozen source is held to that directory being empty.
fn is_deleted_while_open(
    file: &crate::ntfs_inspect::FileInventory,
    deleted_directory: Option<u64>,
) -> bool {
    deleted_directory.is_some_and(|directory| {
        !file.names.is_empty()
            && file
                .names
                .iter()
                .all(|name| name.parent_record_number == directory)
    })
}

/// What a check says of them: they are no refusal and are not counted.
fn deleted_while_open_note(count: u64) -> String {
    format!(
        "{count} file(s) or directories were deleted while a program still had them open. Windows removes each when the program closes it, and a conversion, which takes the volume offline first, does not meet them: they are not counted here."
    )
}

/// The mark Windows calls TEMPORARY: a caching hint, set as a rule by a
/// program that deletes the file when it is done with it.
const TEMPORARY: u32 = n2r_win32::plain_ledger::TEMPORARY;

/// Whether a program holds the file in a way that lets it delete the file,
/// as every program does whose file goes when it is closed, or the file has
/// gone meanwhile. It is asked by opening the file to read it while others
/// may read and write it, but not delete it.
fn deleted_when_closed(root: &str, path: &[String]) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    const SHARE_READ_AND_WRITE: u32 = 0x3;
    const SHARING_VIOLATION: i32 = 32;
    // The file, and not what a link in its place leads to.
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    match fs::OpenOptions::new()
        .read(true)
        .share_mode(SHARE_READ_AND_WRITE)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(format!("{root}{}", path.join("\\")))
    {
        Ok(_) => false,
        Err(error) => {
            error.raw_os_error() == Some(SHARING_VIOLATION)
                || error.kind() == std::io::ErrorKind::NotFound
        }
    }
}

/// Reads the volume, up to `READINGS` times, and reports what a conversion
/// would refuse and what it would take. `parent` is the working directory
/// the check may keep its pages in while it runs, on another disk than the
/// volume; nothing is left there.
pub(super) fn examine(
    source: &VolumeDiscovery,
    journal: &GeneralJournalStorageBinding,
    parent: &Path,
    run_id: &str,
) -> Result<Outcome> {
    // Printed as a phase of its own, before the conversion's clock starts.
    let _timed = n2r_win32::perf::prephase("check-inspection");
    let _beside = beside_windows(source)?;
    let mut failures: Vec<Failure> = Vec::new();
    for reading in 1..=READINGS {
        // What the inspection decided is read again at once, to see it
        // twice; a volume that did not hold still is given time.
        if let Some(failure) = failures.last().filter(|failure| !failure.decided) {
            let seconds = pause_before(reading);
            println!(
                "The volume did not read as one that is at rest ({}); reading it again in {seconds} s.",
                failure.text
            );
            std::thread::sleep(std::time::Duration::from_secs(seconds));
        }
        let directory = parent.join(format!("check-{run_id}-{reading}"));
        let result = read_in(source, journal, &directory);
        // The pages are the check's own and say nothing afterwards.
        if directory.exists() {
            if let Err(error) = fs::remove_dir_all(&directory) {
                eprintln!(
                    "The check's working files at {} could not be removed ({error}); they can be deleted.",
                    directory.display()
                );
            }
        }
        match result {
            Ok(Ok(report)) => return Ok(Outcome::Read(report)),
            Ok(Err(failure)) => {
                if repeats(&failures, &failure) {
                    return Ok(Outcome::Read(Report {
                        refusals: vec![failure.text],
                        ..Report::default()
                    }));
                }
                failures.push(failure);
            }
            Err(error) if crate::artifact_arena::is_scratch_capacity_error(&error) => {
                return Ok(Outcome::ScratchLimited {
                    reason: format!("{error:#}"),
                });
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Outcome::Changing {
        last: failures
            .pop()
            .map(|failure| failure.text)
            .unwrap_or_default(),
    })
}

/// The permission to read a volume beside the running Windows, for as long
/// as it is held; none for a volume on another disk, which needs none.
pub(super) fn beside_windows(
    source: &VolumeDiscovery,
) -> Result<Option<n2r_win32::BesideWindowsReading>> {
    (source.role == n2r_win32::discovery::Role::BesideWindows)
        .then(|| n2r_win32::read_beside_windows(&source.binding))
        .transpose()
        .with_context(|| {
            format!(
                "reading {} beside the running Windows",
                source.volume_guid_path
            )
        })
}

/// Why a reading did not end in a report.
#[derive(Debug, PartialEq, Eq)]
struct Failure {
    text: String,
    /// The inspection decided this about something it read in full: a
    /// reparse point it does not recreate, two names that differ only by
    /// case (`n2r_win32::refusal`). Otherwise a structure could not be read
    /// as expected, or the reading found the volume changed under it, and
    /// on a volume in use that says nothing: it may have been caught while
    /// it changed.
    decided: bool,
}

/// Whether `failure` is what a conversion would stop at too: a decision of
/// the inspection, made of exactly the same thing in the reading before.
/// A structure that could not be read is never that, however often the
/// same words come back: under a steady load they do.
fn repeats(earlier: &[Failure], failure: &Failure) -> bool {
    failure.decided && earlier.last() == Some(failure)
}

/// A reading that found the volume changed under it.
fn unchanged(holds: bool, otherwise: &'static str) -> Result<()> {
    ensure!(holds, "{otherwise}");
    Ok(())
}

/// One reading. The outer error is the check's own (its working directory,
/// its memory); the inner one is what the volume did not let it read.
fn read_in(
    source: &VolumeDiscovery,
    journal: &GeneralJournalStorageBinding,
    directory: &Path,
) -> Result<std::result::Result<Report, Failure>> {
    let _ancestry = crate::resource_preparation::create_external_output(directory, journal)
        .with_context(|| {
            format!(
                "creating the check's working directory {}",
                directory.display()
            )
        })?;
    let available = n2r_win32::resource_native::observe_available_resources(directory)?;
    let scratch = super::resource::aligned(
        available
            .scratch_available_bytes
            .saturating_sub(super::resource::reserve(available.scratch_available_bytes)),
    );
    let resources = super::resource::budget(available, scratch, 0)?;
    let arena = ArtifactArena::new_with_reserve(
        directory,
        resources,
        &[source.binding.clone()],
        super::resource::reserve(available.scratch_available_bytes),
        n2r_win32::resource_native::memory_limit(),
    )?;
    ensure!(
        arena
            .volume_guid_path()?
            .eq_ignore_ascii_case(&journal.disk.volume_path()?),
        "the check's working directory is not on the working volume"
    );
    let records = file_record_count(source)?;
    let reading = read(source, resources, available, directory, &arena, records);
    // All inspection readers have gone. Release the arena before asking
    // whether Windows can also fund the next phase. Charging both at once
    // caused full re-reads of an idle two-million-file volume.
    drop(arena);
    let reading = reading.map(|(report, projection)| {
        // Converted after a restart, the volume is given the recovery
        // environment's memory. What this Windows has free now, beside every
        // program that runs in it, does not decide that.
        let here = source.role != n2r_win32::discovery::Role::BesideWindows;
        (report, projection.filter(|_| here))
    });
    finish_reading(reading, |(wanted, projection)| {
        n2r_win32::resource_native::want_memory(wanted);
        let admitted = super::resource::budget(available, resources.scratch_bytes, 0)
            .with_context(|| {
                format!(
                    "checking the conversion budget after inspecting disk {} partition {} in {}",
                    source.binding.disk_number,
                    source.binding.identity.partition_number,
                    directory.display()
                )
            })?;
        ensure!(
            admitted == projection,
            "conversion budget changed after inspection"
        );
        Ok(())
    })
}

type ProjectedBudget = (u64, ResourceBudget);

fn finish_reading(
    reading: Result<(Report, Option<ProjectedBudget>)>,
    admit: impl FnOnce(ProjectedBudget) -> Result<()>,
) -> Result<std::result::Result<Report, Failure>> {
    match reading {
        Ok((report, projection)) => {
            if let Some(projection) = projection {
                // A resource refusal is an error of the check itself. It
                // cannot be confirmed by reading the source again.
                admit(projection)?;
            }
            Ok(Ok(report))
        }
        Err(error)
            if crate::artifact_arena::is_scratch_capacity_error(&error)
                || error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::OutOfMemory)
                }) =>
        {
            Err(error)
        }
        Err(error) => Ok(Err(Failure {
            decided: error.chain().any(n2r_win32::refusal::is_refusal),
            text: format!("{error:#}"),
        })),
    }
}

fn read(
    source: &VolumeDiscovery,
    resources: ResourceBudget,
    available: AvailableResources,
    directory: &Path,
    arena: &ArtifactArena,
    records: u64,
) -> Result<(Report, Option<ProjectedBudget>)> {
    let binding = source.binding.clone();
    // Converted in the recovery environment, whose rules are asked for here
    // wherever they are not those of the running Windows.
    let after_restart = source.role == n2r_win32::discovery::Role::BesideWindows;
    let mut events = Vec::new();
    let mut report = Report::default();
    let mut laps = Laps::start();
    let _memory = arena.reserve_ram(32 * 1024 * 1024)?;
    let root = format!("{}\\", binding.volume_path()?);
    let before = n2r_win32::observe_general_disk_state_readonly(binding.clone(), &mut events)?;
    ensure!(
        before.disk_attributes == 0,
        "the volume's disk is not online and writable (disk attributes {}): a check reads a volume that is in use",
        before.disk_attributes
    );

    // Shadow copies and their providers: what a conversion asks first.
    {
        let _query = arena.reserve_ram(
            resources
                .max_row_bytes
                .checked_mul(4)
                .context("shadow-copy catalog workspace overflow")?,
        )?;
        let catalog = n2r_win32::vss_observation::observe_catalog(&root);
        if after_restart {
            // No provider runs there, and Windows not answering here is not
            // an answer there: only what is found counts, on this volume and
            // on those beside it.
            match catalog {
                Ok(catalog) => report
                    .refusals
                    .extend(catalog.shadow_copies_found().map(|found| found.to_string())),
                Err(error) => report.notes.push(format!(
                    "Windows did not say whether the volume has shadow copies ({error}); this is looked at again after the restart."
                )),
            }
            report
                .refusals
                .extend(n2r_win32::shadow_copies_beside(&binding)?);
        } else {
            // A provider the converter does not know and passes over is named.
            let asked = catalog.and_then(|catalog| {
                catalog.require_observed_catalog_clear()?;
                Ok(catalog.provider_notes())
            });
            match asked {
                Ok(notes) => report.notes.extend(notes),
                Err(error) => report.refusals.push(error.to_string()),
            }
            // On a disk the volume shares, the volumes beside it go offline
            // with it: what a run asks of them before it locks the first.
            if let Err(error) = n2r_win32::examine_shared_disk(binding.clone(), &mut events) {
                report.refusals.push(error.to_string());
            }
        }
    }

    laps.end("shadow copies");
    // What programs wrote a moment ago may be in Windows' cache only, and
    // the reading is of the disk: Windows is asked to write it out first.
    // A volume that cannot be written to has nothing waiting.
    if let Err(error) = n2r_win32::write_out_volume_cache(&binding) {
        if error.raw_os_error() != Some(19) {
            report.notes.push(format!(
                "Windows did not write out what it holds in memory for the volume ({error}); what was written to it in the last seconds may not have been read."
            ));
        }
    }
    laps.end("Windows writing out its cache");
    let budget = SourceMetadataBudget::from_resource_budget(resources)?;
    let group = arena.reserve_group(ArtifactGroup::Source, budget.scratch_bytes)?;
    let scratch = SourceScratch::new_in_arena(budget, group)?;
    let mut reader = GeneralPartitionReader::open(binding.clone(), &mut events)?;
    // The MFT scan's next reads are read ahead on read lanes of the disk.
    let raw = PagedInspection::inspect_preparation_with_lanes(
        &mut reader,
        binding.identity.partition_bytes,
        resources,
        &directory.join("raw"),
        &scratch,
    )?;
    unchanged(
        raw.header().inventory_complete
            && raw.header().geometry.serial_number as u32 == source.volume_serial_low32
            && raw.allocation().status
                == ntfs_inspect::AllocationReconciliationStatus::ConsistentRawModel,
        "the volume's file records and its allocation bitmap did not agree in one reading",
    )?;
    raw.revalidate()?;
    laps.end("file records");
    let indexes =
        crate::ntfs_internal::verify_domain(&mut reader, &raw, &directory.join("indexes"))?;
    let probe = reader.revalidate_route(&mut events)?;
    unchanged(
        probe.binding == binding && probe.read_only_probe && probe.source_write_requests == 0,
        "the read-only route to the volume changed while it was read",
    )?;
    let after = n2r_win32::observe_general_disk_state_readonly(binding.clone(), &mut events)?;
    unchanged(
        after == before,
        "the disk's state changed while the volume was read",
    )?;

    laps.end("NTFS's own indexes");

    // The volume as a whole.
    let header = raw.header();
    // NTFS 1.2, 3.0 and 3.1 are read as they are.
    let not_dirty =
        header.dirty == Some(false) && header.volume_flags.is_some_and(|flags| flags & 1 == 0);
    let clean = not_dirty && crate::ntfs_version::reads_text(header.volume_version.as_deref());
    if !clean {
        report
            .refusals
            .push(ntfs_admission::CLEAN_VOLUME_REQUIREMENT.to_owned());
    }
    // 0x80 is how NTFS records that short names are not made on the volume;
    // a conversion takes it with Windows' own word for the same.
    if !matches!(header.volume_flags, Some(0) | Some(0x80)) && clean {
        report
            .refusals
            .push(ntfs_admission::VOLUME_FLAGS_REQUIREMENT.to_owned());
    }
    if crate::short_name_disposition::dropped() {
        let (count, example) = crate::general_source_admission::resource::short_name_census(&raw)?;
        if count != 0 {
            report
                .notes
                .push(crate::short_name_disposition::note(count, &example));
        }
    } else if let Err(error) = crate::general_source_admission::resource::refuse_short_names(&raw) {
        report.refusals.push(error.to_string());
    }
    for index in indexes
        .indexes
        .iter()
        .filter(|index| !index.replacement_supported)
    {
        // The quota index with nothing but the unlimited defaults is taken
        // over once Windows says that quota management is off.
        if index.role.ends_with("$Quota") && indexes.default_quotas_only {
            continue;
        }
        push_unique(
            &mut report.refusals,
            ntfs_admission::index_refusal_cause(&index.role),
        );
    }
    // Quotas are recorded and not carried over: said before the question.
    if let Some(quotas) = indexes.quotas_not_carried() {
        report.notes.push(crate::quota_disposition::note(quotas));
    }

    // What there is to convert. Each directory is also asked of Windows
    // whether it is case-sensitive, which is not in the structures read
    // above; one that does not answer is left to the frozen source.
    let case = n2r_win32::directory_case::DirectoryCaseProbe::open(&root)?;
    let (mut case_sensitive, mut case_unknown, mut case_example) = (0u64, 0u64, None);
    // Whether the root directory (FILE 5) is marked: no mark is set then.
    let mut case_mark_on_root = false;
    // Counted as a conversion counts them, a directory's named streams
    // included: the frozen source is held to these same counts.
    let mut counts = ntfs_admission::TreeCounts::default();
    // Where NTFS keeps what was deleted while a program still had it open.
    let mut deleted_directory = None;
    for ordinal in 0..raw.file_count() {
        let file = raw.file(ordinal)?;
        if ntfs_admission::paged::internal_role(&raw, &file)?.as_deref() == Some(DELETED_ROLE) {
            deleted_directory = Some(file.record_number);
            break;
        }
    }
    let mut deleted_while_open = 0u64;
    let mut moves = (header.geometry.cluster_size == 4096
        && n2r_win32::target_cluster::bytes() == 4096)
        .then(crate::ntfs_preparation::resource::MoveEnvelope::default);
    for ordinal in 0..raw.file_count() {
        let file = raw.file(ordinal)?;
        if let Some(envelope) = &mut moves {
            envelope.include(&file);
        }
        if ntfs_admission::paged::internal_role(&raw, &file)?.is_some() {
            continue;
        }
        if is_deleted_while_open(&file, deleted_directory) {
            deleted_while_open += 1;
            continue;
        }
        counts.add(&file)?;
        if file.is_directory {
            let reference = file.record_number | (u64::from(file.sequence_number) << 48);
            match case.flags(reference) {
                Ok(0) => {}
                Ok(1) => {
                    case_sensitive += 1;
                    case_mark_on_root |= file.record_number == 5;
                    if case_example.is_none() {
                        case_example = ntfs_admission::paged::refused_object_path(&raw, &file)
                            .map(|path| format!("\\{}", path.join("\\")));
                    }
                }
                Ok(_) => case_unknown += 1,
                // Left to the frozen source, which asks again.
                Err(_) => {}
            }
        }
    }
    let ntfs_admission::TreeCounts {
        files,
        directories,
        streams,
        logical_bytes,
        runs,
    } = counts;
    // Two names that differ only by case would have stopped the reading.
    // Whether the mark alone is set on the new volume depends on the
    // running Windows, and a conversion says which, as this does. (A check
    // reads data volumes only.)
    if case_sensitive != 0 {
        report.notes.push(ntfs_admission::case_mark_note(
            case_sensitive,
            case_example.as_deref(),
            if after_restart {
                use n2r_win32::directory_case::{CaseMarkCarry, WhyNotCarried};
                CaseMarkCarry::NotCarried(WhyNotCarried::RecoveryEnvironment)
            } else {
                n2r_win32::directory_case::CaseMarkCarry::of_this_windows(false)?
            }
            .with_source_root(case_mark_on_root),
        ));
    }
    if case_unknown != 0 {
        report
            .refusals
            .push(ntfs_admission::case_answer_requirement(
                case_unknown,
                directories,
            ));
    }
    if deleted_while_open != 0 {
        report
            .notes
            .push(deleted_while_open_note(deleted_while_open));
    }
    let object_ids = indexes.data_object_ids_owned();
    let mut estimate = Estimate {
        moves,
        files,
        directories,
        streams,
        logical_bytes,
        stays_bytes: 0,
        copied_bytes: logical_bytes,
        object_ids: object_ids.as_ref().map_or(0, |ids| ids.len()),
        memory_needed_bytes: memory_needed(raw.file_count(), files, directories, streams, runs),
        memory_free_bytes: available.available_physical_bytes,
        physical_available_bytes: n2r_win32::resource_native::physical_memory_now()
            .ok()
            .map(|(free, _)| free),
        commit_available_bytes: n2r_win32::resource_native::committable_bytes().ok(),
        working_needed_bytes: working_needed(records, logical_bytes),
        working_free_bytes: available.scratch_available_bytes,
        records,
        volume_bytes: binding.identity.partition_bytes,
        source_clusters: header.geometry.total_clusters,
        volume_free_bytes: n2r_win32::discovery::observe_volume_space(&root)
            .with_context(|| format!("checking available space on {root}"))?
            .total_free_bytes,
        room_needed_bytes: room_needed(binding.identity.partition_bytes, records),
    };
    if let Some(reason) = room_refusal(
        &root,
        estimate.volume_bytes,
        records,
        estimate.volume_free_bytes,
    ) {
        report.refusals.push(reason);
    }
    if files == 0 {
        report.refusals.push(
            "the volume holds no file at all (an empty volume is formatted, not converted)"
                .to_owned(),
        );
    }

    laps.end("counting, and asking each directory");

    // Each file and directory against what a conversion preserves.
    let sha: [u8; 32] = hex::decode(raw.canonical_sha256()?)?
        .try_into()
        .ok()
        .context("the inspection's checksum is not 32 bytes")?;
    // Predict the conversion's counts with its own budget, leaving the
    // inspection on its original ledger. A changing or incomplete reading
    // must not raise the next reading's minimum memory requirement.
    let projection = if n2r_win32::resource_native::memory_fits_the_machine() {
        let wanted =
            crate::run_memory::ledger_needed(raw.file_count(), files, directories, streams, runs);
        Some((
            wanted,
            super::resource::budget_layout(
                resources.ram_bytes.max(wanted),
                resources.scratch_bytes,
            )?,
        ))
    } else {
        None
    };
    let conversion_resources = projection.map_or(resources, |(_, budget)| budget);
    // As the run admits it (`PagedObservationRequest`): on what it holds.
    let admission = SourceResourceAdmission::new_held(
        sha,
        header.mft_record_count,
        raw.file_count(),
        files,
        directories,
        streams,
        super::resource::fund_observed_handles(
            conversion_resources,
            Some(estimate.projected_handles()?),
        ),
        false,
    );
    match admission {
        Err(error) => {
            report.refusals.push(format!(
                "the volume has {files} file(s), {directories} directories and {streams} data stream(s): resource admission refused: {error}"
            ));
        }
        Ok(admission) => {
            // What this Windows has free says nothing of the recovery
            // environment; a limit the user set holds there too.
            if estimate.memory_needed_bytes > estimate.memory_free_bytes
                && !(after_restart && n2r_win32::resource_native::memory_fits_the_machine())
            {
                report.notes.push(crate::run_memory::memory_estimate_note(
                    estimate.memory_needed_bytes,
                    estimate.memory_free_bytes,
                    n2r_win32::resource_native::memory_fits_the_machine(),
                ));
            }
            let mut refused = ntfs_admission::RefusedObjects::default();
            let mut plain = Vec::new();
            let mut wof = Vec::new();
            // SIS links, which grow the volume made plain as WOF files do.
            let mut sis = Vec::new();
            // EFS files this run would decrypt, whose key is asked for below.
            let mut efs_files = Vec::new();
            // Cloud placeholders, asked of the Cloud Files API below.
            let mut cloud = Vec::new();
            let (mut stays, mut copied) = (0u64, 0u64);
            // Files a running program deletes when it closes them.
            let mut closing = 0u64;
            let mut closing_example = None;
            // System Volume Information below its immediate folders: not
            // carried over, as the conversion's admission decides it.
            let mut system = crate::plain_projection::SystemFolders::new(&raw, false);
            let (mut not_carried, mut not_carried_bytes, mut not_carried_allocated) =
                (0u64, 0u64, 0u64);
            let mut not_carried_example = None;
            for ordinal in 0..raw.file_count() {
                let file = raw.file(ordinal)?;
                if ntfs_admission::paged::internal_role(&raw, &file)?.is_some()
                    || is_deleted_while_open(&file, deleted_directory)
                {
                    continue;
                }
                let below = match system.not_carried(&file) {
                    Ok(paths) => paths,
                    // Refused by the admission below, by name.
                    Err(_) => None,
                };
                if let Some(paths) = below {
                    // Only Data Deduplication's chunk store, where files
                    // still need it, is refused.
                    let issues = ntfs_admission::paged::ordinary_user_issues_before_freeze(
                        &raw,
                        &file,
                        admission,
                        resources,
                        object_ids.as_deref(),
                    )?;
                    if !issues.is_empty() {
                        refused.note(
                            file.record_number,
                            paths.first().map(Vec::as_slice),
                            &issues,
                        );
                        continue;
                    }
                    not_carried += 1;
                    not_carried_bytes =
                        file.streams.iter().fold(not_carried_bytes, |sum, stream| {
                            sum.saturating_add(stream.logical_size)
                        });
                    not_carried_allocated = not_carried_allocated
                        .saturating_add(crate::plain_projection::allocated(&file));
                    if not_carried_example.is_none() {
                        not_carried_example = paths
                            .first()
                            .map(|path| crate::plain_projection::listing_path(path));
                    }
                    continue;
                }
                if let Ok(Some(file)) = crate::plain_projection::wof_file(&file) {
                    wof.push(file);
                }
                // A deduplicated file grows the volume as a WOF file does.
                if let Ok(Some(file)) = crate::plain_projection::dedup_file(&file) {
                    wof.push(file.growing());
                }
                if let Ok(Some(link)) = crate::plain_projection::sis_file(&file) {
                    sis.push(link);
                }
                let mut issues = ntfs_admission::paged::ordinary_user_issues_before_freeze(
                    &raw,
                    &file,
                    admission,
                    resources,
                    object_ids.as_deref(),
                )?;
                // Counted for the whole volume above, with one example.
                issues.retain(|issue| !issue.starts_with("it has an 8.3 short name"));
                if !issues.is_empty() {
                    let path = ntfs_admission::paged::refused_object_path(&raw, &file);
                    // A restart closes every program, and with it goes what
                    // the program had marked to be deleted then.
                    if after_restart
                        && issues == [ntfs_admission::attributes_not_carried(TEMPORARY)]
                        && let Some(path) = path.as_deref()
                        && deleted_when_closed(&root, path)
                    {
                        closing += 1;
                        closing_example
                            .get_or_insert_with(|| crate::plain_projection::listing_path(path));
                        continue;
                    }
                    refused.note(file.record_number, path.as_deref(), &issues);
                } else if crate::plain_consent::takes_plain()
                    && let Some(transform) = crate::plain_projection::of_file(&file)?
                {
                    // Admitted because it is made plain: it goes on the list.
                    let path = ntfs_admission::paged::refused_object_path(&raw, &file)
                        .context("an object to be made plain has no path")?;
                    if let Some(crate::plain_projection::EfsObject::File(_)) =
                        crate::plain_projection::efs_object(&file)?
                    {
                        efs_files.push(crate::plain_projection::listing_path(&path));
                    }
                    if let Ok(Some(placeholder)) = crate::plain_projection::placeholder_of(&file) {
                        cloud.push((crate::plain_projection::listing_path(&path), placeholder));
                    }
                    plain.push(crate::plain_projection::entry(
                        crate::plain_projection::listing_path(&path),
                        &file,
                        transform,
                    ));
                }
                // A directory's named streams are carried as a file's.
                for stream in &file.streams {
                    let (stay, copy) = crate::ntfs_stream_plan::estimate_stream_bytes(
                        &raw, &file, stream, admission,
                    )?;
                    stays = stays.saturating_add(stay);
                    copied = copied.saturating_add(copy);
                }
            }
            if let Some(example) = closing_example {
                report.notes.push(format!(
                    "{closing} temporary file(s) are held open by a running program (for example {example}). They are gone once the PC restarts and are not counted here. One that is still there then stops the conversion, and the volume stays NTFS."
                ));
            }
            if let Some(outside) = refused.outside_policy("") {
                report.refusals.push(outside);
            }
            if let Some(example) = not_carried_example {
                report.notes.push(format!(
                    "{not_carried} object(s) below the folders of System Volume Information ({not_carried_bytes} bytes; for example {example}) are Windows' own and are not carried over: each is kept in the run's records ({}).",
                    n2r_win32::plain_ledger::LEDGER_FILE
                ));
            }
            // What of each cloud placeholder is on the volume, as the Cloud
            // Files API says; it downloads nothing to say it.
            report.cloud = crate::drive_plain_prefreeze::find(&root, &cloud);
            crate::drive_plain_prefreeze::apply_downloads(&mut plain, &report.cloud);
            report
                .notes
                .extend(crate::drive_plain_prefreeze::summary(&report.cloud));
            report
                .refusals
                .extend(crate::drive_plain_prefreeze::check_refusals(&report.cloud)?);
            report.plain =
                crate::plain_projection::PlainList::new(plain).map_err(anyhow::Error::msg)?;
            // Each EFS file is opened for its data as this account, which
            // proves it holds the key, without reading a byte. One it cannot
            // open is refused by name; its ciphertext is never read as plain.
            let mut keyless = Vec::new();
            for path in &efs_files {
                let opened = n2r_win32::plain_copy::probe_decryption(std::path::Path::new(
                    &format!("{}{}", root, path.trim_start_matches('\\')),
                ));
                if let Err(error) = opened {
                    keyless.push(format!("{path} ({error})"));
                }
            }
            if !keyless.is_empty() {
                report.refusals.push(format!(
                    "{} EFS-encrypted file(s) cannot be decrypted by this account, for example {}: {}",
                    keyless.len(),
                    keyless[..keyless.len().min(3)].join(", "),
                    crate::plain_projection::EFS_KEY_REMEDY
                ));
            }
            if !wof.is_empty() {
                // What making them plain takes; refused where it does not fit,
                // as the conversion refuses it once the volume is frozen.
                let free = header
                    .free_clusters
                    .unwrap_or(0)
                    .saturating_mul(u64::from(header.geometry.cluster_size))
                    .saturating_add(not_carried_allocated);
                let cluster = n2r_win32::target_cluster::bytes();
                match crate::plain_projection::require_wof_room(&wof, cluster, free) {
                    Err(refusal)
                        if crate::plain_projection::PlainKind::WofExpanded.implemented() =>
                    {
                        report.refusals.push(refusal.to_string())
                    }
                    _ => report
                        .notes
                        .push(crate::plain_projection::wof_note(&wof, cluster, free)),
                }
            }
            if !sis.is_empty() && crate::plain_projection::PlainKind::SisExpanded.implemented() {
                // In what the WOF files made plain leave free, as the
                // conversion holds it once the volume is frozen.
                let free = header
                    .free_clusters
                    .unwrap_or(0)
                    .saturating_mul(u64::from(header.geometry.cluster_size));
                let cluster = n2r_win32::target_cluster::bytes();
                let (grows, frees) = crate::plain_projection::wof_growth(&wof, cluster);
                let left = free.saturating_sub(grows.saturating_sub(frees));
                match crate::plain_projection::require_sis_room(&sis, cluster, left) {
                    Err(refusal) => report.refusals.push(refusal.to_string()),
                    Ok(()) => report.notes.push(format!(
                        "{} file(s) are Single Instance Storage links. Made plain from their common store files they take {} bytes, and {left} are free for them.",
                        sis.len(),
                        crate::plain_projection::sis_growth(&sis, cluster)
                    )),
                }
            }
            estimate.stays_bytes = stays;
            estimate.copied_bytes = copied;
            // Each WOF file's plain copy, and each SIS link's, is kept in the
            // working storage.
            let copies = if crate::plain_projection::PlainKind::WofExpanded.implemented() {
                wof.iter()
                    .fold(0u64, |sum, file| sum.saturating_add(file.plain_bytes))
            } else {
                0
            }
            .saturating_add(
                sis.iter()
                    .fold(0u64, |sum, link| sum.saturating_add(link.plain_bytes)),
            );
            estimate.working_needed_bytes =
                working_needed(estimate.records, copied).saturating_add(copies);
        }
    }

    laps.end("each file and directory");

    // The conditions the inspection itself reports.
    let (mut unresolved, mut examples) = (0u64, Vec::new());
    for ordinal in 0..raw.blocker_count() {
        let blocker = raw.blocker(ordinal)?;
        if condition(&raw, &blocker, &indexes)? != Condition::Refuses {
            continue;
        }
        unresolved += 1;
        if examples.len() < NAMED_CONDITIONS {
            examples.push(match blocker.file_record_number {
                Some(number) => {
                    let path = raw
                        .find_record(number, None)?
                        .and_then(|file| ntfs_admission::paged::refused_object_path(&raw, &file))
                        .map(|path| format!(" \\{}", path.join("\\")))
                        .unwrap_or_default();
                    format!(
                        "{}: {} (MFT record {number}{path})",
                        blocker.code, blocker.message
                    )
                }
                None => format!("{}: {}", blocker.code, blocker.message),
            });
        }
    }
    if unresolved != 0 {
        report.refusals.push(format!(
            "{unresolved} condition(s) found on the volume that the converter does not take over: {}{}",
            examples.join(" | "),
            if unresolved > examples.len() as u64 {
                " | ..."
            } else {
                ""
            }
        ));
    }

    if estimate.object_ids != 0 {
        report.notes.push(format!(
            "{} file(s) and directories have an object ID (Windows gives one to the target of a shortcut). ReFS has no object IDs: a conversion keeps them in its records and does not carry them over.",
            estimate.object_ids
        ));
    }
    report.estimate = Some(estimate);
    laps.end("the volume's conditions");
    report.laps = laps.done;
    Ok((report, projection))
}

fn mib(bytes: u64) -> String {
    if bytes >= 10 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else {
        format!("{} MiB", bytes.div_ceil(1 << 20))
    }
}

fn minutes(seconds: u64) -> String {
    if seconds < 90 {
        format!("{seconds} s")
    } else {
        format!("{} min", seconds.div_ceil(60))
    }
}

/// The estimate as the lines a check prints.
pub(super) fn describe(estimate: &Estimate, target_cluster_bytes: u64) -> Vec<String> {
    let (low, high) = estimate.seconds(target_cluster_bytes);
    let mut text = vec![
        format!(
            "{} file(s), {} directories, {} data stream(s); {} of data.",
            estimate.files,
            estimate.directories,
            estimate.streams,
            mib(estimate.logical_bytes)
        ),
        format!(
            "To {} KiB ReFS clusters: {} stay where they are, {} are copied{}.",
            target_cluster_bytes / 1024,
            mib(estimate.stays_bytes),
            mib(estimate.copied_bytes),
            // What is neither is the holes of sparse files.
            match estimate
                .logical_bytes
                .saturating_sub(estimate.stays_bytes)
                .saturating_sub(estimate.copied_bytes)
            {
                0 => String::new(),
                holes => format!(", {} are holes of sparse files and stay holes", mib(holes)),
            }
        ),
        format!(
            "Room on the volume for the new file system: planning estimate {}; {} are free on it.",
            mib(estimate.room_needed_bytes),
            mib(estimate.volume_free_bytes)
        ),
        format!(
            "Working storage: planning estimate {} (for {} file records, plus copied data twice); {} are free there.",
            mib(estimate.working_needed_bytes),
            estimate.records,
            mib(estimate.working_free_bytes)
        ),
        format!(
            "Memory: planning estimate {} free; {} counted for this run.",
            mib(estimate.memory_needed_bytes),
            mib(estimate.memory_free_bytes)
        ),
        format!(
            "Time: planning estimate {} to {} for virtual disks. Verification mode, memory pressure and storage throughput can change the duration.",
            minutes(low),
            minutes(high)
        ),
    ];
    // What the memory and working-storage estimates rest on, for whoever
    // asked why as well as what: the Memory line above says what a run needs.
    if crate::explain::on() {
        text.insert(
            text.len() - 1,
            format!(
                "Windows reports {} of available physical RAM and {} of available commit. The base reserve on the selected working volume is {}. Capture measures the durable journal requirement before apply.",
                estimate
                    .physical_available_bytes
                    .map(mib)
                    .unwrap_or_else(|| "an unknown amount".into()),
                estimate
                    .commit_available_bytes
                    .map(mib)
                    .unwrap_or_else(|| "an unknown amount".into()),
                mib(super::resource::reserve(estimate.working_free_bytes))
            ),
        );
    }
    text
}

/// The whole report as the lines a check prints after the volume's own.
pub(super) fn lines(outcome: &Outcome, target_cluster_bytes: u64) -> Vec<String> {
    let mut text = Vec::new();
    match outcome {
        Outcome::ScratchLimited { reason } => {
            text.push(format!("The check ran out of working storage. {reason}"));
        }
        Outcome::Changing { last } => {
            text.push(format!(
                "The volume changed while it was read, {READINGS} times running over {} s, so nothing can be said of it and nothing is refused. Run the check again when the volume is at rest; if nothing writes to it, `chkdsk <drive>:` (which only reads) says whether its structures are damaged. The last reading stopped at: {last}",
                PAUSES_SECONDS.iter().sum::<u64>()
            ));
        }
        Outcome::Read(report) => {
            if report.refusals.is_empty() {
                text.push("Nothing was found that a conversion refuses.".to_owned());
            } else {
                text.push(format!(
                    "A conversion would refuse this volume, for {} reason(s):",
                    report.refusals.len()
                ));
                for (number, refusal) in report.refusals.iter().enumerate() {
                    text.push(format!("  {}. {refusal}", number + 1));
                }
            }
            if !report.laps.is_empty() {
                let total: std::time::Duration = report.laps.iter().map(|(_, took)| *took).sum();
                text.push(format!(
                    "The reading took {:.1} s ({}).",
                    total.as_secs_f64(),
                    report
                        .laps
                        .iter()
                        .map(|(part, took)| format!("{part} {:.1} s", took.as_secs_f64()))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            for note in &report.notes {
                text.push(format!("Note: {note}"));
            }
            text.push(format!(
                "Decided only when the volume is frozen for a conversion: {DECIDED_WHEN_FROZEN}."
            ));
            if let Some(estimate) = &report.estimate {
                text.push("What a conversion would take:".to_owned());
                for line in describe(estimate, target_cluster_bytes) {
                    text.push(format!("  {line}"));
                }
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program's temporary file goes with the program at the restart; one
    /// that only has the mark, or is open for reading, stays.
    #[test]
    fn only_a_file_a_program_can_delete_when_it_closes_it_goes_with_a_restart() {
        use std::os::windows::fs::OpenOptionsExt;
        const DELETE: u32 = 0x0001_0000;
        const GENERIC_READ: u32 = 0x8000_0000;
        const DELETE_ON_CLOSE: u32 = 0x0400_0000;
        let folder = tempfile::tempdir().unwrap();
        let root = format!("{}\\", folder.path().display());
        let goes = |name: &str| deleted_when_closed(&root, &[name.to_owned()]);
        fs::write(folder.path().join("stays"), b"kept").unwrap();
        assert!(!goes("stays"));
        let reading = fs::File::open(folder.path().join("stays")).unwrap();
        assert!(!goes("stays"));
        drop(reading);
        let held = fs::OpenOptions::new()
            .access_mode(GENERIC_READ | DELETE)
            .write(true)
            .create(true)
            .custom_flags(DELETE_ON_CLOSE)
            .open(folder.path().join("goes"))
            .unwrap();
        assert!(goes("goes"));
        drop(held);
        assert!(goes("goes"), "it has gone meanwhile");
        assert_eq!(fs::read(folder.path().join("stays")).unwrap(), b"kept");
    }

    #[test]
    fn space_planning_charges_all_mft_slots_on_the_same_basis() {
        n2r_win32::zone_policy::rule_for_this_thread(Some(true));
        let volume = 10_000_000_000_000;
        for records in [421_376, 2_000_000] {
            let need = room_needed(volume, records);
            assert_eq!(need - room_needed(volume, 0), records * (8 << 10));
            assert_eq!(
                working_needed(records, 0),
                (14 << 30) + records * (44 << 10)
            );
            assert!(room_refusal("source", volume, records, need).is_none());
            let why = room_refusal("source", volume, records, need - 1).unwrap();
            assert!(why.contains(&format!("{records} file records")), "{why}");
        }
        n2r_win32::zone_policy::rule_for_this_thread(Some(false));
        assert!(room_refusal("source", volume, 421_376, 0).is_none());
        n2r_win32::zone_policy::rule_for_this_thread(None);
    }

    fn estimate(files: u64, directories: u64, logical_bytes: u64) -> Estimate {
        Estimate {
            moves: None,
            files,
            directories,
            streams: files,
            logical_bytes,
            stays_bytes: logical_bytes,
            copied_bytes: 0,
            object_ids: 0,
            memory_needed_bytes: memory_needed(
                files + directories + 30,
                files,
                directories,
                files,
                files,
            ),
            memory_free_bytes: 8 << 30,
            physical_available_bytes: Some(8 << 30),
            commit_available_bytes: Some(12 << 30),
            working_needed_bytes: working_needed(0, 0),
            working_free_bytes: 100 << 30,
            records: 0,
            volume_bytes: 64 << 30,
            source_clusters: (64 << 30) / 4096,
            volume_free_bytes: 20 << 30,
            room_needed_bytes: room_needed(64 << 30, 0),
        }
    }

    #[test]
    fn memory_pressure_is_not_a_reason_to_repeat_a_source_reading() {
        let wanted = 805 << 20;
        let projected = super::super::resource::budget_layout(wanted, 100 << 30).unwrap();
        let failed = finish_reading(
            Ok((Report::default(), Some((wanted, projected)))),
            |(minimum, plan)| {
                assert_eq!(minimum, plan.ram_bytes);
                anyhow::bail!("insufficient commit after releasing the inspection")
            },
        )
        .unwrap_err();
        assert!(failed.to_string().contains("insufficient commit"));
        let exhausted = std::io::Error::new(std::io::ErrorKind::OutOfMemory, "inspection memory");
        assert!(finish_reading(Err(exhausted.into()), |_| panic!()).is_err());
        let transient = finish_reading(Err(anyhow::anyhow!("inconsistent source")), |_| panic!())
            .unwrap()
            .unwrap_err();
        assert!(!transient.decided);
        assert_eq!(transient.text, "inconsistent source");
        // Explicit limits use the inspection's original, already validated
        // budget. There is no projected increase to publish.
        assert!(
            finish_reading(Ok((Report::default(), None)), |_| panic!())
                .unwrap()
                .is_ok()
        );
    }

    #[test]
    fn the_time_range_holds_the_original_calibration_samples() {
        // (files and directories, bytes of data, seconds the conversion took)
        for (objects, bytes, measured) in [
            (23_137u64, 452_086_345u64, 133u64), // lived-in, to 4 KiB clusters
            (7_137, 451_446_345, 72),            // lived-in, to 64 KiB clusters
            (20_006, 900_088, 94),               // a directory of 20,000 entries
            (5_009, 300_088, 41),
            (21_050, 331_114_474, 128),       // lived-in on Windows Server
            (191_101, 28_514_609_218, 1_650), // the lab's Windows volume
        ] {
            let (low, high) = estimate(objects, 0, bytes).seconds(4096);
            assert!(
                low <= measured && measured <= high,
                "{objects} objects, {bytes} bytes: {measured} s is outside {low}..{high}"
            );
        }
    }

    #[test]
    fn the_time_range_includes_work_on_large_nearly_empty_disks() {
        // Capacity in GiB, NTFS and ReFS units, logical MiB and elapsed
        // seconds in the 2 GiB guest. Each listing had 70 to 77 user objects.
        for (gib, source, target, mib, measured) in [
            (50, 4096, 4096, 76, 15),
            (1024, 4096, 4096, 76, 26),
            (1024, 512, 4096, 77, 39),
            (5120, 4096, 4096, 76, 69),
            (5120, 65536, 4096, 97, 59),
            (5120, 4096, 65536, 76, 24),
            (5120, 65536, 65536, 97, 18),
            (10240, 4096, 4096, 76, 160),
        ] {
            let mut sample = estimate(56, 18, mib << 20);
            sample.volume_bytes = gib << 30;
            sample.source_clusters = sample.volume_bytes / source;
            let (low, high) = sample.seconds(target);
            assert!(
                (low..=high).contains(&measured),
                "{gib} GiB, {source} to {target}: {low}..{high}"
            );
        }
        let mut huge = estimate(0, 0, u64::MAX);
        huge.files = u64::MAX;
        huge.directories = u64::MAX;
        huge.source_clusters = u64::MAX;
        huge.volume_bytes = u64::MAX;
        let (low, high) = huge.seconds(4096);
        assert!(low > 0 && high > low);
    }

    #[test]
    fn memory_and_working_storage_grow_with_the_volume() {
        // Per-object state is in working storage behind a window: the
        // estimate is the fixed part and a few hundred bytes an object, so
        // that two million files are asked about what a 2 GiB machine has
        // free.
        let gib = |bytes: u64| bytes as f64 / (1u64 << 30) as f64;
        let half_million = gib(memory_needed(500_511, 500_003, 508, 500_003, 0));
        let hundred_thousand = gib(memory_needed(100_107, 100_003, 104, 100_003, 0));
        let two_million = gib(memory_needed(2_000_030, 2_000_000, 100_000, 2_000_000, 0));
        assert!(hundred_thousand < half_million && half_million < two_million);
        assert!(
            (0.38..0.6).contains(&hundred_thousand),
            "{hundred_thousand}"
        );
        assert!(two_million < 1.5, "{two_million}");
        // A volume of a hundred files: what a run holds whatever it converts.
        let small = memory_needed(130, 100, 10, 100, 0);
        assert!((384 << 20..400 << 20).contains(&small), "{small}");
        // Use the planning allowance for metadata and two copies of relocated
        // data; with file data in the zone (the default) the image is 4 GiB
        // larger.
        n2r_win32::zone_policy::rule_for_this_thread(Some(true));
        assert_eq!(working_needed(0, 0), 14 << 30);
        assert_eq!(working_needed(0, 10 << 30), 34 << 30);
        assert_eq!(working_needed(1 << 18, 0), (14 << 30) + (11 << 30));
        n2r_win32::zone_policy::rule_for_this_thread(Some(false));
        assert_eq!(working_needed(0, 0), 10 << 30);
        n2r_win32::zone_policy::rule_for_this_thread(None);
    }

    #[test]
    fn a_volume_refused_for_memory_is_told_whether_the_limit_or_the_machine_is_short() {
        use crate::run_memory::memory_refusal;
        const MIB: u64 = 1 << 20;
        // No limit: the machine.
        let said = memory_refusal(10_150 * MIB, 6_105 * MIB, None);
        assert!(
            said.contains("needs about 10150 MiB of free memory, and 6105 MiB are free"),
            "{said}"
        );
        // A limit of 2 GiB counts 3 GiB as free on a machine that has more:
        // the limit is what is short, and two thirds of the need is what it
        // has to be.
        let said = memory_refusal(10_150 * MIB, 3_072 * MIB, Some(2_048 * MIB));
        assert!(
            said.contains(
                "needs a memory limit of about 6767 MiB, and --memory-limit gives it 2048 MiB"
            ),
            "{said}"
        );
        // A limit above what the machine has free changes nothing: the
        // machine is what is short.
        let said = memory_refusal(10_150 * MIB, 6_105 * MIB, Some(8_192 * MIB));
        assert!(said.contains("6105 MiB are free"), "{said}");
    }

    #[test]
    fn a_condition_that_only_the_frozen_source_settles_is_not_a_refusal() {
        for code in [
            "preparation_inventory_only",
            "security_descriptors_unresolved",
            "directory_indexes_unverified",
            "allocation_ownership_unverified",
            "dos_short_name",
            "volume_state_flags",
            "unsupported_ntfs_version",
        ] {
            assert_eq!(
                settled_without_the_file(code),
                Some(Condition::Settled),
                "{code}"
            );
        }
        for code in ["backup_boot_unverified", "journal_state_unverified"] {
            assert_eq!(
                settled_without_the_file(code),
                Some(Condition::WhenFrozen),
                "{code}"
            );
        }
        // Everything else is looked at with its file.
        for code in [
            "encrypted_file_attribute",
            "object_id",
            "unsupported_attribute",
        ] {
            assert_eq!(settled_without_the_file(code), None, "{code}");
        }
    }

    #[test]
    fn a_file_deleted_while_a_program_has_it_open_is_no_refusal_and_is_said() {
        let file = |parents: &[u64]| -> crate::ntfs_inspect::FileInventory {
            serde_json::from_value(serde_json::json!({
                "record_number": 5098, "sequence_number": 1,
                "hard_link_count": parents.len(), "is_directory": false,
                "is_metadata": false, "base_file_reference": 0,
                "names": parents.iter().map(|parent| serde_json::json!({
                    "name": "00010000000013EA158BE98E", "name_utf16": [], "namespace": 1,
                    "parent_record_number": parent, "parent_sequence_number": 1
                })).collect::<Vec<_>>(),
                "standard_information": null, "streams": [], "attributes": []
            }))
            .unwrap()
        };
        // Its only name is in NTFS's directory for what was deleted while open.
        assert!(is_deleted_while_open(&file(&[40]), Some(40)));
        // A name anywhere else keeps it a file of the volume.
        assert!(!is_deleted_while_open(&file(&[40, 5]), Some(40)));
        assert!(!is_deleted_while_open(&file(&[5]), Some(40)));
        // A volume without that directory has none; a record without a name is not one.
        assert!(!is_deleted_while_open(&file(&[40]), None));
        assert!(!is_deleted_while_open(&file(&[]), Some(40)));
        let note = deleted_while_open_note(2);
        assert!(
            note.starts_with("2 file(s)") && note.contains("does not meet them"),
            "{note}"
        );
    }

    #[test]
    fn a_volume_that_did_not_hold_still_is_given_time_before_each_further_reading() {
        assert_eq!(READINGS, 4);
        assert_eq!(
            (1..=READINGS).map(pause_before).collect::<Vec<_>>(),
            [0, 2, 5, 10]
        );
        // Nothing beyond the readings there are.
        assert_eq!(pause_before(0), 0);
        assert_eq!(pause_before(READINGS + 1), 0);
    }

    #[test]
    fn only_what_the_inspection_stops_at_twice_is_a_refusal() {
        let decided = |text: &str| Failure {
            text: text.into(),
            decided: true,
        };
        let unread = |text: &str| Failure {
            text: text.into(),
            decided: false,
        };
        // The inspection decided the same thing as in the reading before.
        let wof =
            "MFT record 40: a reparse point of tag 0x80000017 is not one the converter recreates";
        assert!(repeats(&[decided(wof)], &decided(wof)));
        // Not something else, not the first time, and not when another
        // reading came between.
        assert!(!repeats(&[decided("MFT record 41: other")], &decided(wof)));
        assert!(!repeats(&[], &decided(wof)));
        assert!(!repeats(&[decided(wof), unread("other")], &decided(wof)));
        // A structure that could not be read is never a refusal, however
        // often the same words come back: the lab's volume under write load
        // gave these twice running.
        for torn in [
            "invalid INDX signature/size",
            "namespace identity absent or sequence stale",
            "the volume's file records and its allocation bitmap did not agree in one reading",
        ] {
            assert!(!repeats(&[unread(torn)], &unread(torn)), "{torn}");
            assert!(
                !repeats(&[unread(torn), unread(torn)], &unread(torn)),
                "{torn}"
            );
        }
        // The mark is read from the error as the inspection passes it up,
        // with what was added on the way.
        let marked = anyhow::Error::new(n2r_win32::refusal::io_error(wof.into()))
            .context("MFT record 40 (its path: ...)");
        assert!(marked.chain().any(n2r_win32::refusal::is_refusal));
        let named = anyhow::Error::new(n2r_win32::refusal::Refusal("two names".into()));
        assert!(named.chain().any(n2r_win32::refusal::is_refusal));
        let plain = anyhow::anyhow!("invalid INDX signature/size").context("reading an index");
        assert!(!plain.chain().any(n2r_win32::refusal::is_refusal));
        let moved = unchanged(false, "the disk's state changed while the volume was read");
        assert!(
            !moved
                .unwrap_err()
                .chain()
                .any(n2r_win32::refusal::is_refusal)
        );
        assert!(unchanged(true, "unused").is_ok());
    }

    #[test]
    fn a_report_says_what_is_refused_what_is_left_and_what_it_takes() {
        n2r_win32::zone_policy::rule_for_this_thread(Some(true));
        let clean = Outcome::Read(Report {
            estimate: Some(estimate(20_000, 400, 300 << 20)),
            ..Report::default()
        });
        let text = lines(&clean, 4096).join("\n");
        assert!(
            text.starts_with("Nothing was found that a conversion refuses."),
            "{text}"
        );
        assert!(
            text.contains("Decided only when the volume is frozen"),
            "{text}"
        );
        assert!(text.contains("20000 file(s), 400 directories"), "{text}");
        assert!(
            text.contains("To 4 KiB ReFS clusters: 300 MiB stay where they are, 0 MiB are copied."),
            "{text}"
        );
        assert!(
            text.contains("Working storage: planning estimate 14.0 GiB (for 0 file records"),
            "{text}"
        );

        let refused = Outcome::Read(Report {
            refusals: vec!["first reason".into(), "second reason".into()],
            notes: vec!["3 file(s) and directories have an object ID".into()],
            estimate: None,
            cloud: Vec::new(),
            laps: vec![
                ("file records", std::time::Duration::from_millis(1500)),
                (
                    "each file and directory",
                    std::time::Duration::from_millis(700),
                ),
            ],
            plain: Default::default(),
        });
        let text = lines(&refused, 65536).join("\n");
        assert!(
            text.contains("would refuse this volume, for 2 reason(s):"),
            "{text}"
        );
        assert!(
            text.contains("  1. first reason") && text.contains("  2. second reason"),
            "{text}"
        );
        assert!(text.contains("Note: 3 file(s)"), "{text}");
        assert!(
            text.contains(
                "The reading took 2.2 s (file records 1.5 s, each file and directory 0.7 s)."
            ),
            "{text}"
        );
        assert!(!text.contains("What a conversion would take"), "{text}");

        let changing = Outcome::Changing {
            last: "the file records and the bitmap did not agree".into(),
        };
        let text = lines(&changing, 4096).join("\n");
        assert!(
            text.contains("nothing can be said of it and nothing is refused"),
            "{text}"
        );
        assert!(!text.contains("would refuse this volume"), "{text}");
    }
}

/// A dry run of what the recovery environment reads of a Windows volume,
/// on a shadow copy of it, without a restart. Ignored by default; run as
///
/// `N2R_DRY_RUN_DEVICE=\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN
///  N2R_DRY_RUN_WORK=<empty directory> cargo test --lib -- --ignored
///  --nocapture dry_run_of_a_volume_snapshot`
///
/// It inspects the snapshot as the conversion of a Windows volume does
/// (`WindowsPreparation`, the internal indexes), takes the census of what
/// would be made plain with the WOF-only agreement, and asks every object
/// the per-object policy, printing each distinct refusal with how many
/// objects it names and some of them. A refusal of the inspection itself
/// ends it, as it ends a run. A snapshot is not frozen by the converter:
/// its partition length and its shadow-copy files are its own.
#[cfg(all(test, windows))]
mod dry_run {
    use super::*;
    use std::io::{Read, Seek, SeekFrom};

    /// Reads a volume device in whole aligned blocks, as raw volume reads
    /// have to be made, for a reader that asks for any range.
    struct AlignedDevice {
        file: fs::File,
        length: u64,
        position: u64,
        base: u64,
        block: Vec<u8>,
        valid: usize,
    }

    const BLOCK: usize = 1 << 20;

    impl AlignedDevice {
        fn fill(&mut self, at: u64) -> std::io::Result<()> {
            let base = at - at % BLOCK as u64;
            if self.valid != 0 && self.base == base {
                return Ok(());
            }
            let wanted = usize::try_from((self.length - base).min(BLOCK as u64)).unwrap();
            let aligned = wanted.next_multiple_of(4096).min(BLOCK);
            self.file.seek(SeekFrom::Start(base))?;
            let mut read = 0;
            while read < aligned {
                let n = self.file.read(&mut self.block[read..aligned])?;
                if n == 0 {
                    break;
                }
                read += n;
            }
            self.base = base;
            self.valid = read.min(wanted);
            Ok(())
        }
    }

    impl Read for AlignedDevice {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.position >= self.length || output.is_empty() {
                return Ok(0);
            }
            self.fill(self.position)?;
            let within = (self.position - self.base) as usize;
            if within >= self.valid {
                return Ok(0);
            }
            let n = output.len().min(self.valid - within);
            output[..n].copy_from_slice(&self.block[within..within + n]);
            self.position += n as u64;
            Ok(n)
        }
    }

    impl Seek for AlignedDevice {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.position = match to {
                SeekFrom::Start(at) => at,
                SeekFrom::End(delta) => self.length.checked_add_signed(delta).unwrap_or(0),
                SeekFrom::Current(delta) => self.position.checked_add_signed(delta).unwrap_or(0),
            };
            Ok(self.position)
        }
    }

    fn open(device: &str) -> AlignedDevice {
        use std::os::windows::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .share_mode(7)
            .open(device)
            .unwrap_or_else(|error| panic!("opening {device}: {error}"));
        let mut boot = [0u8; 512];
        file.read_exact(&mut boot).unwrap();
        assert_eq!(&boot[3..11], b"NTFS    ", "{device} is not NTFS");
        let sector = u64::from(u16::from_le_bytes([boot[11], boot[12]]));
        let sectors = u64::from_le_bytes(boot[40..48].try_into().unwrap());
        AlignedDevice {
            file,
            // The volume, and the backup boot sector after it.
            length: (sectors + 1) * sector,
            position: 0,
            base: 0,
            block: vec![0; BLOCK],
            valid: 0,
        }
    }

    #[test]
    #[ignore = "reads a shadow copy named by N2R_DRY_RUN_DEVICE"]
    fn dry_run_of_a_volume_snapshot() {
        let device = std::env::var("N2R_DRY_RUN_DEVICE").expect("N2R_DRY_RUN_DEVICE");
        let work =
            std::path::PathBuf::from(std::env::var("N2R_DRY_RUN_WORK").expect("N2R_DRY_RUN_WORK"));
        fs::create_dir_all(&work).unwrap();
        // The live readout, as the recovery environment shows it.
        n2r_win32::console::set_mode(Some(n2r_win32::console::Mode::Text));
        let mut reader = open(&device);
        let length = reader.length;
        let available = n2r_win32::resource_native::observe_available_resources(&work).unwrap();
        let scratch =
            super::super::resource::aligned(available.scratch_available_bytes.saturating_sub(
                super::super::resource::reserve(available.scratch_available_bytes),
            ));
        let resources = super::super::resource::budget(available, scratch, 0).unwrap();
        let budget = SourceMetadataBudget::from_resource_budget(resources).unwrap();
        let source_scratch = SourceScratch::new(budget).unwrap();
        let started = std::time::Instant::now();
        println!("dry run: inspecting {device} ({length} bytes) as a Windows volume");
        // As the conversion of a Windows volume inspects it, frozen.
        let raw = crate::ntfs_inspect::inspect_paged_with_layout_scope(
            &mut reader,
            length,
            resources,
            crate::verification_policy::VerificationPolicy::ExtentIdentityV1,
            &work.join("raw"),
            &source_scratch,
            n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows,
            None,
        )
        .unwrap_or_else(|error| panic!("INSPECTION REFUSED: {error:#}"));
        println!(
            "dry run: inspection done in {:.0} s: {} records, allocation {:?}",
            started.elapsed().as_secs_f64(),
            raw.file_count(),
            raw.allocation().status
        );
        // The online check's verification of the internal indexes (the
        // Windows variant needs the frozen run's own disk binding).
        match crate::ntfs_internal::verify_domain(&mut reader, &raw, &work.join("indexes")) {
            Ok(_) => println!("dry run: internal indexes verified"),
            // The run uses the Windows variant, with a live object-ID witness
            // this snapshot has none of.
            Err(error) => {
                println!("internal indexes (data-volume check, not the run's): {error:#}")
            }
        }

        match crate::ntfs_transactions::inspect_scope_domain(&raw) {
            Ok(scope) => println!(
                "dry run: transaction scope: {} default log record(s), {} Windows user TxF marker(s)",
                scope.default_log_records.len(),
                scope.windows_user_marker_records
            ),
            Err(error) => println!("TRANSACTION SCOPE REFUSED: {error:#}"),
        }

        // As the run agreed before its restart.
        crate::plain_consent::agree_wof_only();
        crate::plain_consent::agree_to_drop_origin_claims();
        match crate::plain_projection::census(&raw, true) {
            Ok(census) => println!(
                "dry run: plain census with the WOF-only agreement: {} object(s), {} WOF file(s), {} copies, {} not carried",
                census.list.len(),
                census.wof.len(),
                census.copies.len(),
                census.rows.len().saturating_sub(census.list.len())
            ),
            Err(error) => println!("PLAIN CENSUS REFUSED: {error:#}"),
        }

        let mut counts = ntfs_admission::TreeCounts::default();
        for ordinal in 0..raw.file_count() {
            let file = raw.file(ordinal).unwrap();
            if ntfs_admission::paged::internal_role(&raw, &file)
                .unwrap()
                .is_none()
            {
                counts.add(&file).unwrap();
            }
        }
        let sha: [u8; 32] = hex::decode(raw.canonical_sha256().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let admission = SourceResourceAdmission::new_held(
            sha,
            raw.header().mft_record_count,
            raw.file_count(),
            counts.files,
            counts.directories,
            counts.streams,
            resources,
            true,
        )
        .unwrap_or_else(|error| panic!("RESOURCE ADMISSION REFUSED: {error}"));
        let aliases = crate::boot_alias::WindowsAliasDomain::derive(
            &raw,
            &work.join("windows-aliases"),
            &source_scratch,
        )
        .unwrap_or_else(|error| panic!("WINDOWS ALIASES REFUSED: {error:#}"));
        println!("dry run: {} Windows alias(es) derived", aliases.len());
        let mut reasons: std::collections::BTreeMap<String, (u64, Vec<String>)> =
            Default::default();
        let mut asked = 0u64;
        for ordinal in 0..raw.file_count() {
            let file = raw.file(ordinal).unwrap();
            if ntfs_admission::paged::internal_role(&raw, &file)
                .unwrap()
                .is_some()
            {
                continue;
            }
            asked += 1;
            // The Windows policy, as the conversion of a Windows volume
            // applies it.
            let mut issues = match ntfs_admission::paged::ordinary_user_issues_windows(
                &raw, &file, admission, &aliases,
            ) {
                Ok(issues) => issues,
                Err(error) => vec![format!("ERROR {error:#}")],
            };
            // What the shadow tree makes of its extended attributes.
            if let Err(error) = crate::ntfs_extended_attributes::windows_target_projection(&file) {
                issues.push(format!("EA PROJECTION {error:#}"));
            }
            for issue in issues {
                // Grouped by what it says, not by the object it names: its
                // start, with the record numbers taken out.
                let key: String = issue
                    .chars()
                    .take(130)
                    .collect::<String>()
                    .split("FILE ")
                    .map(|part| part.trim_start_matches(|c: char| c.is_ascii_digit()))
                    .collect::<Vec<_>>()
                    .join("FILE #");
                let entry = reasons.entry(key).or_default();
                entry.0 += 1;
                if entry.1.len() < 4 {
                    let path = ntfs_admission::paged::refused_object_path(&raw, &file)
                        .map(|p| format!("\\{}", p.join("\\")))
                        .unwrap_or_else(|| format!("FILE {}", file.record_number));
                    entry.1.push(path);
                }
            }
        }
        println!(
            "dry run: {asked} object(s) asked; {} distinct refusal(s):",
            reasons.len()
        );
        for (reason, (count, examples)) in &reasons {
            println!(
                "  {count:>7}  {reason}\n           e.g. {}",
                examples.join(" | ")
            );
        }
        println!("dry run: done in {:.0} s", started.elapsed().as_secs_f64());
    }
}
