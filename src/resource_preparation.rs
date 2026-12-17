//! Generic owning-machine V4 preparation. Hardware budgets and native
//! bindings are supplied by the caller; no fixture identity, job or count can
//! qualify a source. The live prepared owner never escapes this function.
use crate::{
    artifact_arena::{ArenaUsage, ArtifactArena, ArtifactGroup},
    general_composite_target::paged_memory::ArenaReportMemory,
    general_reconstruct::selected_native_journal::BoundNativeCreationJournal,
    general_shadow::{
        self, PagedInputs,
        paged_candidate::{PagedPayloadRoutes, PagedSourceBackedCandidateWithScope},
        paged_capture::capture_target_selected,
        source_backed::{
            CaptureBudget, CaptureProgress, PagedSourceByteAdapter, PagedSourceByteAdapterWithScope,
        },
    },
    general_source_admission::resource::ResourceSourceContext,
    ntfs_inspect::{SourceMetadataBudget, paged_storage::SourceScratch},
    selected_capacity::SelectedCapacityPolicy,
    selected_journal::{
        SelectedMarkerProfile,
        resource_domain::{
            ResourceJournalBudget, ResourceJournalDomain,
            captured_candidate::ProtectedCapturedCandidate,
            prepare::{ResourcePreparedConversion, prepare_native_from_protected_capture},
        },
    },
    shadow_tree::{PagedExpectedTree, source_pages::SourceExpectedDomain},
    verification_policy::VerificationPolicy,
};

#[path = "resource_placement.rs"]
mod placement_evidence;

pub(crate) mod abort;
pub(crate) mod early_guard;
pub(crate) mod file_observer;
pub(crate) mod image_export;
#[path = "resource_partition_preparation.rs"]
pub(crate) mod partition_preparation;
#[path = "resource_partition_target.rs"]
pub(crate) mod partition_target;
mod resume_checkpoint;
pub(crate) mod resume_origin;
pub(crate) mod resume_session_inputs;
pub(crate) mod resume_workspace;
use anyhow::{Context, Result, ensure};

/// What a preparation is for. A conversion carries the closure that applies
/// the prepared journal. A diagnose run has none: it collects per-object
/// failures and stops before publication, so nothing it builds can reach
/// the source.
enum Goal<'a, F> {
    Convert(F),
    Diagnose,
    /// No journal consumer and no activation of a source writer.
    Export(&'a image_export::Export<'a>),
}

/// How a diagnose run ended, once the source was back as unchanged NTFS.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct DiagnoseOutcome {
    /// One line for each object the shadow could not be built for.
    pub failures: Vec<String>,
    /// The run stopped at its failure limit before examining every object.
    pub stopped_at_limit: bool,
    /// The disk on which the unchanged NTFS source was restored.
    pub restored_disk_number: u32,
}
impl std::fmt::Display for DiagnoseOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "diagnose complete: {} per-object failures{}; nothing was published or written to the source",
            self.failures.len(),
            if self.stopped_at_limit {
                " (stopped at the failure limit)"
            } else {
                ""
            }
        )
    }
}
impl std::error::Error for DiagnoseOutcome {}

/// Raised at the diagnose stop. The failure path that restores the source
/// turns it into a [`DiagnoseOutcome`]; if the source cannot be restored it
/// stays an ordinary error.
#[derive(Debug)]
struct DiagnoseStop;
impl std::fmt::Display for DiagnoseStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("diagnose stopped before publication")
    }
}
impl std::error::Error for DiagnoseStop {}

/// The live guard closed before publication and verified that NTFS is back.
/// The owning CLI may retire the shadow even though the intent file exists.
#[derive(Debug)]
pub(crate) struct RestoredBeforePublication(u32);

impl std::fmt::Display for RestoredBeforePublication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "conversion failed before publication; unchanged original NTFS restored on disk {}",
            self.0
        )
    }
}

static FAIL_AFTER_SHADOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn arm_failure_after_shadow() {
    FAIL_AFTER_SHADOW.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The apply closure a diagnose run does not have.
type NeverApplied<O> = for<'journal, 'domain, 'capture, 'proof, 'scope, 'expected> fn(
    ResourcePreparedConversion<'journal, 'domain, 'capture, 'proof, 'scope, 'expected>,
    &mut Vec<NativeEvent>,
    &mut O,
) -> Result<
    std::convert::Infallible,
>;

/// Builds the shadow, reports every per-object failure and stops before
/// publication. There is no apply closure on this path. `Ok` means the
/// diagnosis finished and the source is back as unchanged NTFS.
pub(crate) fn diagnose<O: PreparationObserver>(
    request: ResourcePreparationRequest,
    output: &Path,
    observer: &mut O,
) -> Result<DiagnoseOutcome> {
    let stopped: Result<std::convert::Infallible> = prepare_with_mode(
        request,
        output,
        observer,
        Goal::<NeverApplied<O>>::Diagnose,
        None,
    );
    match stopped {
        Ok(never) => match never {},
        Err(error) => error.downcast::<DiagnoseOutcome>(),
    }
}

/// Process-wide switch for `--recheck-everything`: re-read every working file
/// and the whole source at every checkpoint, as the converter always used to,
/// instead of once at the gate before the first write to the source.
static RECHECK_EVERYTHING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
pub(crate) fn set_recheck_everything() {
    RECHECK_EVERYTHING.store(true, std::sync::atomic::Ordering::SeqCst);
}
pub(crate) fn recheck_everything() -> bool {
    RECHECK_EVERYTHING.load(std::sync::atomic::Ordering::SeqCst)
}

use n2r_win32::{
    GeneralFrozenPartition, NativeEvent,
    general_layout::GeneralSourceShadowBinding,
    journal_file::{GeneralJournalStorageBinding, JournalProfile, MarkerStorageUse},
    tree_resources::{ResourceBudget, SourceResourceAdmission},
};
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    ops::{Deref, DerefMut},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub(crate) struct ResourcePreparationRequest {
    pub pair: GeneralSourceShadowBinding,
    pub journal: GeneralJournalStorageBinding,
    pub resources: ResourceBudget,
    pub verification_policy: VerificationPolicy,
    pub selected_capacity_policy: SelectedCapacityPolicy,
    pub maximum_placement_bytes: u64,
    pub maximum_placement_submissions: usize,
    pub maximum_materialized_bytes: u64,
    pub maximum_source_read_bytes: Option<u64>,
    pub capture_arena_bytes: u64,
    pub locator_arena_bytes: u64,
    pub max_journal_bytes: u64,
    pub max_literal_backing_bytes: u64,
    pub max_combined_backing_and_journal_bytes: u64,
    pub minimum_free_bytes: u64,
    pub marker_profile: Option<SelectedMarkerProfile>,
    pub marker_use: MarkerStorageUse,
    /// Detaches and deletes the shadow's image, from the owner of its
    /// attachment; called once, when the capture has ended (`--verify fast`
    /// conversions that are not resumed). `None`: the image stays to the end.
    pub release_shadow: Option<Box<dyn FnOnce() -> Result<()>>>,
}

/// The record, in a run's `conversion` folder, that its shadow was given up
/// after the capture: such a run cannot be resumed, only cancelled.
pub(crate) const SHADOW_RELEASED_FILE: &str = "shadow-released.json";

/// Immutable cached inputs describe facts. Fresh source continuity and native
/// cold-shadow adoption below must issue this invocation's actual owners.
#[derive(Clone)]
pub(crate) struct ResumePreparation {
    pub arena_root: PathBuf,
    pub arena: ArtifactArena,
    pub locator_group: crate::artifact_arena::ArtifactGroupPermit,
    pub source: crate::general_source_admission::resource::SourceCacheOriginPins,
    pub source_origin_sha256: [u8; 32],
    pub expected: crate::general_source_admission::resource::SourceCacheFilePin,
    pub expected_binding: Option<crate::shadow_tree::ExpectedBindingPin>,
    pub completed_placement: Option<resume_session_inputs::HeldCompletedPlacement>,
    pub completed_payloads: Option<resume_session_inputs::HeldCompletedPayloads>,
    pub shadow_start: resume_session_inputs::ShadowStart,
    pub shadow_origin: n2r_win32::shadow_native::private_tree::recovery::ExternalOriginPins,
    pub prior_spend: n2r_win32::shadow_native::private_tree::recovery::PartialPlacementSpend,
    pub placement_limits: n2r_win32::shadow_native::private_tree::recovery::RecoveryLimits,
    pub legacy_terminal: Option<crate::general_source_admission::resource::SourceCacheFilePin>,
    pub prior_resume_intent: Option<crate::preparation_resume::ArtifactPin>,
    pub workspace_origin: Option<(PathBuf, GeneralJournalStorageBinding)>,
    pub parent_resources: resume_origin::ParentPublicResources,
}
impl ResourcePreparationRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        self.resources.validate()?;
        self.pair.source.validate()?;
        self.pair.shadow.validate()?;
        self.journal.validate()?;
        let a = &self.pair.source;
        let b = &self.pair.shadow;
        ensure!(
            a.disk_number != b.disk_number
                && n2r_win32::layout::guid_bytes(&a.identity.disk_guid)?
                    != n2r_win32::layout::guid_bytes(&b.identity.disk_guid)?
                && n2r_win32::layout::guid_bytes(&a.identity.partition_guid)?
                    != n2r_win32::layout::guid_bytes(&b.identity.partition_guid)?
                && n2r_win32::layout::guid_bytes(&a.volume_guid)?
                    != n2r_win32::layout::guid_bytes(&b.volume_guid)?
                && a.identity.partition_bytes == b.identity.partition_bytes
                && a.identity.logical_sector_bytes == b.identity.logical_sector_bytes
                && a.identity.physical_sector_bytes == b.identity.physical_sector_bytes,
            "resource preparation source/shadow identity or geometry differs"
        );
        for disk in [a, b] {
            ensure!(
                n2r_win32::same_disk::apart(disk, &self.journal.disk)?,
                "resource journal must be independent of both data disks"
            );
        }
        let profile = JournalProfile::from_schema_and_capacity(3, Some(self.max_journal_bytes))?;
        ensure!(
            profile.max_journal_bytes() == self.max_journal_bytes
                && self.maximum_placement_bytes > 0
                && self.maximum_placement_submissions > 0
                && self.maximum_materialized_bytes > 0
                && self.maximum_source_read_bytes.is_none_or(|b| b > 0)
                && self.capture_arena_bytes > 0
                && self.locator_arena_bytes > 0
                && self.max_literal_backing_bytes > 0
                && self.max_combined_backing_and_journal_bytes >= self.max_journal_bytes
                && self.minimum_free_bytes > 0,
            "resource preparation capacity differs"
        );
        Ok(())
    }
    fn source_read_budget(
        &self,
        expected: &PagedExpectedTree,
        admission: SourceResourceAdmission,
    ) -> Result<u64> {
        if let Some(bytes) = self.maximum_source_read_bytes {
            return Ok(bytes);
        }
        // Dataset-derived allowance for construction and ordered verification,
        // plus complete source/stream metadata revalidation. No file-count or
        // fixed-volume ceiling substitutes for the actual admitted domain.
        expected
            .logical_bytes()
            .checked_mul(4)
            .and_then(|n| n.checked_add(self.pair.source.identity.partition_bytes))
            .and_then(|n| {
                admission
                    .data_streams
                    .checked_mul(admission.budget.max_row_bytes)
                    .and_then(|m| n.checked_add(m))
            })
            .context("actual source read-work budget overflow")
    }
}

pub(crate) struct PreShadow<'a> {
    pub context: &'a ResourceSourceContext,
    pub expected: &'a PagedExpectedTree,
    pub arena: &'a ArtifactArena,
    pub projection_memory_before: ArenaUsage,
    pub projection_memory_after: ArenaUsage,
    pub projection_wire_bytes: u64,
}
pub(crate) trait PreparationObserver {
    fn private_image(&self) -> bool {
        false
    }
    fn capped_arena_ram(&self) -> Option<u64> {
        None
    }
    /// Cleanup policy only. Actual unchanged-source or ABT proofs must still
    /// be issued by the live owning context; this flag grants no device access.
    fn restore_source_on_pre_ap_failure(&self) -> bool {
        false
    }
    fn prefer_durable_preparation_cancellation(&self) -> bool {
        false
    }
    fn remaining_scratch_reservation_bytes(&self) -> u64 {
        0
    }
    /// Actual provider/backing owner, not a serialized capacity claim. Long
    /// native loops must consult this before their bounded allocating work.
    fn backing_resource_guard(
        &self,
    ) -> Option<std::sync::Arc<n2r_win32::managed_shadow::BackingResourceGuard>> {
        None
    }
    /// The shadow is given up after its capture: let go of its backing.
    fn shadow_released(&mut self) {}
    fn progress_reporter(&self) -> n2r_win32::progress::Reporter {
        n2r_win32::progress::Reporter::default()
    }
    fn parent_public_resources(&self) -> Option<&resume_origin::ParentPublicResources> {
        None
    }
    fn preparation_created(&mut self, _pin: &early_guard::GuardPin) -> Result<()> {
        Ok(())
    }
    fn native_events(&mut self, phase: &'static str, events: &mut Vec<NativeEvent>) -> Result<()>;
    fn source_prepared(&mut self, _context: &ResourceSourceContext) -> Result<()> {
        Ok(())
    }
    fn expected_prepared(
        &mut self,
        _context: &ResourceSourceContext,
        _expected: &PagedExpectedTree,
    ) -> Result<()> {
        Ok(())
    }
    fn before_shadow(&mut self, _observation: PreShadow<'_>) -> Result<()> {
        Ok(())
    }
    fn published(&mut self, _path: &Path, _sha: &str, _locator_sha: [u8; 32]) -> Result<()> {
        Ok(())
    }
    fn note(&mut self, value: &serde_json::Value) -> Result<()> {
        let mut out = n2r_win32::console::stdout();
        serde_json::to_writer(&mut out, value)?;
        out.write_all(b"\n")?;
        out.flush()?;
        Ok(())
    }
    fn incomplete_events(&mut self, phase: &'static str, events: &mut Vec<NativeEvent>) {
        let mut out = n2r_win32::console::stderr();
        let written = serde_json::to_writer(&mut out, &serde_json::json!({
            "kind":"resource-preparation-incomplete-native-events", "phase":phase,"events":events
        })).and_then(|_| out.write_all(b"\n").map_err(serde_json::Error::io))
            .and_then(|_| out.flush().map_err(serde_json::Error::io));
        if written.is_ok() {
            events.clear();
        }
    }
}
pub(crate) struct StdoutObserver;
impl PreparationObserver for StdoutObserver {
    fn native_events(&mut self, phase: &'static str, events: &mut Vec<NativeEvent>) -> Result<()> {
        let mut out = n2r_win32::console::stdout();
        serde_json::to_writer(
            &mut out,
            &serde_json::json!({"kind":"resource-native-events","phase":phase,"events":events}),
        )?;
        out.write_all(b"\n")?;
        out.flush()?;
        events.clear();
        Ok(())
    }
}
pub(crate) struct EventLog<'a, O: PreparationObserver> {
    phase: &'static str,
    events: Vec<NativeEvent>,
    observer: &'a mut O,
}
impl<'a, O: PreparationObserver> EventLog<'a, O> {
    pub(crate) fn new(observer: &'a mut O) -> Self {
        Self {
            phase: "initial",
            events: Vec::new(),
            observer,
        }
    }
    pub(crate) fn phase(&mut self, phase: &'static str) {
        self.phase = phase;
        n2r_win32::perf::phase(phase);
        use n2r_win32::progress::{Phase, Unit, Update};
        let typed = match phase {
            "source-preparation" | "source-recheck" => Some(Phase::SourceEvidence),
            "expected-preparation" => Some(Phase::ExpectedPreparation),
            "shadow-allocation" => Some(Phase::ShadowAllocation),
            "shadow-placement" => Some(Phase::Placement),
            "metadata-recovery-verification" => Some(Phase::PayloadVerification),
            "protected-target-capture" => Some(Phase::TargetCapture),
            "native-journal-preparation" => Some(Phase::RecoveryJournal),
            _ => None,
        };
        if let Some(phase) = typed {
            self.observer
                .progress_reporter()
                .report(Update::new(phase, Unit::Operations, 0, None));
        }
    }
    pub(crate) fn checkpoint(&mut self) -> Result<()> {
        self.observer.native_events(self.phase, &mut self.events)?;
        ensure!(
            self.events.is_empty(),
            "native event observer did not drain its completed batch"
        );
        Ok(())
    }
}
impl<O: PreparationObserver> Deref for EventLog<'_, O> {
    type Target = Vec<NativeEvent>;
    fn deref(&self) -> &Self::Target {
        &self.events
    }
}
impl<O: PreparationObserver> DerefMut for EventLog<'_, O> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.events
    }
}
impl<O: PreparationObserver> Drop for EventLog<'_, O> {
    fn drop(&mut self) {
        if !self.events.is_empty() {
            self.observer
                .incomplete_events(self.phase, &mut self.events);
        }
    }
}

pub(crate) fn create_external_output(
    output: &Path,
    journal: &GeneralJournalStorageBinding,
) -> Result<Vec<File>> {
    let parent = output.parent().context("diagnostic output parent absent")?;
    let leaf = output
        .file_name()
        .and_then(|v| v.to_str())
        .context("ordinary output name required")?;
    ensure!(
        !leaf.is_empty()
            && !leaf.ends_with([' ', '.'])
            && !leaf.chars().any(|c| c.is_control()
                || matches!(c, ':' | '/' | '\\' | '"' | '<' | '>' | '|' | '?' | '*')),
        "ambiguous diagnostic output name refused"
    );
    let mut held = Vec::new();
    for ancestor in parent.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let meta = std::fs::symlink_metadata(ancestor)?;
        ensure!(
            meta.is_dir() && meta.file_attributes() & 0x400 == 0,
            "output ancestry must be ordinary directories"
        );
        // Attribute-only handles used to pin the route. Share everything,
        // including delete: another holder with delete access on a working
        // directory must not turn this into a sharing violation.
        let handle = OpenOptions::new()
            .access_mode(0x80)
            .share_mode(7)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(ancestor)
            .with_context(|| format!("holding output ancestor {}", ancestor.display()))?;
        let actual = handle.metadata()?;
        ensure!(
            actual.is_dir() && actual.file_attributes() & 0x400 == 0,
            "held output ancestry is not ordinary"
        );
        held.push(handle);
    }
    let first = held
        .first()
        .context("held diagnostic output parent missing")?;
    let first_id = n2r_win32::file_storage::file_id_info(first)?;
    let route = n2r_win32::file_storage::final_path_guid(first)?;
    let end = route
        .find("}\\")
        .context("output parent has no volume GUID root")?
        + 1;
    ensure!(
        route[..end].eq_ignore_ascii_case(&journal.disk.volume_path()?),
        "diagnostic output must be on the actual external journal volume"
    );
    let checked = OpenOptions::new()
        .access_mode(0x80)
        .share_mode(7)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(parent)
        .with_context(|| format!("rechecking output parent {}", parent.display()))?;
    ensure!(
        n2r_win32::file_storage::file_id_info(&checked)? == first_id
            && n2r_win32::file_storage::final_path_guid(&checked)?.eq_ignore_ascii_case(&route),
        "output parent route changed before creation"
    );
    held.push(checked);
    std::fs::create_dir(output).with_context(|| format!("creating output {}", output.display()))?;
    let created = OpenOptions::new()
        .access_mode(0x80)
        .share_mode(7)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(output)
        .with_context(|| format!("holding created output {}", output.display()))?;
    let created_meta = created.metadata()?;
    let created_route = n2r_win32::file_storage::final_path_guid(&created)?;
    ensure!(
        created_meta.is_dir()
            && created_meta.file_attributes() & 0x400 == 0
            && created_route
                .to_ascii_lowercase()
                .starts_with(&(route.trim_end_matches('\\').to_ascii_lowercase() + "\\")),
        "created diagnostic output differs from held parent"
    );
    held.push(created);
    Ok(held)
}

pub(crate) fn prepare_with<T, O, F>(
    request: ResourcePreparationRequest,
    output: &Path,
    observer: &mut O,
    // `consume` applies the prepared journal to the source.
    _authority: &crate::execution_mode::SourceChangeAuthority,
    consume: F,
) -> Result<T>
where
    O: PreparationObserver,
    F: for<'journal, 'domain, 'capture, 'proof, 'scope, 'expected> FnOnce(
        ResourcePreparedConversion<'journal, 'domain, 'capture, 'proof, 'scope, 'expected>,
        &mut Vec<NativeEvent>,
        &mut O,
    ) -> Result<T>,
{
    prepare_with_mode(request, output, observer, Goal::Convert(consume), None)
}

pub(crate) fn resume_with<T, O, F>(
    request: ResourcePreparationRequest,
    output: &Path,
    observer: &mut O,
    resume: &ResumePreparation,
    _authority: &crate::execution_mode::SourceChangeAuthority,
    consume: F,
) -> Result<T>
where
    O: PreparationObserver,
    F: for<'journal, 'domain, 'capture, 'proof, 'scope, 'expected> FnOnce(
        ResourcePreparedConversion<'journal, 'domain, 'capture, 'proof, 'scope, 'expected>,
        &mut Vec<NativeEvent>,
        &mut O,
    ) -> Result<T>,
{
    prepare_with_mode(
        request,
        output,
        observer,
        Goal::Convert(consume),
        Some(resume),
    )
}

fn prepare_with_mode<T, O, F>(
    mut request: ResourcePreparationRequest,
    output: &Path,
    observer: &mut O,
    goal: Goal<'_, F>,
    resume: Option<&ResumePreparation>,
) -> Result<T>
where
    O: PreparationObserver,
    F: for<'journal, 'domain, 'capture, 'proof, 'scope, 'expected> FnOnce(
        ResourcePreparedConversion<'journal, 'domain, 'capture, 'proof, 'scope, 'expected>,
        &mut Vec<NativeEvent>,
        &mut O,
    ) -> Result<T>,
{
    let original_resources = request.resources;
    let trust_repair_allocation = if request.pair.source.layout_profile
        == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows
    {
        let allocation =
            crate::refs_security_integration::TrustRepairAllocation::split(original_resources)?;
        request.resources = allocation.main;
        Some(allocation)
    } else {
        None
    };
    request.validate()?;
    let parent = output.parent().context("diagnostic output parent absent")?;
    let available = n2r_win32::resource_native::observe_available_resources(parent)?;
    if let Some(saved) = resume {
        ensure!(
            saved.source.source == request.pair.source
                && saved.source.resource_admission.budget == request.resources
                && saved.source.policy == request.verification_policy
                && original_resources.ram_bytes <= available.available_physical_bytes,
            "resume source/wire profile or actual RAM differs"
        );
    } else {
        available.validate_budget(original_resources)?;
    }
    let _output_ancestry = create_external_output(output, &request.journal)?;
    let excluded = [request.pair.source.clone(), request.pair.shadow.clone()];
    let arena = if let Some(saved) = resume {
        ensure!(
            saved.arena.budget() == request.resources,
            "resume inputs lost the actual newly admitted arena"
        );
        saved.arena.clone()
    } else {
        ArtifactArena::new_with_reserve(
            output,
            request.resources,
            &excluded,
            request.minimum_free_bytes,
            observer.capped_arena_ram().map(|limit| {
                limit.saturating_sub(original_resources.ram_bytes - request.resources.ram_bytes)
            }),
        )?
    };
    if request.pair.source.layout_profile
        == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows
    {
        if let Some(saved) = resume {
            arena.require_native_allocation(saved.source.resource_admission)?;
        } else {
            arena.use_windows_native_allocation(&request.pair.source)?;
        }
    }
    ensure!(
        arena
            .volume_guid_path()?
            .eq_ignore_ascii_case(&request.journal.disk.volume_path()?),
        "diagnostic arena must use the actual external journal volume"
    );
    let mut events = EventLog::new(observer);
    if let Some(allocation) = trust_repair_allocation {
        events.observer.note(&serde_json::json!({
            "kind":"Windows-constructor-security-repair-resource-split-v1",
            "allocation":allocation,"combined_budget_unchanged":true,
            "source_security_expectations_changed":false,
        }))?;
    }
    let locator_group = if let Some(saved) = resume {
        ensure!(
            saved.locator_group.group() == ArtifactGroup::RecoveryCopy
                && saved.locator_group.arena().same_arena(&arena),
            "resume locator group differs from actual arena"
        );
        saved.locator_group.clone()
    } else {
        arena.reserve_group(ArtifactGroup::RecoveryCopy, request.locator_arena_bytes)?
    };
    events.phase("early-preparation-guard");
    let early_guard = early_guard::EarlyPreparationGuard::create(
        &request.pair,
        &request.journal,
        request.resources,
        output,
        &arena,
        &locator_group,
        &mut events,
    )?;
    events.observer.preparation_created(&early_guard.pin())?;
    if resume.is_some() {
        // Exercise the exact checkpoint owner/path conversion before any
        // expensive source revalidation or source exclusion begins.
        resume_checkpoint::preflight_new_guard(&early_guard, &locator_group)?;
    }
    events.observer.note(
        &serde_json::json!({"kind":"resource-preparation-cancellation-anchor",
        "intent":early_guard.pin(),"source_payload_writes_authorized":false}),
    )?;
    if !events.observer.private_image() {
        let pin = early_guard.pin();
        // The way back below names both; the two on their own only explain.
        if crate::explain::on() {
            println!(
                "Preparation recovery: {}\nPreparation SHA-256: {}",
                pin.path.display(),
                pin.sha256
            );
        }
        // From here until "To recover:" is printed nothing is written to
        // the volume, but it is held offline and read-only. A run that is
        // cut off in between leaves it so; this is the way back, and the
        // lab runs exactly this line (-StopDuringPreparation).
        println!(
            "If this run is cut off while it prepares (before any \"To recover:\" line), the volume stays offline and read-only. To get it back as NTFS: ntfs2refs --recover \"{}\" --recovery-sha256 {} --rollback",
            output.display(),
            pin.sha256
        );
        std::io::stdout().flush()?;
    }
    events.checkpoint()?;
    events.phase("source-preparation");
    let mut phase = "source-start";
    let restore_on_failure = events.observer.restore_source_on_pre_ap_failure()
        && !events.observer.prefer_durable_preparation_cancellation();
    let source_result = if let Some(saved) = resume {
        ResourceSourceContext::prepare_cached_exact_with_guard(
            request.pair.source.clone(),
            request.resources,
            request.verification_policy,
            &output.join("source"),
            &arena,
            &mut events,
            &mut phase,
            restore_on_failure,
            early_guard,
            &saved.source,
            saved.source_origin_sha256,
        )
    } else {
        ResourceSourceContext::prepare_with_guard(
            request.pair.source.clone(),
            request.resources,
            request.verification_policy,
            &output.join("source"),
            &arena,
            &mut events,
            &mut phase,
            restore_on_failure,
            Some(early_guard),
        )
    };
    events.phase(phase);
    let mut context = source_result?;
    let mut published: Option<(PathBuf, [u8; 32])> = None;
    // Held outside the preparation below so that its failure path can report them.
    let diagnose_failures =
        matches!(goal, Goal::Diagnose).then(general_shadow::DeferredFailures::default);
    let result = (|| -> Result<T> {
        events.checkpoint()?;
        events.phase("source-recheck");
        context.require_source_evidence()?;
        context.recheck_source(&mut events)?;
        events.checkpoint()?;
        events.observer.source_prepared(&context)?;
        let admission = context.resource_admission();
        events.phase("expected-preparation");
        let profile = crate::ntfs_admission::ResourceProfile::ResourceBoundedV4(Some(admission));
        request
            .pair
            .validate_with_resource_profile(profile.native_profile())?;
        let source_budget = SourceMetadataBudget::from_resource_budget(request.resources)?;
        let aux_group = if let Some(group) = context.cached_auxiliary_group() {
            ensure!(
                group.arena().same_arena(&arena),
                "cached auxiliary owner differs"
            );
            arena.retained_group(ArtifactGroup::Auxiliary, source_budget.scratch_bytes)?
        } else {
            arena.reserve_group(ArtifactGroup::Auxiliary, source_budget.scratch_bytes)?
        };
        let aux_scratch = SourceScratch::new_auxiliary_in_arena(source_budget, aux_group)?;
        let projection_dir = output.join("projection");
        std::fs::create_dir(&projection_dir)?;
        n2r_win32::perf::step("derive source projection");
        let projection = if resume.is_none() {
            Some(context.derive_projection(admission, &projection_dir, &aux_scratch)?)
        } else {
            None
        };
        if let Some(projection) = projection.as_ref() {
            if let Some(report) = projection.windows_ea_normalization_report()? {
                events.observer.note(&report)?;
            }
            if let Some(report) = projection.windows_txf_disposition_report()? {
                events.observer.note(&report)?;
            }
            if let Some(report) = projection.windows_object_id_disposition_report()? {
                events.observer.note(&report)?;
            }
        }
        let expected_group = arena.reserve_group(
            ArtifactGroup::Expected,
            admission.expected_page_budget()?.max_file_bytes,
        )?;
        n2r_win32::perf::step("build expected tree");
        let expected = if let Some(saved) = resume {
            ensure!(
                saved.expected.sha256 == hex::encode(saved.shadow_origin.expected_pages_sha256),
                "cached expected and recovered shadow origin differ"
            );
            let (expected_path, artifact) = if saved.workspace_origin.is_some()
                && !saved.expected.path.starts_with(&saved.arena_root)
            {
                let source = OpenOptions::new()
                    .read(true)
                    .share_mode(1)
                    .custom_flags(0x00200000)
                    .open(&saved.expected.path)?;
                let before = n2r_win32::reference_file::observe_reference_file_handle_with_limit(
                    &source,
                    saved.expected.bytes,
                )?;
                ensure!(
                    before.file_bytes == saved.expected.bytes,
                    "migrated expected length differs"
                );
                let path = output.join("expected.pages");
                let permit = expected_group.reserve_file(&path, saved.expected.bytes)?;
                let mut target = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(permit.path())?;
                let _ram = arena.reserve_ram(65536)?;
                let mut source = source;
                let mut buffer = [0u8; 65536];
                let mut remaining = saved.expected.bytes;
                while remaining > 0 {
                    let n = remaining.min(buffer.len() as u64) as usize;
                    std::io::Read::read_exact(&mut source, &mut buffer[..n])?;
                    target.write_all(&buffer[..n])?;
                    remaining -= n as u64;
                }
                target.sync_all()?;
                drop(target);
                ensure!(
                    n2r_win32::reference_file::observe_reference_file_handle_with_limit(
                        &source,
                        saved.expected.bytes
                    )? == before,
                    "migrated expected source changed while copied"
                );
                let lease = permit.verify_closed(&saved.expected.sha256)?;
                (path, lease)
            } else {
                (
                    saved.expected.path.clone(),
                    expected_group.adopt_existing(
                        &saved.expected.path,
                        &saved.expected.sha256,
                        saved.expected.bytes,
                    )?,
                )
            };
            let expected = if context.cache_metadata_refreshed() {
                let mut body = PagedExpectedTree::open_cached_body_in_group(
                    &expected_path,
                    &saved.expected.sha256,
                    admission,
                    &expected_group,
                    artifact,
                )?;
                let proof = context.authorize_cached_expected_rebind(&body)?;
                body.rebind_cached_body(
                    proof,
                    &expected_group,
                    &output.join("expected-source-binding.json"),
                )?;
                body
            } else if let Some(binding) = saved.expected_binding.as_ref() {
                // Exact source continuity still needs this invocation's source
                // relation; a saved binding cannot issue a live rebind witness.
                // The current semantic verifier remains required after refresh.
                let mut body = PagedExpectedTree::open_cached_body_in_group(
                    &expected_path,
                    &saved.expected.sha256,
                    admission,
                    &expected_group,
                    artifact,
                )?;
                binding.facts.validate(
                    binding.facts.effective_admission,
                    &saved.expected.sha256,
                    &binding.facts.body_semantic_sha256,
                )?;
                let proof = context.authorize_cached_expected_exact_rebind(&body)?;
                body.rebind_cached_body(
                    proof,
                    &expected_group,
                    &output.join("expected-source-binding.json"),
                )?;
                body
            } else {
                PagedExpectedTree::open_revalidated_with_resources_in_group(
                    &expected_path,
                    &saved.expected.sha256,
                    admission,
                    &expected_group,
                    artifact,
                )?
            };
            events.observer.note(&serde_json::json!({
                "kind":"preparation-resume-expected-reused-v1",
                "file_sha256":expected.file_sha256(),
                "semantic_sha256":expected.semantic_sha256(),
                "objects":expected.len(),"expected_recreated":false,
                "source_write_authority":false,
            }))?;
            expected
        } else {
            PagedExpectedTree::create_and_open_with_resources_in_group(
                projection
                    .as_ref()
                    .context("fresh source projection absent")?,
                &output.join("expected.pages"),
                admission,
                &expected_group,
            )?
        };
        n2r_win32::perf::step("seal expected tree");
        let _expected_seal = expected_group.seal()?;
        expected.require_shared_memory(&arena)?;
        expected.require_resource_owner(admission)?;
        // A refresh changes the source-bound expected header, never the
        // admitted user tree. Carry the new metadata artifact into this epoch
        // while the original partial shadow is adopted rather than recreated.
        let effective_resume = resume
            .map(|saved| -> Result<ResumePreparation> {
                let mut current = saved.clone();
                let artifact = expected
                    .artifact_lease()
                    .context("resumed expected actual owner absent")?;
                current.expected = crate::general_source_admission::resource::SourceCacheFilePin {
                    path: artifact.path().to_path_buf(),
                    sha256: expected.file_sha256().to_owned(),
                    bytes: expected.byte_len(),
                };
                current.expected_binding = expected.binding_pin().cloned();
                current.shadow_origin.expected_pages_sha256 = hex::decode(expected.file_sha256())?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("expected digest width differs"))?;
                Ok(current)
            })
            .transpose()?;
        n2r_win32::perf::step("build short-name link inputs");
        let alias_inputs = context
            .windows_aliases()
            .map(|owner| {
                crate::boot_alias::WindowsAliasNativeDomain::new(
                    owner,
                    &expected,
                    admission,
                    &projection_dir.join("windows-alias-indices"),
                    &aux_scratch,
                )
            })
            .transpose()?;
        events.observer.expected_prepared(&context, &expected)?;
        // The complete independently held expected pages are now reopened,
        // authenticated and resource-bound. Their producer is no longer used:
        // release its 8-row workspace before native shadow construction. The
        // original source/native owners and expected page lease stay alive.
        let memory_before_projection_drop = arena.usage()?;
        drop(projection);
        // The expected tree now owns its independent authenticated pages. No
        // subsequent phase writes through this projection scratch. Seal its
        // retained real file owners so only actual wire bytes remain reserved.
        let projection_seal = aux_scratch.seal()?;
        let memory_after_projection_drop = arena.usage()?;
        events.observer.before_shadow(PreShadow {
            context: &context,
            expected: &expected,
            arena: &arena,
            projection_memory_before: memory_before_projection_drop,
            projection_memory_after: memory_after_projection_drop,
            projection_wire_bytes: projection_seal.wire_bytes(),
        })?;
        n2r_win32::perf::step("prepare shadow inputs and checkpoints");
        let maximum_source_read_bytes = request.source_read_budget(&expected, admission)?;
        let backing_guard = events.observer.backing_resource_guard();
        let inputs = general_shadow::GuardedInputs::new(
            PagedInputs(&expected),
            backing_guard.clone(),
            &request.pair.shadow,
        )?
        .with_progress(events.observer.progress_reporter())
        .with_deferred_failures(diagnose_failures.clone());
        let trust_recipes = if trust_repair_allocation.is_some() {
            Some(crate::refs_security_integration::collect_recipes(
                &inputs, &arena,
            )?)
        } else {
            None
        };
        let mut resume_checkpoints = if let Some(saved) = effective_resume.as_ref() {
            Some(resume_checkpoint::Checkpoints::create(
                saved,
                &context,
                &expected,
                &request,
                &locator_group,
                output,
            )?)
        } else if !events.observer.private_image()
            && request.pair.source.layout_profile
                == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows
            && request.verification_policy == VerificationPolicy::ExtentIdentityV1
            && request.marker_use == MarkerStorageUse::QualifiedProduction
        {
            use n2r_win32::attestation::NativeObservationDomain;
            if let Some(skipped) = context.native().domain().header().content_reads_skipped {
                // A resumed preparation does not verify once, and refuses
                // a saved Windows view that left contents unread: a resume
                // checkpoint of this run could never be used. None is
                // written, and the run says how a cut-off one is undone.
                println!(
                    "This preparation cannot be resumed: verifying once (--verify fast), Windows did not read the contents of {} plain stream(s) of {} object(s) ({} bytes), and a resumed preparation needs every stream its extents do not prove read through Windows. If it is cut off before any \"To recover:\" line, cancel it with the --rollback command printed above at its start, then start the conversion again.",
                    skipped.streams, skipped.objects, skipped.logical_bytes
                );
                std::io::stdout().flush()?;
                None
            } else {
                events
                    .observer
                    .parent_public_resources()
                    .map(|parent| {
                        resume_checkpoint::Checkpoints::create_fresh(
                            &context,
                            &expected,
                            &request,
                            parent,
                            &locator_group,
                            output,
                        )
                    })
                    .transpose()?
            }
        } else {
            None
        };

        // Placement and later target capture share one actual quota. Keep
        // every complete placement proof in its constructor-owned page files.
        let recovery_ceiling = locator_group.maximum_bytes()?;
        if resume.is_some() {
            // Only checkpoint facts are written before capture closes. Do not
            // promise the later locator's whole share simultaneously with
            // placement. Retain every actual owner and room for the remaining
            // bounded phase records (each checkpoint has two durable copies).
            let facts = crate::preparation_resume::Limits::from_budget(request.resources)?;
            let headroom = facts
                .max_checkpoint_bytes
                .checked_mul(32)
                .context("resume phase fact allowance overflow")?;
            let held = locator_group.held_bytes()?;
            locator_group.resize_reservation(
                recovery_ceiling.min(
                    held.checked_add(headroom)
                        .context("resume recovery phase reservation overflow")?,
                ),
            )?;
            let usage = arena.usage()?;
            let pending = usage
                .promised_bytes
                .saturating_sub(usage.local_allocation_credit_bytes);
            let available = n2r_win32::resource_native::observe_available_resources(output)?;
            let reserve = request
                .minimum_free_bytes
                .checked_add(events.observer.remaining_scratch_reservation_bytes())
                .context("resume working reserve overflow")?;
            let current = available
                .scratch_available_bytes
                .checked_sub(pending)
                .and_then(|n| n.checked_sub(reserve))
                .context("resume cannot retain working reserve for capture")?
                / 4096
                * 4096;
            let ceiling = request.capture_arena_bytes.min(current);
            ensure!(
                ceiling >= source_budget.scratch_bytes,
                "current capture capacity is below the canonical metadata workspace"
            );
            events.observer.note(&serde_json::json!({"kind":"resume-current-phase-capacity-v1",
                "prior_capture_ceiling":request.capture_arena_bytes,"capture_ceiling":ceiling,
                "recovery_later_ceiling":recovery_ceiling,"recovery_current_ceiling":locator_group.maximum_bytes()?,
                "physical_free_bytes":available.scratch_available_bytes,"other_pending_bytes":pending,
                "working_reserve_bytes":reserve,"checks_unchanged":true}))?;
            request.capture_arena_bytes = ceiling;
        }
        let capture_group =
            arena.reserve_group(ArtifactGroup::Capture, request.capture_arena_bytes)?;
        let placement_directory = output.join("placement");
        std::fs::create_dir(&placement_directory)?;
        let placement_scratch =
            SourceScratch::new_bounded_auxiliary_in_arena(source_budget, capture_group.clone())?;
        let mut placement_evidence = placement_evidence::PagedPlacementEvidence::create(
            &placement_directory.join("evidence"),
            placement_scratch,
        )?;
        // The constructor's placeholders that have no room open keep their
        // records in a working file of the capture group. The tree gives it
        // back, emptied and checked, when metadata completion clears its
        // placeholders, before the group is sealed below; the file's lease
        // is kept with the group's other files until then and after.
        let placeholder_directory = output.join("placeholders");
        std::fs::create_dir(&placeholder_directory)?;
        let placeholder_records =
            crate::general_composite_target::paged_memory::SpilledFiles::default();
        let constructor_memory = Arc::new(
            crate::general_composite_target::paged_memory::ArenaReportStorage::new(
                ArenaReportMemory(arena.clone()),
                capture_group.clone(),
                &placeholder_directory,
                Arc::clone(&placeholder_records),
            ),
        );

        let completed_payloads = effective_resume
            .as_ref()
            .and_then(|saved| saved.completed_payloads.as_ref());
        if let Some(proof) = completed_payloads {
            proof.require_arena(&arena)?;
            proof.require_expected(expected.file_sha256())?;
            events.observer.note(&serde_json::json!({
                "kind":"completed-payload-recovery-selected-v1",
                "payload_receipt":proof.pin(),"selection_only":true,
                "fresh_native_payload_verification_required":true,
                "payload_rematerialization_requested":false,
            }))?;
        }

        let pending_metadata = if completed_payloads.is_some() {
            if let (Some(saved), Some(aliases)) = (effective_resume.as_ref(), alias_inputs.as_ref())
            {
                let (source, _) = context.source_and_inspection()?;
                let native_profile = profile
                    .native_profile()
                    .context("native metadata profile absent")?;
                let mut enrollment =
                    n2r_win32::shadow_native::private_tree::enroll_with_resource_profile(
                        source,
                        &request.pair,
                        native_profile,
                    )?;
                let memory = constructor_memory.clone();
                use n2r_win32::shadow_native::private_tree::recovery::metadata_transition::{
                    self, PayloadsShape,
                };
                match metadata_transition::classify_payloads_domain(
                    &mut enrollment,
                    &inputs,
                    memory.as_ref(),
                )? {
                    PayloadsShape::PrivatePayloads => None,
                    PayloadsShape::FinalTargets => Some(
                        metadata_transition::adopt_domain(
                            enrollment,
                            &inputs,
                            aliases,
                            native_profile,
                            memory,
                            saved.shadow_origin.clone(),
                        )
                        .context("fresh native final-target metadata adoption")?,
                    ),
                }
            } else {
                None
            }
        } else {
            None
        };
        let (verified_aliases, supplied_tails) = if let Some(pending) = pending_metadata {
            let aliases = alias_inputs
                .as_ref()
                .context("metadata recovery aliases absent")?;
            events.phase("metadata-recovery-verification");
            let verified = {
                let (source, raw) = context.source_and_inspection()?;
                let memory = ArenaReportMemory(arena.clone());
                source
                    .with_readonly_source_bytes(&memory, &mut events, |scope| {
                        (|| -> Result<_> {
                            let mut bytes = PagedSourceByteAdapterWithScope::new_scoped(
                                scope,
                                raw,
                                admission,
                                maximum_source_read_bytes,
                            )?;
                            general_shadow::paged_supply::routed::preflight_source_references(
                                &bytes, &expected,
                            )?;
                            let body = pending.verify_payloads(
                                &inputs,
                                aliases,
                                |index, name, offset, physical, output| {
                                    (|| -> Result<()> {
                                        let object = expected.object_leased(index)?;
                                        let stream = object
                                            .data_streams()
                                            .find(|stream| stream.name_utf16 == name)
                                            .context("metadata recovery source stream absent")?;
                                        let id =
                                            general_shadow::source_backed::PagedStreamIdentity {
                                                record_number: object.record_number,
                                                sequence_number: object.sequence_number,
                                                name_utf16: stream.name_utf16,
                                                length: stream.length,
                                                sha256: stream.sha256,
                                                allow_sparse: stream.sparse.is_some(),
                                            };
                                        if let Some(physical) = physical {
                                            bytes.require_reference(
                                                &id,
                                                offset,
                                                physical,
                                                output.len() as u64,
                                            )?;
                                        }
                                        bytes.read_into(&id, offset, output)?;
                                        // The adapter closes the previous session on
                                        // identity change and its last session at the
                                        // enclosing finish; keep one per stream here.
                                        Ok(())
                                    })()
                                    .map_err(std::io::Error::other)
                                },
                            );
                            let closing = bytes.finish();
                            match (body, closing) {
                                (Ok(value), Ok(_)) => Ok(value),
                                (Err(error), Ok(_)) => Err(error.into()),
                                (Ok(_), Err(error)) => Err(error),
                                (Err(error), Err(closing)) => Err(closing.context(format!(
                                    "metadata payload verification also failed: {error}"
                                ))),
                            }
                        })()
                        .map_err(std::io::Error::other)
                    })
                    .context("metadata recovery source-byte closing")?
            };
            let observed = verified.observation();
            events.observer.note(&observed)?;
            if let Some(state) = resume_checkpoints.as_mut() {
                state.metadata_adopted(&observed)?;
            }
            let batch = resume_checkpoints
                .as_mut()
                .map(resume_checkpoint::Checkpoints::begin_metadata)
                .transpose()?;
            let placeholders = trust_recipes
                .as_ref()
                .is_some_and(|recipes| !recipes.is_empty());
            let (report, aliases) = verified
                .complete(&inputs, aliases, placeholders, |a, b| {
                    crate::ntfs_attestation::same_security_null_sacl_as_absent(a, b)
                        .map_err(std::io::Error::other)
                })
                .context("reconcile existing final-target metadata")?;
            events.observer.note(
                &serde_json::json!({"kind":"Windows-recovered-metadata-completion",
                "report":report,"original_security_native_verification_pending":true}),
            )?;
            if let (Some(state), Some(batch)) = (resume_checkpoints.as_mut(), batch) {
                state.metadata_completed(batch,&serde_json::json!({"kind":"metadata-reconciliation-completed-v1",
                    "expected_sha256":expected.file_sha256(),"objects":expected.len(),"aliases":aliases.len(),
                    "original_security_native_verification_pending":true,"protected_target_capture_required":true}))?;
            }
            (Some(Arc::new(aliases)), None)
        } else {
            // Recovery acquires fresh native ownership of the existing tree. It
            // never calls the allocator or recreates the shadow's files.
            let (mut private, placement) = if let Some(saved) =
                effective_resume.as_ref().filter(|saved| {
                    saved.shadow_start == resume_session_inputs::ShadowStart::AdoptExisting
                }) {
                let (source, _) = context.source_and_inspection()?;
                let native_profile = profile
                    .native_profile()
                    .context("native resource profile absent")?;
                let enrollment =
                    n2r_win32::shadow_native::private_tree::enroll_with_resource_profile(
                        source,
                        &request.pair,
                        native_profile,
                    )?;
                let placed_ready = saved.completed_placement.as_ref();
                if let Some(proof) = placed_ready {
                    proof.require_arena(&arena)?;
                    events.observer.note(
                        &serde_json::json!({"kind":"placed-shadow-recovery-selected-v1",
                    "closed_placement_report":proof.pin(),"selection_only":true,
                    "requires_fresh_native_placed_audit":true,"placement_moves_requested":false}),
                    )?;
                }
                let mut recovered = if completed_payloads.is_some() {
                    ensure!(
                        placed_ready.is_some(),
                        "completed payloads require held placement evidence"
                    );
                    n2r_win32::shadow_native::private_tree::recovery::adopt_payloads_domain(
                        enrollment,
                        &inputs,
                        native_profile,
                        constructor_memory.clone(),
                        saved.prior_spend,
                        saved.placement_limits,
                        saved.shadow_origin.clone(),
                    )
                    .context("fresh native completed-payload shadow adoption")?
                } else if placed_ready.is_some() {
                    n2r_win32::shadow_native::private_tree::recovery::adopt_placed_domain(
                        enrollment,
                        &inputs,
                        native_profile,
                        constructor_memory.clone(),
                        saved.prior_spend,
                        saved.placement_limits,
                        saved.shadow_origin.clone(),
                    )
                    .context("fresh native placed-shadow adoption")?
                } else {
                    n2r_win32::shadow_native::private_tree::recovery::adopt_unwritten_domain(
                        enrollment,
                        &inputs,
                        native_profile,
                        constructor_memory.clone(),
                        saved.prior_spend,
                        saved.placement_limits,
                        saved.shadow_origin.clone(),
                    )
                    .context("fresh native unwritten-shadow adoption")?
                };
                if let Some(guard) = &backing_guard {
                    recovered.attach_backing_resource_guard(Arc::clone(guard))?;
                }
                let observation = recovered.origin_observation();
                events.observer.note(&observation)?;
                let batch = resume_checkpoints
                    .as_mut()
                    .map(|state| state.adopted(&observation))
                    .transpose()?;
                events.phase("shadow-placement");
                let placement_result = if placed_ready.is_some() {
                    recovered.rehydrate_placed_domain(&inputs, &mut placement_evidence)
                } else {
                    recovered.place_remaining_domain(&inputs, &mut placement_evidence)
                };
                let placement = match placement_result {
                    Ok(report) => report,
                    Err(error) => {
                        let progress = recovered.placement_progress();
                        events.observer.note(&serde_json::json!({
                            "kind":"resource-placement-refusal","resumed":true,
                            "phase":progress.get("phase"),"counters":progress.get("counters"),
                            "move_bytes_submitted":progress.get("move_bytes_submitted"),
                            "refusal":progress.get("refusal"),
                            "source_payload_writes":0,"conversion_authorized":false,
                        }))?;
                        return Err(error.into());
                    }
                };
                if let (Some(state), Some(batch)) = (resume_checkpoints.as_mut(), batch) {
                    state.placed(batch, &placement)?;
                }
                (recovered.into_placed_tree()?, placement)
            } else {
                ensure!(
                    completed_payloads.is_none(),
                    "empty allocation cannot reuse completed payloads"
                );
                events.phase("shadow-allocation");
                let allocation_batch = resume_checkpoints
                    .as_mut()
                    .map(resume_checkpoint::Checkpoints::begin_allocation)
                    .transpose()?;
                // Every native allocation uses this actual shared arena accountant.
                let mut private = {
                    let (source, _) = context.source_and_inspection()?;
                    let native_profile = profile
                        .native_profile()
                        .context("native resource profile absent")?;
                    let enrollment =
                        n2r_win32::shadow_native::private_tree::enroll_with_resource_profile(
                            source,
                            &request.pair,
                            native_profile,
                        )?;
                    n2r_win32::shadow_native::private_tree::allocate_enrolled_domain_with_memory(
                        enrollment,
                        &inputs,
                        native_profile,
                        constructor_memory.clone(),
                    )?
                };
                ensure!(
                    private.allocation_ram_accounted(),
                    "native private-tree allocation lease is absent"
                );
                if let Some(guard) = &backing_guard {
                    private.attach_backing_resource_guard(Arc::clone(guard))?;
                }
                let placement_batch = if let (Some(state), Some(batch)) =
                    (resume_checkpoints.as_mut(), allocation_batch)
                {
                    Some(state.allocated(batch, &private.allocation_observation()?)?)
                } else {
                    None
                };
                events.phase("shadow-placement");
                n2r_win32::perf::step("place extents");
                let placement = match private.place_source_prefixes_resource_domain(
                    &inputs,
                    request.maximum_placement_bytes,
                    request.maximum_placement_submissions,
                    &mut placement_evidence,
                ) {
                    Ok(report) => report,
                    Err(error) => {
                        let progress = private.placement_progress();
                        events.observer.note(&serde_json::json!({
                            "kind":"resource-placement-refusal", "phase":progress.get("phase"),
                            "counters":progress.get("counters"), "refusal":progress.get("refusal"),
                            "move_bytes_submitted":progress.get("move_bytes_submitted"),
                            "source_payload_writes":0, "conversion_authorized":false,
                        }))?;
                        return Err(error.into());
                    }
                };
                if let (Some(state), Some(batch)) = (resume_checkpoints.as_mut(), placement_batch) {
                    state.placed(batch, &placement)?;
                }
                (private, placement)
            };
            events.observer.note(&serde_json::json!({
                "kind":"resource-placement-summary",
                "original_coordinate_bytes":placement.get("original_coordinate_bytes"),
                "move_bytes_submitted":placement.get("move_bytes_submitted"),
                "counters":placement.get("counters"), "source_payload_writes":0,
                "conversion_authorized":false,
            }))?;
            drop(placement);
            if completed_payloads.is_none() {
                n2r_win32::perf::step("mark placed data valid");
                private
                    .prepare_source_backed_prefixes()
                    .context("prepare source-backed shadow prefixes")?;
            }
            let supplied_tails: Option<crate::ntfs_inspect::record_store::SortedRecordStore> = {
                let supply_progress = events.observer.progress_reporter();
                let tail_scratch = if completed_payloads.is_none()
                    && n2r_win32::verify_policy::checks_once()
                    && n2r_win32::verify_policy::verifies_once()
                {
                    Some(SourceScratch::new_auxiliary_in_arena(
                        context.inspection().budget(),
                        capture_group.clone(),
                    )?)
                } else {
                    None
                };
                let supplied_tails_path = output.join("supplied-tails");
                let (source, raw) = context.source_and_inspection()?;
                let scope_memory = ArenaReportMemory(arena.clone());
                let (supply_receipt, recorded_tails) = source
                    .with_readonly_source_bytes(&scope_memory, &mut events, |scope| {
                        (|| -> Result<(
                            serde_json::Value,
                            Option<crate::ntfs_inspect::record_store::SortedRecordStore>,
                        )> {
                            let mut bytes = PagedSourceByteAdapterWithScope::new_scoped(
                                scope,
                                raw,
                                admission,
                                maximum_source_read_bytes,
                            )?;
                            n2r_win32::perf::step("plan and supply payloads");
                            let (routed, tails) = if let Some(proof) = completed_payloads {
                                (
                                    general_shadow::paged_supply::routed::prepare_recovered(
                                        &mut bytes,
                                        &expected,
                                        &mut private,
                                        request.maximum_materialized_bytes,
                                        request.verification_policy,
                                        proof.routed_plan_sha256(),
                                        &supply_progress,
                                    )
                                    .context("revalidate completed routed payload supply")?,
                                    None,
                                )
                            } else {
                                let mut routed =
                                    general_shadow::paged_supply::routed::prepare_recording_tails(
                                        &mut bytes,
                                        &expected,
                                        &mut private,
                                        request.maximum_materialized_bytes,
                                        request.verification_policy,
                                        &supply_progress,
                                        tail_scratch
                                            .as_ref()
                                            .map(|s| (supplied_tails_path.as_path(), s)),
                                    )
                                    .context("prepare routed shadow payload materialization")?;
                                let (_system, indexer) = routed
                                    .materialize_system_payloads()
                                    .context("materialize routed system payloads")?;
                                drop(indexer);
                                let tails = routed.take_supplied_tails();
                                (routed, tails)
                            };
                            n2r_win32::perf::step("verify payloads");
                            let receipt = routed
                                .verify()
                                .context("verify routed shadow payload supply")?;
                            bytes.finish()?;
                            Ok((receipt, tails))
                        })()
                        .map_err(std::io::Error::other)
                    })
                    .context("routed source-byte scope full closing validation")?;
                events
                    .observer
                    .note(&serde_json::to_value(&supply_receipt)?)?;
                if let Some(state) = resume_checkpoints.as_mut() {
                    state.stage(
                        crate::preparation_resume::Stage::Payloads,
                        "payloads-ready",
                        &supply_receipt,
                    )?;
                }
                recorded_tails
            };
            let metadata_batch = resume_checkpoints
                .as_mut()
                .map(resume_checkpoint::Checkpoints::begin_metadata)
                .transpose()?;
            n2r_win32::perf::step("restore metadata and create short-name links");
            let verified_aliases = if let Some(aliases) = &alias_inputs {
                let compare = |a: &[u8], b: &[u8]| {
                    crate::ntfs_attestation::same_security_null_sacl_as_absent(a, b)
                        .map_err(std::io::Error::other)
                };
                let (report, verified) = if trust_recipes
                    .as_ref()
                    .is_some_and(|recipes| !recipes.is_empty())
                {
                    private.complete_source_metadata_windows_aliases_domain_with_security_placeholders(
                    &inputs, aliases, compare,
                )
                .context("shadow metadata completion with Windows aliases and security placeholders")?
                } else {
                    private
                        .complete_source_metadata_windows_aliases_domain(&inputs, aliases, compare)
                        .context("shadow metadata completion with Windows aliases")?
                };
                events.observer.note(&serde_json::json!({"kind":"Windows-constructor-metadata-completion",
                "trust_label_descriptors_requiring_raw_repair":trust_recipes.as_ref().map_or(0,|recipes|recipes.len()),
                "report":report,"original_security_native_verification_pending":true}))?;
                Some(std::sync::Arc::new(verified))
            } else {
                private
                    .complete_source_metadata_domain(&inputs, |a, b| {
                        crate::ntfs_attestation::same_security_null_sacl_as_absent(a, b)
                            .map_err(std::io::Error::other)
                    })
                    .context("shadow metadata completion")?;
                None
            };
            if let (Some(state), Some(batch)) = (resume_checkpoints.as_mut(), metadata_batch) {
                state.metadata_completed(batch,&serde_json::json!({"kind":"metadata-completion-v1",
                "expected_sha256":expected.file_sha256(),"objects":expected.len(),
                "aliases":verified_aliases.as_ref().map_or(0,|aliases|aliases.len()),
                "original_security_native_verification_pending":true,"protected_target_capture_required":true}))?;
            }
            (verified_aliases, supplied_tails)
        };
        events.observer.note(
            &serde_json::json!({"kind":"expected-metadata-work-counters-v1",
            "phase":"metadata-completed","page_cache":expected.page_cache_statistics(),
            "alias_projection":expected.alias_projection_statistics(),"diagnostic_only":true}),
        )?;
        // Diagnose stop. Nothing has been published or written to the source
        // yet; returning an error here takes the ordinary cancellation path,
        // which restores NTFS access and reports the outcome. Only a
        // conversion has an apply closure to go on with.
        let (consume, export) = match goal {
            Goal::Diagnose => return Err(anyhow::Error::new(DiagnoseStop)),
            Goal::Convert(consume) => (Some(consume), None),
            Goal::Export(export) => (None, Some(export)),
        };
        events.phase("source-after-shadow-construction");
        n2r_win32::lab_hold::reached("preparation-shadow-built");
        if FAIL_AFTER_SHADOW.swap(false, std::sync::atomic::Ordering::Relaxed) {
            anyhow::bail!("laboratory failure after shadow construction, before publication");
        }
        context.recheck_source(&mut events)?;
        events.checkpoint()?;
        let shadow_ram = arena.reserve_ram(
            GeneralFrozenPartition::read_buffer_memory_bytes()
                .checked_add(64 * 1024)
                .context("shadow native RAM overflow")?,
        )?;
        events.phase("shadow-freeze");
        let mut shadow = GeneralFrozenPartition::isolate(request.pair.shadow.clone(), &mut events)
            .context("freezing the finished shadow volume")?;
        let _trust_repair_owner = if let Some(recipes) =
            trust_recipes.as_ref().filter(|recipes| !recipes.is_empty())
        {
            events.phase("shadow-original-trust-label-repair");
            let (repaired, owner) = crate::refs_security_integration::repair_constructor_shadow(
                &mut context,
                shadow,
                recipes,
                trust_repair_allocation.context("Windows security-repair allocation absent")?,
                &arena,
                &request.journal,
                &output.join("shadow-security-repair"),
                &mut events,
            )?;
            shadow = repaired;
            events
                .observer
                .note(&serde_json::to_value(owner.receipt())?)?;
            Some(owner)
        } else {
            None
        };
        events.checkpoint()?;
        let capture_dir = output.join("capture");
        std::fs::create_dir(&capture_dir)?;
        let capture_budget = CaptureBudget {
            max_changed_bytes: request.pair.source.identity.partition_bytes / 4096 * 4096,
            max_journal_bytes: request.max_journal_bytes,
            max_literal_backing_bytes: request.max_literal_backing_bytes,
            max_combined_backing_and_journal_bytes: request.max_combined_backing_and_journal_bytes,
            minimum_free_bytes: request.minimum_free_bytes,
            selected_capacity_policy: request.selected_capacity_policy,
        };
        let journal_root = format!("{}\\", request.journal.disk.volume_path()?);
        // What giving the shadow up will return to the working volume before
        // the journal is laid down (below, when the capture has ended): its
        // frozen image's size, less an eighth. The capture's free-space
        // checks count the coming journal against it (lab nz38-carve16
        // stopped 6.7 MB short of a journal the image's 10 GB were about to
        // make room for).
        let release_credit = if resume.is_none()
            && n2r_win32::verify_policy::verifies_once()
            && request.release_shadow.is_some()
        {
            output
                .parent()
                .and_then(|run| std::fs::metadata(run.join("shadow.vhdx")).ok())
                .map_or(0, |image| image.len() - image.len() / 8)
        } else {
            0
        };
        events.phase("protected-target-capture");
        let capture_progress = events.observer.progress_reporter();
        let proof = crate::general_composite_target::paged::observe_and_select_paged_optional_windows_aliases_with_tails(
            &mut context,
            &mut shadow,
            request.pair.clone(),
            &expected,
            &capture_group,
            &output.join("target"),
            &mut events,
            verified_aliases.as_ref().zip(alias_inputs.as_ref()),
            supplied_tails.as_ref(),
            |context, target, expected, routes, scope, closing, native_events| {
                let (source, raw) = context.source_and_inspection()?;
                let memory = ArenaReportMemory(arena.clone());
                source.with_readonly_source_bytes(&memory, native_events, |source_scope| {
                    (|| -> Result<_> {
                        let bytes = PagedSourceByteAdapterWithScope::new_scoped(
                            source_scope, raw, admission, maximum_source_read_bytes,
                        )?;
                        let candidate = PagedSourceBackedCandidateWithScope::new(
                            bytes, target, expected, routes,
                        )?.with_closing_bytes(closing);
                        let mut guard = |p: CaptureProgress| -> Result<()> {
                            // The journal this capture will need, and the
                            // literal bytes it has already written, become
                            // part of every later free-space check of the
                            // run's ledger, so that the two never count
                            // the same free space twice.
                            // Less what the shadow's image gives back
                            // before the journal is laid down, where this
                            // run gives it up when the capture has ended.
                            arena.note_capture_demand(
                                p.projected_journal_bytes
                                    .saturating_sub(release_credit)
                                    .saturating_add(arena.allocation_slack_bytes()),
                                p.literal_backing_bytes,
                            );
                            let space = n2r_win32::discovery::observe_volume_space(&journal_root)?;
                            // A shortage the run's own files explain is not waited for.
                            // No more of it than the journal it stands
                            // for: the next append and the floor are held
                            // against what is free now.
                            let credit = release_credit.min(
                                p.projected_journal_bytes
                                    .saturating_add(arena.allocation_slack_bytes()),
                            );
                            p.require_available(&journal_root, space.available_bytes_to_caller.saturating_add(credit), arena.allocation_slack_bytes())
                                .map_err(|error| arena.reclassify_shortfall(error))?;
                            capture_progress.report(n2r_win32::progress::Update::new(
                                n2r_win32::progress::Phase::TargetCapture,
                                n2r_win32::progress::Unit::Bytes,p.literal_backing_bytes,None,
                            ).with_counters(n2r_win32::progress::Counters {
                                payload_bytes_written:Some(p.literal_backing_bytes),
                                ..Default::default()
                            }));
                            Ok(())
                        };
                        capture_target_selected(
                            candidate, scope, &capture_dir.join("literal.bin"),
                            &capture_dir.join("capture.index"), capture_budget, &mut guard,
                        )
                    })().map_err(std::io::Error::other)
                }).context("capture source-byte scope full closing validation")
            },
        )?;
        events.checkpoint()?;
        if let Some(state) = resume_checkpoints.as_mut() {
            state.stage(crate::preparation_resume::Stage::Metadata, "protected-native-metadata-verified",
                &serde_json::json!({"kind":"protected-native-target-capture-returned-v1",
                    "expected_sha256":expected.file_sha256(),"source_inspection_sha256":context.inspection_sha256(),
                    "shadow":request.pair.shadow,"source_write_authority":false}))?;
            state.stage(
                crate::preparation_resume::Stage::Captured,
                "capture-ready",
                &proof.captured().summary(),
            )?;
        }
        // Nothing reads the shadow's content after its capture: the journal's
        // new bytes come from the capture's files, the source and zero-fill.
        // A `--verify fast` conversion gives the shadow up here, so that its
        // image and the journal are not on the working volume together. The
        // later re-checks of the shadow's device are answered by the state
        // it had here (`GeneralFrozenPartition::release`), and a read of it
        // is refused; what was read from it is in the capture's files, which
        // stay hashed and held. A run cut off from here to its publication
        // is cancelled, not resumed: the record says so, and is written
        // before anything is given up.
        if resume.is_none() && n2r_win32::verify_policy::verifies_once() {
            if let Some(release) = request.release_shadow.take() {
                events.phase("shadow-release");
                let record = serde_json::to_vec_pretty(&serde_json::json!({
                    "schema_version":1,"kind":"shadow-released-after-capture-v1",
                    "shadow":request.pair.shadow,"capture":proof.captured().summary(),
                    "resumable":false,"source_write_authority":false}))?;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(output.join(SHADOW_RELEASED_FILE))
                    .context("recording that the shadow is given up")?;
                file.write_all(&record)?;
                file.sync_all()?;
                drop(file);
                shadow
                    .release(&mut events)
                    .context("giving up the shadow's device after its capture")?;
                events.observer.shadow_released();
                n2r_win32::perf::note_shadow_released();
                release().context("removing the shadow's image after its capture")?;
                events.checkpoint()?;
                n2r_win32::lab_hold::reached("preparation-shadow-released");
            }
        }
        let capture_scratch =
            SourceScratch::new_auxiliary_in_arena(source_budget, capture_group.clone())?;
        let domain = ResourceJournalDomain::from_capture(
            proof.captured(),
            ResourceJournalBudget {
                max_selected_bytes: capture_budget.max_changed_bytes,
                max_journal_bytes: request.max_journal_bytes,
                marker_profile: request.marker_profile,
            },
            &capture_group,
            &capture_scratch,
            &output.join("journal-layout.index"),
        )?;
        events.phase("captured-candidate-open");
        let mut candidate = ProtectedCapturedCandidate::open(
            &proof,
            &domain,
            &mut context,
            &mut shadow,
            &mut events,
        )?;
        events.checkpoint()?;
        if let Some(export) = export {
            events.phase("independent-image");
            let gate = n2r_win32::verify_policy::Gate::enter();
            n2r_win32::plain_copy::reverify_taken()
                .context("checking private VHDX plain copies")?;
            _expected_seal.revalidate()?;
            projection_seal.revalidate()?;
            domain.revalidate_layout_only()?;
            candidate.require_domain(&domain)?;
            candidate.revalidate(&mut context, &mut shadow, &mut events)?;
            context.require_source_evidence()?;
            context.require_target_observation(&proof, &expected)?;
            expected.revalidate()?;
            if let Some(aliases) = context.windows_aliases() {
                proof.require_windows_alias_source(
                    &aliases,
                    admission.source_inspection_sha256,
                    &expected,
                )?;
            }
            let maps = crate::general_reconstruct::fast_verification::v4_maps::comparator::ImageMaps::capture(&proof,&expected)?;
            let image = export.materialize(
                &mut candidate,
                &mut context,
                &arena,
                request.minimum_free_bytes,
            )?;
            candidate.revalidate(&mut context, &mut shadow, &mut events)?;
            expected.revalidate()?;
            domain.revalidate_layout_only()?;
            drop(gate);
            events.checkpoint()?;
            // Keep live verification owners until the disposable work
            // disk has been returned and detached. Only then may Windows
            // see the new disk with the original guest identifiers.
            drop(alias_inputs);
            drop(inputs);
            export.capture(image_export::Ready {
                image,
                expected,
                maps,
                label: context.expected_label().clone(),
                pair: request.pair.clone(),
                admission,
                aliases: verified_aliases,
                group: capture_group.clone(),
                output: output.to_owned(),
            })?;
            return Err(anyhow::Error::new(image_export::Complete));
        }
        let consume = consume.context("conversion lacks an apply consumer")?;
        events.phase("native-journal-create");
        // The capture and journal layout index now have closed owners. Journal
        // preparation reads them and writes only its separately paid file.
        // Release the unused capture quota before reserving that journal.
        let _capture_seal = capture_group.seal()?;
        let mut creation = {
            let (source, _) = context.source_and_inspection()?;
            BoundNativeCreationJournal::create_new(
                source,
                &mut shadow,
                &arena,
                domain.facts().journal_length,
                &output.join("selected.journal"),
                &request.journal,
                JournalProfile::from_schema_and_capacity(3, Some(request.max_journal_bytes))?,
                domain.facts().marker_profile,
                request.marker_use,
                &mut events,
            )?
        };
        events.checkpoint()?;
        events.phase("native-journal-preparation");
        n2r_win32::perf::step("revalidate and write journal");
        let mut prepared = prepare_native_from_protected_capture(
            &domain,
            &mut context,
            &mut shadow,
            &mut candidate,
            &mut creation,
            &mut events,
        )?;
        events.checkpoint()?;
        // Observational post-alpha accounting at the existing closed-capture /
        // prepared-journal boundary. No payload read, new authority or quota.
        let literal = proof.captured().literal().pin();
        let index = proof.captured().index().pin();
        let index_allocation = proof.captured().index().observe_allocation_bytes();
        let capture_reads = proof.captured().summary().get("read_counts");
        let journal = domain.facts();
        let usage = arena.usage();
        let mut accounting = serde_json::json!({
            "kind":"pre-ap-resource-accounting-v1","phase":"native-journal-prepared-before-publication",
            "admitted_resource_ram_bytes":request.resources.ram_bytes,
            "capture_literal_file_bytes":literal.snapshot.file_bytes,
            "capture_literal_memory_prefix_bytes":proof.captured().literal().memory_prefix_bytes(),
            "capture_literal_recorded_allocation_bytes":literal.snapshot.allocation_bytes,
            "capture_literal_allocation_basis":"closed held capture pin; not a peak measurement",
            "capture_index_wire_bytes":index.bytes,
            "capture_index_physical_allocation_bytes":index_allocation.as_ref().ok().copied(),
            "capture_index_length_is_not_physical_allocation":true,
            "encoded_journal_bytes":journal.journal_length,
            "encoded_journal_length_is_not_physical_allocation":true,
            "selected_bytes":journal.selected_bytes,"old_zero_bytes":journal.old_zero_bytes,
            "source_free_bytes":journal.source_free_bytes,"new_zero_bytes":journal.new_zero_bytes,
            "copy_bytes":journal.copy_bytes,"literal_bytes":journal.literal_bytes,
            "journal_classifications_are_not_source_device_IO_counters":true,
            "source_payload_bytes_read":Option::<u64>::None,
            "source_payload_bytes_written":Option::<u64>::None,
            "source_payload_counter_basis":"not available in this metadata sample",
            "capture_source_logical_bytes":capture_reads.and_then(|v|v.get("source_logical_bytes")).and_then(serde_json::Value::as_u64),
            "capture_shadow_bytes":capture_reads.and_then(|v|v.get("shadow_bytes")).and_then(serde_json::Value::as_u64),
            "capture_source_reference_bytes":capture_reads.and_then(|v|v.get("source_reference_bytes")).and_then(serde_json::Value::as_u64),
            "capture_source_reference_bytes_reused":capture_reads.and_then(|v|v.get("source_reference_bytes_reused")).and_then(serde_json::Value::as_u64),
            "capture_counters_are_one_stage_not_total_device_traffic":true,
            "arena_observed_wire_bytes":usage.as_ref().ok().map(|v|v.actual_wire_bytes),
            "arena_observed_allocation_bytes":usage.as_ref().ok().map(|v|v.actual_allocated_bytes),
            "arena_promised_bytes":usage.as_ref().ok().map(|v|v.promised_bytes),
            "arena_leased_ram_bytes":usage.as_ref().ok().map(|v|v.leased_ram_bytes),
            "arena_registry_ram_bytes":usage.as_ref().ok().map(|v|v.registry_ram_bytes),
            "arena_observation_error":usage.as_ref().err().map(ToString::to_string),
            "capture_arena_ceiling_bytes":request.capture_arena_bytes,
            "literal_backing_ceiling_bytes":request.max_literal_backing_bytes,
            "journal_ceiling_bytes":request.max_journal_bytes,
            "combined_backing_journal_ceiling_bytes":request.max_combined_backing_and_journal_bytes,
            "observed_allocation_and_reserved_ceilings_are_distinct":true,
            "metadata_queries_only":true,"peak_or_physical_usage_measured":false,
            "AP_or_source_write_authority_granted":false
        });
        accounting["capture_literal_memory_segment_bytes"] =
            proof.captured().literal().memory_segment_bytes().into();
        accounting["capture_literal_disk_logical_bytes"] =
            serde_json::json!(proof.captured().literal().logical_disk_bytes());
        accounting["capture_index_allocation_observation_error"] =
            serde_json::json!(index_allocation.as_ref().err().map(ToString::to_string));
        accounting["capture_index_allocation_basis"] =
            serde_json::json!("current retained readonly file metadata; telemetry only");
        events.observer.note(&accounting)?;
        // What the journal holds, by class, beside the timing lines: where a
        // conversion's working storage goes.
        let gb = |bytes: u64| bytes as f64 / 1e9;
        n2r_win32::perf::print_line(&format!(
            "journal-classes: selected {:.2} GB | old zero {:.2} GB | source free {:.2} GB | new zero {:.2} GB | copy {:.2} GB | literal {:.2} GB | encoded journal {:.2} GB",
            gb(journal.selected_bytes),
            gb(journal.old_zero_bytes),
            gb(journal.source_free_bytes),
            gb(journal.new_zero_bytes),
            gb(journal.copy_bytes),
            gb(journal.literal_bytes),
            gb(journal.journal_length)
        ));
        events.phase("recovery-map-publication");
        let map_group = if prepared.recovery_maps_required(&expected)? {
            Some(arena.reserve_group(ArtifactGroup::Map, 0)?)
        } else {
            None
        };
        if resume.is_some() {
            // Later locator/publication work regains its original ceiling only
            // after unused capture promises are released, against actual free
            // space again. No saved quota or serialized flag supplies credit.
            locator_group.resize_reservation(recovery_ceiling)?;
        }
        let locator_scratch =
            SourceScratch::new_auxiliary_in_arena(source_budget, locator_group.clone())?;
        let (recovery_maps, locator) = {
            let EventLog {
                observer,
                events: native_events,
                ..
            } = &mut events;
            prepared.create_recovery_metadata(
                &expected,
                map_group.as_ref(),
                &capture_scratch,
                &output.join("recovery-maps.pages"),
                &locator_group,
                &locator_scratch,
                &output.join("recovery.locator"),
                native_events,
                |phase, batch| observer.native_events(phase, batch),
            )?
        };
        events.checkpoint()?;
        events.phase("prepared-conversion-publication");
        let prepared_conversion = {
            let EventLog {
                observer,
                events: native_events,
                ..
            } = &mut events;
            ResourcePreparedConversion::publish_with_windows_aliases(
                prepared,
                &expected,
                recovery_maps,
                locator,
                &locator_group,
                &locator_scratch,
                &output.join("recovery-envelope.json"),
                native_events,
                |batch| observer.native_events("prepared-conversion-publication", batch),
                verified_aliases.clone(),
            )?
        };
        let publication_digest: [u8; 32] = hex::decode(prepared_conversion.publication_sha256())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("published recovery checksum length differs"))?;
        published = Some((
            prepared_conversion.publication_path().to_path_buf(),
            publication_digest,
        ));
        // Publication seals this arena. Its already-durable native guard
        // delegation and the independent observer log route subsequent
        // recovery; never allocate another checkpoint in the sealed arena.
        events.checkpoint()?;
        events.observer.published(
            prepared_conversion.publication_path(),
            prepared_conversion.publication_sha256(),
            prepared_conversion.locator_sha256(),
        )?;
        // Consume only inside this lexical scope. A callback cannot return any
        // borrowed prepared/source/journal owner as its lifetime-independent T.
        let result = {
            let EventLog {
                observer,
                events: native_events,
                ..
            } = &mut events;
            consume(prepared_conversion, native_events, *observer)?
        };
        events.checkpoint()?;
        drop(creation);
        drop(candidate);
        drop(domain);
        drop(proof);
        drop(shadow);
        drop(shadow_ram);
        Ok(result)
    })();
    match result {
        Ok(value) => Ok(value),
        Err(original) => {
            if !events.observer.restore_source_on_pre_ap_failure() {
                return Err(original
                    .context("diagnostic observer did not request automatic source restoration"));
            }
            // A cleared witness means an AP write was attempted, even if the
            // call failed before the disk attributes changed. Never infer a
            // safe cancellation from marker absence in that state.
            if !context.has_original_freeze_witness() {
                return Err(original.context(
                    "apply intent was attempted; preserve and classify the recovery journal",
                ));
            }
            if let Some((path, sha)) = published {
                // Recheck the actual still-held pre-AP source before releasing
                // it. The reopened recovery path independently authenticates
                // the publication and writes durable ABT before NTFS online.
                events.phase("pre-ap-published-cancellation-check");
                let checked = context
                    .recheck_source(&mut events)
                    .and_then(|()| events.checkpoint());
                if let Err(cleanup) = checked {
                    return Err(original.context(format!("pre-AP cancellation source recheck failed; disk remains excluded: {cleanup:#}")));
                }
                drop(context);
                drop(events);
                drop(arena);
                let cancelled = crate::resource_recovery::recover_resource_allocation_with_observer(
                    request.pair.clone(),
                    request.journal.clone(),
                    &path,
                    sha,
                    request.resources,
                    &output.join("pre-ap-cancellation"),
                    true,
                    observer,
                );
                match cancelled {
                    Ok(receipt) => Err(original.context(format!("conversion failed before AP; original NTFS restored through durable cancellation: {receipt}"))),
                    Err(cleanup) => Err(abort::with_failed_cleanup(original, "conversion failed before AP (its durable cancellation did not complete either)", cleanup)),
                }
            } else {
                if context.early_preparation_delegated()? {
                    return Err(original.context("preparation delegated to its durable final publication; preserve it and the excluded source for explicit authenticated recovery"));
                }
                if output.join("recovery-envelope.json").exists() {
                    return Err(original.context("publication may be partial; preserve it and the excluded source for explicit recovery"));
                }
                if events.observer.prefer_durable_preparation_cancellation() {
                    // Drop every source/shadow owner before the outer resume
                    // driver reopens the actual durable guard. A later AP or
                    // delegated publication still uses journal recovery above.
                    drop(context);
                    return Err(original.context("prepublication source remains protected for authenticated guard cancellation"));
                }
                match abort::restore_live_source(context, &mut events) {
                    Ok(mounted) => {
                        // A diagnose run ends here by design, at its stop or
                        // at its failure limit, with the source restored.
                        if let Some(sink) = &diagnose_failures {
                            let stopped_at_limit = sink.stopped_at_limit();
                            if stopped_at_limit || original.is::<DiagnoseStop>() {
                                return Err(anyhow::Error::new(DiagnoseOutcome {
                                    failures: sink.take(),
                                    stopped_at_limit,
                                    restored_disk_number: mounted.disk_number,
                                }));
                            }
                        }
                        Err(original.context(RestoredBeforePublication(mounted.disk_number)))
                    }
                    Err(cleanup) => Err(abort::with_failed_cleanup(
                        original,
                        "conversion failed before publication",
                        cleanup,
                    )),
                }
            }
        }
    }
}
