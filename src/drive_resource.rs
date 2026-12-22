//! Confirmed public V4 conversion. Planning uses observed local resources;
//! only the live issuer may activate, and completion uses reopened native proof.
#[path = "drive_preparation.rs"]
mod preparation;
#[path = "drive_resource_resume.rs"]
mod resumable;
use crate::{
    resource_preparation::{
        PreparationObserver, ResourcePreparationRequest, file_observer::FilePreparationObserver,
    },
    selected_capacity::SelectedCapacityPolicy,
    verification_policy::VerificationPolicy,
};
use anyhow::{Context, Result, ensure};
use n2r_win32::{
    general_layout::{GeneralDiskBinding, GeneralSourceShadowBinding},
    journal_file::{GeneralJournalStorageBinding, MarkerStorageUse},
    resource_native::AvailableResources,
    tree_resources::ResourceBudget,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn aligned(bytes: u64) -> u64 {
    bytes / 4096 * 4096
}

/// Place the known handle demand inside unused space in a fresh RAM budget.
/// The index and workspace shares keep their full funding. If the demand
/// cannot be funded, normal source admission reports the shortfall.
pub(super) fn fund_observed_handles(budget: ResourceBudget, demand: Option<u64>) -> ResourceBudget {
    if let Some(handle_slots) = demand.filter(|required| *required > budget.handle_slots) {
        let fitted = ResourceBudget {
            handle_slots,
            ..budget
        };
        if fitted.validate().is_ok() {
            return fitted;
        }
    }
    budget
}
/// What a run leaves free on its working volume, of `bytes` free there
/// (`same_disk::working_floor`, which the shadow's floors follow too).
pub(super) fn reserve(bytes: u64) -> u64 {
    n2r_win32::same_disk::working_floor(bytes)
}

/// Prove that the working volume can at least admit the journal format.
pub(super) fn bootstrap_journal_budget(free_bytes: u64) -> Result<u64> {
    let usable = aligned(free_bytes - reserve(free_bytes));
    let upper_combined = aligned(usable - usable / 6);
    n2r_win32::journal_file::JournalProfile::from_schema_and_capacity(3, Some(upper_combined))?;
    Ok(usable)
}

/// These are current hardware shares, not file/stream/volume-count limits.
pub(super) fn budget(
    available: AvailableResources,
    scratch: u64,
    evidence_ram: u64,
) -> Result<ResourceBudget> {
    let total_ram = available.available_physical_bytes - available.available_physical_bytes / 3;
    let ram = total_ram
        .checked_sub(evidence_ram)
        .with_context(|| {
            format!(
                "too little memory is free for a conversion: {} MiB are available, of which two thirds are used, and the run's own records need {} MiB of that. Close other programs and run it again",
                available.available_physical_bytes >> 20,
                evidence_ram >> 20
            )
        })?;
    // A run that fits itself to the machine is sized by its volume where
    // that is known: no smaller than what the volume wants, whatever is
    // free. What is beyond the free memory comes from the page file.
    let ram = ram.max(n2r_win32::resource_native::memory_wanted());
    let result = budget_layout(ram, scratch)?;
    available.validate_budget(result)?;
    // One stream's complete mapping may have as many extents as leave the
    // largest reservation made for it (32 copies of its pages) within a
    // sixty-fourth of the memory budget; never fewer than the fixed 65,536.
    n2r_win32::stream_layout::raise_complete_extent_limit(
        usize::try_from(ram / 65_536).unwrap_or(usize::MAX),
    );
    Ok(result)
}

/// Only the shape of an admission. The live availability check and changes
/// to the process-wide limits belong to `budget`.
pub(super) fn budget_layout(ram: u64, scratch: u64) -> Result<ResourceBudget> {
    let page = (ram / 512).clamp(256, n2r_win32::tree_resources::METADATA_PAGE_BYTES as u64) as u32;
    let result = ResourceBudget {
        schema_version: 1,
        ram_bytes: ram,
        scratch_bytes: scratch,
        page_bytes: page,
        max_row_bytes: (ram / 64).min(scratch / 16),
        retained_index_bytes: ram / 4,
        handle_slots: ram / 1024,
    };
    result.validate()?;
    Ok(result)
}

#[derive(Serialize)]
struct PublicPlan {
    observed: AvailableResources,
    resources: ResourceBudget,
    reserve_bytes: u64,
    provider_maximum_additional_backing_bytes: u64,
    provider_minimum_host_free_bytes: u64,
    evidence_allocation_bytes: u64,
    evidence_maximum_bytes: u64,
    evidence_ram_bytes: u64,
    capture_bytes: u64,
    maximum_journal_bytes: u64,
    maximum_combined_bytes: u64,
}

fn save(path: &Path, value: &impl Serialize) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

/// How a confirmed run on the default route ended.
pub(crate) enum ConversionOutcome {
    Converted,
    Exported,
    /// `--review` (#110): converted and mounted read-only, no handoff.
    Reviewed {
        directory: PathBuf,
        sha256: String,
        mount_paths: Vec<String>,
        record: PathBuf,
    },
    /// A diagnose run: the shadow was built and examined; nothing was applied.
    Diagnosed(crate::resource_preparation::DiagnoseOutcome),
}

/// Online observations can guide optional work. They never replace a
/// frozen inspection or increase a spending limit.
#[derive(Clone, Copy, Default)]
pub(super) struct PreflightHints {
    pub handles: Option<u64>,
    pub working_bytes: Option<u64>,
    pub private_image: bool,
    pub moves: Option<crate::ntfs_preparation::resource::MoveEnvelope>,
    pub file_record_ms: u64,
}

pub(crate) fn convert_owned(
    pair: GeneralSourceShadowBinding,
    journal: GeneralJournalStorageBinding,
    run: &Path,
    verification_policy: VerificationPolicy,
    selected_capacity_policy: SelectedCapacityPolicy,
) -> Result<()> {
    convert_owned_with_provider_commitment(
        pair,
        journal,
        run,
        verification_policy,
        selected_capacity_policy,
        0,
        0,
        Ok(None),
        crate::execution_mode::ExecutionMode::Convert,
        PreflightHints::default(),
        None,
        None,
        None,
    )
    .map(|_| ())
}

/// Preserve the remaining maximum provider growth outside capture/journal
/// promises. The live owner supplies this value; it is never replay authority.
pub(crate) fn convert_owned_with_provider_commitment(
    pair: GeneralSourceShadowBinding,
    journal: GeneralJournalStorageBinding,
    run: &Path,
    verification_policy: VerificationPolicy,
    selected_capacity_policy: SelectedCapacityPolicy,
    provider_commitment: u64,
    provider_minimum_free_bytes: u64,
    staging_meter: std::io::Result<Option<n2r_win32::managed_shadow::StagingAllocationMeter>>,
    mode: crate::execution_mode::ExecutionMode,
    hints: PreflightHints,
    release_shadow: Option<Box<dyn FnOnce() -> Result<()>>>,
    winre: Option<crate::running_windows::RecoveryDelivery>,
    export: Option<&crate::resource_preparation::image_export::Export<'_>>,
) -> Result<ConversionOutcome> {
    // The run's rule for file data in the new file system's zone, beside its
    // records: a recovery of this run follows it, whatever it is told.
    std::fs::write(
        run.join(n2r_win32::zone_policy::RECORD),
        n2r_win32::zone_policy::record(),
    )
    .context("recording the run's rule for data in the zone")?;
    let first = n2r_win32::resource_native::observe_available_resources(run)?;
    let staging_meter = staging_meter.context("observe actual staging backing owner")?;
    let backing_guard = staging_meter
        .as_ref()
        .map(|meter| -> Result<_> {
            if meter.observe()?.backing_kind != "native-vhdx-outer-backing" {
                return Ok(None);
            }
            Ok(Some(std::sync::Arc::new(
                n2r_win32::managed_shadow::BackingResourceGuard::new(
                    meter.try_clone()?,
                    &pair.shadow,
                    provider_minimum_free_bytes,
                )?,
            )))
        })
        .transpose()?
        .flatten();
    // The legacy plan field denotes a complete maximum. Native VHDX has a
    // rolling allowance instead; its separate admission receipt states that
    // native metadata amplification has no established bound.
    let provider_maximum = if backing_guard.is_some() {
        0
    } else {
        provider_commitment
    };
    // Where the working storage goes, at every step boundary: the shadow's
    // backing as allocated, the run's other files, and what is left free.
    if let Some(meter) = &staging_meter {
        let meter = std::sync::Mutex::new(Some(meter.try_clone()?));
        let folder = run.to_path_buf();
        let shadow_bytes = pair.shadow.identity.disk_bytes;
        n2r_win32::perf::set_storage_probe(Box::new(move || {
            let free = n2r_win32::resource_native::observe_available_resources(&folder)
                .ok()?
                .scratch_available_bytes;
            let mut meter = meter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            // A released shadow has no image: the handle on its file is let
            // go of (the file's space comes back only then), and it counts
            // nothing from here on.
            if n2r_win32::perf::shadow_is_released() {
                *meter = None;
            }
            let Some(meter) = meter.as_ref() else {
                return Some(n2r_win32::perf::StorageSample {
                    shadow_tenths: None,
                    shadow_allocated: 0,
                    run_files: crate::artifact_arena::folder_bytes(&folder),
                    volume_free: free,
                });
            };
            let shadow = meter.observe().ok()?.backing_file;
            Some(n2r_win32::perf::StorageSample {
                // The whole block table (80 MB at 10 TB) is read at most
                // every 30 seconds, not at each of a run's hundred steps.
                shadow_tenths: match {
                    static LAST: std::sync::Mutex<Option<std::time::Instant>> =
                        std::sync::Mutex::new(None);
                    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
                    if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(30)) {
                        None
                    } else {
                        *last = Some(std::time::Instant::now());
                        Some(n2r_win32::shadow_blocks::allocated_by_tenth(
                            std::path::Path::new(&shadow.final_path),
                            shadow_bytes,
                            u64::from(
                                n2r_win32::managed_shadow::NATIVE_VHDX_ALLOCATION_QUANTUM_BYTES,
                            ),
                        ))
                    }
                } {
                    None => None,
                    Some(Ok(tenths)) => Some(tenths),
                    Some(Err(error)) => {
                        static SAID: std::sync::Once = std::sync::Once::new();
                        SAID.call_once(|| {
                            n2r_win32::perf::print_line(&format!(
                                "shadow-blocks: the shadow disk did not say where it is allocated: {error}"
                            ))
                        });
                        None
                    }
                },
                shadow_allocated: shadow.allocation_bytes,
                run_files: crate::artifact_arena::folder_bytes(&folder)
                    .saturating_sub(shadow.file_bytes),
                volume_free: free,
            })
        }));
    }
    let provider_on_working_volume = backing_guard
        .as_ref()
        .map(|guard| guard.shares_volume_with(run))
        .transpose()?
        .unwrap_or(true);
    let working_provider_commitment = if provider_on_working_volume {
        provider_commitment
    } else {
        0
    };
    let working_provider_floor = if provider_on_working_volume {
        backing_guard
            .as_ref()
            .map(|guard| guard.minimum_free_bytes())
            .unwrap_or(provider_minimum_free_bytes)
    } else {
        0
    };
    let keep = reserve(first.scratch_available_bytes)
        .max(working_provider_floor)
        .checked_add(working_provider_commitment)
        .context("provider and working-storage reserve overflow")?;
    let image_commitment = export.map_or(0, |target| target.fixed_commitment());
    let usable = first
        .scratch_available_bytes
        .checked_sub(keep)
        .and_then(|n| n.checked_sub(image_commitment))
        .context("working storage cannot cover its reserve and any fixed VHDX allocation")?;
    let log_path = run.join("native-events.log");
    let log_ram = FilePreparationObserver::required_ram(&log_path)?;
    let mut observer = FilePreparationObserver::create(
        &log_path,
        &pair,
        &journal,
        aligned(usable / 64),
        log_ram,
        keep,
    )?;
    observer.attach_staging_meter(Ok(staging_meter));
    if hints.private_image {
        observer.for_private_image();
    }
    if let Some(delivery) = winre {
        observer.attach_winre(delivery, run.join("conversion"));
    }
    if let Some(guard) = backing_guard {
        observer.note(
            &serde_json::json!({"kind":"native-shadow-backing-admission-v1",
            "backing":guard.observe(0)?,"shares_working_volume":provider_on_working_volume,
            "working_pending_provider_growth_bytes":working_provider_commitment,
            "virtual_capacity_reserved":false,"existing_allocation_charged_again":false}),
        )?;
        observer.attach_backing_guard(guard)?;
    }
    // Reduced-scratch capture still requires a fresh frozen allocation and
    // VSS proof. A data disk can also avoid some collisions by moving files
    // through live NTFS before that certificate exists.
    // Free-space accounting is the fast default, even in a diagnosis.
    // Only a conversion may plan live moves.
    if export.is_none()
        && selected_capacity_policy.uses_live_prealignment(pair.source.layout_profile, mode)
    {
        // These moves happen on the live source, before any diagnose stop.
        let authority = mode.source_change_authority("NTFS prealignment (--minimize-scratch)")?;
        println!("Preparing NTFS file placement to reduce recovery storage.");
        // Every move asks for the disk's state; its Windows roles are
        // checked every fifteen seconds meanwhile, not at every move.
        n2r_win32::verify_policy::roles_by_time(true);
        // Its own words on the live line and its own timing lines: the pass
        // ran for an hour of a 10 TB volume's conversion under the last
        // step of the inspection before it (2026-12-08).
        let _timed = n2r_win32::perf::prephase("file-placement");
        let prepass = (|| -> Result<()> {
            let available = n2r_win32::resource_native::observe_available_resources(run)?;
            let scratch = aligned(
                available
                    .scratch_available_bytes
                    .checked_sub(keep)
                    .and_then(|n| n.checked_sub(observer.remaining_reservation_bytes()))
                    .context("prealignment cannot preserve free-space and evidence reserves")?,
            );
            if let Some(extra) = preparation::skip_live_plan(
                hints.moves,
                hints.working_bytes,
                scratch,
                hints.file_record_ms,
            ) {
                observer.note(&serde_json::json!({
                    "phase":"ntfs-prealignment-estimate", "optional_move_planning_skipped":true,
                    "maximum_eligible_bytes":hints.moves.map(|m|m.bytes),
                    "largest_eligible_extent":hints.moves.map(|m|m.largest),
                    "larger_extent_bytes":hints.moves.map(|m|m.larger_bytes),
                    "observed_file_record_ms":hints.file_record_ms,
                    "copy_allowance_bytes":extra, "spare_after_reserves":scratch,
                    "source_admission":false
                }))?;
                println!(
                    "Skipping optional NTFS placement planning. Copying is estimated to cost less, and working storage allows for {extra} additional bytes."
                );
                return Ok(());
            }
            let resources = fund_observed_handles(
                budget(available, scratch, observer.ram_bytes())?,
                hints.handles,
            );
            let evidence_remaining = observer.remaining_reservation_bytes();
            preparation::run(
                &pair,
                &journal,
                run,
                resources,
                keep,
                evidence_remaining,
                hints.working_bytes,
                &mut observer,
                &authority,
            )
        })();
        n2r_win32::verify_policy::roles_by_time(false);
        if let Err(error) = prepass {
            if let Ok(evidence) = observer.finish() {
                if let Err(save_error) = save(&run.join("native-events-summary.json"), &evidence) {
                    eprintln!("Could not save event ledger summary: {save_error}");
                }
            }
            return Err(error.context("NTFS prealignment failed; conversion was not started"));
        }
    }
    // Only the first small chunk exists. Preserve the full independent log
    // ceiling outside the arena's promises before allowing later growth.
    // Resample after prealignment so the frozen conversion uses actual free
    // space and a fresh view of the source's post-move layout.
    let available = n2r_win32::resource_native::observe_available_resources(run)?;
    let scratch = aligned(
        available
            .scratch_available_bytes
            .checked_sub(keep)
            .and_then(|n| n.checked_sub(image_commitment))
            .and_then(|n| n.checked_sub(observer.remaining_reservation_bytes()))
            .context("working storage no longer covers reserve")?,
    );
    let resources = fund_observed_handles(
        budget(available, scratch, observer.ram_bytes())?,
        hints.handles,
    );
    let resources = if pair.source.layout_profile
        == n2r_win32::general_layout::GeneralDiskLayoutProfile::OfflineWindows
    {
        let fitted = crate::refs_security_integration::TrustRepairAllocation::fit_fresh(
            resources,
            hints.handles,
        )
        .with_context(|| format!("budgeting offline Windows preparation in {}", run.display()))?;
        available.validate_budget(fitted)?;
        if fitted.handle_slots < resources.handle_slots {
            n2r_win32::perf::print_line(&format!(
                "windows-budget: handle allowance reduced from {} to {} slots to fit trust repair within {} bytes of RAM",
                resources.handle_slots, fitted.handle_slots, fitted.ram_bytes
            ));
        }
        fitted
    } else {
        resources
    };
    let capture = aligned(scratch / 3);
    let combined = aligned(scratch - scratch / 6);
    // Literal backing and the journal compete for the same bounded space.
    // Capture charges their projected total, and also checks the working
    // volume's actual free space before accepting more. A journal can use
    // the part of the combined allowance that the capture did not need.
    let journal_bytes = combined;
    let plan = PublicPlan {
        observed: available,
        resources,
        reserve_bytes: keep,
        provider_maximum_additional_backing_bytes: provider_maximum,
        provider_minimum_host_free_bytes: provider_minimum_free_bytes,
        evidence_allocation_bytes: observer.allocation_bytes(),
        evidence_maximum_bytes: observer.maximum_bytes(),
        evidence_ram_bytes: observer.ram_bytes(),
        capture_bytes: capture,
        maximum_journal_bytes: journal_bytes,
        maximum_combined_bytes: combined,
    };
    save(&run.join("resource-plan.json"), &plan)?;
    // The checkpoint owns the exact live public envelope already written
    // above, including the real provider and independently paid evidence fields.
    observer
        .attach_parent_public_resources(serde_json::from_value(serde_json::to_value(&plan)?)?)?;
    let maximum_placement_bytes = pair
        .source
        .identity
        .partition_bytes
        .checked_mul(4)
        .context("placement-work byte format overflow")?;
    let request = ResourcePreparationRequest {
        release_shadow,
        pair: pair.clone(),
        journal: journal.clone(),
        resources,
        verification_policy,
        selected_capacity_policy,
        maximum_placement_bytes,
        // One submission moves at least one target cluster.
        maximum_placement_submissions: usize::try_from(
            maximum_placement_bytes / n2r_win32::target_cluster::bytes(),
        )
        .context("placement operation format overflow")?,
        maximum_materialized_bytes: capture,
        maximum_source_read_bytes: None,
        capture_arena_bytes: capture,
        locator_arena_bytes: resources.scratch_bytes / 16,
        max_journal_bytes: journal_bytes,
        max_literal_backing_bytes: capture,
        max_combined_backing_and_journal_bytes: combined,
        minimum_free_bytes: keep,
        marker_profile: None,
        marker_use: MarkerStorageUse::QualifiedProduction,
    };
    request.validate()?;
    // Verify before handoff (#148, #277): for all new whole-disk conversions
    // (both `--verify fast` and `--verify thorough`), the handoff follows the
    // read-only verification of the converted volume so rollback stays open
    // through final verification. Decided here, once, before the recovery
    // publication is written: the publication records `verify_before_handoff`
    // and the apply step below ends before the handoff because of this choice.
    // Journals from older releases that did not record `verify_before_handoff`
    // continue to recover using their recorded apply-time handoff lifecycle.
    if mode == crate::execution_mode::ExecutionMode::Convert && export.is_none() {
        crate::verify_first::choose();
        // An image job prints no recovery command: its private image goes
        // with the job.
        if crate::explain::on() && !hints.private_image {
            println!(
                "The conversion is committed only after the converted volume has passed its \
                 verification; until then the recovery command this run prints can also put \
                 NTFS back, with --rollback."
            );
        }
    }
    let prepared_output = run.join("conversion");
    // Working files are hashed when written and then held; the source is
    // offline, read-only and held. Re-read them in full once, at the gate
    // below, instead of at every checkpoint in between.
    if !crate::resource_preparation::recheck_everything() {
        n2r_win32::verify_policy::check_once();
        match verified_once(verification_policy.is_fast(), mode) {
            VerifiedOnce::Everything => n2r_win32::verify_policy::verify_once(),
            VerifiedOnce::Placement => n2r_win32::verify_policy::place_once(),
            VerifiedOnce::Nothing => {}
        }
    }
    let result = (|| -> Result<ConversionOutcome> {
        if mode == crate::execution_mode::ExecutionMode::Diagnose {
            // No apply closure exists on this path: the shadow is built, every
            // per-object failure is reported and the source is returned as NTFS.
            return crate::resource_preparation::diagnose(request, &prepared_output, &mut observer)
                .map(ConversionOutcome::Diagnosed);
        }
        if let Some(export) = export {
            ensure!(
                hints.private_image,
                "independent output requires the private-image route"
            );
            export.prepare(request, &prepared_output, &mut observer)?;
            return Ok(ConversionOutcome::Exported);
        }
        let authority = mode.source_change_authority("the journal apply")?;
        let (publication, sha) = crate::resource_preparation::prepare_with(
            request,
            &prepared_output,
            &mut observer,
            &authority,
            |prepared, events, observer| {
                let path = prepared.publication_path().to_path_buf();
                let sha = parse_sha(prepared.publication_sha256())?;
                // Everything the apply step depends on is verified in full
                // here, immediately before the first write to the source.
                n2r_win32::perf::phase("source-activation");
                let gate = n2r_win32::verify_policy::Gate::enter();
                // The plain copies the shadow was supplied from, read again
                // against what was written, with every other working file.
                let copies = n2r_win32::plain_copy::reverify_taken().context(
                    "re-reading the plain copies at the gate before the first source write",
                )?;
                if copies != 0 {
                    println!(
                        "The {copies} plain cop(ies) read again before the first write to the volume: unchanged."
                    );
                }
                let fresh = prepared.into_fresh_apply(events, |batch| {
                    observer.native_events("source-activation", batch)
                })?;
                let review = crate::review::chosen();
                let verify_first = crate::verify_first::chosen();
                if review || verify_first {
                    // --review (#110), and a run whose handoff follows its
                    // verification (#148): every new byte written, flushed
                    // and read back; no handoff. The source is sealed
                    // read-only again under the apply intent alone.
                    let phase = if review {
                        "source-apply-for-review"
                    } else {
                        "source-apply-before-handoff"
                    };
                    n2r_win32::perf::phase(phase);
                    let mut reviewed = fresh.apply_for_review(
                        events,
                        |batch| observer.native_events(phase, batch),
                        |_| {
                            println!(
                                "{}",
                                if review {
                                    "Source changes verified; stopping for review before the handoff."
                                } else {
                                    "Source changes verified; sealing the volume for its verification before the handoff."
                                }
                            );
                            io::stdout().flush()?;
                            Ok(())
                        },
                    )?;
                    drop(gate);
                    reviewed.seal_review_readonly(events, |batch| {
                        observer.native_events(
                            if review {
                                "source-review-readonly"
                            } else {
                                "source-sealed-before-handoff"
                            },
                            batch,
                        )
                    })?;
                    ensure!(
                        reviewed.source() == &pair.source,
                        "applied source identity differs before the handoff"
                    );
                    let new_selected_sha256 = reviewed.new_selected_sha256();
                    // As before the finalizer: nothing of the preparation may
                    // outlive this point; what follows reopens the records.
                    drop(reviewed);
                    if verify_first {
                        n2r_win32::lab_hold::reached("apply-sealed");
                        // Sealed with every new byte and no writer. A
                        // recovery environment, which starts every disk
                        // offline and read-only, reads this instead of the
                        // disk's attributes.
                        crate::verify_first::record_seal(
                            &crate::verify_first::record_path(&path)?,
                            sha,
                            &pair.source,
                            new_selected_sha256,
                        )?;
                        n2r_win32::lab_hold::reached("apply-seal-recorded");
                    }
                    if review {
                        n2r_win32::lab_hold::reached("review-sealed");
                    }
                    return Ok((path, sha));
                }
                n2r_win32::perf::phase("source-apply-and-handoff");
                let mut applied = fresh.apply_and_handoff(
                    events,
                    |batch| observer.native_events("source-apply-and-handoff", batch),
                    |_| {
                        println!("Source changes verified; recording handoff.");
                        io::stdout().flush()?;
                        Ok(())
                    },
                )?;
                drop(gate);
                applied.seal_handoff_readonly(events, |batch| {
                    observer.native_events("source-handoff-readonly", batch)
                })?;
                ensure!(
                    applied.source() == &pair.source,
                    "completed apply source identity differs"
                );
                // Nothing of the preparation may outlive this point. Its arena
                // holds a read-only duplicate of the recovery journal, and the
                // finalizer reopens that journal exclusively. The alias ledger
                // built during preparation is paid from that arena, so it is
                // released too; the finalizer rebuilds it from the published
                // records, exactly as a restarted `--recover` does.
                drop(applied);
                n2r_win32::lab_hold::reached("handoff-sealed");
                Ok((path, sha))
            },
        )?;
        // Every original source/shadow/journal owner has dropped above. The
        // common finalizer reopens the independently pinned publication, proves
        // real HND/NEW bytes, and verifies native files before enabling normal use.
        // For a run whose handoff follows its verification it proves the apply
        // intent and the NEW bytes, verifies, and then writes the handoff.
        let current = n2r_win32::resource_native::observe_available_resources(run)?;
        let remaining = current
            .scratch_available_bytes
            .checked_sub(keep)
            .and_then(|n| n.checked_sub(observer.remaining_reservation_bytes()))
            .context("finalization cannot preserve evidence and free-space reserves")?;
        let final_resources = budget(current, aligned(remaining / 2), observer.ram_bytes())?;
        if crate::review::chosen() {
            let presented = crate::resource_review::present_review_stop(
                pair,
                journal,
                &publication,
                sha,
                final_resources,
                &run.join("review"),
                &mut observer,
            )
            .context(
                "stopping for review (the source holds the ReFS image; the handoff is not \
                 written and rollback is open)",
            )?;
            if let Err(error) = observer.note(&presented.receipt) {
                eprintln!("Review stop reached; the evidence log could not be updated: {error}");
            }
            if let Err(error) = save(&run.join("review-stop-receipt.json"), &presented.receipt) {
                eprintln!("Review stop reached; its receipt could not be saved: {error}");
            }
            return Ok(ConversionOutcome::Reviewed {
                directory: publication
                    .parent()
                    .context("recovery publication directory absent")?
                    .to_path_buf(),
                sha256: hex::encode(sha),
                mount_paths: presented.mount_paths,
                record: presented.record,
            });
        }
        let finalized =
            crate::resource_finalize::finalize_resource_handoff_with_windows_aliases_observer(
                pair,
                journal,
                &publication,
                sha,
                final_resources,
                &run.join("finalization"),
                &mut observer,
                None,
            )
            .map_err(|error| {
                // A verification that did not pass before the handoff has
                // said, on the error stream, how to try again and how to go
                // back; rollback is open and nothing was rolled back.
                if error
                    .downcast_ref::<crate::resource_finalize::UncommittedVerificationError>()
                    .is_some()
                {
                    error
                } else {
                    error.context(if hints.private_image {
                        "finalizing the converted private image"
                    } else {
                        "finalizing the applied conversion (the source already holds the ReFS image)"
                    })
                }
            })?;
        if let Err(error) = observer.note(&finalized) {
            eprintln!("Conversion completed; the final evidence log could not be updated: {error}");
        }
        if let Err(error) = save(&run.join("resource-completion.json"), &finalized) {
            eprintln!("Conversion completed; the completion report could not be saved: {error}");
        }
        Ok(ConversionOutcome::Converted)
    })();
    // Evidence closing is observational after a successful native finalizer;
    // it cannot reopen replay or change an already completed handoff.
    match observer.finish() {
        Ok(evidence) => {
            if let Err(error) = save(&run.join("native-events-summary.json"), &evidence) {
                eprintln!("Could not save event ledger summary: {error}");
            }
        }
        Err(error) => eprintln!("Could not close event ledger evidence: {error}"),
    }
    result
}

/// What a run verifies once (`n2r_win32::verify_policy`).
#[derive(Debug, PartialEq, Eq)]
enum VerifiedOnce {
    /// `verify_once`: the passes that only look again at what another
    /// pass of the run checks are left out.
    Everything,
    /// `place_once`: only where the shadow's extents are placed.
    Placement,
    Nothing,
}

/// `--verify fast` checks each thing once. `--verify thorough` keeps every
/// check, and so does a diagnosis: it stops once the new volume's metadata
/// is restored, before the frozen volume is examined, which is where a
/// conversion makes the checks it leaves out earlier. A diagnosis of a fast
/// run still places the shadow's extents as the conversion would: the last
/// comparison of each file's complete mapping ends placement itself.
fn verified_once(fast: bool, mode: crate::execution_mode::ExecutionMode) -> VerifiedOnce {
    match (fast, mode) {
        (false, _) => VerifiedOnce::Nothing,
        (true, crate::execution_mode::ExecutionMode::Diagnose) => VerifiedOnce::Placement,
        (true, crate::execution_mode::ExecutionMode::Convert) => VerifiedOnce::Everything,
    }
}

fn parse_sha(text: &str) -> Result<[u8; 32]> {
    ensure!(
        text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()),
        "original recovery SHA-256 required"
    );
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(text, &mut bytes)?;
    Ok(bytes)
}

fn recovery_metadata_limit() -> Result<u64> {
    let os = std::env::var("SystemRoot").context("Windows system directory unavailable")?;
    let root = os.get(..3).context("Windows system volume unavailable")?;
    let sampled = n2r_win32::resource_native::observe_available_resources(Path::new(root))?;
    Ok(sampled.available_physical_bytes / 64)
}

/// Read-only protocol selection from the independently supplied pin. This
/// neither classifies mutable guard state nor grants any native transition.
pub(super) fn preparation_intent_matches(directory: &Path, sha: &str) -> Result<bool> {
    let expected = parse_sha(sha)?;
    let old = directory.join("preparation-intent.json");
    let resumed = directory.join("resume-intent.json");
    ensure!(
        !(old.exists() && resumed.exists()),
        "ambiguous preparation recovery protocol: {} holds both preparation-intent.json and resume-intent.json",
        directory.display()
    );
    let path = if resumed.exists() { resumed } else { old };
    ensure!(
        path.is_absolute()
            && !path
                .components()
                .any(|c| matches!(c, Component::CurDir | Component::ParentDir)),
        "absolute preparation recovery directory required"
    );
    let maximum = recovery_metadata_limit()?;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(&path)
        .with_context(|| format!("opening the preparation intent {}", path.display()))?;
    let before =
        n2r_win32::reference_file::observe_reference_file_handle_with_limit(&file, maximum)
            .with_context(|| format!("observing the preparation intent {}", path.display()))?;
    ensure!(
        before.file_bytes > 0 && before.number_of_links == 1,
        "bounded ordinary preparation intent required: {} is {} bytes with {} links",
        path.display(),
        before.file_bytes,
        before.number_of_links
    );
    let actual = n2r_win32::metadata_pages::pinning_digest(&mut file, before.file_bytes)?;
    ensure!(
        n2r_win32::reference_file::observe_reference_file_handle_with_limit(&file, maximum)?
            == before,
        "preparation route changed during protocol selection: {}",
        path.display()
    );
    Ok(actual == expected)
}

/// Cancel only an authenticated, still-unconsumed pre-AP preparation. A final
/// publication, missing file, or serialized phase cannot recreate authority.
pub(super) fn recover_preparation(directory: &Path, sha: &str, rollback: bool) -> Result<u8> {
    recover_preparation_in_workspace(directory, sha, rollback, None)
}
pub(super) fn recover_preparation_in_workspace(
    directory: &Path,
    sha: &str,
    rollback: bool,
    workspace: Option<&Path>,
) -> Result<u8> {
    // A run that gave its shadow up after the capture has nothing to resume
    // with; it had written nothing to the volume, and is cancelled.
    let released = directory
        .join(crate::resource_preparation::SHADOW_RELEASED_FILE)
        .try_exists()?;
    if !rollback && !released {
        return resumable::resume_preparation_in_workspace(directory, parse_sha(sha)?, workspace);
    }
    if !rollback {
        println!(
            "The run was cut off after it had given up its temporary volume and before it wrote to the volume to convert: it is cancelled, not resumed. Run the conversion again."
        );
    }
    ensure!(
        workspace.is_none(),
        "preparation cancellation uses its original workspace"
    );
    let (intent, checksum) = if directory.join("resume-intent.json").try_exists()? {
        let probe = crate::resource_preparation::resume_session_inputs::probe_resume_session(
            directory,
            parse_sha(sha)?,
            recovery_metadata_limit()?.min(8 << 20),
        )?;
        ensure!(
            probe.publication_file_observed.is_none() || probe.delegated_publication.is_some(),
            "publication observed without authenticated delegation; preserve state and use its independent publication pin"
        );
        (
            probe.intent.new_preparation_intent.path,
            parse_sha(&probe.intent.new_preparation_intent.sha256)?,
        )
    } else {
        (directory.join("preparation-intent.json"), parse_sha(sha)?)
    };
    let routes = crate::resource_preparation::early_guard::inspect_routes(
        &intent,
        checksum,
        recovery_metadata_limit()?,
    )?;
    if let Some(delegated) = &routes.delegated {
        let recovery_directory = delegated
            .path
            .parent()
            .context("delegated recovery publication has no parent directory")?;
        // A run cut off between publishing its recovery records and printing
        // its "To recover:" line has only the cancellation command it printed
        // at its start. Whoever runs that asked for NTFS back, so the command
        // that does that now comes first, and the one that finishes second.
        anyhow::bail!(
            "this run had published its recovery records when it stopped, so the command that cancels a preparation no longer applies to it. Nothing was changed. To put NTFS back: ntfs2refs --recover \"{0}\" --recovery-sha256 {1} --rollback (possible until the conversion is committed). To finish the conversion instead: ntfs2refs --recover \"{0}\" --recovery-sha256 {1}",
            recovery_directory.display(),
            delegated.sha256
        );
    }
    println!(
        "Pinned source: disk {}, partition {}.\nPreparation directory: {}\nAction: cancel unfinished preparation and restore NTFS access.\nObserved preparation state: {}",
        routes.source.disk_number,
        routes.source.identity.partition_number,
        directory.display(),
        routes.phase
    );
    print!("Proceed with cancellation of this preparation? [y/N] ");
    if !crate::confirmation::answer()? {
        println!("Cancelled.");
        return Ok(0);
    }
    let pair = GeneralSourceShadowBinding {
        source: routes.source,
        shadow: routes.shadow,
    };
    let journal = routes.journal;
    for data in [&pair.source, &pair.shadow] {
        ensure!(
            n2r_win32::same_disk::apart(data, &journal.disk)?,
            "preparation recovery journal aliases a data disk"
        );
    }
    let mounts = n2r_win32::capture_mount_paths_for_journal(&journal)
        .context("preparation cancellation: finding the working volume's drive letter")?;
    let root = mounts
        .paths
        .iter()
        .find(|path| {
            path.len() == 3
                && path.as_bytes()[0].is_ascii_alphabetic()
                && path.as_bytes()[1] == b':'
                && path.as_bytes()[2] == b'\\'
        })
        .map(PathBuf::from)
        .context("the original preparation journal needs a mounted local drive letter")?;
    let space =
        n2r_win32::resource_native::observe_available_resources(&root).with_context(|| {
            format!(
                "preparation cancellation: reading the free space of {}",
                root.display()
            )
        })?;
    let mut hash = Sha256::new();
    hash.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
            .to_le_bytes(),
    );
    hash.update(std::process::id().to_le_bytes());
    let id = hex::encode(hash.finalize());
    let output = root.join(format!("ntfs2refs-preparation-cancel-{}", &id[..32]));
    let _ancestry = crate::resource_preparation::create_external_output(&output, &journal)
        .with_context(|| {
            format!(
                "preparation cancellation: creating its folder {}",
                output.display()
            )
        })?;
    let log = output.join("native-events.log");
    let log_ram = FilePreparationObserver::required_ram(&log)?;
    let keep = reserve(space.scratch_available_bytes);
    // The log is a record of the cancellation, not a condition of it. A run
    // that stopped because its working volume was full is cancelled on that
    // full volume (lab nz55-records-base: no room for the log, so the volume
    // was not given back and the machine waited for a person).
    let mut observer = match FilePreparationObserver::create(
        &log,
        &pair,
        &journal,
        aligned(space.scratch_available_bytes / 64),
        log_ram,
        keep,
    ) {
        Ok(observer) => Some(observer),
        Err(error) => {
            eprintln!(
                "The cancellation keeps no log of its own ({}: {error:#}); the volume is given back without one.",
                log.display()
            );
            None
        }
    };
    let result = (|| -> Result<serde_json::Value> {
        let actual = n2r_win32::resource_native::observe_available_resources(&output)?;
        let scratch = match &observer {
            Some(observer) => actual
                .scratch_available_bytes
                .checked_sub(keep)
                .and_then(|n| n.checked_sub(observer.remaining_reservation_bytes()))
                .context(
                    "preparation cancellation cannot preserve evidence and free-space reserves",
                )?,
            // Nothing is written without the log.
            None => actual.scratch_available_bytes.saturating_sub(keep),
        };
        let resources = budget(
            actual,
            aligned(scratch / 2),
            observer
                .as_ref()
                .map_or(log_ram, |observer| observer.ram_bytes()),
        );
        let mut events = Vec::new();
        // A full working volume leaves no budget a conversion could work in
        // (lab nz60-full-partition); a cancellation writes nothing there.
        let cancelled = match resources {
            Ok(resources) => crate::resource_preparation::early_guard::cancel_preparation(
                &intent,
                checksum,
                resources,
                &mut events,
            ),
            Err(error) => {
                eprintln!(
                    "The cancellation works without a budget of working storage ({error:#})."
                );
                crate::resource_preparation::early_guard::cancel_within(
                    &intent,
                    checksum,
                    1 << 20,
                    &mut events,
                )
            }
        };
        let recorded = match observer.as_mut() {
            Some(observer) => observer.native_events("preparation-cancellation", &mut events),
            None => Ok(()),
        };
        let cancelled = cancelled?;
        if let Err(error) = recorded {
            eprintln!(
                "Preparation cancellation completed; native evidence could not be recorded: {error}"
            );
        }
        Ok(cancelled)
    })();
    match observer.as_mut().map(FilePreparationObserver::finish) {
        Some(Ok(evidence)) => {
            if let Err(error) = save(&output.join("native-events-summary.json"), &evidence) {
                eprintln!("Could not save preparation cancellation evidence: {error}");
            }
        }
        Some(Err(error)) => {
            eprintln!("Could not close preparation cancellation evidence: {error}")
        }
        None => {}
    }
    let cancelled = result?;
    if let Err(error) = save(&output.join("result.json"), &cancelled) {
        eprintln!("Preparation cancellation completed; its result could not be saved: {error}");
    }
    println!(
        "Preparation cancellation completed. Records: {}",
        output.display()
    );
    // NTFS is back, but the run may have been stopped while Windows
    // was still writing the mounted shadow, before its freeze.
    if let Some(run) = directory.parent() {
        let (files, bytes, disks) = left_behind(run);
        let disks = detach_working_volumes(run, disks, |disk| {
            n2r_win32::managed_shadow::detach_unpublished(disk, &pair.shadow)
        });
        for line in left_behind_lines(run, files, bytes, &disks) {
            println!("{line}");
        }
    }
    Ok(0)
}

/// File accounting is recursive. Only the run's own adjacent image is
/// eligible for cleanup. Never retry a failed guarded dismount with the
/// provider-only detach used after publication.
fn detach_working_volumes(
    run: &Path,
    mut disks: Vec<PathBuf>,
    detach: impl FnOnce(&Path) -> io::Result<bool>,
) -> Vec<PathBuf> {
    let shadow = run.join("shadow.vhdx");
    if let Some(index) = disks.iter().position(|disk| disk == &shadow) {
        match detach(&shadow) {
            Ok(detached) => {
                disks.remove(index);
                if detached {
                    println!("Detached the volume the run built: {}", shadow.display());
                }
            }
            Err(error) => eprintln!(
                "Note: the volume the run built could not be detached ({error}): {}. NTFS is back and does not depend on it. Running the same command again tries the detach again.",
                shadow.display()
            ),
        }
    }
    disks
}

/// What a run left in its working directory: the number of its files, their
/// size, and the virtual disks among them, which Windows may still have
/// attached. Links and mount points are not followed, and what cannot be
/// read is not counted: this is said to the user, not relied on.
pub(super) fn left_behind(run: &Path) -> (u64, u64, Vec<PathBuf>) {
    let (mut files, mut bytes, mut disks) = (0u64, 0u64, Vec::new());
    let mut pending = vec![run.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if metadata.file_attributes() & 0x400 != 0 {
                continue;
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else {
                files += 1;
                bytes += metadata.len();
                if entry
                    .path()
                    .extension()
                    .is_some_and(|kind| kind.eq_ignore_ascii_case("vhdx"))
                {
                    disks.push(entry.path());
                }
            }
        }
    }
    disks.sort();
    (files, bytes, disks)
}

/// What a cancellation says of them.
pub(super) fn left_behind_lines(
    run: &Path,
    files: u64,
    bytes: u64,
    disks: &[PathBuf],
) -> Vec<String> {
    if files == 0 {
        return Vec::new();
    }
    let mut lines = vec![format!(
        "The run that was cut off left its working files in {} ({files} file(s), {:.1} GiB).",
        run.display(),
        bytes as f64 / 1_073_741_824.0
    )];
    match disks {
        [] => lines.push("The folder can be deleted.".to_owned()),
        disks => {
            for disk in disks {
                lines.push(format!(
                    "Keep the folder. Verify the owner of {} and close open files before taking the volume offline and detaching the image.",
                    disk.display()
                ));
            }
        }
    }
    lines
}

#[derive(Deserialize)]
struct RouteFile {
    path: PathBuf,
    sha256: String,
    bytes: u64,
}
#[derive(Deserialize)]
struct PublicationRoutes {
    schema_version: u32,
    kind: String,
    source: GeneralDiskBinding,
    shadow: GeneralDiskBinding,
    locator: RouteFile,
    #[serde(default)]
    target_cluster_bytes: Option<u64>,
    #[serde(default)]
    target_refs_version: Option<(u32, u32)>,
    serialized_publication_grants_authority: bool,
}
#[derive(Deserialize)]
struct LocatorRoutes {
    source: GeneralDiskBinding,
    journal_binding: GeneralJournalStorageBinding,
    serialized_locator_grants_authority: bool,
}

/// Read-only pre-confirmation facts. These locate inputs and never create the
/// reopened native recovery owner or imply permission to write a device.
fn route_inputs(
    path: &Path,
    expected: [u8; 32],
    maximum: u64,
) -> Result<(GeneralSourceShadowBinding, GeneralJournalStorageBinding)> {
    fn pin(path: &Path, sha: [u8; 32], maximum: u64) -> Result<File> {
        ensure!(
            path.is_absolute()
                && !path
                    .components()
                    .any(|c| matches!(c, Component::CurDir | Component::ParentDir)),
            "absolute recovery metadata path required"
        );
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0020_0000)
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file()
                && metadata.file_attributes() & 0x400 == 0
                && metadata.len() > 0
                && metadata.len() <= maximum,
            "recovery route metadata exceeds observed read budget"
        );
        let actual = n2r_win32::metadata_pages::pinning_digest(&mut file, metadata.len())?;
        ensure!(
            actual == sha,
            "recovery route does not match independently supplied checksum"
        );
        file.seek(SeekFrom::Start(0))?;
        Ok(file)
    }
    let mut publication = pin(path, expected, maximum)?;
    let route: PublicationRoutes = serde_json::from_reader(&mut publication)?;
    ensure!(
        crate::selected_journal::resource_domain::source_scope::dedicated_envelope_version(
            route.schema_version,
            &route.kind,
        ) && !route.serialized_publication_grants_authority,
        "not a resource recovery envelope"
    );
    // The run's ReFS allocation unit, before anything of it is read back:
    // 4 KiB unless the run recorded another.
    n2r_win32::target_cluster::choose(
        route
            .target_cluster_bytes
            .unwrap_or(n2r_win32::target_cluster::DEFAULT_BYTES),
    )
    .context("the recovery envelope's ReFS allocation unit")?;
    let (major, minor) = route
        .target_refs_version
        .unwrap_or(n2r_win32::target_refs_version::DEFAULT);
    n2r_win32::target_refs_version::choose(major, minor)
        .context("the recovery envelope's ReFS version")?;
    let mut locator = pin(
        &route.locator.path,
        parse_sha(&route.locator.sha256)?,
        maximum,
    )?;
    ensure!(
        locator.metadata()?.len() == route.locator.bytes,
        "locator length differs"
    );
    let mut header = [0u8; 64];
    locator.read_exact(&mut header)?;
    let bytes = u64::from_le_bytes(header[16..24].try_into()?);
    ensure!(
        &header[..8] == b"N2RANC01"
            && bytes > 0
            && bytes.checked_add(64) == Some(route.locator.bytes),
        "locator route frame differs"
    );
    let facts: LocatorRoutes = serde_json::from_reader(locator.take(bytes))?;
    ensure!(
        !facts.serialized_locator_grants_authority && facts.source == route.source,
        "locator source route differs"
    );
    let pair = GeneralSourceShadowBinding {
        source: route.source,
        shadow: route.shadow,
    };
    pair.source.validate()?;
    pair.shadow.validate()?;
    facts.journal_binding.validate()?;
    Ok((pair, facts.journal_binding))
}

pub(crate) fn recover(directory: &Path, sha: &str, rollback: bool) -> Result<u8> {
    let publication = directory.join("recovery-envelope.json");
    let checksum = parse_sha(sha)?;
    let os = std::env::var("SystemRoot").context("Windows system directory unavailable")?;
    let os_root = os.get(..3).context("Windows system volume unavailable")?;
    let sampled = n2r_win32::resource_native::observe_available_resources(Path::new(os_root))?;
    let (pair, journal) = route_inputs(
        &publication,
        checksum,
        sampled.available_physical_bytes / 64,
    )?;
    println!(
        "Pinned source: disk {}, partition {}.\nRecovery directory: {}\nAction: {}",
        pair.source.disk_number,
        pair.source.identity.partition_number,
        directory.display(),
        if rollback {
            "restore NTFS before handoff"
        } else {
            "resume or verify ReFS handoff"
        }
    );
    print!("Proceed with this resource-profile recovery? [y/N] ");
    if !crate::confirmation::answer()? {
        println!("Cancelled.");
        return Ok(0);
    }
    // Do not create even the recovery output directory until the actual
    // journal device is independently disjoint from both data devices.
    for data in [&pair.source, &pair.shadow] {
        ensure!(
            n2r_win32::same_disk::apart(data, &journal.disk)?,
            "journal route aliases a source or shadow disk"
        );
    }
    let mut route_events = Vec::new();
    let mounts = n2r_win32::capture_mount_paths_for_journal(&journal)?;
    let root = mounts
        .paths
        .iter()
        .find(|p| {
            p.len() == 3
                && p.as_bytes()[0].is_ascii_alphabetic()
                && p.as_bytes()[1] == b':'
                && p.as_bytes()[2] == b'\\'
        })
        .map(PathBuf::from)
        .context("the original journal needs a mounted local drive letter for recovery output")?;
    let space = n2r_win32::resource_native::observe_available_resources(&root)?;
    let mut hash = Sha256::new();
    hash.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
            .to_le_bytes(),
    );
    hash.update(std::process::id().to_le_bytes());
    let id = hex::encode(hash.finalize());
    let output = root.join(format!("ntfs2refs-recovery-{}", &id[..32]));
    let _ancestry = crate::resource_preparation::create_external_output(&output, &journal)?;
    let log = output.join("native-events.log");
    let log_ram = FilePreparationObserver::required_ram(&log)?;
    let mut observer = FilePreparationObserver::create(
        &log,
        &pair,
        &journal,
        aligned(space.scratch_available_bytes / 64),
        log_ram,
        reserve(space.scratch_available_bytes),
    )?;
    observer.native_events("recovery-journal-route", &mut route_events)?;
    let actual = n2r_win32::resource_native::observe_available_resources(&output)?;
    let resources = budget(
        actual,
        aligned(
            actual
                .scratch_available_bytes
                .checked_sub(reserve(space.scratch_available_bytes))
                .and_then(|n| n.checked_sub(observer.remaining_reservation_bytes()))
                .context("recovery cannot preserve evidence and free-space reserves")?
                / 2,
        ),
        observer.ram_bytes(),
    )?;
    let result = crate::resource_recovery::recover_resource_allocation_with_observer(
        pair,
        journal,
        &publication,
        checksum,
        resources,
        &output.join("recovery"),
        rollback,
        &mut observer,
    );
    let evidence = observer.finish();
    if let Ok(evidence) = evidence {
        let _ = save(&output.join("native-events-summary.json"), &evidence);
    }
    let result = result?;
    if let Err(error) = save(&output.join("result.json"), &result) {
        eprintln!("The native recovery result could not be saved: {error}");
    }
    if result
        .get("already_online_terminal")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        println!("The terminal recovery state is already online; raw replay was not performed.");
        println!("Current contents were not reverified against the conversion-time baseline.");
        let reconciliation = result
            .get("reconciliation")
            .unwrap_or(&serde_json::Value::Null);
        if reconciliation
            .get("reconciliation_complete")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        {
            eprintln!(
                "Recovery reconciliation is incomplete. Missing original mount paths: {}; label action: {}.",
                reconciliation
                    .get("missing_original_mount_paths")
                    .unwrap_or(&serde_json::Value::Null),
                reconciliation
                    .get("label_action")
                    .unwrap_or(&serde_json::Value::Null)
            );
            println!("Recovery records: {}", output.display());
            return Ok(1);
        }
        println!(
            "Label and mount-path reconciliation verified. Records: {}",
            output.display()
        );
        // The conversion is online and reconciled: its working volume
        // serves nothing any more. A run ended after it went online and
        // before its own cleanup leaves it attached (#216).
        detach_after_completed_recovery(directory);
        return Ok(0);
    }
    if rollback
        && result
            .get("mount_paths_preserved")
            .and_then(serde_json::Value::as_bool)
            == Some(false)
    {
        eprintln!(
            "NTFS was restored, but its original drive letter or mount paths were not restored. Expected: {}; actual: {}.",
            result
                .get("expected_mount_paths")
                .unwrap_or(&serde_json::Value::Null),
            result
                .get("actual_mount_paths")
                .unwrap_or(&serde_json::Value::Null)
        );
    }
    detach_after_completed_recovery(directory);
    println!("Recovery completed. Records: {}", output.display());
    Ok(0)
}

/// The run's working volume is not needed by a completed recovery in either
/// direction, nor by one that found the conversion already online; it stays
/// attached until it is detached. `directory` is the run's conversion
/// directory, beside its working volume. What could not be detached is said,
/// with how to detach it by hand.
fn detach_after_completed_recovery(directory: &Path) {
    if let Some(run) = directory.parent() {
        let (_, _, disks) = left_behind(run);
        for disk in
            detach_working_volumes(run, disks, n2r_win32::managed_shadow::detach_left_behind)
        {
            println!(
                "Keep the working directory and check the attachment of {} before removing it.",
                disk.display()
            );
        }
    }
}

#[cfg(test)]
mod bootstrap_budget_tests {
    use super::*;

    #[test]
    fn windows_trust_repair_funds_only_the_handles_that_fit_the_remaining_ram() {
        use crate::refs_security_integration::TrustRepairAllocation;
        // The 2 GiB control OS reported this starting share for its 1-in-10
        // fixture. The old plan charged 313,170 handles against only 209 MiB.
        let original = budget_layout(320_752_000, 100 << 30).unwrap();
        assert_eq!(original.page_bytes, 626_468);
        assert_eq!(original.max_row_bytes, 5_011_750);
        assert_eq!(original.handle_slots - 64, 313_170);
        let error = TrustRepairAllocation::split(original).err().unwrap();
        let message = format!("{error:#}");
        assert!(message.contains("reserving 96 MiB"), "{message}");
        assert!(message.contains("bytes of RAM"), "{message}");

        let fitted = TrustRepairAllocation::fit_fresh(original, None).unwrap();
        let split = TrustRepairAllocation::split(fitted).unwrap();
        assert!(fitted.handle_slots < original.handle_slots);
        assert_eq!(
            ResourceBudget {
                handle_slots: original.handle_slots,
                ..fitted
            },
            original
        );
        assert_eq!(split.main.ram_bytes + (96 << 20), original.ram_bytes);
        assert_eq!(split.repair.ram_bytes, 96 << 20);
        assert_eq!(split.repair.scratch_bytes, 128 << 20);
        assert_eq!(split.repair.handle_slots, 64);
        assert_eq!(
            split.main.handle_slots + split.repair.handle_slots,
            fitted.handle_slots
        );
        let funded = split.main.handle_slots;
        assert_eq!(split.main.affordable_handles(), Some(funded));
        assert!(
            TrustRepairAllocation::split(ResourceBudget {
                handle_slots: fitted.handle_slots + 1,
                ..fitted
            })
            .is_err()
        );
        assert_eq!(
            TrustRepairAllocation::fit_fresh(original, Some(funded)).unwrap(),
            fitted
        );
        assert!(TrustRepairAllocation::fit_fresh(original, Some(funded + 1)).is_err());
        // Loading a saved plan must not fit it retroactively.
        assert!(TrustRepairAllocation::split(original).is_err());
    }

    #[test]
    fn windows_trust_repair_keeps_a_funded_plan_and_rejects_an_unfunded_metadata_base() {
        use crate::refs_security_integration::TrustRepairAllocation;
        let ample = budget_layout(1 << 30, 100 << 30).unwrap();
        assert_eq!(
            TrustRepairAllocation::fit_fresh(ample, None).unwrap(),
            ample
        );
        let small = budget_layout(192 << 20, 100 << 30).unwrap();
        assert!(TrustRepairAllocation::fit_fresh(small, None).is_err());
        let short = budget_layout(1 << 30, 128 << 20).unwrap();
        assert!(TrustRepairAllocation::fit_fresh(short, None).is_err());
        let overflow = ResourceBudget {
            max_row_bytes: u64::MAX,
            ..ample
        };
        assert_eq!(overflow.affordable_handles(), None);
        assert!(TrustRepairAllocation::fit_fresh(overflow, None).is_err());
    }

    #[test]
    fn observed_handles_use_only_fully_funded_space_in_a_new_budget() {
        let base = ResourceBudget {
            schema_version: 1,
            ram_bytes: 240 << 20,
            scratch_bytes: 1 << 30,
            page_bytes: 65536,
            max_row_bytes: 3 << 20,
            retained_index_bytes: 60 << 20,
            handle_slots: 240 << 10,
        };
        let needed =
            n2r_win32::tree_resources::SourceResourceAdmission::handles_for(100_000, 1, 100_000)
                .unwrap();
        let funded = fund_observed_handles(base, Some(needed));
        assert_eq!(
            funded,
            ResourceBudget {
                handle_slots: needed,
                ..base
            }
        );
        funded.validate().unwrap();
        assert_eq!(fund_observed_handles(base, None), base);
        assert_eq!(fund_observed_handles(base, Some(8)), base);
        assert_eq!(fund_observed_handles(base, Some(1_000_000)), base);
        assert_eq!(fund_observed_handles(base, Some(u64::MAX)), base);
    }

    #[test]
    fn a_diagnosis_of_a_fast_run_places_extents_as_the_conversion_would() {
        use crate::execution_mode::ExecutionMode::{Convert, Diagnose};
        assert_eq!(verified_once(true, Convert), VerifiedOnce::Everything);
        // Every other check of the diagnosis is kept; its placement records
        // no file's whole mapping with every move (87 GB of proofs for the
        // thin clone of the 10 TB Windows volume).
        assert_eq!(verified_once(true, Diagnose), VerifiedOnce::Placement);
        assert_eq!(verified_once(false, Convert), VerifiedOnce::Nothing);
        assert_eq!(verified_once(false, Diagnose), VerifiedOnce::Nothing);
    }

    #[test]
    fn low_free_space_is_checked_against_the_journal_format() {
        assert_eq!(bootstrap_journal_budget(256 << 20).unwrap(), 192 << 20);
        assert!(bootstrap_journal_budget(8 << 20).is_err());
        assert!(bootstrap_journal_budget(0).is_err());
    }
}

#[cfg(test)]
mod review_route_tests {
    use super::*;

    #[test]
    fn the_recovery_route_reads_a_review_runs_publication() {
        // --recover reads the routes of the publication before it opens
        // it; a review run's publication carries one more field (#110).
        let binding = serde_json::json!({
            "disk_number": 7,
            "volume_guid": "5f2d3e41-5555-4444-aabb-123456789abc",
            "identity": {
                "disk_guid": "12345678-1111-2222-aaaa-123456789abc",
                "partition_guid": "23456789-2222-3333-bbbb-123456789abc",
                "partition_number": 2, "disk_bytes": 8u64 << 30,
                "partition_offset": 1u64 << 20, "partition_bytes": 6u64 << 30,
                "logical_sector_bytes": 512, "physical_sector_bytes": 4096
            }
        });
        let publication = serde_json::json!({
            "schema_version": 1, "kind": "resource-allocation-recovery-envelope-v1",
            "source": binding, "shadow": binding,
            "locator": {"path": "C:\\j\\locator", "sha256": "00", "bytes": 1},
            "review_before_handoff": true,
            "serialized_publication_grants_authority": false
        });
        let routes: PublicationRoutes = serde_json::from_value(publication).unwrap();
        assert!(!routes.serialized_publication_grants_authority);
    }
}

#[cfg(test)]
mod left_behind_tests {
    use super::*;

    #[test]
    fn cleanup_targets_only_the_runs_shadow_and_retains_it_on_failure() {
        let run = Path::new(r"S:\test");
        let own = run.join("shadow.vhdx");
        let nested = run.join(r"nested\shadow.vhdx");
        let other = run.join("other.vhdx");
        let disks = vec![own.clone(), nested.clone(), other.clone()];
        let left = detach_working_volumes(run, disks.clone(), |path| {
            assert_eq!(path, own);
            Err(io::Error::other("volume busy"))
        });
        assert_eq!(left, disks);
        let left = detach_working_volumes(run, disks, |path| {
            assert_eq!(path, own);
            Ok(true)
        });
        assert_eq!(left, [nested, other]);
        assert_eq!(
            detach_working_volumes(run, left.clone(), |_| panic!("foreign image")),
            left
        );
    }

    #[test]
    fn a_cancellation_says_what_the_run_left_and_how_to_remove_it() {
        let work = tempfile::tempdir().unwrap();
        let run = work.path().join("0123456789abcdef");
        fs::create_dir_all(run.join("conversion").join("pages")).unwrap();
        fs::write(run.join("shadow.vhdx"), vec![0u8; 3 << 20]).unwrap();
        fs::write(
            run.join("conversion").join("preparation-intent.json"),
            b"{}",
        )
        .unwrap();
        fs::write(
            run.join("conversion").join("pages").join("a.bin"),
            vec![1u8; 1 << 20],
        )
        .unwrap();
        let (files, bytes, disks) = left_behind(&run);
        assert_eq!((files, bytes), (3, (4 << 20) + 2));
        assert_eq!(disks, vec![run.join("shadow.vhdx")]);
        let said = left_behind_lines(&run, files, bytes, &disks);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains(&run.display().to_string()), "{said:?}");
        assert!(said[0].contains("3 file(s), 0.0 GiB"), "{said:?}");
        assert!(said[1].contains("Keep the folder"), "{said:?}");
        assert!(said[1].contains(&run.join("shadow.vhdx").display().to_string()));
        assert!(!said[1].contains("detach vdisk"));
        // A run that left no virtual disk needs no detaching, and one that
        // left nothing is not spoken of.
        fs::remove_file(run.join("shadow.vhdx")).unwrap();
        let (files, bytes, disks) = left_behind(&run);
        assert_eq!(
            left_behind_lines(&run, files, bytes, &disks)[1],
            "The folder can be deleted."
        );
        assert!(left_behind_lines(&run, 0, 0, &[]).is_empty());
    }
}
