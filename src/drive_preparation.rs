//! Optional NTFS-owned prealignment before the final source is frozen.
//! The closed plan and receipts are evidence, never conversion authority.
use crate::{
    artifact_arena::ArtifactArena,
    ntfs_preparation::resource::{self, PreparationExecutionOutcome},
    resource_preparation::{PreparationObserver, create_external_output},
};
use anyhow::{Context, Result, bail, ensure};
use n2r_win32::{
    general_layout::GeneralSourceShadowBinding,
    journal_file::GeneralJournalStorageBinding,
    ntfs_preparation::resource::{MoveBudget, maximum_clusters_per_move},
    tree_resources::ResourceBudget,
};
use std::path::Path;

fn aligned(bytes: u64) -> u64 {
    bytes / 4096 * 4096
}

/// With both units at 4 KiB each possible move is already target-aligned.
/// Pay for *all* eligible data, even when just one extent could collide:
/// three payload copies and one granule per cluster for range overhead.
/// Keep the detailed plan if moves might save enough to cover a new scan.
pub(super) fn skip_live_plan(
    envelope: Option<resource::MoveEnvelope>,
    estimate: Option<u64>,
    spare: u64,
    file_record_ms: u64,
) -> Option<u64> {
    let moves = envelope?;
    let work = estimate.filter(|n| *n > 0)?;
    if moves.largest > moves.bytes
        || !moves.bytes.is_multiple_of(4096)
        || !moves.largest.is_multiple_of(4096)
        || (moves.bytes > 0 && moves.largest == 0)
        || !moves.copy_before_rescan(file_record_ms)
    {
        return None;
    }
    let extra = moves.bytes.checked_mul(4)?;
    (work.checked_add(extra)? <= spare).then_some(extra)
}

/// Optional NTFS moves each require a live ownership check and a flush.
/// Compare a conservative 2 ms per move with four transfers at 64 MiB/s.
/// The retained 500k and 2M profiles spent 3.5–4.3 ms on the flush alone.
/// Preserve the existing plan on insufficient evidence or headroom.
fn prefer_copy(
    moves: u64,
    bytes: u64,
    target_cluster: u64,
    estimated_work: Option<u64>,
    spare: u64,
) -> Option<u64> {
    let estimate = estimated_work?;
    if moves == 0 || bytes == 0 || estimate == 0 || target_cluster == 0 {
        return None;
    }
    if !resource::MoveEnvelope::copying_costs_less(moves, bytes) {
        return None;
    }
    // Allow for extra payload storage, original data in the journal,
    // capture literals and partially covered clusters at both boundaries.
    let edges = target_cluster.checked_mul(2)?.checked_add(4096)?;
    let allowance = bytes
        .checked_mul(3)?
        .checked_add(moves.checked_mul(edges)?)?;
    (estimate.checked_add(allowance)? <= spare).then_some(allowance)
}

/// All native owners from this pass are dropped before returning. The caller
/// must sample resources again and obtain a fresh frozen source certificate.
pub(super) fn run(
    pair: &GeneralSourceShadowBinding,
    journal: &GeneralJournalStorageBinding,
    run: &Path,
    resources: ResourceBudget,
    free_reserve: u64,
    evidence_remaining: u64,
    estimated_work: Option<u64>,
    observer: &mut impl PreparationObserver,
    // Prealignment moves files on the live source and is not undone.
    _authority: &crate::execution_mode::SourceChangeAuthority,
) -> Result<()> {
    let root = run.join("ntfs-prealignment");
    let _ancestry = create_external_output(&root, journal)?;
    let arena = ArtifactArena::new(
        &root,
        resources,
        &[pair.source.clone(), pair.shadow.clone()],
    )?;
    ensure!(
        arena
            .volume_guid_path()?
            .eq_ignore_ascii_case(&journal.disk.volume_path()?),
        "prealignment arena is not on the enrolled journal volume"
    );
    let planning_bytes = aligned(resources.scratch_bytes / 2);
    let receipt_bytes = aligned(resources.scratch_bytes / 4);
    ensure!(
        planning_bytes > 0 && receipt_bytes > 0,
        "insufficient prealignment workspace"
    );

    let mut events = Vec::new();
    let planned = resource::collect_and_plan(
        pair.source.clone(),
        pair.shadow.clone(),
        resources,
        planning_bytes,
        &root,
        &arena,
        &mut events,
    );
    let logged = observer.native_events("ntfs-prealignment-plan", &mut events);
    let plan = planned?;
    logged?;
    let proposed = plan.with_summary(|summary| {
        let proposed = summary["proposed_move_bytes"]
            .as_u64()
            .context("prealignment plan did not report proposed bytes")?;
        observer.note(&serde_json::json!({"phase":"ntfs-prealignment-plan",
            "plan":summary, "source_admission":false,
            "logical_payload_reads_may_have_occurred":true}))?;
        Ok(proposed)
    })?;
    let free = n2r_win32::resource_native::observe_available_resources(&root)?;
    ensure!(
        free.scratch_available_bytes
            >= free_reserve
                .checked_add(evidence_remaining)
                .context("prealignment reserve overflow")?,
        "prealignment cannot preserve free-space and evidence reserves"
    );
    let cluster = plan.cluster_bytes();
    let max_clusters = maximum_clusters_per_move(resources, u32::try_from(cluster)?)?;
    let limits = MoveBudget {
        maximum_moves: pair.source.identity.partition_bytes / cluster,
        maximum_move_bytes: u64::from(max_clusters)
            .checked_mul(cluster)
            .context("move size overflow")?,
        maximum_total_move_bytes: pair.source.identity.partition_bytes,
    };
    let minimum_free = free_reserve
        .checked_add(evidence_remaining)
        .context("prealignment reserve overflow")?;
    let spare = free
        .scratch_available_bytes
        .saturating_sub(minimum_free)
        .min(resources.scratch_bytes);
    let extra = prefer_copy(
        plan.move_count(),
        proposed,
        n2r_win32::target_cluster::bytes(),
        estimated_work,
        spare,
    );
    observer.note(&serde_json::json!({
        "phase":"ntfs-prealignment-choice", "planned_moves":plan.move_count(),
        "proposed_bytes":proposed, "additional_allowance_bytes":extra,
        "working_estimate_bytes":estimated_work, "working_spare_bytes":spare,
        "prefer_copy":extra.is_some(), "source_admission":false
    }))?;
    if let Some(extra) = extra {
        println!(
            "Leaving {} small NTFS moves to conversion ({} bytes). Working storage allows for up to {extra} additional bytes.",
            plan.move_count(),
            proposed
        );
        // The caller resamples capacity and re-inspects the frozen source.
        return Ok(());
    }
    let executed = resource::execute_plan(
        &plan,
        resources,
        limits,
        receipt_bytes,
        minimum_free,
        &root.join("execution"),
        &arena,
        &mut events,
    );
    let logged = observer.native_events("ntfs-prealignment-execution", &mut events);
    let outcome = executed.context("NTFS prealignment could not complete its receipt archive; some NTFS moves may already have occurred and were not retried or undone")?;
    logged?;
    outcome.execution().revalidate()?;
    {
        let _ram = arena.reserve_ram(outcome.execution().summary_workspace()?)?;
        observer.note(&serde_json::json!({"phase":"ntfs-prealignment-execution",
            "execution":outcome.execution().summary(), "source_admission":false}))?;
    }
    if matches!(outcome, PreparationExecutionOutcome::Stopped(_)) {
        bail!(
            "NTFS prealignment stopped; consult its retained receipts. No conversion was started and submitted moves were not retried or undone"
        );
    }
    let free = n2r_win32::resource_native::observe_available_resources(&root)?;
    ensure!(
        free.scratch_available_bytes
            >= free_reserve
                .checked_add(evidence_remaining)
                .context("prealignment reserve overflow")?,
        "prealignment consumed the free-space or evidence reserve; conversion was not started"
    );
    drop(outcome);
    drop(plan);
    drop(arena);
    Ok(())
}

#[test]
fn a_short_move_envelope_must_cover_all_possible_collisions() {
    let upper = resource::MoveEnvelope {
        bytes: 1 << 30,
        largest: 32 << 10,
        larger_bytes: 0,
    };
    assert_eq!(
        skip_live_plan(Some(upper), Some(1 << 30), 5 << 30, 0),
        Some(4 << 30)
    );
    assert_eq!(
        skip_live_plan(Some(upper), Some(1 << 30), (5 << 30) - 1, 0),
        None
    );
    assert_eq!(skip_live_plan(None, Some(1), u64::MAX, 0), None);
    assert_eq!(skip_live_plan(Some(upper), None, u64::MAX, 0), None);
    assert_eq!(
        skip_live_plan(Some(Default::default()), Some(1), 1, 0),
        Some(0)
    );
    for rejected in [
        resource::MoveEnvelope {
            largest: 36 << 10,
            ..upper
        },
        resource::MoveEnvelope {
            bytes: u64::MAX - 4095,
            ..upper
        },
        resource::MoveEnvelope { bytes: 1, ..upper },
    ] {
        assert!(skip_live_plan(Some(rejected), Some(1), u64::MAX, u64::MAX).is_none());
    }
    let mixed = resource::MoveEnvelope {
        largest: 1 << 20,
        larger_bytes: 1 << 20,
        ..upper
    };
    assert_eq!(
        skip_live_plan(Some(mixed), Some(1), (4 << 30) + 1, 251),
        Some(4 << 30)
    );
    assert_eq!(skip_live_plan(Some(mixed), Some(1), 4 << 30, 251), None);
    assert_eq!(skip_live_plan(Some(mixed), Some(1), u64::MAX, 250), None);
}

#[test]
fn optional_moves_need_a_time_advantage_and_space_beside_the_reserves() {
    let gib = 1 << 30;
    let extra = prefer_copy(29_681, 546_988_032, 4096, Some(36 * gib), 120 * gib).unwrap();
    assert!(
        prefer_copy(
            29_681,
            546_988_032,
            4096,
            Some(36 * gib),
            36 * gib + extra - 1
        )
        .is_none()
    );
    assert!(prefer_copy(29_681, 546_988_032, 4096, Some(36 * gib), 36 * gib + extra).is_some());
    assert!(prefer_copy(12, 1500 << 20, 4096, Some(14 * gib), 70 * gib).is_none());
    assert!(prefer_copy(50_000, 500 << 20, 4096, None, u64::MAX).is_none());
    assert!(prefer_copy(0, 0, 4096, Some(gib), u64::MAX).is_none());
    assert!(prefer_copy(u64::MAX, u64::MAX, 65536, Some(gib), u64::MAX).is_none());
    assert!(prefer_copy(1, 4096, 65536, Some(u64::MAX), u64::MAX).is_none());
}
