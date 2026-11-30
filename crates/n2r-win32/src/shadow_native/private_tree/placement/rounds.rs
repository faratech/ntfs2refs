//! `FSCTL_MOVE_FILE` for unrelated files on several threads.
//!
//! Placement moved one piece after another on one thread, each move a
//! system call that waits on ReFS. In the deferred phase and the final
//! original-coordinate phase, a round of consecutive planned steps, in plan
//! order, is moved at once when the steps are of distinct objects and no
//! step's destination meets another's or what another step's file holds
//! now (no move of the round frees what another one needs). The calling
//! thread makes, in plan order, everything a move did around its system
//! call: the source-exclusion and backing checks, the byte charge, the
//! submission budget, and the move's evidence, charged at its bound before
//! anything is submitted. The helpers make only the moves, each through a
//! handle on the shadow volume of its own (one handle is one synchronous
//! file object, which takes one request at a time). The calling thread then
//! records the proofs in plan order, as one thread did. A destination found
//! allocated (`OccupiedDestination`) in any step ends the round: the moves
//! of the round that were made are recorded first, in plan order, and the
//! rest is planned again from a fresh snapshot, as before.
//!
//! Only on the resource route of a tree this run built, in a run that
//! verifies each thing once, where a move's evidence of its destination is
//! known before it is made. `N2R_PARALLEL_MOVES=0` turns it off (every step
//! is moved in turn, as before) and `N2R_MOVE_THREADS=<n>` sets the helpers.
use super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// One planned move: its stream's slot, the bytes it moves and where to.
#[derive(Clone, Copy)]
pub(super) struct Step {
    pub slot: usize,
    pub logical: u64,
    pub destination: u64,
    pub length: u64,
}

/// A handle on the shadow volume for each helper.
pub(super) struct Mover {
    volumes: Vec<File>,
}

impl Mover {
    /// The helpers' handles, or `None` where moves are made in turn: off
    /// the resource route, on a recovered tree, in a run that captures each
    /// destination (its evidence is known only once it is captured), with
    /// the switch off, or where fewer than two handles open.
    pub(super) fn new(tree: &PrivateTree, resource: bool) -> Option<Self> {
        if !resource || !crate::verify_policy::verifies_once() || tree.recovery_origin.is_some() {
            return None;
        }
        let helpers =
            super::super::parallel::helpers_for("N2R_PARALLEL_MOVES", "N2R_MOVE_THREADS", false)?;
        let path = tree.pair.shadow.volume_path().ok()?;
        let mut volumes = Vec::new();
        while volumes.len() < helpers {
            let Ok(volume) = File::options()
                .read(true)
                .write(true)
                .share_mode(3)
                .open(&path)
            else {
                break;
            };
            // The same volume the tree holds, of the same extent.
            if ctl(&volume, 0x00560000, &[], 1024)
                .and_then(|extent| tree.pair.shadow.validate_volume_extent(&extent))
                .is_err()
            {
                break;
            }
            volumes.push(volume);
        }
        (volumes.len() >= 2).then_some(Self { volumes })
    }

    /// The most steps of one round.
    pub(super) fn most(&self, tree: &PrivateTree) -> usize {
        (4 * self.volumes.len())
            .min(super::super::super::PARALLEL_BATCH)
            .min((tree.files.round_limit() / 2).max(1))
    }
}

/// The steps of a round: how many, each one's file's extents now, its
/// move's evidence bound and the bound of its record if it lands, and the
/// spare memory that showed there is room for its move's workspace beside
/// the others'.
#[derive(Default)]
pub(super) struct Gathered {
    pub extents: Vec<usize>,
    pub bounds: Vec<usize>,
    landed: Vec<usize>,
    room: Vec<Box<dyn report_memory::ReportMemoryLease>>,
}

impl Gathered {
    pub(super) fn len(&self) -> usize {
        self.extents.len()
    }
    /// The evidence a round of the first `steps` is charged before any of
    /// it is submitted: one step's widest record, and each step's record if
    /// it lands. Only a move that did not land is recorded with its whole
    /// mapping, and the first of those in plan order ends the run, so the
    /// records the round writes, each charged at its bound as it is
    /// written, fit in this.
    pub(super) fn charge(&self, steps: usize) -> usize {
        let widest = self.bounds[..steps].iter().copied().max().unwrap_or(0);
        self.landed[..steps]
            .iter()
            .fold(widest, |sum, landed| sum.saturating_add(*landed))
    }
    /// Keeps the first `steps`.
    pub(super) fn truncate(&mut self, steps: usize) {
        self.extents.truncate(steps);
        self.bounds.truncate(steps);
        self.landed.truncate(steps);
    }
    /// Returns the room found for the round's moves, just before they are
    /// made: each move reserves its own workspace as it is made, and would
    /// otherwise find the room taken twice.
    pub(super) fn release_room(&mut self) {
        self.room.clear();
    }
}

/// How many of `steps`, from the first and in plan order, may be moved at
/// once: steps of distinct objects, none of whose destinations meets
/// another's or what another's file holds now, as many as `most`, the
/// move-byte budget (`charged` of `limit`) and the payer's spare memory
/// allow. The first is always taken: a failure to look at it is the
/// failure its move in turn would have had first; a later step that cannot
/// be looked at ends the round, and fails in its turn.
///
/// Each step's evidence bound is the one its move checks: the record of a
/// move in a run that verifies once holds the request of its destination
/// and no capture of it (`DestinationWindows::omitted_fast`), so it is
/// known before the move.
pub(super) fn gather(
    tree: &PrivateTree,
    steps: impl Iterator<Item = Step>,
    most: usize,
    charged: u64,
    limit: u64,
    reservation: &Reservation,
    partition: u64,
) -> io::Result<Gathered> {
    let payer = tree.memory.as_ref().map(|memory| memory.payer());
    let meets = |a: (u64, u64), b: (u64, u64)| a.0 < b.1 && b.0 < a.1;
    let mut gathered = Gathered::default();
    let mut objects = Vec::new();
    let mut destinations: Vec<(u64, u64)> = Vec::new();
    let mut holds: Vec<(u64, u64)> = Vec::new();
    let mut charge = charged;
    for step in steps.take(most.max(1)) {
        let first = gathered.extents.is_empty();
        let file = match tree.file_by_slot(step.slot) {
            Ok(file) => file,
            Err(error) if first => return Err(error),
            Err(_) => break,
        };
        let Some(key) = tree.slot_key(step.slot) else {
            break;
        };
        let bounds = move_clusters(step.length).and_then(|clusters| {
            let windows = unwritten::DestinationWindows::omitted_fast_for(
                partition,
                step.destination / cluster(),
                clusters,
            );
            let bound = reservation.bound(file.retrieval_extents(), step.length, &windows);
            let landed = reservation.landed_bound(&windows);
            bound
                .and_then(|bound| landed.map(|landed| (bound, landed)))
                .map_err(|message| invalid(&message))
        });
        let (bound, landed) = match bounds {
            Ok(bounds) => bounds,
            Err(error) if first => return Err(error),
            Err(_) => break,
        };
        let destination = (
            step.destination,
            step.destination.saturating_add(step.length),
        );
        let held: Vec<(u64, u64)> = file
            .tracked_mappings()
            .iter()
            .map(|&(_, lcn, clusters)| {
                (
                    lcn.saturating_mul(cluster()),
                    lcn.saturating_add(u64::from(clusters))
                        .saturating_mul(cluster()),
                )
            })
            .collect();
        if !first {
            if objects.contains(&key.object_index)
                || destinations.iter().any(|d| meets(*d, destination))
                || holds.iter().any(|h| meets(*h, destination))
                || held
                    .iter()
                    .any(|h| destinations.iter().any(|d| meets(*h, *d)))
            {
                break;
            }
            let Some(next) = charge.checked_add(step.length).filter(|n| *n <= limit) else {
                break;
            };
            charge = next;
            let Some(payer) = &payer else {
                break;
            };
            let workspace = file
                .mapping_workspace_bytes()
                .ok()
                .flatten()
                .unwrap_or(0)
                .saturating_add(super::super::super::HELPER_THREAD_BYTES);
            match payer.reserve_spare(workspace) {
                Ok(lease) => gathered.room.push(lease),
                Err(_) => {
                    crate::perf::add_call(crate::perf::Point::BatchCut);
                    break;
                }
            }
        } else {
            charge = charge.saturating_add(step.length);
        }
        gathered.extents.push(file.retrieval_extents());
        gathered.bounds.push(bound);
        gathered.landed.push(landed);
        objects.push(key.object_index);
        destinations.push(destination);
        holds.extend(held);
    }
    Ok(gathered)
}

/// What became of one step of a round.
pub(super) enum Outcome {
    Moved(resource::MoveProof),
    /// Its destination was found allocated before the move.
    Drifted(io::Error),
    Failed(io::Error),
    /// Not made: another step of the round failed or drifted first.
    NotRun,
}

/// One step's move through `volume`, refused before its system call where
/// its evidence would exceed `bound`, the bound charged for it before the
/// round, as a move in turn is refused when its charge does not fit.
#[allow(clippy::too_many_arguments)]
fn move_one(
    file: &mut unwritten::PrivatePlaceholder,
    volume: &File,
    step: &Step,
    reposition: bool,
    bound: usize,
    extents: usize,
    reservation: &Reservation,
    point: crate::perf::Point,
) -> io::Result<unwritten::Placement> {
    let clusters = move_clusters(step.length)?;
    let guard = |destination: &unwritten::DestinationWindows| {
        let needed = reservation
            .bound(extents, step.length, destination)
            .map_err(|message| invalid(&message))?;
        if needed > bound {
            return Err(invalid(
                "placement evidence of a move made at once exceeds what was reserved for it \
                 before native IO; preserve shadow without retry",
            ));
        }
        Ok(())
    };
    let _timed = crate::perf::scope(point);
    if reposition {
        file.reposition_with_evidence(
            volume,
            step.logical / cluster(),
            step.destination / cluster(),
            clusters,
            guard,
        )
    } else {
        file.place_with_evidence(
            volume,
            step.logical / cluster(),
            step.destination / cluster(),
            clusters,
            guard,
        )
    }
}

/// Moves `steps` (a round from [`gather`], each step's evidence charged
/// before this is called) and returns what became of each, in plan order:
/// on the helpers, or a round of one on the calling thread through the
/// tree's own volume handle, as in turn. `reposition` is the final phase's
/// move of a tracked range, otherwise the allocation of a hole.
#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    tree: &mut PrivateTree,
    mover: &Mover,
    steps: &[Step],
    reposition: bool,
    bounds: &[usize],
    extents: &[usize],
    reservation: &Reservation,
) -> io::Result<Vec<Outcome>> {
    // What a move on the resource route checks and changes in the tree
    // before its system call (`move_slot_resource_with_evidence`), for each
    // step in plan order.
    for step in steps {
        tree.require_source_excluded()?;
        tree.before_backing_mutation(
            u64::from(move_clusters(step.length)?) * crate::target_cluster::bytes(),
        )?;
        if tree.metadata_resource_admission.is_none() || tree.memory.is_none() {
            return Err(invalid("actual resource construction owner absent"));
        }
        tree.placement_complete = false;
        tree.original_coordinates.clear();
    }
    let keys = steps
        .iter()
        .map(|step| {
            tree.slot_key(step.slot)
                .ok_or_else(|| invalid("resource stream slot absent"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let own_volume = &tree.volume;
    let mut files = tree.files.get_many_mut(&keys)?;
    if files.iter().any(|file| !file.resource_placement_enabled()) {
        return Err(invalid("resource placeholder not enrolled"));
    }
    let results: Vec<Mutex<Option<io::Result<unwritten::Placement>>>> =
        steps.iter().map(|_| Mutex::new(None)).collect();
    if let ([step], [file]) = (steps, files.as_mut_slice()) {
        let moved = move_one(
            file,
            own_volume,
            step,
            reposition,
            bounds[0],
            extents[0],
            reservation,
            crate::perf::Point::InTurn,
        );
        if let Ok(mut slot) = results[0].lock() {
            *slot = Some(moved);
        }
    } else {
        let files: Vec<Mutex<&mut unwritten::PrivatePlaceholder>> =
            files.into_iter().map(Mutex::new).collect();
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let helpers = mover.volumes.len().min(steps.len());
        std::thread::scope(|scope| {
            for volume in &mover.volumes[..helpers] {
                let (files, results, next, stop) = (&files, &results, &next, &stop);
                scope.spawn(move || {
                    let _sampled = crate::stack_sampler::helper();
                    while !stop.load(Ordering::Acquire) {
                        let at = next.fetch_add(1, Ordering::AcqRel);
                        let Some(step) = steps.get(at) else {
                            break;
                        };
                        let moved = files[at]
                            .lock()
                            .map_err(|_| invalid("placement round file lock poisoned"))
                            .and_then(|mut file| {
                                move_one(
                                    &mut file,
                                    volume,
                                    step,
                                    reposition,
                                    bounds[at],
                                    extents[at],
                                    reservation,
                                    crate::perf::Point::AtOnce,
                                )
                            });
                        if moved.is_err() {
                            stop.store(true, Ordering::Release);
                        }
                        if let Ok(mut slot) = results[at].lock() {
                            *slot = Some(moved);
                        }
                    }
                });
            }
        });
    }
    let mut outcomes = Vec::with_capacity(steps.len());
    for slot in results {
        let moved = slot
            .into_inner()
            .map_err(|_| invalid("placement round slot poisoned"))?;
        outcomes.push(match moved {
            None => Outcome::NotRun,
            Some(moved) => {
                // After each move, as in turn: the source is still excluded.
                tree.require_source_excluded()?;
                match moved.and_then(unwritten::Placement::into_resource_value) {
                    Ok(value) => Outcome::Moved(resource::MoveProof::Resource(value)),
                    Err(error) if destination_drifted(&error) => Outcome::Drifted(error),
                    Err(error) => Outcome::Failed(error),
                }
            }
        });
    }
    Ok(outcomes)
}
