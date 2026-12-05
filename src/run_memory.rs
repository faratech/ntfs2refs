//! The memory a run needs for a volume.
//!
//! Used to size an adaptive conversion and report likely memory pressure.
//! The online data-volume check tests the actual source resource admission.
//! The offline Windows route still has its separate early estimate gate.
use crate::{
    ntfs_admission,
    ntfs_inspect::{PagedInspection, RootFileDomain},
};
use anyhow::{Result, bail};

/// The free memory that leaves a run `ram` bytes: a run takes two thirds of
/// what is free (`drive_resource::budget`).
pub(crate) fn free_memory_for(ram: u64) -> u64 {
    ram.saturating_add(ram / 2)
}

/// The memory a run needs for a volume of this many objects.
///
/// Two things decide it. What a run is admitted with (schema 3 of
/// `SourceResourceAdmission`): the per-object indexes it leases (the native
/// observation's row directories, 48 bytes a raw identity, and the expected
/// tree's object directory, 24 bytes an object) may take a quarter of the
/// run's memory, and the handles it holds at once (every directory and
/// named-stream carrier, a window of a quarter of the slots for the data
/// streams, and eight) a 1024th; and the expected tree's validation, whose
/// identity and path indexes are still held in memory and are held to the
/// same quarter (`preflight_resource_indexes`, at least 512 bytes an
/// object; its paths and links add to that beyond what counts tell). And what its
/// ledger of reservations then holds while it builds the new volume, which
/// is the larger for every volume the lab has run. What is held for every
/// file and directory was read from each step of runs of 100,000 and
/// 500,000 files (`memory-steps`): the new volume's record of the object
/// with its open handle, 3.4 KiB; the walks' row for it, 3.1 KiB; never
/// both in full at once, and 8 KiB are counted. A stream counts 1 KiB
/// more: its slot and runs in the placement indexes and the coordinates
/// kept from them. A tenth is counted beside those for what a step holds
/// of its own. (It was 0.35 while workspaces were sized by the largest row
/// the ledger admits; those follow the object now, and the sorts' batches
/// are fractions of the ledger that shrink with it.) Runs of 100,000 files
/// held to a limit bear it out: the estimate asks a limit of 977 MiB; the
/// run converts with 1,000 and with 850, where it could not do without 737,
/// and with 700 it stops with the source unchanged, at the walk of the new
/// volume in that build. Both current walk reports spill their rows to
/// working storage. Identity directories, validation indexes and
/// constructor handles still account for memory as object counts grow.
///
/// And 256 MiB whatever the volume holds: the observation of the source
/// through Windows keeps a window of 117 MiB and pays thirty-two times its
/// longest row (a directory of 20,000 entries is a row of 4 MiB), so a
/// volume of 20,000 files converts held to 506 MiB, where it could not do
/// without 283, and stops in that observation held to 256.
///
/// (Until reservations followed the volume the figure was four times this:
/// the placement index alone prepaid 8 KiB a stream, and a volume of
/// 500,000 files was refused with 15.6 GiB free.)
pub(crate) fn memory_needed(
    raw_identities: u64,
    files: u64,
    directories: u64,
    streams: u64,
    runs: u64,
) -> u64 {
    free_memory_for(ledger_needed(
        raw_identities,
        files,
        directories,
        streams,
        runs,
    ))
}

/// What a run's ledger must be allowed to hold for such a volume: two
/// thirds of the free memory `memory_needed` asks.
///
/// A Windows volume's short names, which become links, are within what is
/// counted for an object: the lab's Windows volume (143,552 files and
/// directories, 107,606 streams, 112,609 such links) is asked 1,619 MiB by
/// this, and converted and started on a machine with 4 GB of RAM, whose
/// run was given 1,725 MiB and could not do without 1,195.
///
/// Placement holds in memory as many runs of the volume's data as its slots
/// (a kilobyte of a quarter of the run's memory, `placement_slots`) and
/// keeps the rest in working storage; what it still holds for each run is
/// [`PLACEMENT_BYTES_A_RUN`], counted here before anything is changed.
pub(crate) fn ledger_needed(
    raw_identities: u64,
    files: u64,
    directories: u64,
    streams: u64,
    runs: u64,
) -> u64 {
    let objects = files.saturating_add(directories);
    // Leased per object (`SourceResourceAdmission::leased_index_bytes`),
    // and the expected tree's validation indexes, each within a quarter.
    let indexes = raw_identities
        .saturating_mul(48)
        .saturating_add(objects.saturating_mul(24))
        .saturating_add(4096);
    // Held at once (`SourceResourceAdmission::held_handles`): those that
    // stay open, and a window of a quarter of the slots, or a handle a file
    // where there are fewer files than that.
    let open = directories
        .saturating_add(streams.saturating_sub(files))
        .saturating_add(8);
    let handles = open
        .saturating_add(files)
        .min(open.saturating_mul(4).div_ceil(3));
    let admitted = indexes.saturating_mul(4).max(handles.saturating_mul(1024));
    let ledger = streams
        .saturating_mul(LEDGER_BYTES_A_STREAM)
        .saturating_add(objects.saturating_mul(LEDGER_BYTES_AN_OBJECT))
        / (100 - LEDGER_FIXED_PERCENT)
        * 100;
    let placement = runs.saturating_mul(PLACEMENT_BYTES_A_RUN);
    admitted
        .max(ledger)
        .max(placement)
        .saturating_add(LEDGER_FIXED_BYTES)
}

/// The run memory placement needs for a run of the volume's data beyond
/// what its slots hold in memory.
///
/// It was 4 KiB, a slot (a kilobyte of the quarter of the memory kept for
/// retained indexes), when every run was held. Beyond the slots the runs
/// by stream and by place, the evacuation planner's source list and the
/// kept source coordinates are in working storage (`placement::paged_runs`,
/// `placeholders::Coordinates::paged`), read a page at a time; their index
/// is 24 bytes a stream, counted with the streams. So are the shadow's
/// tracked mappings, the deferred holes and the planned evacuation moves,
/// and the deferred steps and blocked pieces are planned a batch at a time
/// or as they are found, none of them held beyond the ceiling. What grows with the runs
/// is the scratch planner's free spans: at worst one between every two
/// runs, 16 bytes in the list and up to 32 in the tree of the longest above
/// it (`free_span_bytes`), and again for the zone's reserve where data may
/// lie in the zone: 96 bytes, paid as counted and limited by the run's
/// memory alone. The evacuation's blocked intersections are
/// held to the slots and so within the budget that gives them.
pub(crate) const PLACEMENT_BYTES_A_RUN: u64 = 96;
/// What the ledger holds for a stream beside its file: the constructor's
/// index of its placeholder (16 bytes), its retained source coordinates
/// and tail in their compact indexes, and its share of placement's
/// per-round indexes.
const LEDGER_BYTES_A_STREAM: u64 = 64;
/// What the ledger holds for a file or directory once per-object state is
/// in working storage behind a window: the observation's and the expected
/// tree's row directories (48 and 24 bytes), the walks' per-block
/// bookkeeping, and the metadata stage's batch of handles, with room to
/// spare. (It was 8 KiB while the constructor held a record and a handle
/// for every object, 3.4 KiB measured; that state is now windowed, and
/// what is beyond the window is in working storage.) Not yet measured
/// on the windowed build.
const LEDGER_BYTES_AN_OBJECT: u64 = 192;
/// The share of the ledger that reservations sized by the ledger take.
const LEDGER_FIXED_PERCENT: u64 = 10;
/// What a run holds whatever the volume holds.
const LEDGER_FIXED_BYTES: u64 = 256 << 20;

/// What a volume that needs more memory than there is, is refused with:
/// what it needs free, what is free, and, where the user set a limit that
/// is the smaller of the two, that it is the limit and what it would have
/// to be.
pub(crate) fn memory_refusal(needed: u64, free: u64, limit: Option<u64>) -> String {
    match limit {
        // A run uses two thirds of what is free: the limit it needs is two
        // thirds of the free memory it needs.
        Some(limit) if free_memory_for(limit) <= free => format!(
            "a conversion of this volume needs a memory limit of about {} MiB, and --memory-limit gives it {} MiB. Give it more, or leave the limit out",
            // Rounded up: a limit of the figure given has to be enough.
            (needed / 3 * 2).div_ceil(1 << 20),
            limit >> 20
        ),
        _ => format!(
            "a conversion of this volume needs about {} MiB of free memory, and {} MiB are free. Close other programs, or convert on a machine with more memory",
            needed >> 20,
            free >> 20
        ),
    }
}

/// What a volume that needs more memory than is free comes to.
pub(crate) enum Short {
    /// The run goes ahead, slower: said before it starts.
    GoesOn(String),
    /// It is refused, with the figures.
    Refused(String),
}

pub(crate) fn memory_estimate_note(needed: u64, free: u64, fits_machine: bool) -> String {
    let behavior = if fits_machine {
        "Windows may use the page file, which can slow conversion."
    } else {
        "The conversion stays within its memory budget. It may run slower or stop if a required reservation cannot fit."
    };
    format!(
        "This volume is estimated to need {} MiB of free memory, and {} MiB are free. {behavior}",
        needed.div_ceil(1 << 20),
        free >> 20
    )
}

/// A volume needs `needed` bytes of free memory and `free` are free.
///
/// A run whose user set a limit is held to it and refused. A run without
/// one fits itself to the machine: the figure is advice. It goes ahead,
/// takes what is beyond its share of the free memory from the page file,
/// and is told that it will be slower. It stops for memory only where
/// Windows has none left to commit, which the ledger finds out when it
/// asks, not this estimate beforehand.
fn short_of_memory(needed: u64, free: u64) -> Short {
    if n2r_win32::resource_native::memory_fits_the_machine() {
        Short::GoesOn(memory_estimate_note(needed, free, true))
    } else {
        Short::Refused(memory_refusal(
            needed,
            free,
            n2r_win32::resource_native::memory_limit(),
        ))
    }
}

/// Refuse the frozen source of a run that may hold `ram_bytes`, where its
/// volume needs more. Nothing was changed by then.
pub(crate) fn refuse_frozen_source(raw: &PagedInspection, ram_bytes: u64) -> Result<()> {
    let mut counts = ntfs_admission::TreeCounts::default();
    for ordinal in 0..raw.file_count() {
        let file = raw.file_shared(ordinal)?;
        if ntfs_admission::paged::internal_role(raw, &file)?.is_some() {
            continue;
        }
        counts.add(&file)?;
    }
    let ntfs_admission::TreeCounts {
        files,
        directories,
        streams,
        runs,
        ..
    } = counts;
    let needed = ledger_needed(raw.file_count(), files, directories, streams, runs);
    // A run held to a limit is measured against the limit, which is what
    // the estimate asks for: the ledger's own budget is the limit less what
    // the run's records take, and a run given exactly the limit it was
    // told to have was refused for that difference (1,517 MiB of a limit
    // of 1,619, the lab's Windows volume).
    let have =
        n2r_win32::resource_native::memory_limit().map_or(ram_bytes, |limit| limit.max(ram_bytes));
    if needed > have {
        match short_of_memory(free_memory_for(needed), free_memory_for(ram_bytes)) {
            Short::GoesOn(note) => println!("Note: {note}"),
            Short::Refused(refusal) => bail!(
                "the volume has {files} file(s), {directories} directories and {streams} data stream(s): {refusal}. Nothing on it was changed"
            ),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_estimate_describes_fixed_and_adaptive_budgets() {
        let needed = 718 << 20;
        let free = 601 << 20;
        let capped = memory_estimate_note(needed, free, false);
        assert!(capped.contains("718 MiB of free memory, and 601 MiB are free"));
        assert!(capped.contains("stays within its memory budget"));
        assert!(!capped.contains("page file"));
        assert!(memory_estimate_note(needed, free, true).contains("may use the page file"));
    }

    #[test]
    fn the_lab_windows_volume_fits_a_machine_with_four_gigabytes() {
        // With per-object state windowed, the estimate is the fixed part
        // and a few hundred bytes an object.
        let needed = ledger_needed(191_101, 107_000, 36_552, 107_606, 0) >> 20;
        assert!((280..400).contains(&needed), "{needed}");
        // Two million files fit a machine with 2 GiB: the ledger asks
        // under 1 GiB of free memory's two thirds.
        let two_million = ledger_needed(2_000_030, 2_000_000, 100_000, 2_000_000, 0) >> 20;
        assert!((600..1_000).contains(&two_million), "{two_million}");
        // The check of a data volume asks the free memory that leaves a
        // run as much: half as much again.
        assert_eq!(
            memory_needed(191_101, 107_000, 36_552, 107_606, 0),
            free_memory_for(ledger_needed(191_101, 107_000, 36_552, 107_606, 0))
        );
    }

    #[test]
    fn a_volume_of_many_runs_is_asked_for_placement_memory() {
        // A thousand files of a thousand runs each: what placement holds
        // for a run beyond its slots, 96 bytes, is asked up front. The runs
        // themselves are in working storage, so a million of them no longer
        // ask gigabytes (they asked 4 KiB each, 3.8 GiB).
        let runs = 1_000_000;
        let needed = ledger_needed(1_100, 1_000, 10, 1_000, runs);
        assert!(needed >= runs * PLACEMENT_BYTES_A_RUN, "{needed}");
        assert!(needed < 1 << 30, "{needed}");
        assert!(needed >= ledger_needed(1_100, 1_000, 10, 1_000, 0));
        // Ten million runs still ask what their spans may take.
        let many = ledger_needed(1_100, 1_000, 10, 1_000, 10 * runs);
        assert!(many >= 10 * runs * PLACEMENT_BYTES_A_RUN, "{many}");
    }
}
