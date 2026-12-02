//! Whether file data may stay in the zone ReFS keeps for its metadata.
//!
//! ReFS keeps a zone at the start of a volume for its own metadata, a tenth
//! of the volume with 4 KiB clusters. The volume's allocation bitmap has two
//! views: the ordinary one, and one that also marks that zone. The converter
//! kept every file's data out of what either view marks, so the files that
//! lie in the zone were moved or copied elsewhere, and a volume without that
//! much free space could not be converted.
//!
//! The zone is a reserve, not a closed area (`docs/history/refs-zone-soft-reserve.md`):
//! ReFS moves a file's clusters into it on request, gives a file clusters
//! there itself when the rest of the volume is full, and stays sound with
//! written file data in it. Where this policy is on, a file's data may stay
//! where it lies wherever the ordinary view calls its clusters free; what
//! ReFS has allocated to itself, which that view marks, stays closed. The
//! zone's clusters that no file is given are still written as zeros, as the
//! zone probe of 2026-10-30 requires.
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

static DATA_IN_ZONE: AtomicBool = AtomicBool::new(false);

/// The file, in a run's folder, that says its file data may stay in the
/// zone; a recovery of the run takes the rule from it.
pub const RECORD: &str = "zone-policy.json";

/// Takes the rule of the run whose records are in `directory` or the folder
/// above it (`--recover` is given the run's `conversion` folder).
pub fn follow_run(directory: &std::path::Path) {
    if directory
        .ancestors()
        .take(2)
        .any(|folder| folder.join(RECORD).exists())
    {
        allow_data_in_zone();
    }
}

/// Lets file data stay in the zone for the rest of the process.
pub fn allow_data_in_zone() {
    DATA_IN_ZONE.store(true, SeqCst);
}

/// Whether a file's data may stay at clusters that only the view with the
/// file system's own reserve marks.
pub fn data_in_zone() -> bool {
    #[cfg(test)]
    if let Some(on) = TEST_RULE.with(std::cell::Cell::get) {
        return on;
    }
    DATA_IN_ZONE.load(SeqCst)
}

#[cfg(test)]
thread_local! {
    static TEST_RULE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Tests: the rule for this thread alone, so that it cannot leak into a
/// test running beside it.
#[cfg(test)]
pub(crate) fn rule_for_this_thread(on: Option<bool>) {
    TEST_RULE.with(|rule| rule.set(on));
}
