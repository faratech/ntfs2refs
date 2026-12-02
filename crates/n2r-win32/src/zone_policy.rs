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

/// On unless a run asks to keep the zone clear (owner's decision,
/// 2026-12-02, on the lab round in docs/history/refs-zone-soft-reserve.md).
/// With it on, two things follow: a file's data may stay in the zone, and
/// the conversion writes zeros only to what the new file system has
/// allocated to itself, not to the rest of the zone (the same decision; the
/// rule of 2026-10-30 had every cluster of the zone zeroed).
static DATA_IN_ZONE: AtomicBool = AtomicBool::new(true);

/// The file, in a run's folder, that holds its rule; a recovery of the run
/// takes the rule from it.
pub const RECORD: &str = "zone-policy.json";

/// The record of the rule now in force. Version 2 names the zeros apart:
/// a version 1 record with `data_in_zone` was written by a lab build that
/// still zeroed the whole zone.
pub fn record() -> &'static [u8] {
    if data_in_zone() {
        b"{\"schema_version\":2,\"data_in_zone\":true,\"zeros\":\"allocated\"}"
    } else {
        b"{\"schema_version\":2,\"data_in_zone\":false,\"zeros\":\"whole-zone\"}"
    }
}

/// Takes the rule of the run whose records are in `directory` or the folder
/// above it (`--recover` is given the run's `conversion` folder). A run
/// without the record was made before the rule was on by default, with the
/// zone kept clear.
#[track_caller]
pub fn follow_run(directory: &std::path::Path) {
    let recorded = directory
        .ancestors()
        .take(2)
        .find_map(|folder| std::fs::read(folder.join(RECORD)).ok());
    match recorded {
        Some(bytes) if bytes.windows(19).any(|w| w == b"\"data_in_zone\":true") => {
            allow_data_in_zone()
        }
        _ => keep_zone_clear(),
    }
}

/// Lets file data stay in the zone for the rest of the process.
pub fn allow_data_in_zone() {
    DATA_IN_ZONE.store(true, SeqCst);
}

/// Keeps every file's data out of the zone, and zeros the whole zone, for
/// the rest of the process: the rule before 2026-12-02 (`--keep-zone-clear`).
#[track_caller]
pub fn keep_zone_clear() {
    if DATA_IN_ZONE.swap(false, SeqCst) && !cfg!(test) {
        // Said where it happens: a run that keeps the zone clear needs a
        // tenth of its volume free, and the reason has to be findable.
        eprintln!(
            "zone-policy: the zone is kept clear from here on ({})",
            std::panic::Location::caller()
        );
    }
}

/// Whether a file's data may stay at clusters that only the view with the
/// file system's own reserve marks.
pub fn data_in_zone() -> bool {
    if let Some(on) = TEST_RULE.with(std::cell::Cell::get) {
        return on;
    }
    DATA_IN_ZONE.load(SeqCst)
}

thread_local! {
    static TEST_RULE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Tests (of this crate and the ones above it): the rule for this thread
/// alone, so that it cannot leak into a test running beside it. Nothing
/// else calls it.
#[doc(hidden)]
pub fn rule_for_this_thread(on: Option<bool>) {
    TEST_RULE.with(|rule| rule.set(on));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_recovery_follows_the_rule_its_run_recorded() {
        let root = std::env::temp_dir().join(format!("n2r-zone-policy-{}", std::process::id()));
        let conversion = root.join("conversion");
        std::fs::create_dir_all(&conversion).unwrap();
        // A run of earlier releases left no record: the zone was kept clear.
        follow_run(&conversion);
        assert!(!DATA_IN_ZONE.load(SeqCst));
        assert!(record().windows(10).any(|w| w == b"whole-zone"));
        // A run with the default rule.
        allow_data_in_zone();
        std::fs::write(root.join(RECORD), record()).unwrap();
        keep_zone_clear();
        follow_run(&conversion);
        assert!(DATA_IN_ZONE.load(SeqCst));
        // A run that kept the zone clear.
        keep_zone_clear();
        std::fs::write(root.join(RECORD), record()).unwrap();
        allow_data_in_zone();
        follow_run(&conversion);
        assert!(!DATA_IN_ZONE.load(SeqCst));
        allow_data_in_zone();
        std::fs::remove_dir_all(&root).unwrap();
    }
}
