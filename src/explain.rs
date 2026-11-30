//! Whether a run says why as well as what (`--explain`): the explanations a
//! run printed before its question (what the verification proves, what is
//! left to Windows, where recovery records are) are left out unless asked
//! for. What a run is about to do, and how to get the volume back, is always
//! printed.
use std::sync::atomic::{AtomicBool, Ordering};

static EXPLAIN: AtomicBool = AtomicBool::new(false);

/// Sets `--explain` for the rest of the process.
pub(crate) fn set(explain: bool) {
    EXPLAIN.store(explain, Ordering::Relaxed);
}

/// Whether the run explains itself.
pub(crate) fn on() -> bool {
    EXPLAIN.load(Ordering::Relaxed)
}
