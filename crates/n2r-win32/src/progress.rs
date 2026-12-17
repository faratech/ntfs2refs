//! Small diagnostic progress values. They cannot certify completion, recreate
//! an owner, authorize writes, or participate in recovery decisions.
use serde::Serialize;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    SourceEvidence,
    ExpectedPreparation,
    ShadowAllocation,
    Placement,
    PayloadSupply,
    PayloadVerification,
    AliasValidation,
    AliasCreation,
    MetadataRestoration,
    TargetCapture,
    RecoveryJournal,
    Apply,
    Handoff,
    Finalization,
}
impl Phase {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SourceEvidence => "Inspecting NTFS",
            Self::ExpectedPreparation => "Preparing expected metadata",
            Self::ShadowAllocation => "Creating private ReFS objects",
            Self::Placement => "Placing ReFS extents",
            Self::PayloadSupply => "Supplying ReFS payloads",
            Self::PayloadVerification => "Verifying ReFS payloads",
            Self::AliasValidation => "Validating Windows aliases",
            Self::AliasCreation => "Creating Windows aliases",
            Self::MetadataRestoration => "Restoring ReFS metadata",
            Self::TargetCapture => "Capturing target layout",
            Self::RecoveryJournal => "Preparing recovery records",
            Self::Apply => "Applying conversion",
            Self::Handoff => "Recording verified handoff",
            Self::Finalization => "Verifying completed conversion",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Objects,
    Aliases,
    Streams,
    Bytes,
    Operations,
    Records,
    Files,
    Ranges,
}
impl Unit {
    /// Directory checks can dominate the start of an object walk. Until
    /// one percent is complete, that rate can project days of work from
    /// a few directory records. Counts and the observed rate stay visible.
    pub fn seconds_left_at_rate(self, completed: u64, total: u64, rate: f64) -> Option<f64> {
        if !rate.is_finite()
            || rate <= 0.0
            || (self == Self::Objects && completed < total.div_ceil(100))
        {
            return None;
        }
        Some(total.saturating_sub(completed) as f64 / rate)
    }

    /// What a count of this unit is called in a live line.
    pub const fn noun(self) -> &'static str {
        match self {
            Self::Objects => "objects",
            Self::Aliases => "aliases",
            Self::Streams => "streams",
            Self::Bytes => "bytes",
            Self::Operations => "steps",
            Self::Records => "records",
            Self::Files => "files",
            Self::Ranges => "ranges",
        }
    }
}

/// Counters are scoped to the current phase/pass. Zero does not establish
/// that an uninstrumented layer did no I/O. Process I/O is intentionally absent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Counters {
    pub logical_source_bytes_read: Option<u64>,
    pub payload_bytes_written: Option<u64>,
    pub objects_decoded: Option<u64>,
    pub metadata_pages_loaded: Option<u64>,
    pub metadata_cache_hits: Option<u64>,
    pub authenticated_bytes_hashed: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Update {
    pub phase: Phase,
    pub pass: u32,
    pub unit: Unit,
    pub completed: u64,
    pub total: Option<u64>,
    pub counters: Counters,
}
impl Update {
    pub const fn new(phase: Phase, unit: Unit, completed: u64, total: Option<u64>) -> Self {
        Self {
            phase,
            pass: 0,
            unit,
            completed,
            total,
            counters: Counters {
                logical_source_bytes_read: None,
                payload_bytes_written: None,
                objects_decoded: None,
                metadata_pages_loaded: None,
                metadata_cache_hits: None,
                authenticated_bytes_hashed: None,
            },
        }
    }
    pub const fn with_pass(mut self, pass: u32) -> Self {
        self.pass = pass;
        self
    }
    pub const fn with_counters(mut self, counters: Counters) -> Self {
        self.counters = counters;
        self
    }
    pub fn valid(self) -> bool {
        self.total.is_none_or(|total| self.completed <= total)
    }
}

/// Diagnostic sinks cannot fail conversion. Their own error/omission counts
/// belong in telemetry, never in an execution or recovery guard.
pub trait Sink: Send + Sync {
    fn report(&self, update: Update);
}

#[derive(Clone, Default)]
pub struct Reporter(Option<Arc<dyn Sink>>);
impl Reporter {
    pub fn new(sink: Arc<dyn Sink>) -> Self {
        Self(Some(sink))
    }
    pub fn report(&self, update: Update) {
        // What the live readout shows, whether or not a sink takes it.
        note_reported(update);
        if let Some(sink) = &self.0 {
            sink.report(update);
        }
    }
    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }
}

// ---------------------------------------------------------------------------
// The live readout's activity: what the run is doing now, counted.
//
// A long step opens an [`activity`] (its words, its unit, its total where
// known) and advances it in the loop it already has; the console's readout
// (`crate::console`) shows the innermost open activity, or else the last
// [`Reporter::report`]ed update, with its count, rate and time left. Opening
// one is a lock and an allocation; advancing it is one relaxed atomic add.
// Like every value in this module it is diagnostic: nothing reads it to
// decide anything.

use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;

struct ActivityState {
    label: String,
    unit: Unit,
    total: AtomicU64,
    has_total: std::sync::atomic::AtomicBool,
    completed: AtomicU64,
    started: Instant,
    // Its total is an expected time in milliseconds and its count the time
    // so far: a step that reports nothing of its own (`estimated`).
    estimated: std::sync::atomic::AtomicBool,
}

/// The open activities, outermost first.
static OPEN: Mutex<Vec<Arc<ActivityState>>> = Mutex::new(Vec::new());
/// The last reported update, when its phase and pass began, and when it came.
static REPORTED: Mutex<Option<(Update, Instant, Instant)>> = Mutex::new(None);
/// How long a reported update is shown after the last one came.
const REPORTED_FOR: std::time::Duration = std::time::Duration::from_secs(60);

fn open() -> std::sync::MutexGuard<'static, Vec<Arc<ActivityState>>> {
    OPEN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn note_reported(update: Update) {
    let mut reported = REPORTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let started = match &*reported {
        Some((last, started, _))
            if last.phase == update.phase
                && last.pass == update.pass
                && last.unit == update.unit =>
        {
            *started
        }
        _ => Instant::now(),
    };
    *reported = Some((update, started, Instant::now()));
    drop(reported);
    crate::console::ensure_ticker();
}

/// An open activity; it closes when dropped.
pub struct ActivityGuard(Arc<ActivityState>);

impl ActivityGuard {
    /// `count` more done.
    pub fn advance(&self, count: u64) {
        self.0.completed.fetch_add(count, Ordering::Relaxed);
    }
    /// `count` done in all.
    pub fn set(&self, count: u64) {
        self.0.completed.store(count, Ordering::Relaxed);
    }
    /// The total, where it is learnt after the activity opened.
    pub fn set_total(&self, total: u64) {
        self.0.total.store(total, Ordering::Relaxed);
        self.0.has_total.store(true, Ordering::Relaxed);
    }
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let mut open = open();
        if let Some(at) = open.iter().rposition(|state| Arc::ptr_eq(state, &self.0)) {
            open.remove(at);
        }
    }
}

/// Opens an activity the live readout shows until the guard is dropped:
/// `label` in words ("Scanning the MFT"), counted in `unit`, of `total`
/// where it is known.
pub fn activity(label: impl Into<String>, unit: Unit, total: Option<u64>) -> ActivityGuard {
    let state = Arc::new(ActivityState {
        label: label.into(),
        unit,
        total: AtomicU64::new(total.unwrap_or(0)),
        has_total: std::sync::atomic::AtomicBool::new(total.is_some()),
        completed: AtomicU64::new(0),
        started: Instant::now(),
        estimated: std::sync::atomic::AtomicBool::new(false),
    });
    open().push(Arc::clone(&state));
    crate::console::ensure_ticker();
    ActivityGuard(state)
}

/// An activity for a step that reports nothing of its own (Windows shrinking
/// a volume): shown with the time it is expected to take, `expected`,
/// which the live readout calls an estimate; held at 99% if it runs over.
pub fn estimated(label: impl Into<String>, expected: std::time::Duration) -> ActivityGuard {
    let guard = activity(
        label,
        Unit::Operations,
        Some(expected.as_millis().max(1) as u64),
    );
    guard.0.estimated.store(true, Ordering::Relaxed);
    guard
}

/// [`activity`], where no other is open: for a step that is part of many
/// (a hash of one file among the working files) and is worth showing only
/// when nothing that counts the whole is.
pub fn activity_if_idle(
    label: impl Into<String>,
    unit: Unit,
    total: Option<u64>,
) -> Option<ActivityGuard> {
    // The lock is let go before `activity` takes it again.
    let idle = open().is_empty();
    idle.then(|| activity(label, unit, total))
}

/// What the run is doing now, as the live readout shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Snapshot {
    pub label: String,
    pub unit: Unit,
    pub completed: u64,
    pub total: Option<u64>,
    /// Seconds since this activity (or reported phase and pass) began.
    pub seconds: f64,
    /// The count is time and the total an estimate of it ([`estimated`]).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub estimated: bool,
}

impl Snapshot {
    /// The share done, where there is a total.
    pub fn fraction(&self) -> Option<f64> {
        self.total
            .filter(|total| *total > 0)
            .map(|total| (self.completed as f64 / total as f64).clamp(0.0, 1.0))
    }
    /// Units a second so far.
    pub fn rate(&self) -> Option<f64> {
        (self.seconds >= 1.0 && self.completed > 0).then(|| self.completed as f64 / self.seconds)
    }
    /// Seconds left where there is a total and a sufficient sample.
    pub fn seconds_left(&self) -> Option<f64> {
        self.unit
            .seconds_left_at_rate(self.completed, self.total?, self.rate()?)
    }
}

/// The run has moved to another phase ([`crate::console::phase`]): what the
/// phase before it last reported is no longer what the run is doing. Kept, it
/// stood on a progress bar for a minute after its last report, so a run whose
/// last phases take less than that showed "Preparing recovery records 0"
/// through the writes, the verification and bringing the volume online.
pub fn forget_reported() {
    *REPORTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// The innermost open activity, or else the last reported update. A report
/// that has counted nothing and knows no total says nothing a progress bar
/// can show, and is not shown: the bar keeps the run's own share instead
/// of "Inspecting NTFS 0".
pub fn current() -> Option<Snapshot> {
    if let Some(state) = open().last() {
        return Some(Snapshot {
            label: state.label.clone(),
            unit: state.unit,
            completed: if state.estimated.load(Ordering::Relaxed) {
                // The time so far, never past the estimate: an estimate is
                // held at most, not shown as done.
                let total = state.total.load(Ordering::Relaxed);
                (state.started.elapsed().as_millis() as u64).min(total.saturating_sub(total / 100))
            } else {
                state.completed.load(Ordering::Relaxed)
            },
            total: state
                .has_total
                .load(Ordering::Relaxed)
                .then(|| state.total.load(Ordering::Relaxed)),
            seconds: state.started.elapsed().as_secs_f64(),
            estimated: state.estimated.load(Ordering::Relaxed),
        });
    }
    let reported = REPORTED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    shown_report(reported.as_ref())
}

/// What the live readout shows of the last reported update, if anything.
fn shown_report(reported: Option<&(Update, Instant, Instant)>) -> Option<Snapshot> {
    reported
        .filter(|(_, _, came)| came.elapsed() <= REPORTED_FOR)
        .filter(|(update, _, _)| {
            update.completed > 0 || update.total.is_some_and(|total| total > 0)
        })
        .map(|(update, started, _)| Snapshot {
            label: update.phase.label().to_owned(),
            unit: update.unit,
            completed: update.completed,
            total: update.total,
            seconds: started.elapsed().as_secs_f64(),
            estimated: false,
        })
}

#[cfg(test)]
mod activity_tests {
    use super::*;

    // The activity stack is the process's: one test at a time.
    static ONE: Mutex<()> = Mutex::new(());

    #[test]
    fn the_innermost_activity_is_shown_and_the_outer_one_comes_back() {
        let _held = ONE.lock().unwrap_or_else(|p| p.into_inner());
        let outer = activity("Scanning the MFT", Unit::Records, Some(400));
        outer.advance(100);
        outer.advance(20);
        let now = current().unwrap();
        assert_eq!(
            (now.label.as_str(), now.completed, now.total),
            ("Scanning the MFT", 120, Some(400))
        );
        assert_eq!(now.fraction(), Some(0.3));
        {
            let inner = activity("Hashing a stream", Unit::Bytes, None);
            inner.set(4096);
            let now = current().unwrap();
            assert_eq!((now.label.as_str(), now.total), ("Hashing a stream", None));
            assert_eq!(now.fraction(), None);
            inner.set_total(8192);
            assert_eq!(current().unwrap().fraction(), Some(0.5));
        }
        assert_eq!(current().unwrap().label, "Scanning the MFT");
        drop(outer);
    }

    #[test]
    fn an_estimated_step_counts_its_time_and_is_held_short_of_done() {
        let _held = ONE.lock().unwrap_or_else(|p| p.into_inner());
        let step = estimated("Shrinking C:", std::time::Duration::from_secs(600));
        let now = current().unwrap();
        assert!(now.estimated);
        assert_eq!(now.total, Some(600_000));
        assert!(now.completed < 594_000);
        drop(step);
        let quick = estimated("Shrinking C:", std::time::Duration::from_millis(100));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(current().unwrap().completed, 99);
        drop(quick);
    }

    #[test]
    fn a_report_that_counted_nothing_is_not_shown() {
        // On the report alone: an activity another test opens meanwhile
        // is shown before any report.
        let now = Instant::now();
        let shown = |update| shown_report(Some(&(update, now, now)));
        assert_eq!(
            shown(Update::new(
                Phase::RecoveryJournal,
                Unit::Operations,
                0,
                None
            )),
            None,
            "a count of nothing, of no known total"
        );
        assert_eq!(
            shown(Update::new(
                Phase::TargetCapture,
                Unit::Bytes,
                0,
                Some(4096)
            ))
            .unwrap()
            .fraction(),
            Some(0.0),
            "a total says how far"
        );
        assert_eq!(
            shown(Update::new(
                Phase::MetadataRestoration,
                Unit::Objects,
                12,
                None
            ))
            .unwrap()
            .label,
            "Restoring ReFS metadata"
        );
        assert_eq!(shown_report(None), None);
    }

    #[test]
    fn a_new_phase_forgets_the_last_report() {
        // A count no other test reports: another test may report meanwhile,
        // and only this one's report is looked for.
        const MARK: u64 = 987_654_321;
        let ours = || {
            REPORTED
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .is_some_and(|(update, _, _)| update.completed == MARK)
        };
        note_reported(Update::new(
            Phase::MetadataRestoration,
            Unit::Objects,
            MARK,
            None,
        ));
        assert!(ours());
        forget_reported();
        assert!(!ours());
    }

    #[test]
    fn projections_round_the_first_percent_up_and_reject_invalid_rates() {
        let total = 2_002_026;
        assert_eq!(
            Unit::Objects.seconds_left_at_rate(20_020, total, 15.0),
            None
        );
        assert_eq!(
            Unit::Objects.seconds_left_at_rate(20_021, total, 1.0),
            Some(1_982_005.0)
        );
        assert_eq!(Unit::Objects.seconds_left_at_rate(1, 2, 2.0), Some(0.5));
        assert_eq!(
            Unit::Objects.seconds_left_at_rate(u64::MAX, u64::MAX, 1.0),
            Some(0.0)
        );
        assert_eq!(
            Unit::Records.seconds_left_at_rate(1, 1001, 2.0),
            Some(500.0)
        );
        for rate in [0.0, -1.0, f64::INFINITY, f64::NAN] {
            assert_eq!(Unit::Bytes.seconds_left_at_rate(100, 200, rate), None);
        }
    }

    #[test]
    fn rate_and_time_left_follow_the_count() {
        let snapshot = Snapshot {
            label: "Writing changed ranges".into(),
            unit: Unit::Bytes,
            completed: 300,
            total: Some(1000),
            seconds: 10.0,
            estimated: false,
        };
        assert_eq!(snapshot.rate(), Some(30.0));
        assert_eq!(snapshot.seconds_left(), Some(700.0 / 30.0));
        let early = Snapshot {
            seconds: 0.5,
            ..snapshot.clone()
        };
        assert_eq!(early.rate(), None);
    }
}
