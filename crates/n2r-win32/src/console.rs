//! The progress bar of a conversion run at a console, with the time left.
//!
//! One line, redrawn in place at most once a second:
//!
//! `[########--------]  42%  Placing ReFS extents  3:12 elapsed  4 to 6 min left`
//!
//! It is driven by the phases the run already marks ([`crate::perf::phase`]);
//! nothing on the paths that do the work reports to it. Each phase has its
//! measured share of a run under three profiles (the full Windows volume,
//! many small files, a small fixture: [`PHASES`]); the time left under each
//! profile is what the time so far says the rest takes, and the bar shows the
//! lowest and highest of the three, which close on one figure as the run goes.
//!
//! What it costs: one helper thread that wakes once a second while a bar is
//! shown, and one write of at most [`WIDTH`] bytes when it does. The line is
//! drawn with a carriage return and spaces only (no console modes are set).
//! Everything else the process prints goes through [`around`], which clears
//! the bar, prints, and lets the next tick draw it again.
use std::{
    io::Write,
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// How a run reports its progress (`--progress`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A bar on the console (stdout is one).
    Bar,
    /// One JSON row every two seconds on stdout, as scripts read it.
    Json,
    /// Nothing.
    None,
}

const UNSET: u8 = 0;
const BAR: u8 = 1;
const JSON: u8 = 2;
const NONE: u8 = 3;
static MODE: AtomicU8 = AtomicU8::new(UNSET);

/// Sets how progress is reported, for the rest of the process. `None` asks
/// for the default: a bar where stdout is a console, JSON rows where it is
/// not.
pub fn set_mode(mode: Option<Mode>) {
    use std::io::IsTerminal;
    let mode = mode.unwrap_or(if std::io::stdout().is_terminal() {
        Mode::Bar
    } else {
        Mode::Json
    });
    MODE.store(
        match mode {
            Mode::Bar => BAR,
            Mode::Json => JSON,
            Mode::None => NONE,
        },
        Ordering::Relaxed,
    );
}

/// How progress is reported: JSON rows until [`set_mode`] says otherwise.
pub fn mode() -> Mode {
    match MODE.load(Ordering::Relaxed) {
        BAR => Mode::Bar,
        NONE => Mode::None,
        _ => Mode::Json,
    }
}

/// Whether the run's timing lines (`timing:` and those beside them) are
/// printed: not over a bar, unless `N2R_TIMING=1` asks for them.
pub fn prints_timing() -> bool {
    mode() != Mode::Bar || std::env::var_os("N2R_TIMING").is_some_and(|value| value == "1")
}

/// The most a drawn line takes of the console: one column less than the
/// narrowest common console, so that it never wraps.
const WIDTH: usize = 79;

/// Each phase of a conversion, in the order a run meets them, with its
/// share of a run: the full Windows volume (143,552 objects), many small
/// files under a memory limit (20,027 and 50,057 files) and the small
/// Windows fixtures (1 in 10 and 1 in 40), each the median of its runs on
/// 29 November 2026 (`speed-fin*-full-*`, `lim*-fin-*`, `fin2-fixture40`,
/// `prof-fin-fixture10b`). A phase a run does not meet is passed over.
const PHASES: &[(&str, &str, [f64; 3])] = &[
    (
        "early-preparation-guard",
        "Checking the volume",
        [0.0004, 0.0000, 0.0015],
    ),
    (
        "source-preparation",
        "Inspecting NTFS",
        [0.1018, 0.0838, 0.1528],
    ),
    (
        "source-admission",
        "Inspecting NTFS",
        [0.0000, 0.0000, 0.0000],
    ),
    (
        "source-recheck",
        "Inspecting NTFS",
        [0.0004, 0.0000, 0.0015],
    ),
    (
        "expected-preparation",
        "Preparing expected metadata",
        [0.0209, 0.0191, 0.0119],
    ),
    (
        "shadow-allocation",
        "Creating ReFS objects",
        [0.0345, 0.0433, 0.0152],
    ),
    (
        "shadow-placement",
        "Placing ReFS extents",
        [0.3016, 0.4673, 0.1244],
    ),
    (
        "source-after-shadow-construction",
        "Checking the source",
        [0.0002, 0.0000, 0.0015],
    ),
    (
        "shadow-freeze",
        "Freezing the new volume",
        [0.0076, 0.0011, 0.0119],
    ),
    (
        "shadow-original-trust-label-repair",
        "Freezing the new volume",
        [0.0050, 0.0000, 0.0111],
    ),
    (
        "protected-target-capture",
        "Capturing the new layout",
        [0.1743, 0.1040, 0.1816],
    ),
    (
        "captured-candidate-open",
        "Capturing the new layout",
        [0.0002, 0.0000, 0.0015],
    ),
    (
        "native-journal-create",
        "Writing recovery records",
        [0.0002, 0.0000, 0.0015],
    ),
    (
        "native-journal-preparation",
        "Writing recovery records",
        [0.0829, 0.0504, 0.1634],
    ),
    (
        "recovery-map-publication",
        "Writing recovery records",
        [0.0059, 0.0233, 0.0062],
    ),
    (
        "prepared-conversion-publication",
        "Writing recovery records",
        [0.0085, 0.0084, 0.0082],
    ),
    (
        "source-activation",
        "Starting the conversion",
        [0.0414, 0.0141, 0.0421],
    ),
    (
        "source-apply-before-handoff",
        "Writing ReFS in place",
        [0.1161, 0.0405, 0.1577],
    ),
    (
        "resource-finalization-reopen",
        "Verifying the ReFS volume",
        [0.0026, 0.0021, 0.0049],
    ),
    (
        "resource-handoff-authentication",
        "Verifying the ReFS volume",
        [0.0068, 0.0045, 0.0062],
    ),
    (
        "resource-protected-verification",
        "Verifying the ReFS volume",
        [0.0906, 0.0991, 0.0716],
    ),
    (
        "resource-handoff-after-verification",
        "Verifying the ReFS volume",
        [0.0032, 0.0073, 0.0039],
    ),
    (
        "resource-verified-handoff-online",
        "Bringing the volume online",
        [0.0055, 0.0017, 0.0195],
    ),
];

/// The share of a run the estimate needs behind it before it names a time.
const SETTLED: f64 = 0.05;

struct Shown {
    // When the first phase began.
    started: Instant,
    // The phase running (an index into PHASES) and when it began; `None`
    // where the run marked a phase that is not in the table.
    phase: Option<(usize, Instant)>,
    label: &'static str,
    // The length of the line last drawn, cleared by the next draw.
    drawn: usize,
    // A prompt is waiting for its answer: nothing is drawn over it.
    held: bool,
    ended: bool,
}

static SHOWN: Mutex<Option<Shown>> = Mutex::new(None);

fn shown() -> std::sync::MutexGuard<'static, Option<Shown>> {
    SHOWN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The run has begun `name` ([`crate::perf::phase`] calls this). The first
/// phase starts the bar.
pub fn phase(name: &str) {
    if mode() != Mode::Bar {
        return;
    }
    let now = Instant::now();
    let found = PHASES.iter().position(|(phase, _, _)| *phase == name);
    let mut guard = shown();
    let first = guard.is_none();
    let state = guard.get_or_insert_with(|| Shown {
        started: now,
        phase: None,
        label: "Converting",
        drawn: 0,
        held: false,
        ended: false,
    });
    if state.ended {
        return;
    }
    if let Some(at) = found {
        // A phase is never gone back to: a recheck marked again later
        // keeps the bar where it is.
        if state.phase.is_none_or(|(current, _)| at >= current) {
            state.phase = Some((at, now));
            state.label = PHASES[at].1;
        }
    }
    draw(state, now);
    drop(guard);
    if first {
        let _ = std::thread::Builder::new()
            .name("n2r-progress".into())
            .spawn(tick);
    }
}

/// Clears the bar for good: the run has ended (or printed its result).
pub fn finish() {
    let mut guard = shown();
    if let Some(state) = guard.as_mut() {
        clear(state);
        state.ended = true;
    }
}

/// Runs `print` (a line to stdout or stderr) with the bar out of its way.
/// `held` keeps the bar off until the next whole line: `print` left a
/// prompt waiting on the line.
pub fn around<T>(held: bool, print: impl FnOnce() -> T) -> T {
    if MODE.load(Ordering::Relaxed) != BAR {
        return print();
    }
    let mut guard = shown();
    let Some(state) = guard.as_mut() else {
        drop(guard);
        return print();
    };
    clear(state);
    state.held = held;
    let printed = print();
    if !held && !state.ended {
        draw(state, Instant::now());
    }
    printed
}

fn tick() {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let mut guard = shown();
        match guard.as_mut() {
            Some(state) if !state.ended => {
                if !state.held {
                    draw(state, Instant::now());
                }
            }
            _ => return,
        }
    }
}

fn clear(state: &mut Shown) {
    if state.drawn == 0 {
        return;
    }
    let mut line = [b' '; WIDTH + 2];
    line[0] = b'\r';
    line[state.drawn + 1] = b'\r';
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&line[..state.drawn + 2]);
    let _ = out.flush();
    state.drawn = 0;
}

fn draw(state: &mut Shown, now: Instant) {
    let elapsed = now.duration_since(state.started).as_secs_f64();
    let estimate = state
        .phase
        .map(|(at, began)| estimate(at, now.duration_since(began).as_secs_f64(), elapsed));
    let mut text = String::with_capacity(WIDTH + 8);
    let percent = estimate.map_or(0.0, |estimate| estimate.done);
    let filled = ((percent * 16.0).round() as usize).min(16);
    text.push('[');
    text.extend(std::iter::repeat_n('#', filled));
    text.extend(std::iter::repeat_n('-', 16 - filled));
    text.push(']');
    text.push_str(&format!(
        " {:3.0}%  {}  {} elapsed",
        percent * 100.0,
        state.label,
        clock(elapsed)
    ));
    match estimate {
        Some(estimate) if estimate.settled => {
            text.push_str("  ");
            text.push_str(&left(estimate.least, estimate.most));
        }
        _ => text.push_str("  estimating time left"),
    }
    // The line is ASCII but the label: cut on a character boundary.
    let mut end = text.len().min(WIDTH);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    let width = text.chars().count();
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(b"\r");
    let _ = out.write_all(text.as_bytes());
    // What is left of a longer line drawn before.
    if state.drawn > width {
        let _ = out.write_all(&[b' '; WIDTH][..state.drawn - width]);
    }
    let _ = out.flush();
    state.drawn = width.max(state.drawn);
}

#[derive(Clone, Copy, Debug)]
struct Estimate {
    // The share of the run done, the middle of the profiles.
    done: f64,
    // The least and most seconds left, over the profiles.
    least: f64,
    most: f64,
    settled: bool,
}

/// The run's estimate in phase `at`, `in_phase` seconds into it and
/// `elapsed` seconds into the run.
fn estimate(at: usize, in_phase: f64, elapsed: f64) -> Estimate {
    let mut done = [0.0; 3];
    let mut least = f64::INFINITY;
    let mut most: f64 = 0.0;
    let mut settled = true;
    for profile in 0..3 {
        // Shares of what the table covers: a run's pre-phase (a --check
        // inspection, 3 % of the many-files runs) is not in it.
        let whole: f64 = PHASES.iter().map(|(_, _, share)| share[profile]).sum();
        let before: f64 = PHASES[..at]
            .iter()
            .map(|(_, _, share)| share[profile])
            .sum::<f64>()
            / whole;
        let share = PHASES[at].2[profile] / whole;
        // How far into this phase the run is: the time spent in it against
        // the time this profile gives it, from the pace of the phases
        // before; at most nine tenths, so that a phase that runs long
        // holds the bar rather than passing its end.
        let total_before = if before > 0.0 {
            (elapsed - in_phase) / before
        } else {
            0.0
        };
        let expected = share * total_before;
        let fraction = if expected > 0.0 {
            (in_phase / expected).min(0.9)
        } else {
            0.0
        };
        let complete = before + share * fraction;
        done[profile] = complete;
        if complete < SETTLED {
            settled = false;
            continue;
        }
        let left = elapsed / complete - elapsed;
        least = least.min(left);
        most = most.max(left);
    }
    done.sort_by(f64::total_cmp);
    Estimate {
        done: done[1].clamp(0.0, 0.99),
        least: if least.is_finite() { least } else { 0.0 },
        most,
        settled,
    }
}

/// `3:07` or `1:02:07`.
fn clock(seconds: f64) -> String {
    let seconds = seconds.max(0.0) as u64;
    if seconds >= 3600 {
        format!(
            "{}:{:02}:{:02}",
            seconds / 3600,
            seconds / 60 % 60,
            seconds % 60
        )
    } else {
        format!("{}:{:02}", seconds / 60, seconds % 60)
    }
}

/// The time left as one figure, or a range while the profiles disagree by
/// more than a fifth of the larger (and by more than half a minute).
fn left(least: f64, most: f64) -> String {
    if most - least <= (most * 0.2).max(30.0) {
        return format!("about {} left", span((least + most) / 2.0));
    }
    let (low, high) = (span(least), span(most));
    if low == high {
        format!("about {high} left")
    } else if least >= 90.0 {
        // Both in minutes: the unit once.
        format!("{} to {} left", low.trim_end_matches(" min"), high)
    } else {
        format!("{low} to {high} left")
    }
}

/// Seconds, rounded to ten, under a minute and a half; minutes above.
fn span(seconds: f64) -> String {
    if seconds < 90.0 {
        format!("{} s", ((seconds / 10.0).ceil() as u64).max(1) * 10)
    } else {
        format!("{} min", (seconds / 60.0).round() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_of_each_profile_add_up_to_a_run() {
        for profile in 0..3 {
            let total: f64 = PHASES.iter().map(|(_, _, share)| share[profile]).sum();
            // Less than a whole run by the pre-phase at most, more by the
            // medians' rounding.
            assert!((0.95..=1.02).contains(&total), "{profile}: {total}");
        }
    }

    #[test]
    fn an_estimate_waits_for_the_run_to_show_its_pace() {
        let estimate = estimate(1, 5.0, 5.0);
        assert!(!estimate.settled, "{estimate:?}");
    }

    #[test]
    fn a_full_volume_run_at_its_own_pace_is_estimated_near_its_length() {
        // The full volume's phases, each taking its share of 460 s: at the
        // start of the capture, 1 - (shares before) of 460 s is left.
        let at = PHASES
            .iter()
            .position(|(name, _, _)| *name == "protected-target-capture")
            .unwrap();
        let before: f64 = PHASES[..at].iter().map(|(_, _, share)| share[0]).sum();
        let elapsed = before * 460.0;
        let estimate = estimate(at, 0.0, elapsed);
        let left = 460.0 - elapsed;
        assert!(estimate.settled);
        assert!(
            estimate.least <= left && left <= estimate.most,
            "{estimate:?} against {left}"
        );
    }

    #[test]
    fn time_left_reads_as_people_say_it() {
        assert_eq!(left(200.0, 220.0), "about 4 min left");
        assert_eq!(left(240.0, 420.0), "4 to 7 min left");
        assert_eq!(left(40.0, 50.0), "about 50 s left");
        assert_eq!(clock(187.0), "3:07");
        assert_eq!(clock(3727.0), "1:02:07");
    }
}
