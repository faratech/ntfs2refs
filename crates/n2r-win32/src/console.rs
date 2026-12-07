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
    /// One whole line of text every few seconds, as chkdsk shows it: for a
    /// console whose output is a pipe (the recovery environment's).
    Text,
    /// Nothing.
    None,
}

const UNSET: u8 = 0;
const BAR: u8 = 1;
const JSON: u8 = 2;
const NONE: u8 = 3;
const TEXT: u8 = 4;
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
            Mode::Text => TEXT,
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
        TEXT => Mode::Text,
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
    live_phase(name);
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
    drop(guard);
    let status = {
        let mut live = self::live();
        live.ended = true;
        let line = format!("Ended after {}", clock(live.elapsed()));
        live.status_file
            .clone()
            .map(|path| (path, status_value(&line, &live, None)))
    };
    if let Some((path, status)) = status {
        write_status(&path, &status);
    }
}

/// Runs `print` (a line to stdout or stderr) with the bar out of its way.
/// `held` keeps the bar off until the next whole line: `print` left a
/// prompt waiting on the line.
pub fn around<T>(held: bool, print: impl FnOnce() -> T) -> T {
    match MODE.load(Ordering::Relaxed) {
        BAR => {}
        TEXT => {
            // No line is printed under a question waiting for its answer.
            HELD.store(held, Ordering::Relaxed);
            return print();
        }
        _ => return print(),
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
    // A counted step shows its own share, count and time left, as chkdsk
    // shows each of its stages; between counted steps, the run's.
    if let Some(step) = crate::progress::current() {
        let mut tail = String::new();
        if let Some(left_now) = settled_left(&step) {
            tail.push_str(&format!("  about {} left", span(left_now)));
        }
        tail.push_str(&format!("  {}", clock(elapsed)));
        let label = match step.fraction() {
            Some(_) => step.label.clone(),
            None => short(&step),
        };
        let text = bar_line(step.fraction(), &label, &tail);
        return draw_text(state, text);
    }
    let mut tail = format!("  {} elapsed", clock(elapsed));
    match estimate {
        Some(estimate) if estimate.settled => {
            tail.push_str("  ");
            tail.push_str(&left(estimate.least, estimate.most));
        }
        _ => tail.push_str("  estimating time left"),
    }
    let text = bar_line(
        Some(estimate.map_or(0.0, |estimate| estimate.done)),
        state.label,
        &tail,
    );
    draw_text(state, text);
}

/// `[####------------]  25%  label  tail`, at most [`WIDTH`] characters:
/// the label is what gives way, never the time. Without a share the bar
/// is left empty and no percentage is shown.
fn bar_line(fraction: Option<f64>, label: &str, tail: &str) -> String {
    let filled = fraction.map_or(0, |fraction| ((fraction * 16.0).round() as usize).min(16));
    let mut text = String::with_capacity(WIDTH + 8);
    text.push('[');
    text.extend(std::iter::repeat_n('#', filled));
    text.extend(std::iter::repeat_n('-', 16 - filled));
    text.push(']');
    match fraction {
        Some(fraction) => text.push_str(&format!(" {:3.0}%  ", (fraction * 100.0).floor())),
        None => text.push_str("  "),
    }
    let room = WIDTH.saturating_sub(text.chars().count() + tail.chars().count());
    let shown: String = if label.chars().count() > room {
        let mut cut: String = label.chars().take(room.saturating_sub(3)).collect();
        cut.push_str("...");
        cut
    } else {
        label.to_owned()
    };
    text.push_str(&shown);
    text.push_str(tail);
    text
}

fn draw_text(state: &mut Shown, mut text: String) {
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

// ---------------------------------------------------------------------------
// The live readout: what the run is doing now, as chkdsk shows it.
//
// Whatever the mode, once a mode is set and the run has begun a phase or a
// counted activity (`crate::progress::activity`), a helper thread wakes once
// a second and puts the current line in the console's title and, where a
// run directory asked for it, in `status.json` there. Under `Text` it also
// prints the line, whole, every [`PRINT_EVERY`] and whenever the step
// changes; under `Json` the same as a `conversion-status-v1` row. A line:
//
// `ntfs2refs [2/13] Inspecting NTFS | Scanning the MFT: 1,234,567 of 9,000,000 records (13%), 52,000/s, about 3 min left | 4:12 elapsed`

/// A question is waiting for its answer (text mode): no line is printed.
static HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// How often a line is printed while the step stays the same.
const PRINT_EVERY: Duration = Duration::from_secs(5);

struct Live {
    started: Option<Instant>,
    phase: Option<String>,
    stage: Option<(usize, usize)>,
    step: Option<&'static str>,
    ticker: bool,
    ended: bool,
    status_file: Option<std::path::PathBuf>,
    printed_at: Option<Instant>,
    printed_key: String,
    title: String,
}

impl Live {
    fn elapsed(&self) -> f64 {
        self.started
            .map_or(0.0, |started| started.elapsed().as_secs_f64())
    }
}

static LIVE: Mutex<Live> = Mutex::new(Live {
    started: None,
    phase: None,
    stage: None,
    step: None,
    ticker: false,
    ended: false,
    status_file: None,
    printed_at: None,
    printed_key: String::new(),
    title: String::new(),
});

fn live() -> std::sync::MutexGuard<'static, Live> {
    LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn live_phase(name: &str) {
    let (label, stage) = phase_words(name);
    let mut live = self::live();
    live.started.get_or_insert_with(Instant::now);
    live.phase = Some(label);
    live.stage = stage;
    live.step = None;
    drop(live);
    ensure_ticker();
}

/// A pre-phase ([`crate::perf::prephase`]): shown as a phase, without a bar.
pub fn prephase(name: &str) {
    live_phase(name);
}

/// A named step inside the current phase ([`crate::perf::step`] calls this):
/// shown where no counted activity is open.
pub fn step(name: &'static str) {
    live().step = Some(name);
}

/// Keeps `status.json` in `directory` current with the live line, once a
/// second, for as long as the run lasts (and says when it ended).
pub fn set_status_directory(directory: &std::path::Path) {
    live().status_file = Some(directory.join("status.json"));
    ensure_ticker();
}

/// Starts the live readout's helper thread, once, if a mode has been set.
pub fn ensure_ticker() {
    if MODE.load(Ordering::Relaxed) == UNSET {
        return;
    }
    // A counted step before the run's first phase (the running-Windows
    // route's preparation before its restart) starts the bar too.
    if mode() == Mode::Bar {
        let mut guard = shown();
        if guard.is_none() {
            *guard = Some(Shown {
                started: Instant::now(),
                phase: None,
                label: "Preparing",
                drawn: 0,
                held: false,
                ended: false,
            });
            drop(guard);
            let _ = std::thread::Builder::new()
                .name("n2r-progress".into())
                .spawn(tick);
        }
    }
    {
        let mut state = live();
        if state.ticker || state.ended {
            return;
        }
        state.ticker = true;
        state.started.get_or_insert_with(Instant::now);
    }
    if std::thread::Builder::new()
        .name("n2r-live".into())
        .spawn(live_tick)
        .is_err()
    {
        live().ticker = false;
    }
}

fn live_tick() {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let activity = crate::progress::current();
        // What to show is settled under the lock; the console, the title
        // and the file are written after it is let go, so that a console
        // that does not take output (a selection held in it) never holds a
        // step of the run that marks itself here.
        let (line, title, status, print) = {
            let mut live = self::live();
            if live.ended {
                live.ticker = false;
                return;
            }
            let Some(line) = status_line(&live, activity.as_ref()) else {
                continue;
            };
            let title = (line != live.title).then(|| line.clone());
            if title.is_some() {
                live.title.clone_from(&line);
            }
            let status = live
                .status_file
                .clone()
                .map(|path| (path, status_value(&line, &live, activity.as_ref())));
            let key = format!(
                "{:?}|{:?}|{:?}",
                live.phase,
                live.step,
                activity.as_ref().map(|now| &now.label)
            );
            let due = !HELD.load(Ordering::Relaxed)
                && (key != live.printed_key
                    || live.printed_at.is_none_or(|at| at.elapsed() >= PRINT_EVERY));
            let print = match mode() {
                Mode::Text if due => Some(line.clone()),
                Mode::Json if due => Some(
                    serde_json::json!({
                        "kind": "conversion-status-v1",
                        "line": line,
                        "activity": activity,
                        "elapsed_seconds": live.elapsed().round(),
                    })
                    .to_string(),
                ),
                _ => None,
            };
            if print.is_some() {
                live.printed_at = Some(Instant::now());
                live.printed_key = key;
            }
            (line, title, status, print)
        };
        let _ = line;
        if let Some(title) = title {
            set_title(&title);
        }
        if let Some((path, status)) = status {
            write_status(&path, &status);
        }
        if let Some(print) = print {
            println!("{print}");
        }
    }
}

/// The live line, or `None` before the run has anything to show.
fn status_line(live: &Live, activity: Option<&crate::progress::Snapshot>) -> Option<String> {
    if live.phase.is_none() && activity.is_none() && live.step.is_none() {
        return None;
    }
    let mut line = String::from("ntfs2refs");
    if let Some((at, of)) = live.stage {
        line.push_str(&format!(" [{at}/{of}]"));
    }
    if let Some(phase) = &live.phase {
        line.push(' ');
        line.push_str(phase);
    }
    match (activity, live.step) {
        (Some(now), _) => {
            line.push_str(" | ");
            line.push_str(&describe(now));
        }
        (None, Some(step)) => {
            line.push_str(" | ");
            line.push_str(step);
        }
        (None, None) => {}
    }
    line.push_str(&format!(" | {} elapsed", clock(live.elapsed())));
    Some(line)
}

/// `Scanning the MFT: 1,234 of 9,000 records (13%), 52/s, about 3 min left`.
fn describe(now: &crate::progress::Snapshot) -> String {
    let bytes = now.unit == crate::progress::Unit::Bytes;
    let count = |value: u64| {
        if bytes { size(value) } else { group(value) }
    };
    // A step that reports nothing: the time it is expected to take.
    if now.estimated {
        return match (now.total, now.seconds_left()) {
            (Some(total), _) if now.completed >= total - total / 100 => {
                format!("{}: longer than estimated", now.label)
            }
            (_, Some(left)) => format!("{}: about {} left (estimated)", now.label, span(left)),
            _ => now.label.clone(),
        };
    }
    // A step with nothing to count shows its words; the clock moves beside.
    if now.completed == 0 && now.total.is_none() {
        return now.label.clone();
    }
    let mut text = format!("{}: {}", now.label, count(now.completed));
    if let Some(total) = now.total {
        text.push_str(&format!(" of {}", count(total)));
    }
    if !bytes {
        text.push(' ');
        text.push_str(now.unit.noun());
    }
    if let Some(fraction) = now.fraction() {
        text.push_str(&format!(" ({:.0}%)", (fraction * 100.0).floor()));
    }
    if let Some(rate) = now.rate() {
        text.push_str(&format!(", {}/s", count(rate as u64)));
    }
    if let Some(left) = settled_left(now) {
        text.push_str(&format!(", about {} left", span(left)));
    }
    text
}

/// The seconds left of a counted step, once its rate says something: the
/// first seconds' rate (a cold cache, a slow start) says little of the rest,
/// so none until 1% is done or half a minute has gone.
fn settled_left(now: &crate::progress::Snapshot) -> Option<f64> {
    let settled =
        now.seconds >= 5.0 && (now.seconds >= 30.0 || now.fraction().is_some_and(|f| f >= 0.01));
    now.seconds_left().filter(|_| settled)
}

/// What the bar shows of a counted step: its words and how far it is.
fn short(now: &crate::progress::Snapshot) -> String {
    if now.estimated {
        return format!("{} (estimated)", now.label);
    }
    match now.fraction() {
        Some(fraction) => format!("{} {:.0}%", now.label, (fraction * 100.0).floor()),
        None if now.unit == crate::progress::Unit::Bytes => {
            format!("{} {}", now.label, size(now.completed))
        }
        None => format!("{} {}", now.label, group(now.completed)),
    }
}

/// A phase's words and its stage among the run's (by distinct words).
fn phase_words(name: &str) -> (String, Option<(usize, usize)>) {
    let mut stages: Vec<&str> = Vec::new();
    for (_, label, _) in PHASES {
        if !stages.contains(label) {
            stages.push(label);
        }
    }
    if let Some((_, label, _)) = PHASES.iter().find(|(phase, _, _)| *phase == name) {
        let at = stages.iter().position(|stage| stage == label).unwrap_or(0);
        return ((*label).to_owned(), Some((at + 1, stages.len())));
    }
    let label = if name.starts_with("source-apply") {
        "Writing ReFS in place".to_owned()
    } else if name.starts_with("resource-recovery") {
        "Recovering the volume".to_owned()
    } else if name.starts_with("resource-review") {
        "Checking the volume after recovery".to_owned()
    } else if name == "restore-unchanged-original-ntfs" {
        "Giving back the unchanged NTFS volume".to_owned()
    } else {
        let mut words = name.replace('-', " ");
        if let Some(first) = words.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        words
    };
    (label, None)
}

/// `1,234,567`.
fn group(value: u64) -> String {
    let digits = value.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

/// `41.2 GB` (powers of 1000, as disks are sold).
fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn status_value(
    line: &str,
    live: &Live,
    activity: Option<&crate::progress::Snapshot>,
) -> serde_json::Value {
    let written = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    serde_json::json!({
        "kind": "ntfs2refs-status-v1",
        "line": line,
        "phase": live.phase,
        "step": live.step,
        "activity": activity,
        "elapsed_seconds": live.elapsed().round(),
        "ended": live.ended,
        "process_id": std::process::id(),
        "written_unix_seconds": written,
    })
}

fn write_status(path: &std::path::Path, status: &serde_json::Value) {
    // Written beside and moved over, so a reader never sees half of it.
    let partial = path.with_extension("json.partial");
    if std::fs::write(&partial, status.to_string()).is_ok() {
        let _ = std::fs::rename(&partial, path);
    }
}

#[cfg(windows)]
fn set_title(line: &str) {
    let wide: Vec<u16> = line.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: a NUL-terminated wide string that outlives the call.
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleTitleW(wide.as_ptr());
    }
}

#[cfg(not(windows))]
fn set_title(_line: &str) {}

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
    } else if least >= 90.0 && most < 5400.0 {
        // Both in minutes: the unit once.
        format!("{} to {} left", low.trim_end_matches(" min"), high)
    } else {
        format!("{low} to {high} left")
    }
}

/// Seconds, rounded to ten, under a minute and a half; minutes above, and
/// hours and minutes from an hour and a half.
fn span(seconds: f64) -> String {
    if seconds < 90.0 {
        format!("{} s", ((seconds / 10.0).ceil() as u64).max(1) * 10)
    } else if seconds < 5400.0 {
        format!("{} min", (seconds / 60.0).round() as u64)
    } else {
        let minutes = (seconds / 60.0).round() as u64;
        format!("{} h {} min", minutes / 60, minutes % 60)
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

    fn snapshot(
        unit: crate::progress::Unit,
        completed: u64,
        total: Option<u64>,
    ) -> crate::progress::Snapshot {
        crate::progress::Snapshot {
            label: "Scanning the MFT".into(),
            unit,
            completed,
            total,
            seconds: 20.0,
            estimated: false,
        }
    }

    #[test]
    fn a_live_line_names_the_stage_the_count_the_rate_and_the_time_left() {
        let live = Live {
            started: None,
            phase: Some("Inspecting NTFS".into()),
            stage: Some((2, 13)),
            step: Some("scan MFT records"),
            ticker: false,
            ended: false,
            status_file: None,
            printed_at: None,
            printed_key: String::new(),
            title: String::new(),
        };
        let now = snapshot(crate::progress::Unit::Records, 1_040_000, Some(9_000_000));
        assert_eq!(
            status_line(&live, Some(&now)).unwrap(),
            "ntfs2refs [2/13] Inspecting NTFS | Scanning the MFT: 1,040,000 of 9,000,000 records (11%), 52,000/s, about 3 min left | 0:00 elapsed"
        );
        // Without a counted activity, the step the phase is in.
        assert_eq!(
            status_line(&live, None).unwrap(),
            "ntfs2refs [2/13] Inspecting NTFS | scan MFT records | 0:00 elapsed"
        );
        let bytes = snapshot(crate::progress::Unit::Bytes, 41_200_000_000, None);
        assert_eq!(describe(&bytes), "Scanning the MFT: 41.2 GB, 2.1 GB/s");
    }

    #[test]
    fn the_bar_keeps_its_time_and_gives_way_with_the_label() {
        let tail = "  about 2 h 3 min left  1:02:07";
        let line = bar_line(
            Some(0.42),
            "Checking the whole volume is unchanged before giving it back to Windows",
            tail,
        );
        assert!(line.chars().count() <= WIDTH, "{line}");
        assert!(line.ends_with(tail), "{line}");
        assert!(
            line.starts_with("[#######---------]  42%  Checking"),
            "{line}"
        );
        assert!(line.contains("..."), "{line}");
        // Without a share: no percentage, an empty bar, the count in words.
        let line = bar_line(None, "Looking for files 12,345 files", "  0:40");
        assert_eq!(
            line,
            "[----------------]  Looking for files 12,345 files  0:40"
        );
    }

    #[test]
    fn phases_have_words_and_a_stage_number() {
        let (label, stage) = phase_words("source-preparation");
        assert_eq!(label, "Inspecting NTFS");
        assert_eq!(stage.map(|(at, _)| at), Some(2));
        assert_eq!(phase_words("source-recheck").1, stage);
        assert_eq!(
            phase_words("resource-recovery-replay"),
            ("Recovering the volume".to_owned(), None)
        );
        assert_eq!(phase_words("shadow-release").0, "Shadow release");
        assert_eq!(group(1_234_567), "1,234,567");
        assert_eq!(group(12), "12");
        assert_eq!(size(512), "512 bytes");
        assert_eq!(size(10_995_116_277_760), "11.0 TB");
    }

    #[test]
    fn time_left_reads_as_people_say_it() {
        assert_eq!(left(200.0, 220.0), "about 4 min left");
        assert_eq!(left(240.0, 420.0), "4 to 7 min left");
        assert_eq!(left(40.0, 50.0), "about 50 s left");
        assert_eq!(span(7380.0), "2 h 3 min");
        assert_eq!(left(3000.0, 7380.0), "50 min to 2 h 3 min left");
        assert_eq!(clock(187.0), "3:07");
        assert_eq!(clock(3727.0), "1:02:07");
    }

    #[test]
    fn no_time_left_is_shown_before_the_rate_settles() {
        let slow_start = crate::progress::Snapshot {
            label: "Scanning the MFT".into(),
            unit: crate::progress::Unit::Records,
            completed: 481,
            total: Some(421_376),
            seconds: 26.0,
            estimated: false,
        };
        assert_eq!(settled_left(&slow_start), None);
        assert!(!describe(&slow_start).contains("left"));
        let later = crate::progress::Snapshot {
            seconds: 31.0,
            ..slow_start.clone()
        };
        assert!(settled_left(&later).is_some());
        let one_percent = crate::progress::Snapshot {
            completed: 4_300,
            seconds: 6.0,
            ..slow_start
        };
        assert!(describe(&one_percent).contains("left"));
    }
}
