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
//! drawn with a carriage return and spaces only.
//! Everything else the process prints goes through [`out`], [`err`] and
//! [`prompt`], which clear the bar, print, and draw it again.
//!
//! Once [`unblock_output`] has been called, none of that is written by the
//! thread that prints it: one writer thread is, from a queue (the output
//! pump, below). A window that stops taking output, as a console does while
//! text is selected in it, then holds that thread and no step of the run.
use std::{
    collections::VecDeque,
    io::Write,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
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
            // A step's report belongs to the phase it was made in.
            if state.phase.is_some_and(|(current, _)| at > current) {
                crate::progress::forget_reported();
            }
            state.phase = Some((at, now));
            state.label = PHASES[at].1;
        }
    }
    drop(guard);
    emit(What::Redraw, "");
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
        state.ended = true;
    }
    drop(guard);
    emit(What::Clear, "");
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

fn tick() {
    loop {
        std::thread::sleep(Duration::from_secs(1));
        match shown().as_ref() {
            Some(state) if !state.ended => {}
            _ => return,
        }
        emit(What::Redraw, "");
    }
}

/// The bytes that take the bar off its line, or none where none is drawn.
fn clear(state: &mut Shown) -> Vec<u8> {
    if state.drawn == 0 {
        return Vec::new();
    }
    let mut line = vec![b' '; state.drawn + 2];
    line[0] = b'\r';
    line[state.drawn + 1] = b'\r';
    state.drawn = 0;
    line
}

/// The bytes that draw the bar as it is at `now`.
fn draw(state: &mut Shown, now: Instant) -> Vec<u8> {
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
    draw_text(state, text)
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

fn draw_text(state: &mut Shown, mut text: String) -> Vec<u8> {
    // The line is ASCII but the label: cut on a character boundary.
    let mut end = text.len().min(WIDTH);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    let width = text.chars().count();
    let mut line = Vec::with_capacity(WIDTH + 1);
    line.push(b'\r');
    line.extend_from_slice(text.as_bytes());
    // What is left of a longer line drawn before.
    if state.drawn > width {
        line.extend_from_slice(&[b' '; WIDTH][..state.drawn - width]);
    }
    state.drawn = width.max(state.drawn);
    line
}

// ---------------------------------------------------------------------------
// The output pump.
//
// A console holds its output while text is selected in it (a click starts a
// selection where QuickEdit is on, as it is by default), while its scroll bar
// is held, or after Pause; a pipe holds it when its reader stops. A thread
// that prints then waits, and while it waits it holds std's lock on that
// stream, so the next thread to print waits behind it. A conversion of a
// 10 TB Windows volume stood still for 17 hours that way (2026-12-08): a
// click in the recovery environment's window stopped the session's relay,
// the converter's two pipes filled, its live line blocked in `println!` and
// its main thread at its next line.
//
// So one thread writes, and every other hands it what to write and goes on.
// What waits is bounded: when it is full the oldest progress line goes
// first, then the oldest other line, and the writer says how long its output
// was held and how many lines it did not show once it gets through again.

/// What the pump may keep waiting to be written: days of a run's lines.
const QUEUE_BYTES: usize = 4 << 20;
/// A write that took this long was held, and is said to have been.
const HELD_NOTE: Duration = Duration::from_secs(10);
/// A write under way for this long is reported as held (`status.json`).
const HELD_AFTER: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    /// A whole line. `live` is a progress line: the next one replaces it,
    /// so it is the first to go when the queue is full.
    Line { error: bool, live: bool },
    /// Text with no line end after it: a question waiting for its answer.
    Prompt,
    /// The console's title.
    Title,
    /// Draw the bar as it is now.
    Redraw,
    /// Take the bar off its line.
    Clear,
}

struct Item {
    sequence: u64,
    what: What,
    text: String,
}

/// Where the pump writes: the process's own streams, or a test's.
pub trait Sink: Send {
    /// Writes `bytes` to stdout, or to stderr where `error`.
    fn write(&mut self, error: bool, bytes: &[u8]);
    fn title(&mut self, _title: &str) {}
}

/// The process's own streams, written through their handles and not through
/// std's: std locks a stream for the length of a write, and a worker that
/// only flushes it (`io::stdout().flush()`, as many do after a line) would
/// wait behind a write a window holds. A failed write is passed over; the
/// run does not stop for its output.
struct Streams;

impl Sink for Streams {
    #[cfg(windows)]
    fn write(&mut self, error: bool, bytes: &[u8]) {
        use windows_sys::Win32::{
            Storage::FileSystem::WriteFile,
            System::Console::{
                GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, WriteConsoleW,
            },
        };
        // SAFETY: the process's own standard handle, asked for at each write
        // (a handle that is not there, or not a console, fails its call);
        // every buffer outlives its call and its length is the one given.
        unsafe {
            let handle = GetStdHandle(if error {
                STD_ERROR_HANDLE
            } else {
                STD_OUTPUT_HANDLE
            });
            if handle.is_null() {
                return;
            }
            let mut mode = 0;
            if GetConsoleMode(handle, &mut mode) == 0 {
                // A pipe or a file: the bytes as they are.
                let mut rest = bytes;
                while !rest.is_empty() {
                    let mut written = 0;
                    let length = u32::try_from(rest.len()).unwrap_or(u32::MAX);
                    if WriteFile(
                        handle,
                        rest.as_ptr(),
                        length,
                        &mut written,
                        std::ptr::null_mut(),
                    ) == 0
                        || written == 0
                    {
                        return;
                    }
                    rest = &rest[written as usize..];
                }
                return;
            }
            // A console takes UTF-16, whatever its code page.
            let wide: Vec<u16> = String::from_utf8_lossy(bytes).encode_utf16().collect();
            let mut rest = wide.as_slice();
            while !rest.is_empty() {
                let mut take = rest.len().min(8192);
                // Never half of a surrogate pair.
                if take < rest.len() && (0xd800..0xdc00).contains(&rest[take - 1]) {
                    take -= 1;
                }
                let mut written = 0;
                if WriteConsoleW(
                    handle,
                    rest.as_ptr(),
                    take as u32,
                    &mut written,
                    std::ptr::null(),
                ) == 0
                    || written == 0
                {
                    return;
                }
                rest = &rest[(written as usize).min(rest.len())..];
            }
        }
    }
    #[cfg(not(windows))]
    fn write(&mut self, error: bool, bytes: &[u8]) {
        if error {
            let mut stream = std::io::stderr().lock();
            let _ = stream.write_all(bytes);
            let _ = stream.flush();
        } else {
            let mut stream = std::io::stdout().lock();
            let _ = stream.write_all(bytes);
            let _ = stream.flush();
        }
    }
    fn title(&mut self, title: &str) {
        set_title(title);
    }
}

/// What `std::io::stdout().lock()` was to code that writes whole lines into
/// it (`writeln!`, a JSON row and a line end): each line goes to [`out`] or
/// [`err`] as it is completed, and what is left without a line end when
/// this is dropped goes as a line of its own.
pub struct Lines {
    error: bool,
    pending: Vec<u8>,
    // A test's pump; the process's own lines otherwise.
    pump: Option<Arc<Pump>>,
}

/// Lines for stdout ([`Lines`]).
pub fn stdout() -> Lines {
    Lines {
        error: false,
        pending: Vec::new(),
        pump: None,
    }
}

/// Lines for stderr ([`Lines`]).
pub fn stderr() -> Lines {
    Lines {
        error: true,
        pending: Vec::new(),
        pump: None,
    }
}

impl Lines {
    fn line(&self, bytes: &[u8]) {
        let text = String::from_utf8_lossy(bytes);
        match &self.pump {
            Some(pump) => pump.line(self.error, is_live_line(&text), &text),
            None if self.error => err(&text),
            None => out(&text),
        }
    }
}

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.pending.extend_from_slice(bytes);
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=end).collect();
            self.line(&line[..end]);
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for Lines {
    fn drop(&mut self) {
        if !self.pending.is_empty() {
            let rest = std::mem::take(&mut self.pending);
            self.line(&rest);
        }
    }
}

#[derive(Default)]
struct Waiting {
    items: VecDeque<Item>,
    bytes: usize,
    // Lines given up since the writer last got through.
    dropped: u64,
    next: u64,
    // The sequence of the last item written.
    written: u64,
    // When the write under way began.
    writing_since: Option<Instant>,
}

/// One writer thread and what waits for it.
pub struct Pump {
    waiting: Mutex<Waiting>,
    // For the writer: something waits.
    arrived: Condvar,
    // For those who wait for the writer: something was written.
    written: Condvar,
    capacity: usize,
}

impl Pump {
    /// Starts a pump that writes to `sink` and keeps at most `capacity`
    /// bytes waiting.
    pub fn start(sink: Box<dyn Sink>, capacity: usize) -> Arc<Self> {
        let pump = Arc::new(Self {
            waiting: Mutex::new(Waiting {
                next: 1,
                ..Waiting::default()
            }),
            arrived: Condvar::new(),
            written: Condvar::new(),
            capacity,
        });
        let writer = Arc::clone(&pump);
        // Without its writer a pump would keep everything: then the caller
        // writes, as before there was one.
        let _ = std::thread::Builder::new()
            .name("n2r-output".into())
            .spawn(move || writer.run(sink));
        pump
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.waiting
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A whole line for the sink, never waited for. `live` marks a progress
    /// line.
    pub fn line(&self, error: bool, live: bool, text: &str) {
        self.offer(What::Line { error, live }, text);
    }

    /// A question, with no line end after it; returns once it is written.
    fn ask(&self, text: &str) {
        let sequence = self.offer(What::Prompt, text);
        self.wait_for(sequence, None);
    }

    /// Hands `text` to the writer and returns its place in the order.
    fn offer(&self, what: What, text: &str) -> u64 {
        let mut waiting = self.waiting();
        match what {
            // The next title or bar replaces one still waiting.
            What::Title | What::Redraw => {
                if let Some(at) = waiting.items.iter().position(|item| item.what == what) {
                    if let Some(old) = waiting.items.remove(at) {
                        waiting.bytes -= cost(&old.text);
                    }
                }
            }
            _ => {}
        }
        while waiting.bytes + cost(text) > self.capacity {
            let lines = |live: bool| move |item: &Item| matches!(item.what, What::Line { live: is, .. } if is == live);
            let Some(at) = waiting
                .items
                .iter()
                .position(lines(true))
                .or_else(|| waiting.items.iter().position(lines(false)))
            else {
                break;
            };
            if let Some(old) = waiting.items.remove(at) {
                waiting.bytes -= cost(&old.text);
                waiting.dropped += 1;
            }
        }
        let sequence = waiting.next;
        waiting.next += 1;
        waiting.bytes += cost(text);
        waiting.items.push_back(Item {
            sequence,
            what,
            text: text.to_owned(),
        });
        drop(waiting);
        self.arrived.notify_one();
        sequence
    }

    /// Waits until everything handed over so far is written, for `limit` at
    /// most (`None`: for as long as it takes). Whether it was.
    pub fn flush(&self, limit: Option<Duration>) -> bool {
        let through = self.waiting().next - 1;
        self.wait_for(through, limit)
    }

    fn wait_for(&self, sequence: u64, limit: Option<Duration>) -> bool {
        let deadline = limit.map(|limit| Instant::now() + limit);
        let mut waiting = self.waiting();
        // An item given up is never written: what is still waiting decides.
        while waiting.written < sequence
            && (waiting.writing_since.is_some()
                || waiting.items.iter().any(|item| item.sequence <= sequence))
        {
            waiting = match deadline {
                None => self
                    .written
                    .wait(waiting)
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
                Some(deadline) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        return false;
                    };
                    self.written
                        .wait_timeout(waiting, left)
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .0
                }
            };
        }
        true
    }

    /// For how long the write under way has been going.
    fn writing_for(&self) -> Option<Duration> {
        self.waiting().writing_since.map(|since| since.elapsed())
    }

    fn run(&self, mut sink: Box<dyn Sink>) {
        loop {
            let item = {
                let mut waiting = self.waiting();
                loop {
                    if let Some(item) = waiting.items.pop_front() {
                        waiting.bytes -= cost(&item.text);
                        waiting.writing_since = Some(Instant::now());
                        break item;
                    }
                    waiting = self
                        .arrived
                        .wait(waiting)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };
            let began = Instant::now();
            if item.what == What::Title {
                sink.title(&item.text);
            } else {
                for (error, bytes) in compose(item.what, &item.text) {
                    sink.write(error, &bytes);
                }
            }
            let took = began.elapsed();
            let mut waiting = self.waiting();
            waiting.writing_since = None;
            waiting.written = item.sequence;
            let dropped = std::mem::take(&mut waiting.dropped);
            if took >= HELD_NOTE || dropped != 0 {
                // Said first, before what waited behind the held write.
                let note = held_note(took, dropped);
                waiting.bytes += cost(&note);
                waiting.items.push_front(Item {
                    sequence: item.sequence,
                    what: What::Line {
                        error: true,
                        live: false,
                    },
                    text: note,
                });
            }
            drop(waiting);
            self.written.notify_all();
        }
    }
}

/// What an item takes of the queue: its text and the item around it.
fn cost(text: &str) -> usize {
    text.len() + 64
}

fn held_note(held: Duration, dropped: u64) -> String {
    let mut note = format!(
        "ntfs2refs: this output was held for {} (text selected in its window, a pause in it, or a reader that stopped); the run went on meanwhile.",
        span(held.as_secs_f64())
    );
    if dropped != 0 {
        note.push_str(&format!(
            " {} line(s) were not shown here; a run that keeps its output in files has them there.",
            group(dropped)
        ));
    }
    note
}

/// What to write for `what`, with the bar out of its way and drawn again:
/// settled under the bar's lock, written after it is let go, so that a
/// stream that does not take the bytes holds no one who marks a phase.
fn compose(what: What, text: &str) -> Vec<(bool, Vec<u8>)> {
    let bar = MODE.load(Ordering::Relaxed) == BAR;
    let mut parts = Vec::new();
    let mut part = |error: bool, bytes: Vec<u8>| {
        if !bytes.is_empty() {
            parts.push((error, bytes));
        }
    };
    match what {
        What::Line { error, .. } => {
            // A whole line ends a question's wait (text mode's live line).
            HELD.store(false, Ordering::Relaxed);
            let mut line = Vec::with_capacity(text.len() + 1);
            line.extend_from_slice(text.as_bytes());
            line.push(b'\n');
            let mut guard = shown();
            match guard.as_mut().filter(|_| bar) {
                Some(state) => {
                    let cleared = clear(state);
                    state.held = false;
                    let drawn = if state.ended {
                        Vec::new()
                    } else {
                        draw(state, Instant::now())
                    };
                    drop(guard);
                    part(false, cleared);
                    part(error, line);
                    part(false, drawn);
                }
                None => {
                    drop(guard);
                    part(error, line);
                }
            }
        }
        What::Prompt => {
            // No line is printed, and no bar drawn, under a question
            // waiting for its answer.
            HELD.store(true, Ordering::Relaxed);
            let mut guard = shown();
            let cleared = guard
                .as_mut()
                .filter(|_| bar)
                .map_or_else(Vec::new, |state| {
                    state.held = true;
                    clear(state)
                });
            drop(guard);
            part(false, cleared);
            part(false, text.as_bytes().to_vec());
        }
        What::Redraw => {
            let mut guard = shown();
            let drawn = guard
                .as_mut()
                .filter(|state| bar && !state.ended && !state.held)
                .map_or_else(Vec::new, |state| draw(state, Instant::now()));
            drop(guard);
            part(false, drawn);
        }
        What::Clear => {
            let mut guard = shown();
            let cleared = guard.as_mut().map_or_else(Vec::new, clear);
            drop(guard);
            part(false, cleared);
        }
        What::Title => {}
    }
    parts
}

static PUMP: OnceLock<Arc<Pump>> = OnceLock::new();
/// The longest the process waits at its end for output still to be written,
/// in milliseconds; 0 for as long as it takes.
static END_WITHIN_MS: AtomicU64 = AtomicU64::new(0);

/// From here on nothing this process prints is written by the thread that
/// prints it (the output pump). For a program's `main`, before its first
/// line; [`end`] before it returns. Without it, as in a test, each line is
/// written by its own thread, as std's macros write it.
pub fn unblock_output() {
    PUMP.get_or_init(|| Pump::start(Box::new(Streams), QUEUE_BYTES));
}

/// At the process's end, waits no longer than `limit` for output a window
/// still holds: for a run whose end something waits for (the recovery
/// environment restarts the machine when its session ends).
pub fn end_within(limit: Duration) {
    END_WITHIN_MS.store(
        u64::try_from(limit.as_millis()).unwrap_or(u64::MAX).max(1),
        Ordering::Relaxed,
    );
}

/// Before the process ends: the console as it was found ([`selection_off`]),
/// and what was printed written, unless [`end_within`] set a limit and the
/// output is held past it.
pub fn end() {
    flush(match END_WITHIN_MS.load(Ordering::Relaxed) {
        0 => None,
        limit => Some(Duration::from_millis(limit)),
    });
    selection_back();
}

/// Waits until what was printed so far is written (see [`Pump::flush`]).
pub fn flush(limit: Option<Duration>) -> bool {
    PUMP.get().is_none_or(|pump| pump.flush(limit))
}

/// For how long the process's output has been held, where it is.
pub fn output_held() -> Option<Duration> {
    PUMP.get()
        .and_then(|pump| pump.writing_for())
        .filter(|held| *held >= HELD_AFTER)
}

/// What is printed of `text`: its control characters but for line ends and
/// tabs as `\u0081`. A name both file systems hold can have DEL or a C1
/// control in it (U+007F to U+009F), some of which a console takes as a
/// command, and a name a refusal quotes can have any. A JSON row keeps its
/// meaning: its strings hold no control character below a space, and the
/// others read back from this form as they were.
fn printable(text: &str) -> std::borrow::Cow<'_, str> {
    let kept = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
    if text.chars().all(kept) {
        return text.into();
    }
    let mut shown = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if kept(c) {
            shown.push(c);
        } else {
            shown.push_str(&format!("\\u{:04x}", u32::from(c)));
        }
    }
    shown.into()
}

fn emit(what: What, text: &str) {
    let text = &printable(text);
    match PUMP.get() {
        Some(pump) => {
            pump.offer(what, text);
        }
        None => write_here(what, text),
    }
}

/// Without a pump: written by this thread, through std's macros (a test's
/// harness captures what those print).
fn write_here(what: What, text: &str) {
    if what == What::Title {
        return set_title(text);
    }
    for (error, bytes) in compose(what, text) {
        let text = String::from_utf8_lossy(&bytes);
        if error {
            ::std::eprint!("{text}");
        } else {
            ::std::print!("{text}");
            let _ = std::io::stdout().flush();
        }
    }
}

/// A whole line on stdout, with the bar out of its way.
pub fn out(text: &str) {
    emit(
        What::Line {
            error: false,
            live: is_live_line(text),
        },
        text,
    );
}

/// A whole line on stderr, with the bar out of its way.
pub fn err(text: &str) {
    emit(
        What::Line {
            error: true,
            live: false,
        },
        text,
    );
}

/// A question, with no line end after it: the bar and the live line stay
/// off until the next whole line. Returns once it is written; whoever asks
/// needs the window anyway.
pub fn prompt(text: &str) {
    let text = &printable(text);
    match PUMP.get() {
        Some(pump) => pump.ask(text),
        None => write_here(What::Prompt, text),
    }
}

/// Whether `line` is a live line ([`status_line`]): of those, only the
/// newest says anything.
pub fn is_live_line(line: &str) -> bool {
    line.starts_with("ntfs2refs ") && line.ends_with(" elapsed")
}

// ---------------------------------------------------------------------------
// A click must not start a selection.

/// QuickEdit: a click in the window starts a selection, which holds the
/// console's output until a key ends it.
const ENABLE_QUICK_EDIT_MODE: u32 = 0x0040;
/// Without it Windows ignores a change to the flag above.
const ENABLE_EXTENDED_FLAGS: u32 = 0x0080;

/// A console input mode with selection by a click off.
pub fn without_selection(mode: u32) -> u32 {
    (mode & !ENABLE_QUICK_EDIT_MODE) | ENABLE_EXTENDED_FLAGS
}

/// The console's input handle and the mode it had, while selection is off.
static SELECTION: Mutex<Option<(isize, u32)>> = Mutex::new(None);

/// For the length of a run, a click in this process's console window does
/// not start a selection ([`end`] or [`selection_back`] puts the mode back).
/// Whether anything was changed: nothing where there is no console, or
/// where it was off already. The pump covers what this does not: a
/// selection begun from the window's menu, Pause, a reader that stops.
#[cfg(windows)]
pub fn selection_off() -> bool {
    use windows_sys::Win32::System::Console::{
        GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
    };
    let mut held = SELECTION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if held.is_some() {
        return false;
    }
    // SAFETY: the process's own standard handle; the mode is written to a
    // local, and a handle that is no console fails both calls.
    unsafe {
        let input = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        if input.is_null() || GetConsoleMode(input, &mut mode) == 0 {
            return false;
        }
        let wanted = without_selection(mode);
        if mode & ENABLE_QUICK_EDIT_MODE == 0 || SetConsoleMode(input, wanted) == 0 {
            return false;
        }
        *held = Some((input as isize, mode));
    }
    true
}

#[cfg(not(windows))]
pub fn selection_off() -> bool {
    false
}

/// Puts the console's input mode back as [`selection_off`] found it.
pub fn selection_back() {
    let found = SELECTION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    #[cfg(windows)]
    if let Some((input, mode)) = found {
        // SAFETY: the handle and the mode `selection_off` read.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleMode(input as _, mode);
        }
    }
    #[cfg(not(windows))]
    let _ = found;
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
    parked: Option<&'static str>,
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
    parked: None,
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

/// An armed laboratory hold has actually been reached. A moving clock or
/// rate hides the stationary console from the external power-cut harness.
/// Leave the console writer running to deliver the hold marker and let the
/// live thread publish the final title and status in order with its last tick.
pub(crate) fn park_at_hold(point: &'static str) {
    if let Some(state) = shown().as_mut() {
        state.ended = true;
    }
    emit(What::Clear, "");
    live().parked = Some(point);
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
        if state.ticker || state.ended || state.parked.is_some() {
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
        let (parked, title, status, print) = {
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
            let parked = live.parked.is_some();
            let due = !parked
                && !HELD.load(Ordering::Relaxed)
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
            if parked {
                live.ticker = false;
            }
            (parked, title, status, print)
        };
        // The file first: it is how a run that cannot be seen is watched,
        // and it depends on no window.
        if let Some((path, status)) = status {
            write_status(&path, &status);
        }
        if let Some(title) = title {
            emit(What::Title, &title);
        }
        if parked {
            return;
        }
        if let Some(print) = print {
            emit(
                What::Line {
                    error: false,
                    live: true,
                },
                &print,
            );
        }
    }
}

/// The live line, or `None` before the run has anything to show.
fn status_line(live: &Live, activity: Option<&crate::progress::Snapshot>) -> Option<String> {
    if let Some(point) = live.parked {
        return Some(format!("ntfs2refs laboratory hold at {point}"));
    }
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
/// so none until 1% is done or half a minute has gone. Mixed object
/// walks still need the full first percent, even after half a minute.
fn settled_left(now: &crate::progress::Snapshot) -> Option<f64> {
    let settled =
        now.seconds >= 5.0 && (now.seconds >= 30.0 || now.fraction().is_some_and(|f| f >= 0.01));
    // span() rounds a positive estimate up to at least ten seconds.
    // A completed activity can stay visible until the next one begins.
    now.seconds_left()
        .filter(|seconds| settled && *seconds > 0.0)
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
        // For how long the run's output has not been taken (text selected
        // in its window, a reader that stopped); the run goes on.
        "output_held_seconds": output_held().map(|held| held.as_secs()),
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
            parked: None,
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
        // Once parked, elapsed time and rates no longer change the display.
        // The converter is still alive, waiting for the requested cut.
        let parked = Live {
            parked: Some("apply-mid-ranges"),
            ..live
        };
        let line = status_line(&parked, Some(&now)).unwrap();
        assert_eq!(line, "ntfs2refs laboratory hold at apply-mid-ranges");
        assert_eq!(status_line(&parked, Some(&bytes)).as_ref(), Some(&line));
        assert_eq!(status_value(&line, &parked, None)["ended"], false);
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
    fn an_object_walk_keeps_the_rate_without_projecting_from_the_first_directories() {
        let start = crate::progress::Snapshot {
            label: "Walking the new ReFS volume".into(),
            unit: crate::progress::Unit::Objects,
            completed: 1_539,
            total: Some(2_002_026),
            seconds: 101.0,
            estimated: false,
        };
        let text = describe(&start);
        assert!(
            text.contains("1,539 of 2,002,026 objects (0%), 15/s"),
            "{text}"
        );
        assert!(!text.contains("left"), "{text}");
        assert_eq!(settled_left(&start), None);
        let later = crate::progress::Snapshot {
            completed: 106_266,
            seconds: 241.0,
            ..start
        };
        assert!(describe(&later).contains("left"));
        assert!(settled_left(&later).is_some());
    }

    #[test]
    fn a_finished_activity_keeps_its_counts_without_rounding_zero_up_to_ten_seconds() {
        let mut step = crate::progress::Snapshot {
            label: "Restoring ReFS metadata".into(),
            unit: crate::progress::Unit::Objects,
            completed: 8_018,
            total: Some(8_019),
            seconds: 20.0,
            estimated: false,
        };
        assert!(describe(&step).contains("left"));
        step.completed = 8_019;
        assert_eq!(step.seconds_left(), Some(0.0));
        assert_eq!(settled_left(&step), None);
        let line = describe(&step);
        assert!(
            line.contains("8,019 of 8,019 objects (100%), 400/s"),
            "{line}"
        );
        assert!(!line.contains("left"), "{line}");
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

#[cfg(test)]
mod pump_tests {
    use super::*;
    use std::sync::mpsc;

    type Gate = Arc<(Mutex<bool>, Condvar)>;
    type Taken = Arc<Mutex<Vec<(&'static str, String)>>>;

    /// A sink that takes nothing until it is let go, as a window does while
    /// text is selected in it. What reaches it is kept, by stream.
    struct Held {
        gate: Gate,
        taken: Taken,
    }

    impl Held {
        fn wait(&self) {
            let (open, opened) = &*self.gate;
            let mut open = open.lock().unwrap();
            while !*open {
                open = opened.wait(open).unwrap();
            }
        }
    }

    impl Sink for Held {
        fn write(&mut self, error: bool, bytes: &[u8]) {
            self.wait();
            self.taken.lock().unwrap().push((
                if error { "stderr" } else { "stdout" },
                String::from_utf8_lossy(bytes).into_owned(),
            ));
        }
        fn title(&mut self, title: &str) {
            self.wait();
            self.taken.lock().unwrap().push(("title", title.to_owned()));
        }
    }

    fn held(capacity: usize) -> (Arc<Pump>, Gate, Taken) {
        let gate: Gate = Arc::new((Mutex::new(false), Condvar::new()));
        let taken: Taken = Arc::new(Mutex::new(Vec::new()));
        let pump = Pump::start(
            Box::new(Held {
                gate: Arc::clone(&gate),
                taken: Arc::clone(&taken),
            }),
            capacity,
        );
        (pump, gate, taken)
    }

    fn let_go(gate: &Gate) {
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
    }

    fn live(at: usize) -> String {
        format!("ntfs2refs [5/13] Placing ReFS extents | place extents {at} | 2:50:53 elapsed")
    }

    #[test]
    fn a_window_that_holds_its_output_holds_no_one_who_prints() {
        const LINES: usize = 20_000;
        let (pump, gate, taken) = held(64 * 1024);
        // On a thread of its own: were a line waited for, this test would
        // not end; it fails instead. 2.4 MiB of lines, a note every 100th.
        let (done, finished) = mpsc::channel();
        let printer = Arc::clone(&pump);
        std::thread::spawn(move || {
            for at in 0..LINES {
                if at % 100 == 0 {
                    printer.line(at % 200 == 0, false, &format!("note {at}"));
                } else {
                    printer.line(false, true, &live(at));
                }
            }
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(60))
            .expect("a line waited for the sink that was held");
        // The write under way is the held one, and is known to be.
        assert!(pump.writing_for().is_some());
        assert!(!pump.flush(Some(Duration::from_millis(50))));
        assert!(taken.lock().unwrap().is_empty());

        let_go(&gate);
        assert!(pump.flush(Some(Duration::from_secs(60))));
        let taken = taken.lock().unwrap();
        // The line the sink held, then what the writer says of it, first.
        assert_eq!(taken[0], ("stderr", "note 0\n".to_owned()));
        let (stream, said) = &taken[1];
        assert_eq!(*stream, "stderr");
        assert!(
            said.starts_with("ntfs2refs: this output was held for "),
            "{said}"
        );
        let shown = taken.len() - 1;
        assert!(shown < LINES, "nothing was given up: {shown}");
        assert!(
            said.contains(&format!(
                " {} line(s) were not shown",
                group((LINES - shown) as u64)
            )),
            "{said}"
        );
        // Progress lines went first: every note is there, in its order and
        // on its stream, and so is the newest progress line.
        let notes: Vec<&(&str, String)> = taken
            .iter()
            .filter(|(_, text)| text.starts_with("note "))
            .collect();
        assert_eq!(notes.len(), LINES / 100);
        for (at, (stream, text)) in notes.iter().enumerate() {
            assert_eq!(text, &format!("note {}\n", at * 100));
            assert_eq!(*stream, if at % 2 == 0 { "stderr" } else { "stdout" });
        }
        let kept: Vec<&String> = taken
            .iter()
            .map(|(_, text)| text)
            .filter(|text| is_live_line(text.trim_end()))
            .collect();
        assert_eq!(kept.last().unwrap().trim_end(), live(LINES - 1));
        // What was kept is in the order it was printed.
        let place = |text: &String| -> usize {
            let text = text.trim_end();
            let number = text.strip_prefix("note ").unwrap_or_else(|| {
                text.split("place extents ")
                    .nth(1)
                    .unwrap()
                    .split(' ')
                    .next()
                    .unwrap()
            });
            number.parse().unwrap()
        };
        let order: Vec<usize> = taken
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != 1)
            .map(|(_, (_, text))| place(text))
            .collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn a_question_waits_to_be_written_and_the_newest_title_is_the_one_set() {
        let (pump, gate, taken) = held(64 * 1024);
        pump.line(false, false, "Convert this partition to ReFS in place?");
        pump.offer(What::Title, "ntfs2refs | 0:01 elapsed");
        pump.offer(What::Title, "ntfs2refs | 0:02 elapsed");
        let (done, asked) = mpsc::channel();
        let asker = Arc::clone(&pump);
        std::thread::spawn(move || {
            asker.ask("> ");
            let _ = done.send(());
        });
        // Whoever asks needs the window: the question is waited for.
        assert!(asked.recv_timeout(Duration::from_millis(200)).is_err());
        let_go(&gate);
        asked
            .recv_timeout(Duration::from_secs(30))
            .expect("the question was never written");
        assert_eq!(
            *taken.lock().unwrap(),
            [
                (
                    "stdout",
                    "Convert this partition to ReFS in place?\n".to_owned()
                ),
                ("title", "ntfs2refs | 0:02 elapsed".to_owned()),
                ("stdout", "> ".to_owned()),
            ]
        );
    }

    #[test]
    fn lines_written_into_a_stream_go_one_by_one_and_the_rest_at_its_end() {
        let (pump, gate, taken) = held(64 * 1024);
        let_go(&gate);
        {
            let mut out = Lines {
                error: false,
                pending: Vec::new(),
                pump: Some(Arc::clone(&pump)),
            };
            write!(out, "{{\"kind\":\"row\"").unwrap();
            writeln!(out, ",\"at\":1}}").unwrap();
            out.write_all(b"second\r\nthird without its end").unwrap();
            out.flush().unwrap();
        }
        assert!(pump.flush(Some(Duration::from_secs(30))));
        let lines: Vec<String> = taken
            .lock()
            .unwrap()
            .iter()
            .map(|(_, text)| text.clone())
            .collect();
        assert_eq!(
            lines,
            [
                "{\"kind\":\"row\",\"at\":1}\n",
                "second\r\n",
                "third without its end\n"
            ]
        );
    }

    #[test]
    fn a_click_starts_no_selection_and_nothing_else_of_the_mode_changes() {
        // A console's usual input mode: processed, line and echo input, the
        // mouse, insert, QuickEdit, extended flags, auto position.
        assert_eq!(without_selection(0x01f7), 0x01b7);
        // Windows ignores the flag without the extended ones beside it.
        assert_eq!(without_selection(0x0047), 0x0087);
        assert_eq!(without_selection(0x01b7), 0x01b7);
    }

    #[test]
    fn a_name_s_control_characters_do_not_reach_the_console_as_commands() {
        // U+009B starts a console command; U+0001 is quoted by a refusal.
        assert_eq!(
            printable("\\r\u{81}\u{9b}2J\u{7f}\u{1}.txt"),
            "\\r\\u0081\\u009b2J\\u007f\\u0001.txt"
        );
        for plain in ["", "one\r\ntwo\tthree", "\u{6587}\u{e9}\u{a0}"] {
            assert!(matches!(printable(plain), std::borrow::Cow::Borrowed(text) if text == plain));
        }
        // A JSON row says the same.
        let row = serde_json::json!({"path": "\\r\u{81}\u{7f}\n"});
        let shown = printable(&row.to_string()).into_owned();
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&shown).unwrap(),
            row
        );
    }

    #[test]
    fn only_a_live_line_is_one() {
        assert!(is_live_line(&live(7)));
        assert!(is_live_line(
            "ntfs2refs | Scanning the MFT: 1,069 of 421,376 records (0%) | 0:06 elapsed"
        ));
        assert!(!is_live_line("Verifying ReFS metadata"));
        assert!(!is_live_line("ntfs2refs: this output was held for 17 h"));
        assert!(!is_live_line("{\"kind\":\"conversion-status-v1\"}"));
    }
}
