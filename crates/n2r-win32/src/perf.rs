//! Where a conversion spends its time.
//!
//! A fixed table of process-wide counters, one per choke point. A [`Scope`]
//! adds one call and its elapsed time; [`add_bytes`] adds data volume and
//! [`add_call`] a call that is not timed.
//! [`phase`] prints what the phase that just ended cost, and [`finish`] prints
//! the totals. Points nest (a freeze check contains disk-state queries), so
//! their times overlap and do not sum to the phase time.
//!
//! The table only observes. It never changes what the converter does.
/// A line of the run's timing on stderr, unless a progress bar holds the
/// console ([`crate::console::prints_timing`]).
macro_rules! timing_line {
    ($($arg:tt)*) => {
        if crate::console::prints_timing() {
            eprintln!($($arg)*);
        }
    };
}

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

macro_rules! points {
    ($($name:ident => $label:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(usize)]
        pub enum Point { $($name),+ }
        const LABELS: &[&str] = &[$($label),+];
    };
}
points! {
    Fence => "freeze check",
    DiskState => "disk state query",
    DetachedRoles => "storage-role check",
    ReadProtection => "read-protection check",
    BackingGuard => "backing-space check",
    RecordReaderOpen => "NTFS record reader open",
    FileFlush => "file flush",
    VolumeFlush => "volume flush",
    FileHash => "working-file hash",
    PageLoad => "metadata page load",
    SourceRecheck => "whole-source re-check",
    SourceFingerprint => "source fingerprint read",
    ShadowMetadataRead => "shadow metadata re-read",
    JournalRead => "journal read-back",
    ArenaRevalidation => "working-file re-validation",
    DeviceRead => "device read",
    // Bytes only: what readers were handed, from the device or from the
    // read-ahead window. Against "device read" it shows what read-ahead costs.
    DeviceReadServed => "device bytes served",
    DeviceWrite => "device write",
    SourceObject => "source object observation",
    SourceNamespace => "source namespace observation",
    ShadowObject => "shadow object observation",
    InlineTail => "stream tails verified on the walk handle",
    ReopenedTail => "stream tails verified after reopening",
    NativeReportSpill => "native report spill",
    ReportBlockToScratch => "native report blocks moved from RAM to scratch",
    ReportBlockInRam => "native report blocks kept in RAM after spilling",
    MetadataBorrowed => "metadata growth using released scratch",
    SortToRam => "temporary merge data reclaimed on disk after transfer to RAM",
    OwnedDirectoryStream => "streamed shadow constructor directory",
    JournalScan => "journal scan",
    TargetCheck => "changed-range check",
    ContentRead => "file content read",
    VolumeWait => "wait for volume",
    VolumeRemoval => "wait for volume removal",
    RecoveryFileOpen => "recovery file reopen",
    // What the passes that work on every core did there, and what they did
    // one object after another because a batch's workspace could not be paid
    // for (or the machine has one core). The first is the threads' time added
    // up, not wall clock.
    AtOnce => "objects at once (thread time)",
    InTurn => "objects in turn",
    SpareBudgetRefusal => "spare reservations refused by the RAM budget",
    SpareHeadroomRefusal => "spare reservations refused to retain mandatory headroom",
    // Of those refused by the RAM budget, the ones that would have fitted
    // had the caches the ledger held been given up: counted only.
    SpareCacheCoveredRefusal => "spare refusals caches would have covered",
    // Calls only: one row of a sorted record store decoded from its text.
    // The rows of every store pass there, down to a few dozen bytes each,
    // and reading the clock at both ends of each would weigh on those: the
    // rows are counted and not timed.
    SourceRowDecode => "source row decode",
    // A device read through an extra read lane of the frozen source, beside
    // the owner's own "device read". Lanes read on their own threads: the
    // time is theirs added up, not wall clock.
    LaneRead => "lane read",
    // Wall time a required writer waited for working storage to come back.
    ScratchWait => "wait for working storage",
    // Rows of a walk written to working storage, and read back from it.
    RowsSpillWrite => "walk rows written to scratch",
    RowsSpillRead => "walk rows read back from scratch",
    // A chunk of a store decoded because the store was not held in memory.
    StoreChunkDecode => "store chunk decode",
    // Temporary RAM asked for instead of working storage, and refused.
    TemporaryRefusal => "temporary RAM refused",
    // A batch that ended before its size because its next object could not
    // be paid for: one call per batch cut short.
    BatchCut => "batches cut short for memory",
    // What one move of the file-placement pass before a conversion
    // (`ntfs_preparation`) is made of: the check of the disk's route (three
    // a move), the file's identity and whole map before and after, the
    // destination's window of the volume bitmap, the space observation and
    // the receipt, the move itself (FSCTL_MOVE_FILE), and the file's flush.
    MoveRoute => "file move: route check",
    MoveMap => "file move: file identity and map",
    MoveWindow => "file move: destination check",
    MoveSpace => "file move: space observation and receipt",
    MoveSubmit => "file move: the move",
    MoveFlush => "file move: flush",
    // Windows' own counts for this process, written as running totals just
    // before every snapshot taken at a phase or step boundary (`sample_os`),
    // so that a phase's line prints what the phase added. Operations are
    // calls and transfers bytes; "other" is every call that is neither a
    // read nor a write (opens, queries, controls).
    PageFaults => "page faults",
    ProcessReads => "process reads",
    ProcessWrites => "process writes",
    ProcessOtherIo => "process other I/O",
    // Calls only, counted in the helpers that make them and not at each
    // call site: files and directories opened or created, information
    // queried of a handle (GetFileInformationByHandleEx, security reads),
    // information set on a handle, device and file-system controls
    // (DeviceIoControl), the file pointer moved before a read, and helper
    // threads started. What a pass asks of Windows, against what it does.
    Opens => "opens",
    Queries => "queries",
    Sets => "sets",
    Controls => "controls",
    Seeks => "seeks",
    ThreadStarts => "thread starts",
    // Time a thread of a byte mover was blocked on one side of its bounded
    // channel ([`wait`]): the threads' time added up, not wall clock. A side
    // that waits a long time is the faster one; the other sets the pace.
    // The capture's read lanes waiting for a free buffer or for room for
    // what they read, and the comparison waiting for a lane's next chunk.
    CaptureLaneSendWait => "capture lane send wait",
    CaptureTakeWait => "capture take wait",
    // The capture waiting for a comparison worker's answer for the next
    // chunk, and for room to hand a worker the next one.
    CaptureCompareWait => "capture compare wait",
    CaptureCompareSendWait => "capture compare send wait",
    // The journal's source reads: its lanes waiting for room, and the
    // journal waiting for the source bytes of its next rows.
    JournalSourceLaneWait => "journal source lane send wait",
    JournalSourceWait => "journal source wait",
    // A reader waiting for a digest worker to take its bytes or to give a
    // buffer back.
    JournalDigestWait => "journal digest wait",
    // The apply's writer waiting for the next staged write, and its reader
    // waiting for the writer to take one or to give a buffer back.
    ApplyWriterWait => "apply writer wait",
    ApplyReaderWait => "apply reader wait",
    // The process's processor time, as Windows counts it, written as running
    // totals at the same boundaries as the counts above: the time is all
    // threads' added up, and the calls are the times it was read.
    UserCpu => "user CPU",
    KernelCpu => "kernel CPU",
    UserInput => "waiting for a confirmation",
    IndexProbe => "checked directory lookups",
    IndexFallback => "full directory searches",
    ImageCopy => "image bytes copied",
    ImageClone => "image bytes cloned",
    ImageVerify => "image bytes verified",
}
const COUNT: usize = LABELS.len();

/// The points of the `threads:` line, in its order.
const THREAD_POINTS: [Point; 11] = [
    Point::CaptureLaneSendWait,
    Point::CaptureTakeWait,
    Point::CaptureCompareWait,
    Point::CaptureCompareSendWait,
    Point::JournalSourceLaneWait,
    Point::JournalSourceWait,
    Point::JournalDigestWait,
    Point::ApplyWriterWait,
    Point::ApplyReaderWait,
    Point::UserCpu,
    Point::KernelCpu,
];

static CALLS: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
static NANOS: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
static BYTES: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];

type Row = (u64, u64, u64);
struct Current {
    name: String,
    started: Instant,
    at_start: [Row; COUNT],
}
static CURRENT: Mutex<Option<Current>> = Mutex::new(None);
static PROCESS_START: Mutex<Option<Instant>> = Mutex::new(None);
static SAMPLED_HANDLES: AtomicU64 = AtomicU64::new(0);

/// Adds one call and the time until it is dropped.
pub struct Scope {
    point: Point,
    started: Instant,
}
impl Drop for Scope {
    fn drop(&mut self) {
        let index = self.point as usize;
        CALLS[index].fetch_add(1, Relaxed);
        NANOS[index].fetch_add(self.started.elapsed().as_nanos() as u64, Relaxed);
    }
}

pub fn scope(point: Point) -> Scope {
    Scope {
        point,
        started: Instant::now(),
    }
}

/// Time a thread is blocked on a channel, under one of the wait points:
/// one call, and the time until the returned scope is dropped.
pub fn wait(point: Point) -> Scope {
    scope(point)
}

/// `blocking()` timed under the wait point `point`: for a receive or a send
/// that is an expression of its own (`let Ok(x) = waited(..) else {..}`).
pub fn waited<T>(point: Point, blocking: impl FnOnce() -> T) -> T {
    let _waiting = wait(point);
    blocking()
}

pub fn add_bytes(point: Point, bytes: u64) {
    BYTES[point as usize].fetch_add(bytes, Relaxed);
}

/// Adds one call to `point` without its time: for something done so often,
/// and each time so briefly, that a [`Scope`] around it would weigh on what
/// it measures.
pub fn add_call(point: Point) {
    CALLS[point as usize].fetch_add(1, Relaxed);
}

/// Adds time to `point` without a call: the part of a pass that serves many
/// objects at once (a batch observed on helper threads), so that the point's
/// calls still count objects and its time is still the calling thread's.
pub fn add_time(point: Point, elapsed: std::time::Duration) {
    NANOS[point as usize].fetch_add(elapsed.as_nanos() as u64, Relaxed);
}

/// `sync_all`, with its time recorded under `point`.
pub fn flush(point: Point, file: &std::fs::File) -> std::io::Result<()> {
    let _timed = scope(point);
    file.sync_all()
}

/// What a 32-bit counter that may have wrapped added since `last`.
fn wrapped_delta(last: u32, now: u32) -> u64 {
    u64::from(now.wrapping_sub(last))
}

/// The page fault count last read from Windows: a 32-bit count that wraps,
/// so its running total is kept here as the sum of what each reading added.
/// The lock also makes the readings and the totals move together, so that a
/// total never goes down between two snapshots.
static OS_LAST_FAULTS: Mutex<u32> = Mutex::new(0);

/// The process's page faults, from Windows.
fn page_fault_count() -> Option<u32> {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: the pseudo-handle of this process and an initialized structure
    // whose size is given in `cb`.
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0).then_some(counters.PageFaultCount)
}

/// Writes Windows' counts for this process into their points, as running
/// totals, and returns the totals of reads, writes, other operations and
/// page faults. OS calls are made at phase and step boundaries only. A
/// count Windows does not give is left where it was.
fn sample_os() -> [u64; 4] {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
        let mut handles = 0;
        // SAFETY: the current process pseudo-handle and an initialized DWORD.
        if unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut handles) } != 0 {
            SAMPLED_HANDLES.fetch_max(u64::from(handles), Relaxed);
        }
    }
    let mut last_faults = OS_LAST_FAULTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(faults) = page_fault_count() {
        CALLS[Point::PageFaults as usize].fetch_add(wrapped_delta(*last_faults, faults), Relaxed);
        *last_faults = faults;
    }
    if let Ok(process) = crate::process_io::snapshot() {
        for (point, calls, bytes) in [
            (
                Point::ProcessReads,
                process.read_operation_count,
                process.read_transfer_bytes,
            ),
            (
                Point::ProcessWrites,
                process.write_operation_count,
                process.write_transfer_bytes,
            ),
            (
                Point::ProcessOtherIo,
                process.other_operation_count,
                process.other_transfer_bytes,
            ),
        ] {
            CALLS[point as usize].fetch_max(calls, Relaxed);
            BYTES[point as usize].fetch_max(bytes, Relaxed);
        }
        // Windows counts processor time in units of 100 ns.
        for (point, units) in [
            (Point::UserCpu, process.user_time_100ns),
            (Point::KernelCpu, process.kernel_time_100ns),
        ] {
            CALLS[point as usize].fetch_add(1, Relaxed);
            NANOS[point as usize].fetch_max(units.saturating_mul(100), Relaxed);
        }
    }
    [
        Point::ProcessReads,
        Point::ProcessWrites,
        Point::ProcessOtherIo,
        Point::PageFaults,
    ]
    .map(|point| CALLS[point as usize].load(Relaxed))
}

fn snapshot() -> [Row; COUNT] {
    std::array::from_fn(|index| {
        (
            CALLS[index].load(Relaxed),
            NANOS[index].load(Relaxed),
            BYTES[index].load(Relaxed),
        )
    })
}

fn line(name: &str, seconds: f64, from: &[Row; COUNT], to: &[Row; COUNT]) -> String {
    let mut rows: Vec<(usize, Row)> = (0..COUNT)
        .map(|index| {
            (
                index,
                (
                    to[index].0.saturating_sub(from[index].0),
                    to[index].1.saturating_sub(from[index].1),
                    to[index].2.saturating_sub(from[index].2),
                ),
            )
        })
        .filter(|(_, row)| row.0 > 0 || row.2 > 0)
        .collect();
    rows.sort_by_key(|(_, row)| std::cmp::Reverse(row.1));
    let mut text = format!("timing: {name} {seconds:.1}s");
    for (index, (calls, nanos, bytes)) in rows {
        text.push_str(&format!(
            " | {} {:.1}s x{calls}",
            LABELS[index],
            nanos as f64 / 1e9
        ));
        if bytes > 0 {
            text.push_str(&format!(" {:.2} GiB", bytes as f64 / (1u64 << 30) as f64));
        }
    }
    text
}

/// Reads, writes, other operations and page faults: what `sample_os` gives.
type Ops = [u64; 4];

fn ops_between(from: Ops, to: Ops) -> Ops {
    std::array::from_fn(|index| to[index].saturating_sub(from[index]))
}

fn ops_add(total: Ops, more: Ops) -> Ops {
    std::array::from_fn(|index| total[index].saturating_add(more[index]))
}

/// The `threads:` line of a phase: how long the byte movers' threads were
/// blocked on each side of their channels, and the processor time the
/// process used. Nothing when none of it moved.
fn threads_line(name: &str, from: &[Row; COUNT], to: &[Row; COUNT]) -> Option<String> {
    let mut text = format!("threads: {name}");
    let mut any = false;
    for point in THREAD_POINTS {
        let index = point as usize;
        let calls = to[index].0.saturating_sub(from[index].0);
        let nanos = to[index].1.saturating_sub(from[index].1);
        if calls == 0 && nanos == 0 {
            continue;
        }
        any = true;
        text.push_str(&format!(
            " | {} {:.1}s x{calls}",
            LABELS[index],
            nanos as f64 / 1e9
        ));
    }
    any.then_some(text)
}

/// The stores whose pages are read: one entry for each 8-byte purpose tag a
/// metadata page file carries, the last for every purpose beyond the others.
const PURPOSE_SLOTS: usize = 32;
const OTHER_PURPOSES: [u8; 8] = *b"(others)";
struct PageLoads {
    entries: [([u8; 8], u64, u64); PURPOSE_SLOTS],
    used: usize,
}
static PAGE_LOADS: Mutex<PageLoads> = Mutex::new(PageLoads {
    entries: [([0; 8], 0, 0); PURPOSE_SLOTS],
    used: 0,
});

/// A page of `bytes` was loaded from a metadata page file of `purpose`.
/// Takes a lock: for a page load, which costs a read and a check of the
/// page, not for anything done per record.
pub fn add_page_load(purpose: [u8; 8], bytes: u64) {
    let mut loads = PAGE_LOADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    add_to_page_loads(&mut loads, purpose, bytes);
}

fn add_to_page_loads(loads: &mut PageLoads, purpose: [u8; 8], bytes: u64) {
    let used = loads.used;
    let slot = match loads.entries[..used]
        .iter()
        .position(|(known, _, _)| *known == purpose)
    {
        Some(slot) => slot,
        None if used < PURPOSE_SLOTS - 1 => {
            loads.entries[used] = (purpose, 0, 0);
            loads.used += 1;
            used
        }
        None => {
            if used < PURPOSE_SLOTS {
                loads.entries[used] = (OTHER_PURPOSES, 0, 0);
                loads.used += 1;
            }
            PURPOSE_SLOTS - 1
        }
    };
    let (_, calls, total) = &mut loads.entries[slot];
    *calls = calls.saturating_add(1);
    *total = total.saturating_add(bytes);
}

/// A purpose tag as text for a line: printable ASCII, with what is not (and
/// the separator of the line's items) shown as a dot, and the padding off.
fn purpose_text(purpose: &[u8; 8]) -> String {
    let end = purpose
        .iter()
        .rposition(|byte| *byte != 0 && *byte != b' ')
        .map_or(0, |last| last + 1);
    purpose[..end]
        .iter()
        .map(|&byte| {
            if byte.is_ascii_graphic() && byte != b'|' {
                byte as char
            } else {
                '.'
            }
        })
        .collect()
}

/// Forgets the page loads counted so far.
fn clear_page_loads() {
    PAGE_LOADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .used = 0;
}

/// The `page-loads:` line of a phase, from the loads since the last one,
/// which it clears: the stores read the most bytes of first.
fn page_loads_line(name: &str) -> Option<String> {
    let mut loads = PAGE_LOADS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let used = loads.used;
    let mut entries = loads.entries[..used].to_vec();
    loads.used = 0;
    drop(loads);
    entries.retain(|(_, calls, _)| *calls > 0);
    if entries.is_empty() {
        return None;
    }
    entries.sort_by_key(|(_, _, bytes)| std::cmp::Reverse(*bytes));
    let mut text = format!("page-loads: {name}");
    for (purpose, calls, bytes) in entries {
        text.push_str(&format!(
            " | {} x{calls} {:.2} GiB",
            purpose_text(&purpose),
            bytes as f64 / (1u64 << 30) as f64
        ));
    }
    Some(text)
}

/// Prints the lines of a phase that ended with the counters at `now`.
fn print_phase(previous: &Current, now: &[Row; COUNT]) {
    timing_line!(
        "{}",
        line(
            &previous.name,
            previous.started.elapsed().as_secs_f64(),
            &previous.at_start,
            now
        )
    );
    if let Some(threads) = threads_line(&previous.name, &previous.at_start, now) {
        timing_line!("{threads}");
    }
    if let Some(loads) = page_loads_line(&previous.name) {
        timing_line!("{loads}");
    }
}

struct Steps {
    // The running step, when it started and the process's operation counts
    // then.
    current: Option<(&'static str, Instant, Ops)>,
    done: Vec<(&'static str, f64, Ops)>,
    // What each step of the phase could not do without at its highest, and
    // what held it then.
    memory: Vec<(&'static str, u64, String)>,
}
static STEPS: Mutex<Steps> = Mutex::new(Steps {
    current: None,
    done: Vec::new(),
    memory: Vec::new(),
});
// The same for the step that is running: its highest level, and the level
// its holders were last written down at with what they were.
static STEP_NEEDED_PEAK: AtomicU64 = AtomicU64::new(0);
static STEP_HOLDERS: Mutex<(u64, String)> = Mutex::new((0, String::new()));
static STEP_HOLDERS_DESCRIBED: AtomicU64 = AtomicU64::new(0);

/// Ends the running step's memory record and files it under its name.
fn end_step_memory(steps: &mut Steps, name: &'static str) {
    let peak = STEP_NEEDED_PEAK.swap(0, Relaxed);
    STEP_HOLDERS_DESCRIBED.store(0, Relaxed);
    let holders = STEP_HOLDERS
        .lock()
        .map(|mut holders| std::mem::take(&mut *holders).1)
        .unwrap_or_default();
    file_step_memory(&mut steps.memory, name, peak, holders);
}

/// Files what a step could not do without under its name: the highest
/// level where a step runs more than once, and nothing for a step that
/// reserved nothing.
fn file_step_memory(
    memory: &mut Vec<(&'static str, u64, String)>,
    name: &'static str,
    peak: u64,
    holders: String,
) {
    if peak == 0 {
        return;
    }
    match memory.iter_mut().find(|(done, _, _)| *done == name) {
        Some((_, highest, held)) if *highest < peak => (*highest, *held) = (peak, holders),
        Some(_) => {}
        None => memory.push((name, peak, holders)),
    }
}

/// What a run's working storage holds at a step boundary: the shadow's
/// backing file as allocated, the run folder's other files, and what is
/// free on the working volume, in bytes.
pub struct StorageSample {
    /// The shadow disk's allocated bytes in each tenth of it, where it says.
    pub shadow_tenths: Option<[u64; 10]>,
    pub shadow_allocated: u64,
    pub run_files: u64,
    pub volume_free: u64,
}

type StorageProbe = Box<dyn Fn() -> Option<StorageSample> + Send + Sync>;
static STORAGE_PROBE: Mutex<Option<StorageProbe>> = Mutex::new(None);

/// Has every step and phase boundary print a `working-storage:` line from
/// `probe` (where the timing lines are printed): where a run's working
/// storage goes, step by step.
pub fn set_storage_probe(probe: StorageProbe) {
    *STORAGE_PROBE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(probe);
}

static SHADOW_RELEASED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The shadow's image is given up: whoever samples it lets go of it.
pub fn note_shadow_released() {
    SHADOW_RELEASED.store(true, std::sync::atomic::Ordering::SeqCst);
    // The probe lets go when it next samples: now, not at the next step
    // (lab nz31-release: the image's file was still held when it was
    // deleted, and its space did not come back).
    if let Some(probe) = STORAGE_PROBE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .as_ref()
    {
        let _ = probe();
    }
}

/// Whether `note_shadow_released` was called.
pub fn shadow_is_released() -> bool {
    SHADOW_RELEASED.load(std::sync::atomic::Ordering::SeqCst)
}

/// One line beside the timing lines, where they are printed.
pub fn print_line(line: &str) {
    if crate::console::prints_timing() {
        timing_line!("{line}");
    }
}

/// The command clock starts before CLI parsing. Unlike the existing phase
/// clock it includes online inspection, NTFS moves and final cleanup.
/// Counters are process-wide. A restart starts a separate process and job.
pub fn finish_job(started: Instant, route: &str, exit: u8) {
    if !crate::console::prints_timing() {
        return;
    }
    sample_os();
    let row = job_row(started.elapsed(), route, exit, &snapshot());
    timing_line!("timing-job: {row}");
}

fn job_row(
    elapsed: std::time::Duration,
    route: &str,
    exit: u8,
    totals: &[Row; COUNT],
) -> serde_json::Value {
    let calls = |point: Point| totals[point as usize].0;
    let nanos = |point: Point| totals[point as usize].1;
    let bytes = |point: Point| totals[point as usize].2;
    let waiting = std::time::Duration::from_nanos(nanos(Point::UserInput)).min(elapsed);
    let peaks = process_peaks();
    serde_json::json!({
        "schema_version": 1, "route":route, "exit":exit,
        "elapsed_seconds": elapsed.as_secs_f64(),
        "user_wait_seconds": waiting.as_secs_f64(),
        "active_seconds": (elapsed - waiting).as_secs_f64(),
        "process_read_bytes": bytes(Point::ProcessReads),
        "process_write_bytes": bytes(Point::ProcessWrites),
        "device_read_bytes": bytes(Point::DeviceRead).saturating_add(bytes(Point::LaneRead)),
        "device_write_bytes": bytes(Point::DeviceWrite),
        "logical_read_bytes": bytes(Point::ContentRead),
        "page_loads": calls(Point::PageLoad),
        "page_bytes": bytes(Point::PageLoad),
        "row_decodes": calls(Point::SourceRowDecode),
        "directory_lookups": calls(Point::IndexProbe),
        "full_directory_searches": calls(Point::IndexFallback),
        "inline_tails": calls(Point::InlineTail),
        "reopened_tails": calls(Point::ReopenedTail),
        "parallel_objects": calls(Point::AtOnce),
        "serial_objects": calls(Point::InTurn),
        "batch_cuts": calls(Point::BatchCut),
        "evictions": crate::evict::times_given_up(),
        "peak_sampled_handles": SAMPLED_HANDLES.load(Relaxed),
        "peak_reservations_bytes": LEDGER_PEAK.load(Relaxed),
        "peak_required_bytes": LEDGER_NEEDED_PEAK.load(Relaxed),
        "peak_working_set_bytes": peaks.map(|p| p.0),
        "peak_private_bytes": peaks.map(|p| p.1),
        "image_copy_bytes": bytes(Point::ImageCopy),
        "image_clone_bytes": bytes(Point::ImageClone),
        "image_verify_bytes": bytes(Point::ImageVerify),
    })
}

fn sample_storage(at: &str) {
    if !crate::console::prints_timing() {
        return;
    }
    let probe = STORAGE_PROBE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(sample) = probe.as_ref().and_then(|probe| probe()) else {
        return;
    };
    let gb = |bytes: u64| bytes as f64 / 1e9;
    timing_line!(
        "working-storage: {at} | shadow {:.2} GB | run files {:.2} GB | free {:.2} GB",
        gb(sample.shadow_allocated),
        gb(sample.run_files),
        gb(sample.volume_free)
    );
    if let Some(tenths) = sample.shadow_tenths {
        let parts: Vec<String> = tenths
            .iter()
            .map(|bytes| format!("{:.2}", gb(*bytes)))
            .collect();
        timing_line!(
            "shadow-blocks: {at} | GB allocated in each tenth of the disk: {}",
            parts.join(" ")
        );
    }
}

/// Starts a named step inside the current phase; the previous step ends.
/// For the handful of large steps of a phase, not for anything per object.
pub fn step(name: &'static str) {
    sample_storage(name);
    crate::console::step(name);
    crate::stack_sampler::note_step(name);
    let ops = sample_os();
    let mut steps = STEPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    end_step(&mut steps, ops);
    steps.current = Some((name, Instant::now(), ops));
}

/// Ends the running step, if there is one, and adds its time and operations
/// to those of earlier runs of a step of that name.
fn end_step(steps: &mut Steps, ops: Ops) {
    if let Some((previous, started, ops_at_start)) = steps.current.take() {
        let seconds = started.elapsed().as_secs_f64();
        let added = ops_between(ops_at_start, ops);
        match steps.done.iter_mut().find(|(done, _, _)| *done == previous) {
            Some((_, total, total_ops)) => {
                *total += seconds;
                *total_ops = ops_add(*total_ops, added);
            }
            None => steps.done.push((previous, seconds, added)),
        }
        end_step_memory(steps, previous);
    }
}

/// The `ops-steps:` line: what each step had Windows do, read off the
/// process's own counts at the step boundaries.
fn ops_steps_line(phase: &str, done: &[(&'static str, f64, Ops)]) -> String {
    let mut text = format!("ops-steps: {phase}");
    for (name, _, [reads, writes, other, faults]) in done {
        text.push_str(&format!(" | {name} r{reads} w{writes} o{other} pf{faults}"));
    }
    text
}

/// Ends the current step and prints every step of the phase that just ended.
/// `ops` are the process's operation counts at the phase's end.
fn finish_steps(phase: &str, ops: Ops) {
    let mut steps = STEPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    end_step(&mut steps, ops);
    if steps.done.is_empty() {
        return;
    }
    let done = std::mem::take(&mut steps.done);
    let mut text = format!("timing-steps: {phase}");
    for (name, seconds, _) in &done {
        text.push_str(&format!(" | {name} {seconds:.1}s"));
    }
    timing_line!("{text}");
    timing_line!("{}", ops_steps_line(phase, &done));
    // What the steps could not do without, for those that held a sixteenth
    // of the ledger or more, each with its three largest reservations:
    // where a volume's memory goes, step by step, and not only at the one
    // moment the whole run peaked.
    let floor = LEDGER_LIMIT.load(Relaxed) / 16;
    let mut text = String::new();
    // The live ceiling the machine allowed at its lowest and highest in the
    // phase, and the largest single request the run could not do without.
    let low = CEILING_LOW.swap(u64::MAX, Relaxed);
    let high = CEILING_HIGH.swap(0, Relaxed);
    let largest = LARGEST_NEEDED.swap(0, Relaxed);
    if high != 0 {
        text.push_str(&format!(
            " | live ceiling {}..{} MiB",
            low.min(high) >> 20,
            high >> 20
        ));
    }
    if largest != 0 {
        text.push_str(&format!(" | largest single request {} MiB", largest >> 20));
    }
    for (name, peak, holders) in steps.memory.drain(..) {
        if peak >= floor.max(1) {
            let largest: Vec<&str> = holders.split(", ").take(3).collect();
            text.push_str(&format!(
                " | {name} {} MiB ({})",
                peak >> 20,
                largest.join(", ")
            ));
        }
    }
    if !text.is_empty() {
        timing_line!("memory-steps: {phase}{text}");
    }
}

/// Work done before the first phase, which is not part of the conversion's
/// total: the inspection of a data volume before it is converted.
static PREPHASE: Mutex<Option<Current>> = Mutex::new(None);

/// Ends the pre-phase it was returned for when dropped ([`end_prephase`]).
#[must_use = "the pre-phase ends when this is dropped"]
pub struct Prephase(());
impl Drop for Prephase {
    fn drop(&mut self) {
        end_prephase();
    }
}

/// Starts a named pre-phase: work before the conversion's first [`phase`],
/// printed under its own `timing:` line (and `threads:`, `timing-steps:`
/// lines as a phase's) when it ends, but not counted in the run's TOTAL,
/// whose clock starts with the first phase. Nothing while a phase or
/// another pre-phase runs.
pub fn prephase(name: &str) -> Prephase {
    let running = CURRENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_some();
    let mut prephase = PREPHASE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !running && prephase.is_none() {
        crate::console::prephase(name);
        crate::stack_sampler::note_phase(name);
        sample_os();
        clear_page_loads();
        *prephase = Some(Current {
            name: name.to_owned(),
            started: Instant::now(),
            at_start: snapshot(),
        });
    }
    Prephase(())
}

/// Ends the running pre-phase, if there is one, and prints what it cost.
pub fn end_prephase() {
    let previous = PREPHASE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(previous) = previous {
        let ops = sample_os();
        print_phase(&previous, &snapshot());
        finish_steps(&previous.name, ops);
    }
}

/// Starts a named phase and prints what the previous one cost.
pub fn phase(name: &str) {
    sample_storage(name);
    crate::console::phase(name);
    end_prephase();
    crate::stack_sampler::note_phase(name);
    let ops = sample_os();
    let now = snapshot();
    PROCESS_START
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get_or_insert_with(Instant::now);
    let mut current = CURRENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(previous) = current.take() {
        print_phase(&previous, &now);
        finish_steps(&previous.name, ops);
    } else {
        // Page loads count from the start of the first phase, as the other
        // points do from its snapshot.
        clear_page_loads();
    }
    *current = Some(Current {
        name: name.to_owned(),
        started: Instant::now(),
        at_start: now,
    });
}

static LEDGER_PEAK: AtomicU64 = AtomicU64::new(0);
static LEDGER_LIMIT: AtomicU64 = AtomicU64::new(0);
static LEDGER_NEEDED_PEAK: AtomicU64 = AtomicU64::new(0);
// What held the ledger's memory when the needed peak was last written down,
// and the level it was written down at.
static LEDGER_HOLDERS: Mutex<(u64, String)> = Mutex::new((0, String::new()));
static LEDGER_HOLDERS_DESCRIBED: AtomicU64 = AtomicU64::new(0);

/// What a run's memory ledger holds after a reservation, and what it may
/// hold: the highest level is printed with the totals, so that what a
/// volume takes of the ledger can be read off a run.
///
/// A run has more than one ledger, one after another (the preparation's,
/// then the finalization's), each with the limit the free memory gave it
/// when it was made. The limit printed is the one of the ledger that
/// reached the peak: printed with the last ledger's limit, a peak in the
/// preparation read as more than the run may hold (#149).
///
/// `needed` is the part of `held` that the conversion could not do without:
/// not the optional caches and not the spare memory of batches, both of
/// which a ledger grants only while it has room. Its highest level is what
/// a volume takes of a machine's memory (#129), and it is printed beside
/// the peak. The answer says whether the caller should now say what holds
/// the memory ([`note_ledger_holders`]): when the needed peak has grown by a
/// sixty-fourth of the limit since that was last written down, so that a
/// run pays for at most sixty-four descriptions a ledger.
pub fn note_ledger(held: u64, needed: u64, limit: u64) -> bool {
    LEDGER_NOW.0.store(held, Relaxed);
    LEDGER_NOW.1.store(needed, Relaxed);
    if LEDGER_PEAK.fetch_max(held, Relaxed) < held {
        LEDGER_LIMIT.store(limit, Relaxed);
    }
    // The running step's own highest level, and the run's. Lock-free on the
    // fast path (called under ArtifactArena's mutex on every reservation).
    let step_due = STEP_NEEDED_PEAK.fetch_max(needed, Relaxed) < needed
        && holders_due(needed, STEP_HOLDERS_DESCRIBED.load(Relaxed), limit);
    if LEDGER_NEEDED_PEAK.fetch_max(needed, Relaxed) >= needed {
        return step_due;
    }
    step_due || holders_due(needed, LEDGER_HOLDERS_DESCRIBED.load(Relaxed), limit)
}

fn holders_due(needed: u64, described: u64, limit: u64) -> bool {
    described
        .checked_add((limit / 64).max(1))
        .is_some_and(|due| needed >= due)
}

static CEILING_LOW: AtomicU64 = AtomicU64::new(u64::MAX);
static CEILING_HIGH: AtomicU64 = AtomicU64::new(0);
static LARGEST_NEEDED: AtomicU64 = AtomicU64::new(0);

/// The ceiling a sample of the machine allowed the ledger (what it holds and
/// what Windows has available beyond what is kept free). At most a few times
/// a second.
pub fn note_ceiling(bytes: u64) {
    CEILING_LOW.fetch_min(bytes, Relaxed);
    CEILING_HIGH.fetch_max(bytes, Relaxed);
}

/// A single reservation the run could not do without was asked for.
pub fn note_needed_request(bytes: u64) {
    LARGEST_NEEDED.fetch_max(bytes, Relaxed);
}

/// How far a run that fits itself to the machine went beyond the memory it
/// set aside when it started, at the most.
static BEYOND_BUDGET: AtomicU64 = AtomicU64::new(0);

/// The ledger let what the run cannot do without go this far beyond its
/// budget (`ArtifactArena::go_beyond_budget`).
pub fn note_beyond_budget(bytes: u64) {
    BEYOND_BUDGET.fetch_max(bytes, Relaxed);
}

/// What held a ledger's memory when what the run could not do without stood
/// at `needed`: printed with the totals, so that a run says what a volume's
/// memory went to and not only how much it was.
pub fn note_ledger_holders(needed: u64, holders: String) {
    if let Ok(mut described) = STEP_HOLDERS.lock()
        && needed > described.0
    {
        *described = (needed, holders.clone());
        STEP_HOLDERS_DESCRIBED.store(needed, Relaxed);
    }
    if let Ok(mut described) = LEDGER_HOLDERS.lock()
        && needed > described.0
        && needed >= LEDGER_NEEDED_PEAK.load(Relaxed)
    {
        *described = (needed, holders);
        LEDGER_HOLDERS_DESCRIBED.store(needed, Relaxed);
    }
}

/// What the ledger holds and needs at this moment.
static LEDGER_NOW: (AtomicU64, AtomicU64) = (AtomicU64::new(0), AtomicU64::new(0));

/// What holds the run's memory so far, for a run that is ended from
/// outside and never reaches [`finish`]: written with the interim profile.
pub fn interim_memory() {
    let peak = LEDGER_PEAK.load(Relaxed);
    if peak == 0 {
        return;
    }
    let step = STEP_HOLDERS
        .lock()
        .map(|holders| format!("{} MiB: {}", holders.0 >> 20, holders.1))
        .unwrap_or_default();
    timing_line!(
        "memory-so-far: reservations peaked at {} MiB with {} MiB set aside at the start; needed at most {} MiB; in this step {}; {} caches given up",
        peak >> 20,
        LEDGER_LIMIT.load(Relaxed) >> 20,
        LEDGER_NEEDED_PEAK.load(Relaxed) >> 20,
        step,
        crate::evict::times_given_up()
    );
    timing_line!(
        "memory-now: reservations hold {} MiB, of which {} MiB are needed",
        LEDGER_NOW.0.load(Relaxed) >> 20,
        LEDGER_NOW.1.load(Relaxed) >> 20
    );
}

/// The process's own peaks, as Windows counts them: working set and private
/// (committed) memory, in bytes. What a user compares with their machine.
fn process_peaks() -> Option<(u64, u64)> {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: the pseudo-handle of this process and an initialized structure
    // whose size is given in `cb`.
    let ok = unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    (ok != 0).then_some((
        counters.PeakWorkingSetSize as u64,
        counters.PeakPagefileUsage as u64,
    ))
}

/// The summary of a run's memory (#167). What the run set aside at its start
/// is a ceiling only under `--memory-limit`; a run that fits itself to the
/// machine may hold more while memory is free, so it is called a starting
/// share there, and the caches (what the reservations held beyond what the
/// run could not do without) are named as what it gives back.
fn memory_line(
    limit: u64,
    peak: u64,
    needed: u64,
    fits_the_machine: bool,
    process: Option<(u64, u64)>,
) -> String {
    let set_aside = if fits_the_machine {
        "a starting share: the run fits itself to the machine and may hold more while memory is free"
    } else {
        "its ceiling"
    };
    let mut line = format!(
        "memory: the run set aside {} MiB at its start ({set_aside}); its reservations peaked at {} MiB, of which {} MiB it could not do without and the rest caches it gives back when memory is short",
        limit >> 20,
        peak >> 20,
        needed.min(peak) >> 20
    );
    if let Some((working_set, private)) = process {
        line.push_str(&format!(
            "; the process itself peaked at {} MiB of working set and {} MiB of private memory",
            working_set >> 20,
            private >> 20
        ));
    }
    line
}

/// Prints the last phase and the totals. Safe to call more than once.
pub fn finish() {
    crate::stack_sampler::finish();
    end_prephase();
    let ops = sample_os();
    let now = snapshot();
    let previous = CURRENT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(previous) = previous {
        print_phase(&previous, &now);
        finish_steps(&previous.name, ops);
    }
    let started = PROCESS_START
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    if let Some(started) = started {
        timing_line!(
            "{}",
            line(
                "TOTAL",
                started.elapsed().as_secs_f64(),
                &[(0, 0, 0); COUNT],
                &now
            )
        );
        let peak = LEDGER_PEAK.load(Relaxed);
        if peak != 0 {
            timing_line!(
                "{}",
                memory_line(
                    LEDGER_LIMIT.load(Relaxed),
                    peak,
                    LEDGER_NEEDED_PEAK.load(Relaxed),
                    crate::resource_native::memory_fits_the_machine(),
                    process_peaks()
                )
            );
            let beyond = BEYOND_BUDGET.load(Relaxed);
            if beyond != 0 {
                timing_line!(
                    "memory-beyond: the run went on with {} MiB beyond what it set aside, which Windows could still give from the page file",
                    beyond >> 20
                );
            }
            if let Ok(holders) = LEDGER_HOLDERS.lock()
                && !holders.1.is_empty()
            {
                timing_line!(
                    "memory-held: with {} MiB needed, the largest reservations were {}",
                    holders.0 >> 20,
                    holders.1
                );
            }
            let given_up = crate::evict::times_given_up();
            if given_up != 0 {
                timing_line!(
                    "memory-caches: memory was short, and the run gave up {given_up} of the caches it holds only to go faster, those used longest ago first"
                );
            }
            let last_resort = crate::evict::times_last_resort();
            if last_resort != 0 {
                timing_line!(
                    "memory-last-resort: {last_resort} times a reservation the run needed found no room until rows it held went to working storage"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn whole_job_seconds_include_setup_and_cleanup_and_exclude_only_the_question() {
        let mut counts = [(0, 0, 0); super::COUNT];
        counts[super::Point::UserInput as usize] = (2, 2_500_000_000, 0);
        counts[super::Point::DeviceRead as usize] = (1, 0, 4096);
        counts[super::Point::LaneRead as usize] = (1, 0, 8192);
        let row = super::job_row(std::time::Duration::from_secs(10), "drive", 3, &counts);
        assert_eq!(row["elapsed_seconds"], 10.0);
        assert_eq!(row["active_seconds"], 7.5);
        assert_eq!(row["user_wait_seconds"], 2.5);
        assert_eq!(row["exit"], 3);
        assert_eq!(row["device_read_bytes"], 12288);
        let short = super::job_row(std::time::Duration::ZERO, "check", 1, &counts);
        assert_eq!(short["active_seconds"], 0.0);
    }
    use super::*;

    /// A fitted run's set-aside share is not called a ceiling, and the line
    /// says what of the peak were caches and what the process took (#167).
    #[test]
    fn the_memory_line_does_not_read_as_an_overrun() {
        let fitted = memory_line(
            6148 << 20,
            16589 << 20,
            3149 << 20,
            true,
            Some((739 << 20, 900 << 20)),
        );
        assert!(
            fitted.contains("set aside 6148 MiB at its start (a starting share"),
            "{fitted}"
        );
        assert!(
            fitted.contains("peaked at 16589 MiB, of which 3149 MiB it could not do without"),
            "{fitted}"
        );
        assert!(
            fitted.contains("739 MiB of working set and 900 MiB of private memory"),
            "{fitted}"
        );
        assert!(!fitted.contains("may hold;"), "{fitted}");
        let limited = memory_line(1240 << 20, 1000 << 20, 664 << 20, false, None);
        assert!(
            limited.contains("(its ceiling)") && !limited.contains("process itself"),
            "{limited}"
        );
    }

    /// What holds a ledger's memory is written down as what the run needs
    /// grows, a sixty-fourth of the limit at a time, and not at every
    /// reservation.
    #[test]
    fn the_holders_of_a_ledger_are_described_a_sixty_fourth_at_a_time() {
        const LIMIT: u64 = 64 << 20;
        assert!(!holders_due((1 << 20) - 1, 0, LIMIT));
        assert!(holders_due(1 << 20, 0, LIMIT), "the first sixty-fourth");
        assert!(!holders_due((2 << 20) - 1, 1 << 20, LIMIT));
        assert!(holders_due(2 << 20, 1 << 20, LIMIT));
        // A ledger smaller than sixty-four bytes still moves on.
        assert!(holders_due(1, 0, 10) && !holders_due(1, 1, 10));
        // Nothing was written down yet and the holders cannot be read.
        assert!(!holders_due(u64::MAX, u64::MAX, LIMIT));
    }

    #[test]
    fn a_step_is_filed_with_the_most_it_could_not_do_without() {
        let mut memory = Vec::new();
        file_step_memory(&mut memory, "walk", 300, "300 at a".into());
        file_step_memory(&mut memory, "place", 0, String::new());
        file_step_memory(&mut memory, "apply", 100, "100 at b".into());
        // A step that runs again keeps its highest level and what held it.
        file_step_memory(&mut memory, "walk", 200, "200 at c".into());
        file_step_memory(&mut memory, "apply", 500, "500 at d".into());
        assert_eq!(
            memory,
            [
                ("walk", 300, "300 at a".to_owned()),
                ("apply", 500, "500 at d".to_owned())
            ]
        );
    }

    #[test]
    fn a_scope_counts_one_call_and_bytes_are_reported_per_point() {
        let before = snapshot();
        {
            let _timed = scope(Point::JournalRead);
            add_bytes(Point::JournalRead, 3 << 30);
        }
        let after = snapshot();
        let index = Point::JournalRead as usize;
        assert_eq!(after[index].0 - before[index].0, 1);
        let text = line("example", 2.0, &before, &after);
        assert!(text.starts_with("timing: example 2.0s"), "{text}");
        assert!(
            text.contains("journal read-back") && text.contains("x1 3.00 GiB"),
            "{text}"
        );
        assert!(!text.contains("freeze check"), "{text}");
    }

    /// Windows' page fault count is 32 bits and wraps; what each reading
    /// added is still right across the wrap.
    #[test]
    fn a_wrapped_page_fault_count_still_adds_what_it_counted() {
        assert_eq!(wrapped_delta(0, 5), 5);
        assert_eq!(wrapped_delta(100, 100), 0);
        assert_eq!(wrapped_delta(u32::MAX - 1, 3), 5);
        assert_eq!(wrapped_delta(0, u32::MAX), u64::from(u32::MAX));
    }

    /// The process's own counts are running totals that never go down, so
    /// that the line of a phase prints what it added.
    #[test]
    fn the_process_counts_are_running_totals() {
        let first = sample_os();
        // A page fault and a read of this process's own: touch fresh memory
        // and read a file.
        let fresh = vec![1u8; 1 << 22];
        assert!(fresh.iter().all(|byte| *byte == 1));
        let _ = std::fs::read(std::env::current_exe().unwrap());
        let second = sample_os();
        for index in 0..4 {
            assert!(second[index] >= first[index], "{first:?} {second:?}");
        }
        assert!(second[0] > 0 && second[3] > 0, "{second:?}");
        let text = line("example", 1.0, &[(0, 0, 0); COUNT], &snapshot());
        assert!(
            text.contains(" | page faults ") && text.contains(" | process reads "),
            "{text}"
        );
    }

    /// A step that runs twice in a phase is one entry, with the time and the
    /// operations of both runs.
    #[test]
    fn a_step_that_runs_again_adds_its_operations() {
        let mut steps = Steps {
            current: None,
            done: Vec::new(),
            memory: Vec::new(),
        };
        let at = Instant::now();
        steps.current = Some(("walk", at, [1, 2, 3, 4]));
        end_step(&mut steps, [11, 12, 13, 14]);
        steps.current = Some(("place", at, [11, 12, 13, 14]));
        end_step(&mut steps, [12, 12, 13, 20]);
        steps.current = Some(("walk", at, [12, 12, 13, 20]));
        end_step(&mut steps, [17, 13, 13, 20]);
        let ops: Vec<_> = steps
            .done
            .iter()
            .map(|(name, _, ops)| (*name, *ops))
            .collect();
        assert_eq!(ops, [("walk", [15, 11, 10, 10]), ("place", [1, 0, 0, 6])]);
        assert_eq!(
            ops_steps_line("apply", &steps.done),
            "ops-steps: apply | walk r15 w11 o10 pf10 | place r1 w0 o0 pf6"
        );
    }

    /// The `threads:` line has the wait points and the processor time that
    /// moved in the phase, in a fixed order, and nothing else.
    #[test]
    fn the_threads_line_has_the_waits_and_the_processor_time() {
        let from = [(0, 0, 0); COUNT];
        let mut to = [(0, 0, 0); COUNT];
        assert_eq!(threads_line("apply", &from, &to), None);
        to[Point::KernelCpu as usize] = (2, 1_500_000_000, 0);
        to[Point::ApplyWriterWait as usize] = (7, 2_000_000_000, 0);
        to[Point::Opens as usize] = (9, 0, 0);
        assert_eq!(
            threads_line("apply", &from, &to).as_deref(),
            Some("threads: apply | apply writer wait 2.0s x7 | kernel CPU 1.5s x2")
        );
    }

    /// A pre-phase is printed when it ends and does not start the clock of
    /// the run's total, which the first phase starts.
    #[test]
    fn a_prephase_does_not_start_the_total_clock() {
        {
            let _prephase = prephase("check-inspection");
            assert!(PREPHASE.lock().unwrap().is_some());
        }
        assert!(PREPHASE.lock().unwrap().is_none());
        assert!(PROCESS_START.lock().unwrap().is_none());
    }

    /// Page loads are told apart by their store's purpose, up to a fixed
    /// number of stores; the rest share one entry.
    #[test]
    fn page_loads_are_counted_by_store() {
        let mut loads = PageLoads {
            entries: [([0; 8], 0, 0); PURPOSE_SLOTS],
            used: 0,
        };
        add_to_page_loads(&mut loads, *b"walkrows", 100);
        add_to_page_loads(&mut loads, *b"names\0\0\0", 10);
        add_to_page_loads(&mut loads, *b"walkrows", 50);
        assert_eq!(loads.used, 2);
        assert_eq!(loads.entries[0], (*b"walkrows", 2, 150));
        for tag in 0..40u8 {
            add_to_page_loads(&mut loads, [b'p', tag, 0, 0, 0, 0, 0, 0], 1);
        }
        assert_eq!(loads.used, PURPOSE_SLOTS);
        let (others, calls, bytes) = loads.entries[PURPOSE_SLOTS - 1];
        // Two stores and 29 of the forty have entries of their own.
        assert_eq!((others, calls, bytes), (OTHER_PURPOSES, 11, 11));
        assert_eq!(purpose_text(b"names\0\0\0"), "names");
        assert_eq!(purpose_text(b"a|b\x01 c  "), "a.b..c");
    }

    #[test]
    fn a_wait_is_one_call_with_its_time() {
        let before = snapshot();
        let answer = waited(Point::CaptureTakeWait, || 42);
        assert_eq!(answer, 42);
        let after = snapshot();
        let index = Point::CaptureTakeWait as usize;
        assert!(after[index].0 > before[index].0);
    }

    /// The process's processor time is read with its other counts, in
    /// nanoseconds.
    #[test]
    fn the_processor_time_is_read_as_a_running_total() {
        let before = snapshot();
        let spin = Instant::now();
        let mut sum = 0u64;
        while spin.elapsed().as_millis() < 50 {
            sum = sum.wrapping_add(std::hint::black_box(1));
        }
        assert!(sum > 0);
        sample_os();
        let after = snapshot();
        let user = Point::UserCpu as usize;
        assert!(after[user].0 > before[user].0);
        assert!(after[user].1 >= before[user].1);
        assert!(after[user].1 > 0, "{:?}", after[user]);
    }

    #[test]
    fn a_point_with_bytes_and_no_calls_is_still_reported() {
        // "device bytes served" is only ever added to, never timed.
        let before = snapshot();
        add_bytes(Point::DeviceReadServed, 1 << 30);
        let text = line("example", 1.0, &before, &snapshot());
        assert!(
            text.contains("device bytes served 0.0s x0 1.00 GiB"),
            "{text}"
        );
    }
}
