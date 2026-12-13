//! How often a check that reads everything again actually does so.
//!
//! Working files are hashed when they are written and are then held open so
//! nothing else can write to them. The source is offline, read-only and held.
//! Re-reading all of it at every later checkpoint made a conversion read tens
//! of times more data than the volume holds.
//!
//! A route that runs a [`Gate`] immediately before its first write to the
//! source may call [`check_once`]. From then on a "read it all again" check
//! does so once inside each gate, and otherwise confirms only identity, size
//! and timestamps. A route that never calls `check_once` (and any run started
//! with `--recheck-everything`) keeps re-reading on every check.
//!
//! A recovery has no such gate: it writes to the source from the journal. It
//! does not call `check_once` when it starts, and it has two switches of its
//! own, [`repeat_once`] and [`repeat_once_as_verified`].

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};

static ONCE: AtomicBool = AtomicBool::new(false);
static GATE: AtomicU64 = AtomicU64::new(0);
static NEXT_GATE: AtomicU64 = AtomicU64::new(1);
// How many phases and steps of the run have begun (`perf::phase`,
// `perf::step`), for checks repeated once per step.
static STEP: AtomicU64 = AtomicU64::new(0);

/// A phase or a step of the run began. Called where the run's timing
/// starts one (through `stack_sampler::note_phase` and `note_step`).
pub fn step_began() {
    STEP.fetch_add(1, SeqCst);
}

/// Selects the "once, at the gate" behaviour for the rest of the process.
pub fn check_once() {
    ONCE.store(true, SeqCst);
}

pub fn checks_once() -> bool {
    ONCE.load(SeqCst)
}

static ROLES_BY_TIME: AtomicBool = AtomicBool::new(false);

/// While NTFS prealignment runs, before [`check_once`] is chosen: whether
/// the check of the disk's Windows roles is made by time
/// ([`Paced::due_by_time`]) instead of on every state query. Prealignment
/// asks for the disk's state at every move, and the four WMI queries of that
/// check took 76 ms each: 38,800 of them were 49 of the 57 minutes of a
/// conversion of the Windows volume on its own disk (lab nz22-hold).
pub fn roles_by_time(on: bool) {
    ROLES_BY_TIME.store(on, SeqCst);
}

pub fn roles_are_by_time() -> bool {
    ROLES_BY_TIME.load(SeqCst) && !ONCE.load(SeqCst)
}

static VERIFY_ONCE: AtomicBool = AtomicBool::new(false);

/// Selects "each thing is verified once" for the rest of the process: the
/// run asked for `--verify fast` (the default) and not for
/// `--recheck-everything`. A pass that only looks again at what another pass
/// of the same run checks is then left out; a pass that produces something a
/// later step needs, or is the only independent check of something, never
/// is. Such a run makes one of:
///
/// - Windows reading the contents of a plain stream and the raw reading of
///   it (Windows' map of the stream is still held to the raw run list, and
///   Windows still confirms that its valid data runs to its end);
/// - the mode of a source object's handle and its identity before and after
///   its extended attributes are listed: the handle was opened by the
///   observation without FILE_FLAG_OVERLAPPED on the frozen source, and a
///   handle names one object while it is open (its reparse point is read
///   the same way);
/// - the identity and size of a source stream whose contents are not read
///   (proved by its extents, or plain), asked again of its handles after
///   its mapping or its valid-data region was: nothing but those queries
///   lies between the two;
/// - the shadow's payloads and metadata (its short-name links' among them)
///   read back before the capture and again by the walk of the frozen
///   shadow, and its directories listed again after their metadata is
///   restored;
/// - the source's side of every stream's supply (its file record, its run
///   list against each reference and hole) walked by the planning of the
///   payload supply and not again by its verification: the source stays
///   held, and the gate reads its metadata and extents again against the
///   source fingerprint;
/// - a move of the shadow's extents held to the mapping of the range it
///   moved, and each file's complete mapping compared once, when placement
///   ends, instead of after every one of its moves;
/// - the journal apply reading a range again immediately before writing it:
///   the range was held to its OLD digest before the apply marker and is read
///   back against its NEW digest after it is written;
/// - the journal's preparation reading a staged batch of rows back from the
///   journal as it writes it: the batch is hashed as written, the bytes the
///   rows' digests were computed from, and the gate reads the whole body
///   again against that hash;
/// - the journal's preparation reading the source's OLD-zero ranges again:
///   the capture's comparison read every byte of them from the held source
///   and found it zero, the journal stores none of them, and the gate reads
///   every selected range again against the OLD aggregate;
/// - the short-name links of a converted Windows volume probed once, each
///   held to the parent identity the walk of the converted volume already
///   verified instead of opening every parent again;
/// - the shadow's payloads observed once, by the planning of their supply,
///   and not again by its verification: the walk of the frozen shadow
///   captures every stream's mapping, initialized regions and integrity, and
///   the plan's and receipt's digests are the same;
/// - a captured prefix of a stream revalidated immediately on the same
///   handle;
/// - the identities of a shadow file's handle and of its read-only
///   duplicate, and the duplicate's metadata, read around DuplicateHandle
///   and compared again by the supply's mapping: a duplicate is the same
///   file object, on a volume this process alone holds;
/// - the ancestors of each object a walk of a frozen or converted volume
///   opens, resolved again for every object: the object is opened by its
///   last component relative to its parent directory, which the thread
///   holds open (`shadow_native::relative_open`), and the walk opens and
///   observes that parent as an object of its own; only where
///   `N2R_RELATIVE_OPENS=1` asks for it, since it measured slower;
/// - the complete mapping of a shadow file whose prefix a batch proves
///   ready, captured once for the comparison with its placed pieces and
///   again for the proof on a duplicate of the same handle: the first
///   capture is the proof's, and the proof's snapshot does not ask for the
///   two security views that only a thorough run compares;
/// - a hard link on a fresh shadow looked up before and after the link call:
///   the call refuses a name that exists, the file's complete link count and
///   identity are checked once its names are made, and the listings are
///   checked again when metadata is restored and by the final verification;
/// - the Windows view of the source validated row by row when it is opened
///   and again when it is compared: it is validated once, on the
///   comparison's decode, with the same refusals;
/// - searches of the same frozen raw inventory for each transaction role
///   and each deferred directory's children: together during the marker
///   walk and a second walk, with the selected roles checked again by row;
/// - a stream proved by the identity of its extents walked for its paths
///   again by the selector and the admission policy after the stream
///   evidence step held it to them;
/// - stores this process has just written decoded again when they are
///   opened (the raw file store, the expected tree's legacy JSON): the
///   rows and digests are those the writer produced, and the gate reads
///   their files again against their pins.
///
/// A run with `--verify thorough`, a diagnosis and every route that never
/// calls this (and every test) keep every check as it was. A recovery never
/// calls it either: what a recovery makes once is said by [`repeat_once`]
/// and [`repeat_once_as_verified`].
pub fn verify_once() {
    VERIFY_ONCE.store(true, SeqCst);
}

pub fn verifies_once() -> bool {
    VERIFY_ONCE.load(SeqCst)
}

static PLACE_ONCE: AtomicBool = AtomicBool::new(false);

/// Selects, for a diagnosis of a `--verify fast` conversion, the placement
/// of the shadow's extents that the conversion makes: a move held to the
/// mapping of the range it moved, and each file's complete mapping compared
/// once, when placement ends ([`verify_once`]'s item). Every other check of
/// the diagnosis is kept.
///
/// A diagnosis keeps every check because it stops before the frozen
/// volume is examined, where a conversion makes the checks it leaves out
/// earlier. The comparison of each file's complete mapping is not one of
/// those: it ends placement, which a diagnosis runs. Placed as a thorough
/// run places, a diagnosis recorded the file's whole mapping with every
/// move, which grows with a file's moves times its pieces. For the thin
/// clone of the 10 TB Windows volume those proofs were 87 GB, more than
/// the working storage carved from the volume's own disk, and placement
/// took 72 minutes. The conversion the diagnosis stands for makes neither.
pub fn place_once() {
    PLACE_ONCE.store(true, SeqCst);
}

/// Whether the shadow's extents are placed as a run that verifies each
/// thing once places them: after [`verify_once`] or [`place_once`].
pub fn places_once() -> bool {
    VERIFY_ONCE.load(SeqCst) || PLACE_ONCE.load(SeqCst)
}

static REPEAT_ONCE: AtomicBool = AtomicBool::new(false);

/// Selects "an identical check is made once" for the rest of the process:
/// the process recovers a conversion, to resume it or to roll it back (the
/// cancellation a conversion makes of itself before its apply intent is one
/// too), and was not started with `--recheck-everything`.
///
/// A check may be left out under this switch only where all of this holds:
///
/// - this process has already made the same check: the same bytes of the
///   same object, held to the same expectation;
/// - this process has held the object without a break since (the journal
///   and the recovery files it reopened, the source it keeps offline), so
///   that nothing else can have written to it;
/// - this process has not itself written to those bytes since.
///
/// What another process checked, the conversion being recovered among them,
/// never stands for a check here: a recovery reads what it finds.
///
/// Made once under it:
///
/// - the complete read of the journal's body, at the scan that follows the
///   reopening of the journal. Every later step still holds the journal to
///   its identity, its lifecycle markers, its index and the refusal of a
///   second writer, and rebuilds its index from the record descriptors.
///   What one owner of the journal read never stands for another that opens
///   it again under this switch ([`crate::bulk_digest::JournalBodyHold`]);
///   the finalizer of a resumed recovery, which does open it again, checks
///   once by then and is decided by that policy's rule, as before;
/// - the complete read of each recovery file (the publication, the expected
///   pages and their binding, the maps, the alias records), when it is
///   reopened read-only, denying writers. Every later step still holds the
///   same open file to its identity, length, attributes and timestamp. The
///   finalizer of a resumed recovery reopens the same files: the recovery's
///   handles stay open until the finalizer's own are, so that the files are
///   at no moment unheld, and the finalizer compares the digest of that one
///   read with the pin it was given;
/// - the walk of the journal's index against the record descriptors in the
///   journal's body, once for each scan of the journal and not again at
///   every reading of the lifecycle. Each row a step uses is still held to
///   its descriptor when it is read.
///
/// It is not [`check_once`], and a recovery never calls that when it starts.
/// `check_once` leaves every full re-read to the [`Gate`] in front of the
/// first write to the source; a recovery has no such gate and would make
/// none of them. A resumed recovery calls it where its replay is over and
/// the finalizer takes the volume, as before.
pub fn repeat_once() {
    REPEAT_ONCE.store(true, SeqCst);
}

pub fn repeats_once() -> bool {
    REPEAT_ONCE.load(SeqCst)
}

static REPEAT_ONCE_AS_VERIFIED: AtomicBool = AtomicBool::new(false);

/// Selects, for the rest of a recovery, what [`verify_once`] selects for a
/// conversion: the run being recovered was published with `--verify fast`,
/// which the recovery reads from the authenticated publication once it has
/// reopened it, and the process was not started with
/// `--recheck-everything`. A pass that the conversion itself leaves out
/// under [`verify_once`] may then be left out of its recovery, on the same
/// condition: another pass of this recovery checks the same thing.
///
/// Left out under it:
///
/// - the read of a changed range immediately before the replay writes it.
///   Every range was classified as old or new, complete, before the
///   direction marker and the first write, and everything written is read
///   back after the flush against the digest of the side written, as a
///   conversion's apply does under [`verify_once`] (#218);
/// - the second probe of the short-name links of a converted Windows volume.
///   The finalizer of a recovery issues its ledger of the links by probing
///   every one of them on the converted volume, inside the READ_ONLY lease
///   its protected verification holds: the link's point, its identity, its
///   parent's and its target's, its metadata, its streams and its security.
///   That probe is made in every recovery, whatever the switch. The
///   observation of the converted volume that follows in the same lease
///   probed each link again and held it to what the first probe had just
///   recorded; it stands on the first probe here, as it does in a
///   conversion under [`verify_once`]. It still holds the volume to its
///   extent, to its write protection and to an unchanged device state
///   around it, and a second observation with the same ledger probes
///   again; the parents of the links are taken from the walk of the
///   converted volume, as a conversion takes them;
/// - the second observation, by the walk of a volume held read-only, of an
///   object's metadata, of each of its hard links and of each stream whose
///   known content is hashed, through the same handle with nothing but
///   queries or the read between them; and an object's, link's or stream's
///   type asked for by itself as it is opened, where the snapshot taken
///   just after reads the same attributes, as a conversion does under
///   [`verify_once`].
///
/// The recovery of a run published with `--verify thorough` never selects
/// this and keeps every such pass. A `--recover` process never selects
/// [`verify_once`] itself: what it leaves out as a conversion would is
/// decided by this switch alone.
pub fn repeat_once_as_verified() {
    REPEAT_ONCE_AS_VERIFIED.store(true, SeqCst);
}

pub fn repeats_once_as_verified() -> bool {
    REPEAT_ONCE_AS_VERIFIED.load(SeqCst)
}

/// The full verification that precedes the first write to the source. While
/// one is alive, every full check runs for real, once. Nested gates restore
/// the enclosing gate on drop so an inner gate never disables an outer gate.
pub struct Gate {
    id: u64,
    previous: u64,
}
impl Gate {
    pub fn enter() -> Self {
        let id = NEXT_GATE.fetch_add(1, SeqCst);
        let previous = GATE.swap(id, SeqCst);
        Self { id, previous }
    }
}
impl Drop for Gate {
    fn drop(&mut self) {
        let _ = GATE.compare_exchange(self.id, self.previous, SeqCst, SeqCst);
    }
}

/// When one object's full checks last ran. Starts as "never".
#[derive(Debug, Default)]
pub struct LastFull(AtomicU64);
impl LastFull {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
}

fn decide(once: bool, gate: u64, last: &LastFull) -> bool {
    if !once {
        return true;
    }
    gate != 0 && last.0.swap(gate, SeqCst) != gate
}

/// Whether a check that re-reads everything should do so now.
pub fn full(last: &LastFull) -> bool {
    decide(ONCE.load(SeqCst), GATE.load(SeqCst), last)
}

/// As [`full`], for a check with nowhere to remember that it already ran:
/// it runs on every call inside a gate and never outside one.
pub fn full_unremembered() -> bool {
    !ONCE.load(SeqCst) || GATE.load(SeqCst) != 0
}

/// The gate that is open now under [`check_once`], if one is. A complete
/// re-read made inside it may stand for the same held file until it closes;
/// without the policy (`--recheck-everything`) there is never such a gate.
pub fn open_gate() -> Option<u64> {
    let gate = GATE.load(SeqCst);
    (ONCE.load(SeqCst) && gate != 0).then_some(gate)
}

/// Whether bytes read earlier from the frozen source may be served again
/// from memory: the route checks once and no gate is open. Inside the gate
/// every read goes to the disk.
pub fn may_reuse_frozen_reads() -> bool {
    ONCE.load(SeqCst) && GATE.load(SeqCst) == 0
}

/// A check of state that cannot change while the converter holds its disks
/// (source offline and read-only, shadow attached to this process alone) but
/// that costs dozens of device calls. Under [`check_once`] it is repeated at
/// most once per interval, not several times for every file.
#[derive(Debug, Default)]
pub struct Paced(AtomicU64, AtomicU64);
impl Paced {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0), AtomicU64::new(0))
    }
    fn now() -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        // Never zero, which means "has not passed yet".
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
            + 1
    }
    /// Whether `interval_ms` have passed since the check last passed,
    /// whatever else the run has chosen.
    pub fn due_by_time(&self, interval_ms: u64) -> bool {
        match self.0.load(SeqCst) {
            0 => true,
            last => Self::now().saturating_sub(last) >= interval_ms,
        }
    }
    /// Whether the check should be made now.
    pub fn due(&self, interval_ms: u64) -> bool {
        if !ONCE.load(SeqCst) || GATE.load(SeqCst) != 0 {
            return true;
        }
        match self.0.load(SeqCst) {
            0 => true,
            last => Self::now().saturating_sub(last) >= interval_ms,
        }
    }
    /// Whether the check should be made now, running at most once per open
    /// [`Gate`] (via `last_full`) instead of on every call while a gate stays
    /// open. Outside a gate, behaves like [`due`](Self::due).
    pub fn due_once_per_gate(&self, interval_ms: u64, last_full: &LastFull) -> bool {
        if !ONCE.load(SeqCst) {
            return true;
        }
        if GATE.load(SeqCst) != 0 {
            return decide(true, GATE.load(SeqCst), last_full);
        }
        match self.0.load(SeqCst) {
            0 => true,
            last => Self::now().saturating_sub(last) >= interval_ms,
        }
    }
    /// Whether the check should be made now, for a check of state that is
    /// frozen while the run holds it: once in each phase or step of the run
    /// ([`step_began`]) and, as [`Self::due_once_per_gate`], once inside
    /// each open [`Gate`]. Only where each thing is verified once
    /// ([`verifies_once`], `--verify fast`): otherwise it is
    /// [`Self::due_once_per_gate`] with `interval_ms`, as before.
    pub fn due_once_per_step(&self, interval_ms: u64, last_full: &LastFull) -> bool {
        if !VERIFY_ONCE.load(SeqCst) {
            return self.due_once_per_gate(interval_ms, last_full);
        }
        if !ONCE.load(SeqCst) {
            return true;
        }
        if GATE.load(SeqCst) != 0 {
            return decide(true, GATE.load(SeqCst), last_full);
        }
        self.passed_in_step() != STEP.load(SeqCst) + 1
    }
    /// As [`Self::due`], once in each phase or step of the run in place of
    /// once per `interval_ms`, where each thing is verified once
    /// ([`verifies_once`]); on every call inside a [`Gate`] and without
    /// [`check_once`]. Otherwise it is [`Self::due`], as before.
    pub fn due_each_step(&self, interval_ms: u64) -> bool {
        if !VERIFY_ONCE.load(SeqCst) {
            return self.due(interval_ms);
        }
        if !ONCE.load(SeqCst) || GATE.load(SeqCst) != 0 {
            return true;
        }
        self.passed_in_step() != STEP.load(SeqCst) + 1
    }
    /// The step the check last passed in, plus one; 0 for none.
    fn passed_in_step(&self) -> u64 {
        self.1.load(SeqCst)
    }
    /// Records that the check just passed. Its step is recorded only once
    /// each thing is verified once: a check made before the run chose that
    /// (on the disk while it was still online) stands for nothing later.
    pub fn passed(&self) {
        self.0.store(Self::now(), SeqCst);
        if VERIFY_ONCE.load(SeqCst) {
            self.1.store(STEP.load(SeqCst) + 1, SeqCst);
        }
    }
}

/// Flushes one file of the disposable shadow volume, or one scratch file.
///
/// A flush forces the file system to commit its log; doing that for every
/// file dominated construction. Under [`check_once`] it is left to the volume
/// flush that ends each construction stage and to the flush of the recovery
/// volume before anything is published. Until those, nothing depends on the
/// file surviving a power cut: an interrupted run starts again.
pub fn flush_working_file(file: &std::fs::File) -> std::io::Result<()> {
    if ONCE.load(SeqCst) {
        return Ok(());
    }
    crate::perf::flush(crate::perf::Point::FileFlush, file)
}

/// `CreateFile` flags for a data file of the disposable shadow volume.
///
/// The shadow's files were opened with FILE_FLAG_WRITE_THROUGH, which makes
/// every small write wait for the disk: the full Windows volume spent 73 s
/// in 200,000 such writes while supplying payloads. Under [`check_once`] the
/// flag is dropped, for the same reason [`flush_working_file`] does nothing:
/// the volume is flushed at the end of each construction stage and again
/// when it is frozen, and nothing depends on a file surviving a power cut
/// before then.
pub fn shadow_file_flags(flags: u32) -> u32 {
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    if ONCE.load(SeqCst) {
        flags & !FILE_FLAG_WRITE_THROUGH
    } else {
        flags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The process-wide switches are left alone: other tests rely on the default.
    #[test]
    fn full_checks_run_always_by_default_and_once_per_gate_when_selected() {
        let file = LastFull::new();
        assert!(
            decide(false, 0, &file) && decide(false, 0, &file),
            "the default re-reads on every check"
        );
        assert!(decide(false, 7, &file), "with or without a gate");

        let file = LastFull::new();
        assert!(
            !decide(true, 0, &file),
            "outside a gate only identity is checked"
        );
        assert!(decide(true, 1, &file), "the gate re-reads for real");
        assert!(!decide(true, 1, &file), "but only once");
        assert!(
            decide(true, 1, &LastFull::new()),
            "each object has its own turn"
        );
        assert!(!decide(true, 0, &file));
        assert!(decide(true, 2, &file), "a later gate re-reads again");
    }

    #[test]
    fn a_gate_ends_when_it_is_dropped() {
        let first = Gate::enter();
        let id = first.id;
        assert_eq!(GATE.load(SeqCst), id);
        let inner = Gate::enter();
        let inner_id = inner.id;
        assert_eq!(GATE.load(SeqCst), inner_id);
        drop(inner);
        assert_eq!(GATE.load(SeqCst), id);
        drop(first);
        assert_ne!(GATE.load(SeqCst), id);
    }

    #[test]
    fn paced_once_per_gate_runs_once_inside_a_gate() {
        let last = LastFull::new();
        assert!(decide(true, 1, &last));
        assert!(!decide(true, 1, &last));
        assert!(decide(true, 2, &last));
    }
}
