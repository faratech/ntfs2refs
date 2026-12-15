//! The allocation pass's ordinary files, made ahead on helper threads.
//!
//! The shadow's allocation pass made every object one after another on one
//! thread: a fresh create, the integrity flag, the allocation, the end of
//! file and the file identity, five file-system calls a file that wait on
//! ReFS (16.9 s of the full Windows volume). Ahead of the calling thread a
//! run of objects up to the first root or system object is looked at. Its
//! directories are made there and then, on the calling thread, in index
//! order (parents before children, each with its case-sensitive mark while
//! it is empty), so that every file of the run has its directory; its
//! ordinary files (not sparse) are then made on helper threads, grouped by
//! directory so that the helpers are spread over directories, and only
//! their placeholders (`PrivatePlaceholder::allocate_named`, the same
//! calls) are made there. Everything else stays on the calling thread, in
//! index order, as before: sparse targets and carriers, named streams (made
//! through their base file's handle), receipts, the per-object working
//! lease and what it retains, the directories' and the placeholders' entry
//! into the tree. The calling thread takes a made directory or placeholder
//! when its index comes and enters it as it entered one it made itself; one
//! that failed to be made is that object's failure, reported when its turn
//! comes, so the first failure in index order is the one reported, with the
//! message it had.
//!
//! `N2R_PARALLEL_CREATE=0` turns it off (every object is made in turn, as
//! before) and `N2R_CREATE_THREADS=<n>` sets the helpers, so that a build
//! can be measured with one thread and with several; fewer than two is off.
use super::super::input_domain::{InputDomain, ObjectInput};
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Whether the switch `name` is on: set to `0`, `off`, `false` or `no` it
/// is off, set to anything else on, and unset it is `default`.
fn switched(name: &str, default: bool) -> bool {
    std::env::var(name).map_or(default, |value| {
        !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "off" | "false" | "no"
        )
    })
}

/// How many helpers `name` asks for, or one for each processor.
fn thread_count(name: &str) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|threads| *threads >= 1)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |cores| cores.get()))
}

/// The helpers a parallel path may have, from its switch and its count,
/// or `None` where it is off (switched off, or fewer than two threads).
pub(super) fn helpers_for(switch: &str, count: &str, default: bool) -> Option<usize> {
    let threads = thread_count(count);
    (switched(switch, default) && threads >= 2).then_some(threads)
}

/// The allocation pass's helpers (`N2R_PARALLEL_CREATE`, `N2R_CREATE_THREADS`).
pub(super) fn create_helpers() -> Option<usize> {
    helpers_for("N2R_PARALLEL_CREATE", "N2R_CREATE_THREADS", true)
}

/// How many objects one look ahead covers at most, and how many it makes
/// ahead at most.
const LOOK_AHEAD: usize = 4 * super::super::PARALLEL_BATCH;
const MOST_AHEAD: usize = super::super::PARALLEL_BATCH;

/// One file to make ahead: its object, path and length.
struct Wanted {
    index: usize,
    components: Vec<String>,
    length: u64,
}

impl Wanted {
    fn directory(&self) -> &[String] {
        &self.components[..self.components.len().saturating_sub(1)]
    }
}

/// What a look ahead made, by object, and the memory that pays for it
/// while it waits to be taken.
#[derive(Default)]
pub(super) struct Ahead {
    // Next index to try. An unfunded round leaves the intervening
    // objects to the caller, which still visits every one in order.
    until: usize,
    files: BTreeMap<usize, io::Result<unwritten::PrivatePlaceholder>>,
    directories: BTreeMap<usize, io::Result<File>>,
    leases: Vec<Box<dyn report_memory::ReportMemoryLease>>,
}

impl Ahead {
    /// Whether it is time to try another round.
    pub(super) fn wants_look_at(&self, index: usize) -> bool {
        index >= self.until
    }

    /// The placeholder made ahead for object `index`, if one was (or the
    /// failure to make it).
    pub(super) fn take(
        &mut self,
        index: usize,
    ) -> Option<io::Result<unwritten::PrivatePlaceholder>> {
        let made = self.files.remove(&index);
        self.settle();
        made
    }

    /// The directory made ahead for object `index`, if one was (or the
    /// failure to make it).
    pub(super) fn take_directory(&mut self, index: usize) -> Option<io::Result<File>> {
        let made = self.directories.remove(&index);
        self.settle();
        made
    }

    /// Once the last is taken, its memory is returned.
    fn settle(&mut self) {
        if self.files.is_empty() && self.directories.is_empty() {
            self.leases.clear();
        }
    }
}

/// The memory an object made ahead holds until it is taken: the
/// placeholder (or handle), its path twice over (as components and as the
/// placeholder's path) and what its open handle costs the ledger.
fn waiting_bytes(root: &str, components: &[String]) -> u64 {
    let path = components
        .iter()
        .map(|part| part.len() + 1)
        .sum::<usize>()
        .saturating_add(root.len());
    (std::mem::size_of::<unwritten::PrivatePlaceholder>()
        + std::mem::size_of::<Wanted>()
        + 4 * path
        + 16 * 1024) as u64
}

/// Looks at the objects from `start` on, up to the first root or system
/// object, and makes them ahead: each directory on the calling thread, in
/// index order, by `directory` (which makes the mutation check it had
/// before it and the directory), then the ordinary files among them on
/// `helpers` helper threads. `fence` is called on the calling thread for
/// each file before any is made: the mutation check each made in turn had
/// before it.
///
/// `window` is how many placeholders the window may hold open in a round:
/// no more than half of it wait at once. Files of a look ahead that finds
/// fewer than two of them, or is granted fewer than two helpers, are not
/// made ahead; they are made in turn when their objects come. What the
/// payer refuses to hold while it waits ends the look ahead.
#[allow(clippy::too_many_arguments)]
pub(super) fn look_ahead(
    start: usize,
    input: &impl InputDomain,
    root: &str,
    partition: u64,
    memory: &memory::Owner,
    pass: &report_memory::BatchingPass,
    helpers: usize,
    window: usize,
    mut fence: impl FnMut(usize) -> io::Result<()>,
    mut directory: impl FnMut(usize, &Input<'_>) -> io::Result<File>,
) -> io::Result<Ahead> {
    let mut ahead = Ahead {
        until: start.saturating_add(1),
        ..Ahead::default()
    };
    let most = MOST_AHEAD.min(window / 2);
    // If there is no room even for the first request, use the existing
    // serial path for one round. Retrying on every object scanned the
    // handle window and decoded almost two million extra rows on 2 GiB.
    // A partial round can try again as soon as its leases have gone.
    let retry = start.saturating_add(MOST_AHEAD).min(input.len());
    if most < 2 {
        ahead.until = retry;
        return Ok(ahead);
    }
    let payer = memory.payer();
    let mut wanted = Vec::new();
    let mut index = start;
    let mut cut = false;
    while index < input.len()
        && index < start.saturating_add(LOOK_AHEAD)
        && wanted.len() + ahead.directories.len() < most
    {
        // An object that cannot be read now is read again in its turn,
        // where its failure is reported as before.
        let Some(owner) = input.object_spare(index) else {
            cut = true;
            break;
        };
        let item = owner.input();
        let system = item
            .components
            .first()
            .is_some_and(|s| s == "System Volume Information");
        if item.components.is_empty() || system {
            break;
        }
        // Leave the mandatory allocation workspace beside the pending
        // objects. A row that fails here is diagnosed at its own index.
        let Ok(bytes) = memory.row_peak(&item) else {
            break;
        };
        pass.raise(bytes);
        if item.directory || item.sparse.is_none() {
            match payer.reserve_spare(waiting_bytes(root, item.components)) {
                Ok(lease) => ahead.leases.push(lease),
                Err(_) => {
                    cut = true;
                    break;
                }
            }
        }
        if item.directory {
            let made = directory(index, &item);
            let failed = made.is_err();
            ahead.directories.insert(index, made);
            index += 1;
            if failed {
                // What follows may be inside it.
                break;
            }
            continue;
        }
        if item.sparse.is_none() {
            wanted.push(Wanted {
                index,
                components: item.components.to_vec(),
                length: item.logical_length(),
            });
        }
        index += 1;
    }
    ahead.until = index.max(start.saturating_add(1));
    if cut {
        crate::perf::add_call(crate::perf::Point::BatchCut);
        if index == start {
            ahead.until = retry;
            return Ok(ahead);
        }
    }
    // The files of each directory, a run of them a task, so that helpers
    // spread over directories and one directory's files go in index order.
    let mut by_directory: BTreeMap<&[String], Vec<usize>> = BTreeMap::new();
    for (at, file) in wanted.iter().enumerate() {
        by_directory.entry(file.directory()).or_default().push(at);
    }
    let tasks: Vec<&[usize]> = by_directory
        .values()
        .flat_map(|files| files.chunks(crate::ordered_observation::RUN))
        .collect();
    let threads = helpers.min(tasks.len());
    let mut stacks = Vec::new();
    while threads >= 2 && stacks.len() < threads {
        match payer.reserve_spare(super::super::HELPER_THREAD_BYTES) {
            Ok(lease) => stacks.push(lease),
            Err(_) => break,
        }
    }
    if wanted.len() < 2 || stacks.len() < 2 {
        // No file is made ahead: each is made in turn.
        ahead.settle();
        return Ok(ahead);
    }
    for file in &wanted {
        fence(file.index)?;
    }
    let results: Vec<std::sync::Mutex<Option<io::Result<unwritten::PrivatePlaceholder>>>> =
        wanted.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for _ in 0..stacks.len() {
            scope.spawn(|| {
                let _sampled = crate::stack_sampler::helper();
                while !failed.load(Ordering::Acquire) {
                    let Some(task) = tasks.get(next.fetch_add(1, Ordering::AcqRel)) else {
                        break;
                    };
                    for &at in *task {
                        if failed.load(Ordering::Acquire) {
                            break;
                        }
                        let file = &wanted[at];
                        let made = {
                            let _timed = crate::perf::scope(crate::perf::Point::AtOnce);
                            unwritten::PrivatePlaceholder::allocate_named(
                                root,
                                &file.components,
                                file.length,
                                partition,
                            )
                        };
                        let stop = made.is_err();
                        if let Ok(mut slot) = results[at].lock() {
                            *slot = Some(made);
                        }
                        if stop {
                            // The files not made yet are made in turn, if
                            // their turn comes before this one's failure.
                            failed.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            });
        }
    });
    drop(stacks);
    for (file, slot) in wanted.iter().zip(results) {
        let slot = slot
            .into_inner()
            .map_err(|_| invalid("parallel allocation slot poisoned"))?;
        if let Some(made) = slot {
            ahead.files.insert(file.index, made);
        }
    }
    ahead.settle();
    Ok(ahead)
}
