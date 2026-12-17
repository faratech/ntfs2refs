//! Native creation on a separately bound empty ReFS volume. Never writes the
//! source disk, manufactures ReFS bytes or grants conversion authority.
pub mod cache_refresh;
mod domain_memory;
mod expected_namespace;
mod hard_links;
pub mod input_domain;
mod known_content_memory;
mod namespace_sorted;
pub mod report_memory;
mod rows;
mod spill_sort;
pub mod windows_aliases;
pub use known_content_memory::verify_known_contents_in_accounted_report;
pub(crate) use known_content_memory::verify_known_contents_in_accounted_report_with_lease;
pub(crate) use known_content_memory::verify_known_contents_in_accounted_report_with_lease_windows_aliases;
pub use rows::Rows;
mod sparse_stream;
mod streams;
pub use hard_links::Observation as HardLinkObservation;
pub use streams::{Report as NamedStreamReport, StreamKey};
mod evacuation;
pub(super) mod initialized_regions;
pub mod open_cost_probe;
pub mod private_tree;
pub(crate) mod relative_open;
pub mod sparse_carrier_probe;
mod unwritten;
mod unwritten_regions;
pub use initialized_regions::Proof as InitializedRegionPages;
pub mod valid_data_probe;
use crate::{
    attestation::{PrivilegeState, Snapshot},
    attestation_native::{Privileges, snapshot, snapshot_with_ea},
    general_layout::{GeneralDiskBinding, GeneralSourceShadowBinding},
    layout::{self, DiskBinding, invalid},
    namespace_layout,
    native::{self, NativeEvent},
    stream_layout,
};
use input_domain::{DomainMetadata, InputDomain, ObjectInput, SliceInputs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    mem,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    ptr,
    sync::Arc,
};
use windows_sys::Win32::{
    Foundation::{FILETIME, INVALID_HANDLE_VALUE},
    Security::{GetSecurityDescriptorLength, IsValidSecurityDescriptor, SECURITY_ATTRIBUTES},
    Storage::FileSystem::{
        BackupWrite, CreateDirectoryW, CreateFileW, GetDiskFreeSpaceW,
        GetFileInformationByHandleEx, GetVolumeInformationByHandleW, GetVolumeInformationW,
        SetFileInformationByHandle, SetFileTime,
    },
    System::IO::DeviceIoControl,
};

/// What Windows reports of a mounted ReFS volume (FSCTL_GET_REFS_VOLUME_DATA).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RefsVolumeData {
    pub major: u32,
    pub minor: u32,
    /// Logical sector of the disk under the volume: 512, or 4096 on a 4Kn disk.
    pub sector_bytes: u32,
    pub cluster_bytes: u32,
    pub clusters: u64,
}

/// Reads the volume's own description and requires it to cover exactly the
/// partition. Which version and cluster size are acceptable is the caller's.
pub(crate) fn query_refs_volume_data(
    volume: &File,
    partition_bytes: u64,
) -> io::Result<RefsVolumeData> {
    let data = ctl(volume, 0x000902d8, &[], 256)?;
    if data.len() < 64 || !(64..=data.len()).contains(&(layout::u32_at(&data, 0)? as usize)) {
        return Err(invalid("ReFS volume data is truncated"));
    }
    let observed = RefsVolumeData {
        major: layout::u32_at(&data, 4)?,
        minor: layout::u32_at(&data, 8)?,
        sector_bytes: layout::u32_at(&data, 56)?,
        cluster_bytes: layout::u32_at(&data, 60)?,
        clusters: layout::u64_at(&data, 32)?,
    };
    let sectors = layout::u64_at(&data, 24)?;
    if !matches!(observed.sector_bytes, 512 | 4096)
        || !matches!(observed.cluster_bytes, 4096 | 65536)
        || sectors != partition_bytes / u64::from(observed.sector_bytes)
        || observed.clusters != partition_bytes / u64::from(observed.cluster_bytes)
    {
        return Err(invalid(&format!(
            "ReFS volume data does not describe the {partition_bytes}-byte partition: {sectors} sectors of {} bytes, {} clusters of {} bytes",
            observed.sector_bytes, observed.clusters, observed.cluster_bytes
        )));
    }
    Ok(observed)
}

// Shared native format check for expanded observations and live construction.
pub(crate) fn query_refs_314_volume_data(volume: &File, partition_bytes: u64) -> io::Result<u64> {
    let observed = query_refs_volume_data(volume, partition_bytes)?;
    // The volume must have the allocation unit this process chose and the
    // version the run's shadow was formatted with.
    let chosen = crate::target_cluster::bytes();
    let version = crate::target_refs_version::get();
    if (observed.major, observed.minor) != version || u64::from(observed.cluster_bytes) != chosen {
        return Err(invalid(&format!(
            "protected ReFS volume-data profile differs: ReFS {}.{} with {}-byte clusters, where {}.{} with {chosen}-byte clusters is expected",
            observed.major, observed.minor, observed.cluster_bytes, version.0, version.1
        )));
    }
    Ok(observed.clusters)
}

#[derive(Clone, Serialize)]
pub struct Input<'a> {
    pub components: &'a [String],
    pub additional_names: &'a [Vec<String>],
    pub directory: bool,
    pub times: [u64; 4],
    pub attributes: u32,
    pub security: &'a [u8],
    pub expected_api_security: Option<&'a [u8]>,
    pub extended_attributes: Option<&'a crate::extended_attributes::Set>,
    pub reparse: Option<&'a crate::reparse_layout::Point>,
    /// A directory whose case-sensitive mark is carried over: whether the
    /// source's directory is marked. The directory is made with that mark,
    /// and every later observation of it asks Windows for the mark and
    /// holds it to this. None makes no claim and asks nothing: an object
    /// that is not a directory, and every directory of a run that does not
    /// carry the mark over ([`crate::directory_case::CaseMarkCarry`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    #[serde(skip)]
    pub payload: &'a [u8],
    /// Source-backed expectations carry EOF separately from supplied payload.
    /// None is an explicitly absent content digest, accepted only for the
    /// routed extent-only metadata path. Full verification requires a digest
    /// or the complete actual in-memory payload.
    pub expected_length: Option<u64>,
    pub expected_sha256: Option<&'a str>,
    pub source_offset: Option<u64>,
    pub source_runs: Vec<SourceRun>,
    pub named_streams: Vec<NamedStreamInput<'a>>,
    pub sparse: Option<&'a crate::sparse_layout::SparseLayout>,
}
#[derive(Clone, Serialize)]
pub struct NamedStreamInput<'a> {
    pub name_utf16: &'a [u16],
    pub expected_length: u64,
    pub expected_sha256: Option<&'a str>,
    pub source_offset: Option<u64>,
    pub source_runs: Vec<SourceRun>,
    pub sparse: Option<&'a crate::sparse_layout::SparseLayout>,
}
#[derive(Clone, Debug, Serialize)]
pub struct SourceRun {
    pub logical_offset: u64,
    pub physical_offset: Option<u64>,
    pub length: u64,
}
impl Input<'_> {
    fn logical_length(&self) -> u64 {
        self.expected_length.unwrap_or(self.payload.len() as u64)
    }
    /// The expected [`crate::content_digest`] (historical name), or a digest
    /// computed from the complete actual payload. An absent source-backed
    /// digest never becomes the digest of its empty placeholder slice.
    fn logical_sha256(&self) -> Option<String> {
        self.expected_sha256.map(str::to_owned).or_else(|| {
            (self.payload.len() as u64 == self.logical_length())
                .then(|| crate::content_digest::of(self.payload))
        })
    }
}
fn valid_shadow_component(s: &str) -> bool {
    let stem = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    !s.is_empty()
        && s.len() <= 100
        && !s.ends_with(['.', ' '])
        && s.bytes().all(|byte| {
            (byte == b' ' || byte.is_ascii_graphic()) && !b"<>:\"/\\|?*".contains(&byte)
        })
        && ![
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
            "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ]
        .contains(&stem.as_str())
}
/// `observe` over `items` on up to eight threads, results in item order. Items
/// are claimed in order, so after a failure every unclaimed item follows it;
/// the first failure in item order is returned.
/// A failure while observing one object of a walk, with the object's path.
/// A reason that already names the path is left as it is.
fn at_walk_object(item: &Input<'_>, error: io::Error) -> io::Error {
    let path = item.components.join("\\");
    let text = error.to_string();
    if !path.is_empty() && text.contains(&path) {
        return error;
    }
    io::Error::new(error.kind(), format!("object \\{path}: {text}"))
}

/// The next batch of a pass that takes its objects from a paged domain:
/// each object is decoded and its workspace paid for before the next is
/// decoded, so that a batch which memory cuts short after a few objects has
/// not decoded the rest of it for nothing, batch after batch.
///
/// Decoding reserves a workspace of its own, and by then the batch's
/// workspaces may hold all that the ledger has left. Whatever fails behind
/// at least one gathered object therefore ends the batch and not the pass.
/// The caller takes that object again as the first of its next batch, with
/// this batch's workspaces returned, and what it fails with then is the
/// pass's error. (With batches of 256 a lived-in data volume was refused for
/// memory in its walk on a machine with 9 GB: the ledger had 550 MB left for
/// a decoding that reserves 566.) A batch is never empty.
///
/// `pay` is told whether the object is the batch's first: that one is paid
/// for as an object taken by itself was, the others from spare memory.
fn gather_batch<O, L>(
    indexes: std::ops::Range<usize>,
    mut decode: impl FnMut(usize) -> io::Result<O>,
    mut pay: impl FnMut(&O, bool) -> io::Result<L>,
) -> io::Result<(Vec<O>, Vec<L>)> {
    let mut objects = Vec::with_capacity(indexes.len());
    let mut leases = Vec::with_capacity(indexes.len());
    for index in indexes {
        let first = objects.is_empty();
        let gathered =
            decode(index).and_then(|object| pay(&object, first).map(|lease| (object, lease)));
        match gathered {
            Ok((object, lease)) => {
                objects.push(object);
                leases.push(lease);
            }
            Err(_) if !objects.is_empty() => {
                crate::perf::add_call(crate::perf::Point::BatchCut);
                break;
            }
            Err(error) => return Err(error),
        }
    }
    if objects.is_empty() {
        return Err(invalid("a batch of objects was asked for an empty range"));
    }
    Ok((objects, leases))
}

/// When even a second object cannot fit, avoid allocating a full set
/// of slots and attempting that same decode twice on every subsequent
/// object. Try another batch after one scheduler run, by which time the
/// preceding objects and their temporary workspaces have been returned.
#[derive(Default)]
struct WalkBatches {
    serial_until: usize,
}
impl WalkBatches {
    fn gather<O, L>(
        &mut self,
        start: usize,
        count: usize,
        decode: impl FnMut(usize) -> io::Result<O>,
        pay: impl FnMut(&O, bool) -> io::Result<L>,
    ) -> io::Result<(Vec<O>, Vec<L>)> {
        let width = if start < self.serial_until {
            1
        } else {
            PARALLEL_BATCH
        };
        let end = count.min(start.saturating_add(width));
        let batch = gather_batch(start..end, decode, pay)?;
        if batch.0.len() == 1 && end - start > 1 {
            self.serial_until = start.saturating_add(crate::ordered_observation::RUN);
        }
        Ok(batch)
    }
}

/// [`gather_batch`] for the batch after one that is still held, gathered
/// while helpers observe that one, from memory the run can do without
/// alone: every object is decoded from spare memory (`decode` answers
/// `None` where that is refused or the object does not decode, as
/// [`InputDomain::object_spare`] does) and its workspace paid for as one
/// beside others (`pay` is told it is not the first). Whatever is refused or
/// fails ends the batch, which may then be empty. The objects it did not
/// take are gathered in their turn once the batches before them are taken,
/// the first of them as the first of a batch, with every rule of
/// [`gather_batch`].
fn gather_ahead<O, L>(
    indexes: std::ops::Range<usize>,
    mut decode: impl FnMut(usize) -> Option<O>,
    mut pay: impl FnMut(&O, bool) -> io::Result<L>,
) -> (Vec<O>, Vec<L>) {
    let mut objects = Vec::with_capacity(indexes.len());
    let mut leases = Vec::with_capacity(indexes.len());
    for index in indexes {
        let Some(object) = decode(index) else {
            break;
        };
        match pay(&object, false) {
            Ok(lease) => {
                objects.push(object);
                leases.push(lease);
            }
            Err(_) => {
                crate::perf::add_call(crate::perf::Point::BatchCut);
                break;
            }
        }
    }
    (objects, leases)
}

/// One object after another, on the calling thread: the part of a batch
/// whose workspace could not be paid for. Counted apart in the run's timing,
/// so that a pass which ran in turn where it could have run at once shows.
fn observe_in_turn<T, U>(items: &[T], observe: impl Fn(&T) -> U) -> Vec<U> {
    items
        .iter()
        .map(|item| {
            let _timed = crate::perf::scope(crate::perf::Point::InTurn);
            observe(item)
        })
        .collect()
}

/// What a helper thread of [`each_at_once`] holds whatever it works on: its
/// stack and the buffer its queries answer into.
const HELPER_THREAD_BYTES: u64 = 2 * 1024 * 1024 + crate::query_scratch::KEPT_BYTES as u64;

/// `work` for every item, the results in the items' order.
///
/// The passes that restore metadata made their Windows calls for one object
/// after another on one thread. Here the items whose `workspace` the ledger
/// grants as spare memory are worked on by helper threads: one for each
/// processor, as many as the ledger grants a stack and a query buffer, and
/// no more than there are runs of neighbouring items to take. Neighbours
/// tend to share a directory, and Windows takes one directory's objects one
/// at a time for some calls, so a helper takes a run of them
/// ([`crate::ordered_observation::RUN`], #140) and the helpers are spread
/// over directories. Fewer than two helpers is none. Whatever is not worked
/// on by a helper (no payer, a workspace refused, too few items) is worked
/// on by the calling thread, in order, as before.
///
/// The caller hands in only items that do not depend on one another, and
/// takes the results in order.
fn each_at_once<T: Sync, U: Send>(
    payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    items: &[T],
    workspace: impl Fn(&T) -> Option<u64>,
    work: impl Fn(&T) -> U + Sync,
) -> Vec<U> {
    each_at_once_bounded(payer, items, usize::MAX, workspace, work)
}

fn each_at_once_bounded<T: Sync, U: Send>(
    payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    items: &[T],
    max_threads: usize,
    workspace: impl Fn(&T) -> Option<u64>,
    work: impl Fn(&T) -> U + Sync,
) -> Vec<U> {
    let mut paid = Vec::new();
    let mut helpers = Vec::new();
    if let Some(payer) = payer {
        for item in items {
            match workspace(item).and_then(|bytes| payer.reserve_spare(bytes).ok()) {
                Some(lease) => paid.push(lease),
                None => {
                    crate::perf::add_call(crate::perf::Point::BatchCut);
                    break;
                }
            }
        }
        let wanted = std::thread::available_parallelism()
            .map_or(1, |cores| cores.get())
            .min(max_threads)
            .min(paid.len().div_ceil(crate::ordered_observation::RUN));
        while wanted >= 2 && helpers.len() < wanted {
            match payer.reserve_spare(HELPER_THREAD_BYTES) {
                Ok(lease) => helpers.push(lease),
                Err(_) => break,
            }
        }
    }
    let (together, in_turn) = items.split_at(if helpers.len() >= 2 { paid.len() } else { 0 });
    let mut results = Vec::with_capacity(items.len());
    if !together.is_empty() {
        let worked =
            crate::ordered_observation::observe_batch(together, helpers.len(), &|item: &T| {
                Some(work(item))
            });
        for (item, result) in together.iter().zip(worked) {
            results.push(match result {
                Some(result) => result,
                None => {
                    let _timed = crate::perf::scope(crate::perf::Point::InTurn);
                    work(item)
                }
            });
        }
    }
    drop(helpers);
    drop(paid);
    results.extend(observe_in_turn(in_turn, &work));
    results
}

/// What a helper of [`close_at_once`] holds: a small stack, and the run of
/// handles it has taken.
const CLOSING_THREAD_BYTES: u64 = 256 * 1024;
/// How many handles a helper of [`close_at_once`] takes at a time.
const CLOSING_RUN: usize = 256;

/// Closes every handle `handles` yields and returns once all are closed.
///
/// The metadata step ends holding a handle on every object of the shadow
/// and on every short-name link: some 255,000 on the full Windows volume,
/// which one thread closed one after another. Each handle is to an object
/// of its own and closing it is not a check: nothing is read between one
/// close and the next, and all of them are closed before this returns, as
/// before. So helper threads take runs of them from `handles` (which is
/// advanced under a lock, in its order, so that whatever it does as it
/// yields is done in that order) and close them beside one another. A
/// helper's stack is spare memory: as many helpers as the ledger grants one,
/// up to one for each processor; fewer than two is none, and the calling
/// thread closes them all, as before.
fn close_at_once<I: Iterator<Item = File> + Send>(
    payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    handles: I,
) {
    let mut helpers = Vec::new();
    if let Some(payer) = payer {
        let wanted = std::thread::available_parallelism().map_or(1, |cores| cores.get());
        while wanted >= 2 && helpers.len() < wanted {
            match payer.reserve_spare(CLOSING_THREAD_BYTES) {
                Ok(lease) => helpers.push(lease),
                Err(_) => break,
            }
        }
    }
    if helpers.len() < 2 {
        handles.for_each(drop);
        return;
    }
    let handles = std::sync::Mutex::new(handles);
    let take = || -> Vec<File> {
        let mut handles = handles
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handles.by_ref().take(CLOSING_RUN).collect()
    };
    std::thread::scope(|scope| {
        let mut started = 0usize;
        for _ in 0..helpers.len() {
            crate::perf::add_call(crate::perf::Point::ThreadStarts);
            let spawned = std::thread::Builder::new()
                .stack_size(CLOSING_THREAD_BYTES as usize)
                .spawn_scoped(scope, || {
                    loop {
                        let run = take();
                        if run.is_empty() {
                            break;
                        }
                        let _timed = crate::perf::scope(crate::perf::Point::AtOnce);
                        drop(run);
                    }
                });
            if spawned.is_err() {
                break;
            }
            started += 1;
        }
        // Whatever no helper could be started for is closed here.
        if started == 0 {
            loop {
                let run = take();
                if run.is_empty() {
                    break;
                }
                drop(run);
            }
        }
    });
    drop(helpers);
}

/// One pass that changes objects of `input`, each through its own handles.
///
/// `objects` gives, in the pass's order, an object's ordinal for the
/// progress line, its index and its group. Objects of one group do not
/// depend on one another; a later group may depend on an earlier one (a
/// directory's times on its children's), so a batch never crosses groups
/// and a group is finished before the next begins.
///
/// `change` makes the pass's Windows calls for one object; it calls what it
/// is handed before each mutation. `done` takes each object's result in the
/// pass's order, on the calling thread: counting, naming the object in a
/// failure, and stopping the pass or leaving the object behind.
///
/// Without `payer` every object is decoded, changed and taken before the
/// next is decoded, and the capacity check ([`InputDomain::before_mutation`])
/// is made where `change` asks for it: the pass as one thread made it. With
/// one, a batch is decoded on the calling thread, the capacity checks of its
/// `mutations` are made there before the batch's first change, and the
/// objects are changed by [`each_at_once`]. An object that fails then leaves
/// the rest of its batch changed already; the pass still ends with that
/// object's failure. An object with no mutation to make is passed over.
#[allow(clippy::too_many_arguments)]
fn change_objects<D: InputDomain, A: Send>(
    input: &D,
    payer: Option<&dyn report_memory::ReportMemoryAccountant>,
    objects: impl Iterator<Item = (usize, usize, usize)>,
    workspace: u64,
    progress: impl Fn(u64),
    mutations: impl Fn(&Input<'_>) -> usize,
    change: impl Fn(usize, &Input<'_>, &dyn Fn() -> io::Result<()>) -> io::Result<A> + Sync,
    mut done: impl FnMut(usize, io::Result<A>) -> io::Result<()>,
) -> io::Result<()> {
    let Some(payer) = payer else {
        for (ordinal, index, _) in objects {
            progress(ordinal as u64);
            let result = input
                .object(index)
                .and_then(|owned| change(index, &owned.input(), &|| input.before_mutation(0)));
            done(index, result)?;
        }
        return Ok(());
    };
    // Four times a walk's batch: each batch starts its writing threads and
    // waits for them (about a millisecond), and the metadata passes make
    // that for every object of the volume a dozen times over; an object's
    // decoded row is a few KiB. A batch still ends where the depth changes.
    const CHANGE_BATCH: usize = 4 * PARALLEL_BATCH;
    let mut objects = objects.peekable();
    let mut batch: Vec<(usize, usize)> = Vec::with_capacity(CHANGE_BATCH);
    loop {
        batch.clear();
        while let Some(&(ordinal, index, group)) = objects.peek() {
            if batch.len() == CHANGE_BATCH || batch.first().is_some_and(|&(_, g)| g != group) {
                break;
            }
            if batch.is_empty() {
                progress(ordinal as u64);
            }
            batch.push((index, group));
            objects.next();
        }
        if batch.is_empty() {
            return Ok(());
        }
        let decoded: Vec<io::Result<D::Object>> = batch
            .iter()
            .map(|&(index, _)| input.object(index))
            .collect();
        let mut outcomes: Vec<Option<io::Result<A>>> = batch.iter().map(|_| None).collect();
        let mut items = Vec::with_capacity(batch.len());
        for (slot, owned) in decoded.iter().enumerate() {
            let Ok(owned) = owned else {
                continue;
            };
            let view = owned.input();
            let count = mutations(&view);
            if count == 0 {
                continue;
            }
            match (0..count).try_for_each(|_| input.before_mutation(0)) {
                Ok(()) => items.push((slot, batch[slot].0, view)),
                Err(error) => outcomes[slot] = Some(Err(error)),
            }
        }
        // ReFS serializes metadata B-tree mutations internally; capping
        // concurrent metadata-writing helpers to 4 avoids kernel lock
        // contention across 16 cores while keeping throughput high.
        const METADATA_WRITE_THREADS: usize = 4;
        let changed = each_at_once_bounded(
            Some(payer),
            &items,
            METADATA_WRITE_THREADS,
            |_| Some(workspace),
            |(_, index, view)| change(*index, view, &|| Ok(())),
        );
        for ((slot, _, _), result) in items.iter().zip(changed) {
            outcomes[*slot] = Some(result);
        }
        drop(items);
        for ((owned, outcome), &(index, _)) in decoded.into_iter().zip(outcomes).zip(&batch) {
            match (owned, outcome) {
                (Err(error), _) => done(index, Err(error))?,
                (Ok(_), Some(result)) => done(index, result)?,
                (Ok(_), None) => {}
            }
        }
    }
}

/// How many objects a pass hands to [`observe_in_parallel`] at a time.
///
/// Every batch starts its helper threads and waits for them to end, which
/// costs about a millisecond whatever the batch holds: with 32 objects a
/// batch, a walk of the full Windows volume started 36,000 threads, two
/// seconds of the walking thread's time for that alone. A batch's query
/// workspace is paid for object by object, and a batch is cut short where
/// the ledger refuses one more, so a larger batch asks for no more memory
/// than there is.
const PARALLEL_BATCH: usize = 256;

fn observe_in_parallel<T: Sync, U: Send>(
    items: &[T],
    observe: impl Fn(&T) -> io::Result<U> + Sync,
) -> io::Result<Vec<U>> {
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    let workers = std::thread::available_parallelism()
        .map_or(1, |cores| cores.get())
        .clamp(1, 8)
        .min(items.len());
    if workers <= 1 {
        return items
            .iter()
            .map(|item| {
                let _timed = crate::perf::scope(crate::perf::Point::InTurn);
                observe(item)
            })
            .collect();
    }
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let slots: Vec<Mutex<Option<io::Result<U>>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let _sampled = crate::stack_sampler::helper();
                while !failed.load(Ordering::Acquire) {
                    let index = next.fetch_add(1, Ordering::AcqRel);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    let result = {
                        let _timed = crate::perf::scope(crate::perf::Point::AtOnce);
                        observe(item)
                    };
                    if result.is_err() {
                        failed.store(true, Ordering::Release);
                    }
                    if let Ok(mut slot) = slots[index].lock() {
                        *slot = Some(result);
                    }
                }
                relative_open::release_thread();
            });
        }
    });
    let mut reports = Vec::with_capacity(items.len());
    for slot in slots {
        let slot = slot
            .into_inner()
            .map_err(|_| io::Error::other("parallel observation slot poisoned"))?;
        match slot {
            Some(result) => reports.push(result?),
            None => return Err(io::Error::other("parallel observation stopped early")),
        }
    }
    Ok(reports)
}

/// [`observe_in_parallel`] for a pass that reads a volume back and changes
/// nothing: one helper for each processor, each taking runs of neighbouring
/// items ([`crate::ordered_observation::RUN`]).
///
/// The walks' items come in the order of the tree, so neighbours share a
/// directory, and Windows works through one directory's objects one at a
/// time for some of what a walk asks (`GetSecurityInfo`: eight threads in
/// one directory were three times slower than eight threads in eight,
/// #140). Handing the items out one by one put every thread in the same
/// directory; a run keeps each helper in its own.
///
/// Every item of the batch is observed, also after one has failed: nothing
/// is changed by observing, and the failure returned is the first in item
/// order, as before. The results are in item order.
///
/// A batch that memory cut short of two runs would have one helper and a
/// waiting caller: it is handed out item by item, as it was.
fn observe_read_back<T: Sync, U: Send>(
    items: &[T],
    observe: impl Fn(&T) -> io::Result<U> + Sync,
) -> io::Result<Vec<U>> {
    if items.len() < 2 * crate::ordered_observation::RUN {
        return observe_in_parallel(items, observe);
    }
    let helpers = std::thread::available_parallelism().map_or(1, |cores| cores.get());
    if helpers < 2 || items.len() < 2 {
        return items
            .iter()
            .map(|item| {
                let _timed = crate::perf::scope(crate::perf::Point::InTurn);
                observe(item)
            })
            .collect();
    }
    let observed =
        crate::ordered_observation::observe_batch(items, helpers, &|item| Some(observe(item)));
    let mut reports = Vec::with_capacity(items.len());
    for result in observed {
        match result {
            Some(result) => reports.push(result?),
            None => return Err(io::Error::other("read-back observation stopped early")),
        }
    }
    Ok(reports)
}

/// [`observe_read_back`] while the calling thread does `meanwhile`: the
/// helpers are started, `meanwhile` runs on this thread, and then the
/// helpers are waited for. A walk takes the batch before this one and
/// gathers the batch after it meanwhile, where it used to leave the helpers
/// idle while it did (as `ordered_observation::in_order` does for its
/// passes). The helpers are the ones [`observe_read_back`] starts, each
/// taking runs of neighbouring items, and the results and the failure
/// returned are the same: every item is observed, and the first failure in
/// item order is returned. A batch too small for two runs, or a machine
/// with one processor, is observed as [`observe_read_back`] observes it,
/// after `meanwhile`.
fn observe_read_back_while<T: Sync, U: Send, M>(
    items: &[T],
    observe: &(impl Fn(&T) -> io::Result<U> + Sync),
    meanwhile: impl FnOnce() -> M,
) -> (io::Result<Vec<U>>, M) {
    use crate::ordered_observation::RUN;
    let helpers = std::thread::available_parallelism().map_or(1, |cores| cores.get());
    if items.len() < 2 * RUN || helpers < 2 {
        let done = meanwhile();
        return (observe_read_back(items, observe), done);
    }
    let threads = helpers.min(items.len().div_ceil(RUN));
    let claimed = std::sync::atomic::AtomicUsize::new(0);
    let chunks: std::sync::Mutex<Vec<Vec<(usize, io::Result<U>)>>> =
        std::sync::Mutex::new(Vec::with_capacity(threads));
    let done = crate::ordered_observation::run_scoped(
        threads,
        &|| {
            let mut seen = Vec::new();
            loop {
                let start = claimed.fetch_add(RUN, std::sync::atomic::Ordering::Relaxed);
                if start >= items.len() {
                    break;
                }
                for (index, item) in items.iter().enumerate().skip(start).take(RUN) {
                    let _timed = crate::perf::scope(crate::perf::Point::AtOnce);
                    seen.push((index, observe(item)));
                }
            }
            chunks.lock().unwrap_or_else(|e| e.into_inner()).push(seen);
        },
        meanwhile,
    );
    let mut results: Vec<Option<io::Result<U>>> = items.iter().map(|_| None).collect();
    for seen in chunks.into_inner().unwrap_or_else(|e| e.into_inner()) {
        for (index, result) in seen {
            results[index] = Some(result);
        }
    }
    let observed = results
        .into_iter()
        .map(|result| {
            result.unwrap_or_else(|| Err(io::Error::other("read-back observation stopped early")))
        })
        .collect();
    (observed, done)
}

/// Partition `items` into contiguous same-parent-directory work units so
/// helper threads observe distinct directories concurrently instead of
/// contending on one parent directory's lock in `GetSecurityInfo` (#140).
/// A single directory larger than `max_chunk` is split into `max_chunk`-sized
/// slices so a flat directory still utilizes all cores. Units are ordered
/// largest-first (LPT) to minimize tail skew; results are always written back
/// at each item's exact original index.
fn directory_work_units<T, K: PartialEq + ?Sized>(
    items: &[T],
    threads: usize,
    min_run: usize,
    parent_key: impl Fn(&T) -> &K,
) -> Vec<std::ops::Range<usize>> {
    if items.is_empty() {
        return Vec::new();
    }
    let max_chunk = items.len().div_ceil(threads.max(1)).max(min_run.max(1));
    let mut units = Vec::new();
    let mut start = 0usize;
    while start < items.len() {
        let key = parent_key(&items[start]);
        let mut end = start + 1;
        while end < items.len() && parent_key(&items[end]) == key {
            end += 1;
        }
        let mut at = start;
        while at < end {
            let next = (at + max_chunk).min(end);
            units.push(at..next);
            at = next;
        }
        start = end;
    }
    units.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.start.cmp(&b.start)));
    units
}

/// Like [`observe_read_back_while`], scheduling contiguous same-parent
/// directory groups onto separate helper threads to avoid `GetSecurityInfo`
/// parent-directory contention while preserving exact item-order results and
/// first-error semantics.
fn observe_read_back_grouped_while<T: Sync, U: Send, M, K: PartialEq + ?Sized>(
    items: &[T],
    parent_key: impl Fn(&T) -> &K,
    observe: &(impl Fn(&T) -> io::Result<U> + Sync),
    meanwhile: impl FnOnce() -> M,
) -> (io::Result<Vec<U>>, M) {
    use crate::ordered_observation::RUN;
    let helpers = std::thread::available_parallelism().map_or(1, |cores| cores.get());
    if items.len() < 2 * RUN || helpers < 2 {
        let done = meanwhile();
        return (observe_read_back(items, observe), done);
    }
    let units = directory_work_units(items, helpers, RUN, parent_key);
    if units.len() < 2 {
        return observe_read_back_while(items, observe, meanwhile);
    }
    let threads = helpers.min(units.len());
    let claimed = std::sync::atomic::AtomicUsize::new(0);
    let chunks: std::sync::Mutex<Vec<Vec<(usize, io::Result<U>)>>> =
        std::sync::Mutex::new(Vec::with_capacity(threads));
    let done = crate::ordered_observation::run_scoped(
        threads,
        &|| {
            let mut seen = Vec::new();
            loop {
                let unit = claimed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(range) = units.get(unit) else {
                    break;
                };
                for index in range.clone() {
                    let _timed = crate::perf::scope(crate::perf::Point::AtOnce);
                    seen.push((index, observe(&items[index])));
                }
            }
            chunks.lock().unwrap_or_else(|e| e.into_inner()).push(seen);
        },
        meanwhile,
    );
    let mut results: Vec<Option<io::Result<U>>> = items.iter().map(|_| None).collect();
    for seen in chunks.into_inner().unwrap_or_else(|e| e.into_inner()) {
        for (index, result) in seen {
            results[index] = Some(result);
        }
    }
    let observed = results
        .into_iter()
        .map(|result| {
            result.unwrap_or_else(|| Err(io::Error::other("read-back observation stopped early")))
        })
        .collect();
    (observed, done)
}

/// A batch of a walk, observed and waiting to be taken: each object's row
/// and inline residual results, the residual expectations it was observed
/// with, and the query reservation of its row with the peak it was paid for.
struct ObservedBatch {
    rows: Vec<WalkedRow>,
    residuals: Vec<Vec<LayoutResidualExpectation>>,
    leases: Vec<RowLease>,
}
/// One object's row in a walk, with the identity and digest of each residual
/// tail read inline.
type WalkedRow = (ObjectReport, Vec<([u8; 16], String)>, Option<File>);
/// The query reservation of a row in a walk, and the peak it was paid for.
type RowLease = (Option<Box<dyn report_memory::ReportMemoryLease>>, u64);

/// The residual tails for the current batch, in the order used by the
/// independent counting pass. A cold reader needs only the paid batch and
/// the held provider. No helper thread reads the provider itself.
fn residual_batch(
    provider: &dyn crate::layout_residual_pages::LayoutResidualProvider,
    kept: Option<&[LayoutResidualExpectation]>,
    first: u64,
    start: usize,
    owners: &[impl ObjectInput],
) -> io::Result<(Vec<Vec<LayoutResidualExpectation>>, u64)> {
    let mut cursor = first;
    let mut buckets = vec![Vec::new(); owners.len()];
    for (slot, bucket) in buckets.iter_mut().enumerate() {
        let index = start + slot;
        if let Some(list) = kept {
            while let Some(expected) = list.get(usize::try_from(cursor).map_err(io::Error::other)?)
            {
                if expected.object_index != index {
                    break;
                }
                bucket.push(expected.clone());
                cursor = cursor
                    .checked_add(1)
                    .ok_or_else(|| invalid("residual cursor overflow"))?;
            }
        } else {
            let item = owners[slot].input();
            required_object_residuals(
                &item,
                index,
                &mut cursor,
                &mut |ordinal, index, name, length| {
                    let expected = checked_residual(provider, ordinal, index, name, length)?;
                    bucket.try_reserve(1).map_err(io::Error::other)?;
                    bucket.push(expected);
                    Ok(())
                },
            )
            .map_err(|error| at_walk_object(&item, error))?;
        }
    }
    Ok((buckets, cursor))
}

/// Start after both the written prefix and the batches still on helpers.
/// Publish the pending count only when the whole batch has been checked.
fn assign_residuals(
    inline_residuals: Option<&mut InlineResiduals<'_>>,
    pending: &mut u64,
    start: usize,
    owners: &[impl ObjectInput],
) -> io::Result<Vec<Vec<LayoutResidualExpectation>>> {
    let Some(inline) = inline_residuals else {
        return Ok(vec![Vec::new(); owners.len()]);
    };
    inline.abandoned |= crate::verify_policy::full_unremembered();
    if inline.abandoned {
        return Ok(vec![Vec::new(); owners.len()]);
    }
    let first = inline
        .taken
        .checked_add(*pending)
        .ok_or_else(|| invalid("pending residual count overflow"))?;
    let held = inline.kept.and_then(|cache| cache.get());
    let (batch, cursor) = residual_batch(
        inline.provider,
        held.as_ref().map(|list| list.list.as_slice()),
        first,
        start,
        owners,
    )?;
    *pending = cursor
        .checked_sub(inline.taken)
        .ok_or_else(|| invalid("pending residual count underflow"))?;
    Ok(batch)
}

/// Takes an observed batch into a walk's rows, in order: each object's
/// inline residual results are written, and its row is kept with its
/// reservation shrunk to it.
fn take_walked_batch(
    batch: ObservedBatch,
    result: &mut Rows,
    retained_memory: &mut Option<report_memory::Retained>,
    mut inline_residuals: Option<&mut InlineResiduals<'_>>,
    pending: &mut u64,
    memory_accountant: Option<&dyn report_memory::ReportMemoryAccountant>,
    in_blocks: bool,
    directory_capture: &mut Option<directory_pages::Capture>,
) -> io::Result<()> {
    if batch.rows.len() != batch.residuals.len() || batch.rows.len() != batch.leases.len() {
        return Err(invalid(
            "walked batch lost its row, residual or lease coverage",
        ));
    }
    for (((mut row, residual_results, directory), res_expected), (lease, peak)) in batch
        .rows
        .into_iter()
        .zip(batch.residuals)
        .zip(batch.leases)
    {
        if res_expected.len() != residual_results.len()
            || (!res_expected.is_empty() && inline_residuals.is_none())
        {
            return Err(invalid("inline residual result coverage differs"));
        }
        *pending = pending
            .checked_sub(res_expected.len() as u64)
            .ok_or_else(|| invalid("inline residual order differs"))?;
        if let Some(inline) = inline_residuals.as_deref_mut()
            && !res_expected.is_empty()
        {
            for (expected, (id, sha)) in res_expected.into_iter().zip(residual_results) {
                let length = expected.length;
                inline
                    .writer
                    .push(&crate::layout_residual_pages::LayoutResidualResult {
                        expectation: expected,
                        native_file_id: id,
                        actual_sha256: sha,
                        bytes_read: length,
                        eof_observed: true,
                    })?;
                inline.bytes_read = inline
                    .bytes_read
                    .checked_add(length)
                    .ok_or_else(|| invalid("paged residual byte count overflow"))?;
                inline.taken += 1;
                crate::perf::add_call(crate::perf::Point::InlineTail);
            }
        }
        if let Some(directory) = directory {
            let capture = directory_capture
                .as_mut()
                .ok_or_else(|| invalid("wide directory capture lacks working storage"))?;
            let payer = memory_accountant
                .ok_or_else(|| invalid("wide directory capture lacks resource accounting"))?;
            row.namespace_span = Some(
                capture
                    .record(payer, result.len(), &row, &directory)
                    .map_err(|error| {
                        io::Error::new(
                            error.kind(),
                            format!(
                                "listing wide shadow directory {:?}: {error}",
                                row.components
                            ),
                        )
                    })?,
            );
        }
        match (memory_accountant, lease) {
            (Some(payer), Some(lease)) if in_blocks => {
                report_memory::compact_row(&mut row);
                let lease = report_memory::Retained::shrink_to_row(lease, &row, peak)?;
                result.push_paid(payer, row, lease)?;
                continue;
            }
            (_, Some(lease)) => {
                if let Some(memory) = retained_memory {
                    report_memory::compact_row(&mut row);
                    memory.retain(lease, &row, peak)?;
                }
            }
            _ => {}
        }
        result.push(row)?;
    }
    Ok(())
}

fn stream_read_bytes(length: u64) -> u64 {
    // Allow the one-byte EOF probe even for an empty stream.
    length.clamp(1, 4 * 1024 * 1024)
}

/// The [`crate::content_digest`] of exactly `length` bytes, then confirmed EOF.
/// Reads are at most 4 MiB; the buffer never exceeds the stream.
fn hash_exact_stream(reader: &mut impl Read, length: u64) -> io::Result<String> {
    let mut hash = crate::content_digest::Hasher::new();
    let mut remaining = length;
    let mut buffer = vec![0u8; stream_read_bytes(length) as usize];
    while remaining > 0 {
        let count = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| invalid("stream read bound"))?;
        reader.read_exact(&mut buffer[..count])?;
        hash.update(&buffer[..count]);
        remaining -= count as u64;
    }
    if reader.read(&mut buffer[..1])? != 0 {
        return Err(invalid("converted stream has data beyond expected EOF"));
    }
    Ok(hash.finish())
}

fn resident_allocation(logical: u64, allocated: u64) -> bool {
    let cluster = crate::target_cluster::bytes();
    logical <= cluster && allocated < cluster && allocated >= logical
}

fn volume_label_matches(
    actual: &[u16],
    expected: Option<&crate::volume_label::VolumeLabel>,
) -> io::Result<bool> {
    if let Some(label) = expected {
        label.validate()?;
        Ok(actual == label.utf16())
    } else {
        Ok(actual == "n2r-retained-shadow".encode_utf16().collect::<Vec<_>>())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    ProbeRoot,
    RestoreRootOnly,
    Construct,
    ConstructRetaining,
    Verify,
    /// Metadata-only observation; accepted only through a protected native
    /// read-only lease. It never reads or verifies placeholder payload bytes.
    ObserveLayout,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct CandidateReport {
    pub legacy: crate::bitmap_layout::Candidate,
    pub metadata_inclusive: crate::bitmap_layout::Candidate,
    pub legacy_page_proof: crate::bitmap_paging::Proof,
    pub metadata_page_proof: crate::bitmap_paging::Proof,
}
#[derive(Debug, Deserialize)]
pub struct ObjectReport {
    pub components: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_names: Vec<HardLinkObservation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_streams: Vec<NamedStreamReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparse: Option<sparse_stream::Observation>,
    pub before: Arc<Snapshot>,
    pub after: Arc<Snapshot>,
    pub logical_sha256: Option<String>,
    /// Explicit complete-map encoding when page proof is present; empty for
    /// the separately checked resident/empty cases.
    pub retrieval: Vec<u8>,
    /// Present for an assembled allocated map; raw page digests are separate.
    pub retrieval_page_proof: Option<crate::retrieval_paging::Proof>,
    pub resident_data: bool,
    pub cached_validity: Vec<u8>,
    pub storage_validity: Vec<u8>,
    /// Actual paginated native replies, used instead of the single raw reply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_validity_pages: Option<InitializedRegionPages>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_validity_pages: Option<InitializedRegionPages>,
    pub integrity: Vec<u8>,
    /// Inline entries. Use `Rows::visit_directory` for a resource-backed report.
    pub namespace: Vec<namespace_layout::Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    namespace_span: Option<directory_pages::Span>,
    /// Legacy placement evidence. The native layout walk has none, so its
    /// row slots need only a pointer for this field.
    pub source_candidate: Option<Box<CandidateReport>>,
    pub streams: Vec<u8>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_profile: Option<crate::attestation::ResourceProfile>,
    pub binding: DiskBinding,
    pub before: crate::PartitionSnapshot,
    pub after: crate::PartitionSnapshot,
    pub objects: Rows,
    /// Complete metadata-inclusive allocation intervals observed through
    /// refs.sys on this mounted shadow. Not a stand-alone ownership proof.
    pub metadata_allocation: Option<crate::bitmap_layout::AllocationMap>,
    pub metadata_allocation_page_proof: Option<crate::bitmap_paging::Proof>,
    pub base_sectors: u64,
    pub privilege_states: Vec<PrivilegeState>,
    pub events: Vec<NativeEvent>,
    pub payload_bytes_written: u64,
    pub conversion_qualified: bool,
    pub root_security: RootSecurity,
    pub security_restorations: Vec<ObjectSecurityRestore>,
    pub security_repair_preflight_sha256: Option<String>,
    pub security_repair_privileges: Vec<PrivilegeState>,
    pub retention_attempts: Vec<RetentionAttempt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_mount_indexer_cache: Option<PostMountIndexerCache>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shadow_user_evacuation: Vec<evacuation::Report>,
    // Buffers above drop before their accounting guards release RAM credit.
    #[serde(skip)]
    memory: Option<report_memory::Retained>,
}

impl Report {
    /// Actual prepaid ownership of retained object rows and their collection
    /// buffers. This is deliberately not a claim that every preflight index,
    /// validation temporary or paged-result cache shares that RAM accountant.
    pub fn retained_rows_ram_accounted(&self) -> bool {
        self.memory.is_some()
    }
}

/// A newly generated, source-absent filesystem cache on the converted volume.
/// This records live reads; it never grants write authority or deletes a file.
#[derive(Debug, Serialize)]
pub struct PostMountIndexerCache {
    pub file_id: [u8; 16],
    pub attributes: u32,
    pub contents: Vec<u8>,
    pub streams: Vec<u8>,
    pub before: Snapshot,
    pub after: Snapshot,
    pub observed_filetime: u64,
}

#[derive(Debug, Serialize)]
pub struct GeneralReport {
    pub pair: GeneralSourceShadowBinding,
    pub native: Report,
    pub conversion_qualified: bool,
}

/// The report owns exactly one optional content digest for each object.
/// Absence and an all-zero digest are distinct. Only the wire form and
/// emitted payload routes need the original lowercase hexadecimal text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LayoutDigest(Option<[u8; crate::content_digest::HEX_LEN / 2]>);

impl LayoutDigest {
    fn of(index: usize, item: &Input<'_>) -> io::Result<Self> {
        if item.directory {
            return Ok(Self(None));
        }
        // Borrow a supplied expectation. Only a complete actual payload
        // can supply a digest where the source did not have one.
        let computed;
        let text = match item.expected_sha256 {
            Some(digest) => digest,
            None => {
                computed = item.logical_sha256();
                let Some(digest) = computed.as_deref() else {
                    return Ok(Self(None));
                };
                digest
            }
        };
        let mut raw = [0; crate::content_digest::HEX_LEN / 2];
        if !crate::content_digest::is_hex(text) || hex::decode_to_slice(text, &mut raw).is_err() {
            return Err(invalid(&format!(
                "invalid layout digest at object {index}, path {:?}",
                item.components
            )));
        }
        Ok(Self(Some(raw)))
    }

    fn text(self) -> Option<String> {
        self.0.map(hex::encode)
    }
}

impl Serialize for LayoutDigest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Some(bytes) = self.0 else {
            return serializer.serialize_none();
        };
        let mut text = [0; crate::content_digest::HEX_LEN];
        hex::encode_to_slice(bytes, &mut text).map_err(serde::ser::Error::custom)?;
        serializer.serialize_some(std::str::from_utf8(&text).map_err(serde::ser::Error::custom)?)
    }
}

/// A strict native metadata and stream-layout observation. This deliberately
/// cannot stand in for GeneralReport's complete logical-content verification.
/// Only the protected native lease can construct it; persisted JSON cannot.
#[derive(Debug, Serialize)]
pub struct GeneralLayoutReport {
    pair: GeneralSourceShadowBinding,
    native: Arc<Report>,
    expected_stream_sha256: Vec<LayoutDigest>,
    metadata_and_namespace_verified: bool,
    complete_stream_mappings_verified: bool,
    storage_validity_verified: bool,
    data_integrity_disabled: bool,
    payload_bytes_read: u64,
    residuals: Vec<LayoutResidualExpectation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    paged_residuals: Option<crate::layout_residual_pages::PagedLayoutResidualResults>,
    residual_contents_verified: bool,
    logical_contents_verified: bool,
    raw_image_equality_verified: bool,
    complete_allocation_graph_verified: bool,
    conversion_qualified: bool,
    #[serde(skip)]
    expected_memory: Option<report_memory::LayoutRetained>,
    #[serde(skip_serializing_if = "Option::is_none")]
    partition_source_state: Option<native::PartitionSourceMetadataState>,
    #[serde(skip)]
    partition_source: Option<native::PartitionSourceMetadataWitness>,
}

impl Drop for GeneralLayoutReport {
    fn drop(&mut self) {
        // The native report retains the lease paying for this reader/cache.
        // Close it before the native Arc can release its last accounting owner.
        drop(self.paged_residuals.take());
    }
}

impl GeneralLayoutReport {
    pub(crate) fn bind_partition_source(
        &mut self,
        witness: native::PartitionSourceMetadataWitness,
    ) -> io::Result<()> {
        if self.partition_source.is_some() {
            return Err(invalid("partition source report already bound"));
        }
        witness.require_binding(&self.pair.source)?;
        witness.revalidate(&mut Vec::new())?;
        self.partition_source_state = Some(witness.state().clone());
        self.partition_source = Some(witness);
        Ok(())
    }
    pub fn require_partition_source_owner(
        &self,
        token: &native::PartitionOwnerToken,
    ) -> io::Result<()> {
        let witness = self
            .partition_source
            .as_ref()
            .ok_or_else(|| invalid("report has no actual partition source owner"))?;
        witness.require_owner(token)?;
        witness.revalidate(&mut Vec::new())
    }
}

impl GeneralLayoutReport {
    pub fn pair(&self) -> &GeneralSourceShadowBinding {
        &self.pair
    }
    pub fn native(&self) -> &Report {
        &self.native
    }
    /// Share immutable observation facts without cloning their buffers. The
    /// report carries no native handles, lease or source/write authority.
    pub fn native_observation(&self) -> Arc<Report> {
        Arc::clone(&self.native)
    }
    pub fn residuals(&self) -> &[LayoutResidualExpectation] {
        &self.residuals
    }
    pub fn residual_contents_verified(&self) -> bool {
        self.residual_contents_verified
    }
    pub fn paged_residuals(
        &self,
    ) -> Option<&crate::layout_residual_pages::PagedLayoutResidualResults> {
        self.paged_residuals.as_ref()
    }
    pub fn residual_for(
        &self,
        object_index: usize,
        name: &[u16],
    ) -> io::Result<Option<LayoutResidualExpectation>> {
        if let Some(pages) = &self.paged_residuals {
            return Ok(pages.find(object_index, name)?.map(|r| r.expectation));
        }
        let mut found = self
            .residuals
            .iter()
            .filter(|r| r.object_index == object_index && r.stream_name_utf16 == name);
        let value = found.next().cloned();
        if found.next().is_some() {
            return Err(invalid("duplicate protected residual stream"));
        }
        Ok(value)
    }
}

/// Source-derived expectation for the initialized suffix outside the routed
/// full-cluster prefix. Never permits reading any byte before that suffix.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutResidualExpectation {
    pub object_index: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stream_name_utf16: Vec<u16>,
    pub logical_offset: u64,
    pub length: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct GeneralConvertedReport {
    pub pair: GeneralSourceShadowBinding,
    pub native: Report,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_observation: Option<ConvertedContentObservation>,
    pub conversion_qualified: bool,
}

/// Explicitly separates a mounted metadata observation from a file-content
/// proof. Expected digests in the input remain expectations, never observations.
#[derive(Debug, Serialize)]
pub struct ConvertedContentObservation {
    pub scope: &'static str,
    pub default_streams_observed: usize,
    pub named_streams_observed: usize,
    pub admitted_payload_bytes_read: u64,
    pub full_file_hashes: bool,
    pub content_equality_verified: bool,
    pub metadata_and_namespace_verified: bool,
    pub complete_stream_mappings_observed: bool,
    pub data_storage_validity_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub known_content: Option<KnownContentVerification>,
}

#[derive(Debug, Serialize)]
pub struct KnownContentVerification {
    pub streams_hashed: usize,
    pub streams_without_content_baseline: usize,
    pub payload_bytes_read: u64,
    pub privilege_states: Vec<PrivilegeState>,
    #[serde(skip)]
    memory: Option<known_content_memory::KnownContentMemory>,
}

/// Independent lab readback through backup-intent handles. Access-time updates
/// are suppressed per handle; descriptors and stored timestamps are not reset.
/// Invalid paths or unreadable streams remain explicit missing digests.
pub fn lab_content_digests_backup(paths: &[std::path::PathBuf]) -> io::Result<Vec<Option<String>>> {
    let mut privileges = Privileges::enable_for(&[
        "SeBackupPrivilege",
        "SeSecurityPrivilege",
        "SeRestorePrivilege",
    ])?;
    let mut results = Vec::with_capacity(paths.len());
    for path in paths {
        let attempt = (|| -> io::Result<String> {
            let text = path
                .to_str()
                .ok_or_else(|| invalid("lab content path is not Unicode"))?;
            let bytes = text.as_bytes();
            if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1..3] != *b":\\" {
                return Err(invalid(
                    "lab content read requires an absolute drive file path",
                ));
            }
            // The ordinary `open` helper intentionally refuses reparse points.
            // This observer opens the point itself and independently validates
            // its tag/buffer; it never follows the target named by that buffer.
            let mut file = File::options()
                .access_mode(0x01020189)
                .share_mode(3)
                .custom_flags(0x02200000)
                .open(path)?;
            suppress_access(&file)?;
            let before = info(&file, 1, 24)?;
            let length = layout::u64_at(&before, 8)?;
            if let Some(point) = crate::reparse_native::capture(&file)? {
                let tag = info(&file, 9, 8)?;
                point.validate()?;
                if length != 0
                    || before[21] != 0
                    || point.tag() != 0xa000000c
                    || layout::u32_at(&tag, 0)? & (0x800 | 0x4000) != 0
                    || layout::u32_at(&tag, 4)? != point.tag()
                {
                    return Err(invalid(
                        "lab content observer supports only an empty file symlink",
                    ));
                }
            } else {
                validate_open_type(&file, false)?;
            }
            let digest = hash_exact_stream(&mut file, length)?;
            if info(&file, 1, 24)? != before {
                return Err(invalid("lab content EOF or file state changed"));
            }
            Ok(digest)
        })();
        results.push(attempt.ok());
    }
    privileges.restore()?;
    Ok(results)
}

#[derive(Debug, Serialize)]
pub struct SecurityProjectionProbe {
    pub binding: GeneralDiskBinding,
    pub fresh_parent: String,
    pub parent_before: Snapshot,
    pub parent_after: Snapshot,
    pub child_before: Snapshot,
    pub child_after: Snapshot,
    pub parent_matches_both_views: bool,
    pub child_matches_both_views: bool,
    pub before: crate::GeneralProbe,
    pub after: crate::GeneralProbe,
    pub privilege_states: Vec<PrivilegeState>,
    pub success: bool,
}

pub fn observe_system_directory(
    binding: GeneralDiskBinding,
    volume_root: bool,
) -> io::Result<Vec<crate::attestation::Query>> {
    let mut events = Vec::new();
    native::probe_general(binding.clone(), &mut events)?;
    if native::mounted_filesystem_general(binding.clone(), &mut events)? != "ReFS" {
        return Err(invalid("system-directory probe requires ReFS"));
    }
    let mut privileges = Privileges::enable_for(&["SeBackupPrivilege", "SeSecurityPrivilege"])?;
    let file = open(
        &format!(
            "{}\\{}",
            binding.volume_path()?,
            if volume_root {
                ""
            } else {
                "System Volume Information"
            }
        ),
        true,
        false,
    )?;
    let mut calls = Vec::new();
    for class in [namespace_layout::RESTART, namespace_layout::CONTINUE] {
        let query = match info(&file, class, namespace_layout::CAPACITY) {
            Ok(bytes) => {
                let (_, used) = namespace_layout::parse(&bytes)?;
                crate::attestation::Query {
                    class,
                    bytes: bytes[..used].to_vec(),
                    native_error: None,
                }
            }
            Err(error) => crate::attestation::Query {
                class,
                bytes: vec![],
                native_error: Some(error.raw_os_error().ok_or(error)?),
            },
        };
        calls.push(query);
    }
    privileges.restore()?;
    Ok(calls)
}

/// Exercise descriptor reconstruction in a newly created scratch directory on
/// a bound ReFS data disk. Never changes the volume root or existing files.
pub fn probe_security_projection(
    binding: GeneralDiskBinding,
    fresh_parent: &str,
    parent: &Input<'_>,
    child: &Input<'_>,
    same: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<SecurityProjectionProbe> {
    if !valid_shadow_component(fresh_parent)
        || !fresh_parent.starts_with("N2R-SECURITY-")
        || fresh_parent.len() != 45
        || !parent.directory
        || child.directory
    {
        return Err(invalid("fresh security-probe directory profile differs"));
    }
    descriptor(parent.security)?;
    descriptor(child.security)?;
    let mut events = Vec::new();
    let before = native::probe_general(binding.clone(), &mut events)?;
    if native::mounted_filesystem_general(binding.clone(), &mut events)? != "ReFS" {
        return Err(invalid("security projection probe requires mounted ReFS"));
    }
    let root = format!("{}\\", binding.volume_path()?);
    let parent_path = format!("{root}{fresh_parent}");
    let child_path = format!("{parent_path}\\probe.bin");
    let mut privileges = Privileges::enable_for(&[
        "SeBackupPrivilege",
        "SeSecurityPrivilege",
        "SeRestorePrivilege",
    ])?;
    create(&parent_path, parent, 0, None)?;
    let parent_handle = open(&parent_path, true, true)?;
    let parent_before = snapshot(&parent_handle);
    backup_security(&parent_handle, parent.security)?;
    create(&child_path, child, 1, None)?;
    let child_handle = open(&child_path, false, true)?;
    let child_before = snapshot(&child_handle);
    backup_security(&child_handle, child.security)?;
    basic(&child_handle, child)?;
    child_handle.sync_all()?;
    basic(&parent_handle, parent)?;
    let child_after = snapshot(&child_handle);
    let parent_after = snapshot(&parent_handle);
    let parent_matches_both_views = security_matches(parent, &parent_after, &same)?;
    let child_matches_both_views = security_matches(child, &child_after, &same)?;
    privileges.restore()?;
    let privilege_states = privileges.audit().to_vec();
    let after = native::probe_general(binding.clone(), &mut events)?;
    let success = parent_matches_both_views
        && child_matches_both_views
        && before.disk_attributes_before == 0
        && after.disk_attributes_after == 0
        && before.gpt_layout == after.gpt_layout
        && before.device == after.device;
    Ok(SecurityProjectionProbe {
        binding,
        fresh_parent: fresh_parent.into(),
        parent_before,
        parent_after,
        child_before,
        child_after,
        parent_matches_both_views,
        child_matches_both_views,
        before,
        after,
        privilege_states,
        success,
    })
}

fn observed_shadow(
    disk: &File,
    binding: &DiskBinding,
    general: Option<&GeneralDiskBinding>,
    events: &mut Vec<NativeEvent>,
) -> io::Result<crate::PartitionSnapshot> {
    if let Some(general) = general {
        let probe = native::probe_general(general.clone(), events)?;
        Ok(crate::PartitionSnapshot {
            binding: binding.clone(),
            disk_attributes: probe.disk_attributes_after,
            device: probe.device,
            length: probe.disk_length,
            alignment: probe.alignment,
            layout: probe.gpt_layout,
        })
    } else {
        native::snapshot(disk, binding, events)
    }
}

fn observed_shadow_profile(
    disk: &File,
    binding: &DiskBinding,
    general: Option<&GeneralDiskBinding>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
    events: &mut Vec<NativeEvent>,
) -> io::Result<crate::PartitionSnapshot> {
    match protected {
        Some(lease) => lease.snapshot(binding, events),
        None => observed_shadow(disk, binding, general, events),
    }
}
#[derive(Debug, Serialize)]
pub struct RetentionAttempt {
    pub components: Vec<String>,
    pub starting_vcn: u64,
    pub destination_lcn: u64,
    pub clusters: u32,
    pub candidate: CandidateReport,
    pub submitted: bool,
    pub native_error: Option<i32>,
    /// Canonical mappings, not individual native response buffers.
    pub mapping_before: Vec<u8>,
    pub mapping_after: Vec<u8>,
    pub mapping_before_page_proof: crate::retrieval_paging::Proof,
    pub mapping_after_page_proof: crate::retrieval_paging::Proof,
    pub all_clusters_at_source: bool,
}
const MAX_RETENTION_EVIDENCE_BYTES: usize = 8 * 1024 * 1024;
// The older tree retention path keeps its original attempt budget; the
// shared free-subrun ceiling was raised for private-tree placement only.
const MAX_RETENTION_ATTEMPTS: usize = 1024;
fn bitmap_proof_heap(proof: &crate::bitmap_paging::Proof) -> usize {
    proof.pages.iter().fold(
        proof
            .encoding
            .capacity()
            .saturating_add(proof.canonical_bitmap_sha256.capacity())
            .saturating_add(proof.streaming.as_ref().map_or(0, |streaming| {
                streaming.bitmap_data_sha256.capacity()
                    + streaming.page_transcript_sha256.capacity()
            }))
            .saturating_add(
                proof
                    .pages
                    .capacity()
                    .saturating_mul(std::mem::size_of::<crate::bitmap_paging::PageProof>()),
            ),
        |n, p| {
            n.saturating_add(p.input.capacity())
                .saturating_add(p.response_sha256.capacity())
        },
    )
}
fn retrieval_proof_heap(proof: &crate::retrieval_paging::Proof) -> usize {
    proof.pages.iter().fold(
        proof
            .encoding
            .capacity()
            .saturating_add(proof.canonical_sha256.capacity())
            .saturating_add(
                proof
                    .pages
                    .capacity()
                    .saturating_mul(std::mem::size_of::<crate::retrieval_paging::PageProof>()),
            ),
        |n, p| {
            n.saturating_add(p.input.capacity())
                .saturating_add(p.response_sha256.capacity())
        },
    )
}
fn retention_attempt_heap(attempt: &RetentionAttempt) -> usize {
    attempt
        .components
        .iter()
        .fold(
            attempt
                .components
                .capacity()
                .saturating_mul(std::mem::size_of::<String>()),
            |n, s| n.saturating_add(s.capacity()),
        )
        .saturating_add(attempt.mapping_before.capacity())
        .saturating_add(attempt.mapping_after.capacity())
        .saturating_add(attempt.candidate.legacy.bitmap_sha256.capacity())
        .saturating_add(
            attempt
                .candidate
                .metadata_inclusive
                .bitmap_sha256
                .capacity(),
        )
        .saturating_add(bitmap_proof_heap(&attempt.candidate.legacy_page_proof))
        .saturating_add(bitmap_proof_heap(&attempt.candidate.metadata_page_proof))
        .saturating_add(retrieval_proof_heap(&attempt.mapping_before_page_proof))
        .saturating_add(retrieval_proof_heap(&attempt.mapping_after_page_proof))
}
fn remaining_retention_evidence(attempts: &mut Vec<RetentionAttempt>) -> io::Result<usize> {
    if attempts.len() >= MAX_RETENTION_ATTEMPTS {
        return Err(invalid("tree retention-attempt budget exceeded"));
    }
    // Reserve the actual next slot before accounting; include spare capacity,
    // not just initialized bytes. No unbounded series of full maps is retained.
    attempts
        .try_reserve_exact(1)
        .map_err(|_| invalid("retention evidence allocation failed"))?;
    let used = attempts.iter().fold(
        attempts
            .capacity()
            .saturating_mul(std::mem::size_of::<RetentionAttempt>()),
        |n, a| n.saturating_add(retention_attempt_heap(a)),
    );
    MAX_RETENTION_EVIDENCE_BYTES
        .checked_sub(used)
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("cumulative retention evidence budget exceeded"))
}
fn append_retention_attempt(
    attempts: &mut Vec<RetentionAttempt>,
    attempt: RetentionAttempt,
) -> io::Result<()> {
    if retention_attempt_heap(&attempt) > remaining_retention_evidence(attempts)? {
        return Err(invalid(
            "cumulative retention evidence budget exceeded; preserve shadow for inspection",
        ));
    }
    attempts.push(attempt);
    Ok(())
}
fn mapping_matches_run(
    runs: &[stream_layout::Run],
    starting_vcn: u64,
    destination_lcn: u64,
    clusters: u32,
) -> io::Result<bool> {
    let mut covered = starting_vcn;
    let limit = starting_vcn
        .checked_add(u64::from(clusters))
        .ok_or_else(|| invalid("retention range overflow"))?;
    for r in runs {
        let next = r
            .vcn
            .checked_add(r.clusters)
            .ok_or_else(|| invalid("retention mapping overflow"))?;
        let begin = r.vcn.max(starting_vcn);
        let end = next.min(limit);
        if begin < end {
            if begin != covered
                || !r
                    .lcn
                    .and_then(|lcn| lcn.checked_add(begin - r.vcn))
                    .is_some_and(|lcn| {
                        destination_lcn.checked_add(begin - starting_vcn) == Some(lcn)
                    })
            {
                return Ok(false);
            }
            covered = end;
        }
    }
    Ok(covered == limit)
}
fn retain_run_on_shadow(
    volume: &File,
    root: &str,
    i: &Input<'_>,
    partition: u64,
    run: &SourceRun,
    submit_if_free: bool,
    evidence_budget: usize,
    streaming: bool,
    planning_candidate: Option<CandidateReport>,
) -> io::Result<RetentionAttempt> {
    if planning_candidate.is_some() && (submit_if_free || !streaming) {
        return Err(invalid(
            "planning bitmap reuse is restricted to no-submit streaming diagnostics",
        ));
    }
    let offset = run
        .physical_offset
        .ok_or_else(|| invalid("source placement hole"))?;
    let cluster = crate::target_cluster::bytes();
    let starting_vcn = run.logical_offset / cluster;
    let h = open(&format!("{}{}", root, i.components.join("\\")), false, true)?;
    let before_capture = crate::stream_native::retrieval_capture(&h)?;
    let mapping_before = before_capture.canonical;
    let candidate = match planning_candidate {
        Some(candidate) => candidate,
        None => {
            let legacy = crate::bitmap_observation::Observation::capture(
                volume, &[0; 8], partition, streaming,
            )?;
            let mut ex = [0; 16];
            ex[8] = 1;
            let metadata =
                crate::bitmap_observation::Observation::capture(volume, &ex, partition, streaming)?;
            CandidateReport {
                legacy: legacy.view(partition)?.candidate(offset, run.length)?,
                metadata_inclusive: metadata.view(partition)?.candidate(offset, run.length)?,
                legacy_page_proof: legacy.proof(),
                metadata_page_proof: metadata.proof(),
            }
        }
    };
    if candidate.legacy.declared_clusters != partition / cluster
        || candidate.metadata_inclusive.declared_clusters != partition / cluster
        || candidate.legacy.start_lcn != offset / cluster
        || candidate.metadata_inclusive.start_lcn != offset / cluster
        || candidate.legacy.clusters != run.length / cluster
        || candidate.metadata_inclusive.clusters != run.length / cluster
    {
        return Err(invalid("retention bitmap domain is incomplete or changed"));
    }
    let clusters =
        u32::try_from(run.length / cluster).map_err(|_| invalid("retention cluster budget"))?;
    let destination_lcn = offset / cluster;
    let matches = |b: &[u8]| -> io::Result<bool> {
        mapping_matches_run(
            &stream_layout::parse_complete_retrieval(b)?,
            starting_vcn,
            destination_lcn,
            clusters,
        )
    };
    let already = matches(&mapping_before)?;
    let mut r = RetentionAttempt {
        components: i.components.to_vec(),
        starting_vcn,
        destination_lcn,
        clusters,
        candidate,
        submitted: false,
        native_error: None,
        mapping_after: mapping_before.clone(),
        mapping_before,
        mapping_after_page_proof: before_capture.proof.clone(),
        mapping_before_page_proof: before_capture.proof,
        all_clusters_at_source: already,
    };
    if retention_attempt_heap(&r) > evidence_budget {
        return Err(invalid("retention evidence budget exceeded before move"));
    }
    // Include the independent metadata view. Never force a move into an
    // occupied bootstrap/container range or relocate the NTFS source itself.
    if !submit_if_free
        || already
        || r.candidate.legacy.allocated_clusters != 0
        || r.candidate.metadata_inclusive.allocated_clusters != 0
    {
        return Ok(r);
    }
    let mut input = [0; 32];
    input[..8].copy_from_slice(&(h.as_raw_handle() as usize as u64).to_le_bytes());
    input[8..16].copy_from_slice(&starting_vcn.to_le_bytes());
    input[16..24].copy_from_slice(&destination_lcn.to_le_bytes());
    input[24..28].copy_from_slice(&clusters.to_le_bytes());
    r.submitted = true;
    if let Err(e) = ctl(volume, 0x00090074, &input, 0) {
        r.native_error = e.raw_os_error().or(Some(-1));
    }
    // A refusal can have partial completion. Do not retry; measure its actual
    // mapping and let the ordinary content/storage checks qualify the shadow.
    let after_capture = crate::stream_native::retrieval_capture(&h)?;
    r.mapping_after = after_capture.canonical;
    r.mapping_after_page_proof = after_capture.proof;
    r.all_clusters_at_source = matches(&r.mapping_after)?;
    if retention_attempt_heap(&r) > evidence_budget {
        return Err(invalid(
            "post-move evidence exceeds budget; preserve shadow and do not retry",
        ));
    }
    Ok(r)
}

/// Split around both bitmap views, then recheck and measure each move. An
/// earlier free-space observation alone never becomes retained-extent proof.
fn retain_source_run_on_shadow(
    volume: &File,
    root: &str,
    input: &Input<'_>,
    partition: u64,
    run: &SourceRun,
    attempts: &mut Vec<RetentionAttempt>,
    streaming: bool,
    reuse_no_submit_snapshot: bool,
    planning_cache: &mut Option<(
        crate::bitmap_observation::Observation,
        crate::bitmap_observation::Observation,
    )>,
    cascade: bool,
) -> io::Result<()> {
    let mut first_pass = true;
    loop {
        let progress = retain_source_run_once(
            volume,
            root,
            input,
            partition,
            run,
            attempts,
            streaming,
            reuse_no_submit_snapshot,
            planning_cache,
            first_pass,
        )?;
        // A confirmed move can free another part of this same source interval.
        // Replan from fresh maps instead of abandoning those newly free slots.
        // Never repeat a rejected/partial move or exhaust the fixed audit budget.
        if !reuse_no_submit_snapshot
            || !cascade
            || !progress
            || attempts.len() == MAX_RETENTION_ATTEMPTS
        {
            return Ok(());
        }
        first_pass = false;
    }
}

fn retain_source_run_once(
    volume: &File,
    root: &str,
    input: &Input<'_>,
    partition: u64,
    run: &SourceRun,
    attempts: &mut Vec<RetentionAttempt>,
    streaming: bool,
    reuse_no_submit_snapshot: bool,
    planning_cache: &mut Option<(
        crate::bitmap_observation::Observation,
        crate::bitmap_observation::Observation,
    )>,
    diagnose_blocked: bool,
) -> io::Result<bool> {
    remaining_retention_evidence(attempts)?;
    let first_attempt = attempts.len();
    // Bound the complete tree, including non-submitted collision diagnostics.
    let remaining = MAX_RETENTION_ATTEMPTS
        .checked_sub(attempts.len())
        .filter(|remaining| *remaining > 0)
        .ok_or_else(|| invalid("tree retention-attempt budget exceeded"))?;
    let physical_offset = run
        .physical_offset
        .ok_or_else(|| invalid("source placement hole"))?;
    if !reuse_no_submit_snapshot || planning_cache.is_none() {
        let legacy =
            crate::bitmap_observation::Observation::capture(volume, &[0; 8], partition, streaming)?;
        let mut ex = [0; 16];
        ex[8] = 1;
        let metadata =
            crate::bitmap_observation::Observation::capture(volume, &ex, partition, streaming)?;
        *planning_cache = Some((legacy, metadata));
    }
    // This cache selects candidates/diagnostics only. Each submitted move still
    // captures both live maps inside retain_run_on_shadow before native I/O.
    let (legacy, metadata) = planning_cache
        .as_ref()
        .ok_or_else(|| invalid("missing retention planning observations"))?;
    let plan = legacy.plan_free_subruns(
        metadata,
        crate::retention_layout::SourceRun {
            logical_offset: run.logical_offset,
            physical_offset,
            length: run.length,
        },
        partition,
        remaining,
    )?;
    if plan.subruns.is_empty() {
        if !diagnose_blocked {
            return Ok(false);
        }
        // A later free-space change must not turn this diagnostic into an
        // unplanned move. Already-correct placement is still recorded.
        let chunk_bytes = crate::retention_layout::max_move_bytes();
        if run.length.div_ceil(chunk_bytes) > remaining as u64 {
            return Err(invalid("retention diagnostic chunk budget exceeded"));
        }
        let mut offset = 0;
        while offset < run.length {
            let subrun = SourceRun {
                logical_offset: run.logical_offset + offset,
                physical_offset: Some(physical_offset + offset),
                length: (run.length - offset).min(chunk_bytes),
            };
            let budget = remaining_retention_evidence(attempts)?;
            let planning_candidate = if reuse_no_submit_snapshot {
                Some(CandidateReport {
                    legacy: legacy
                        .view(partition)?
                        .candidate(physical_offset + offset, subrun.length)?,
                    metadata_inclusive: metadata
                        .view(partition)?
                        .candidate(physical_offset + offset, subrun.length)?,
                    legacy_page_proof: legacy.proof(),
                    metadata_page_proof: metadata.proof(),
                })
            } else {
                None
            };
            let attempt = retain_run_on_shadow(
                volume,
                root,
                input,
                partition,
                &subrun,
                false,
                budget,
                streaming,
                planning_candidate,
            )?;
            append_retention_attempt(attempts, attempt)?;
            offset += subrun.length;
        }
    } else {
        for candidate in plan.subruns {
            let subrun = SourceRun {
                logical_offset: candidate.logical_offset,
                physical_offset: Some(candidate.physical_offset),
                length: candidate.length,
            };
            let budget = remaining_retention_evidence(attempts)?;
            let attempt = retain_run_on_shadow(
                volume, root, input, partition, &subrun, true, budget, streaming, None,
            )?;
            append_retention_attempt(attempts, attempt)?;
        }
    }
    let new_attempts = &attempts[first_attempt..];
    let progress = new_attempts
        .iter()
        .all(|attempt| attempt.native_error.is_none())
        && new_attempts
            .iter()
            .any(|attempt| attempt.submitted && attempt.all_clusters_at_source);
    if !reuse_no_submit_snapshot
        || new_attempts
            .iter()
            .any(|attempt| attempt.submitted || attempt.mapping_before != attempt.mapping_after)
    {
        // A move, even a failed/partial one, may change data or COW metadata
        // allocation. Never carry its planning snapshot into another run.
        *planning_cache = None;
    }
    Ok(progress)
}
#[derive(Debug, Serialize)]
pub struct ObjectSecurityRestore {
    pub components: Vec<String>,
    pub before: Snapshot,
    pub after: Snapshot,
    pub backup: SecurityBackup,
}
#[derive(Debug, Serialize)]
pub struct RootSecurity {
    pub before: Snapshot,
    pub after: Snapshot,
    pub matched_before: bool,
    pub matched_after: bool,
    pub backup: Option<SecurityBackup>,
}
#[derive(Debug, Serialize)]
pub struct SecurityBackup {
    pub stream_sha256: String,
    pub submitted_bytes: u32,
    pub accepted_bytes: u32,
    pub context_released: bool,
}
fn security_stream(sd: &[u8]) -> io::Result<Vec<u8>> {
    security_stream_with_limit(sd, 65536)
}
fn security_stream_with_limit(sd: &[u8], maximum: u64) -> io::Result<Vec<u8>> {
    if sd.len() < 20
        || sd.len() as u64 > maximum
        || sd
            .len()
            .checked_add(20)
            .is_none_or(|n| n > u32::MAX as usize)
    {
        return Err(invalid("security backup length"));
    }
    // WIN32_STREAM_ID ends at cStreamName (offset 20), not sizeof(struct),
    // which includes WCHAR[1] and alignment padding. This stream is unnamed.
    let mut stream = vec![0; 20];
    stream[0..4].copy_from_slice(&3u32.to_le_bytes());
    stream[4..8].copy_from_slice(&2u32.to_le_bytes());
    stream[8..16].copy_from_slice(&(sd.len() as u64).to_le_bytes());
    stream.extend_from_slice(sd);
    Ok(stream)
}
fn backup_security(file: &File, sd: &[u8]) -> io::Result<SecurityBackup> {
    backup_security_with_limit(file, sd, None)
}
fn backup_security_write_with_limit(
    file: &File,
    sd: &[u8],
    maximum: Option<u64>,
) -> io::Result<Vec<u8>> {
    let stream = if let Some(maximum) = maximum {
        descriptor_with_limit(sd, maximum)?;
        security_stream_with_limit(sd, maximum)?
    } else {
        descriptor(sd)?;
        security_stream(sd)?
    };
    let mut accepted = 0;
    let mut context = ptr::null_mut();
    // SAFETY: synchronous backup-semantics handle with WRITE_DAC, WRITE_OWNER
    // and ACCESS_SYSTEM_SECURITY; bounded initialized stream; private context
    // starts NULL and is passed unchanged to the mandatory abort/cleanup call.
    let result = check(unsafe {
        BackupWrite(
            file.as_raw_handle(),
            stream.as_ptr(),
            stream.len() as u32,
            &mut accepted,
            0,
            1,
            &mut context,
        )
    });
    let mut ignored = 0;
    let cleanup = check(unsafe {
        BackupWrite(
            file.as_raw_handle(),
            ptr::null(),
            0,
            &mut ignored,
            1,
            1,
            &mut context,
        )
    });
    result?;
    cleanup?;
    if accepted as usize != stream.len() {
        return Err(invalid("partial root backup-security restoration"));
    }
    Ok(stream)
}
fn backup_security_with_limit(
    file: &File,
    sd: &[u8],
    maximum: Option<u64>,
) -> io::Result<SecurityBackup> {
    let stream = backup_security_write_with_limit(file, sd, maximum)?;
    Ok(SecurityBackup {
        stream_sha256: hex::encode(Sha256::digest(&stream)),
        submitted_bytes: stream.len() as u32,
        accepted_bytes: stream.len() as u32,
        context_released: true,
    })
}
fn security_matches(
    input: &Input<'_>,
    actual: &Snapshot,
    same: &impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<bool> {
    let kernel = actual
        .kernel_security
        .as_ref()
        .ok_or_else(|| invalid("root kernel security missing"))?;
    if actual.security_error.is_some() || kernel.native_error.is_some() {
        return Err(invalid("root security query failed"));
    }
    Ok(same(
        input.expected_api_security.unwrap_or(input.security),
        &actual.security,
    )? && same(input.security, &kernel.bytes)?)
}
fn extended_attributes_match(input: &Input<'_>, actual: &Snapshot) -> io::Result<bool> {
    let Some(expected) = input.extended_attributes else {
        // Replay of a historical request conveys no EA preservation claim.
        return Ok(true);
    };
    expected.validate().map_err(io::Error::other)?;
    if actual.extended_attributes_error.is_some() {
        return Err(invalid("native extended-attribute query failed"));
    }
    let observed = actual
        .extended_attributes
        .as_ref()
        .ok_or_else(|| invalid("native extended-attribute observation missing"))?;
    observed.validate().map_err(io::Error::other)?;
    Ok(expected.equivalent(observed))
}
fn reparse_matches(input: &Input<'_>, actual: &Snapshot) -> io::Result<bool> {
    let Some(observed) = &actual.reparse else {
        return Ok(input.reparse.is_none());
    };
    if observed.error.is_some() {
        return Err(invalid("native reparse query failed"));
    }
    if let Some(expected) = input.reparse {
        expected.validate()?;
    }
    if let Some(point) = &observed.point {
        point.validate()?;
    }
    Ok(observed.point.as_ref() == input.reparse)
}
/// Whether a directory's case-sensitive mark is what its source's is, where
/// the mark is carried over. A directory that makes no claim was not asked,
/// and an answer for one is refused as an observation of something else. A
/// query Windows failed is an error with Windows' code: an unanswered mark
/// is never taken for an unmarked directory.
fn directory_case_matches(input: &Input<'_>, actual: &Snapshot) -> io::Result<bool> {
    let expected = input.case_sensitive.filter(|_| input.directory);
    match (expected, &actual.directory_case_sensitivity) {
        (None, None) => Ok(true),
        (None, Some(_)) => Err(invalid(
            "a case-sensitive mark was observed for an object that carries none over",
        )),
        (Some(_), None) => Err(invalid(
            "the case-sensitive mark of a directory that carries it over was not observed",
        )),
        (Some(marked), Some(query)) => {
            if let Some(code) = query.native_error {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "asking Windows for the directory's case-sensitive mark failed with error {code}"
                    ),
                ));
            }
            if query.class != 23 || query.bytes.len() != 4 {
                return Err(invalid("native directory case query is malformed"));
            }
            Ok(layout::u32_at(&query.bytes, 0)? == u32::from(marked))
        }
    }
}
/// What a mark that differs is, for a refusal: "the source's directory is
/// marked case-sensitive and the new one has flags 0x0".
fn directory_case_difference(input: &Input<'_>, actual: &Snapshot) -> String {
    format!(
        "the source's directory is {} and the new one has flags {}",
        match input.case_sensitive {
            Some(true) => "marked case-sensitive",
            Some(false) => "not marked case-sensitive",
            None => "not asked for its case-sensitive mark",
        },
        actual
            .directory_case_sensitivity
            .as_ref()
            .filter(|query| query.native_error.is_none() && query.bytes.len() == 4)
            .and_then(|query| layout::u32_at(&query.bytes, 0).ok())
            .map_or_else(
                || "that were not read".to_owned(),
                |flags| format!("{flags:#x}")
            )
    )
}
/// Adds the mark's query to the snapshot of a directory that carries it over.
fn with_directory_case(file: &File, input: &Input<'_>, mut observed: Snapshot) -> Snapshot {
    if input.directory && input.case_sensitive.is_some() {
        observed.directory_case_sensitivity =
            Some(crate::attestation_native::target_directory_case(file));
    }
    observed
}
/// Gives a directory that was just made, and is still empty, the mark its
/// source directory has, and reads it back. Nothing is asked or changed
/// where the mark is not carried over.
fn settle_new_directory_case(path: &str, input: &Input<'_>) -> io::Result<()> {
    let Some(marked) = input.case_sensitive else {
        return Ok(());
    };
    let named = |what: &str, error: io::Error| {
        io::Error::new(error.kind(), format!("new directory {path}: {what}{error}"))
    };
    let directory = open(path, true, true)
        .map_err(|error| named("opening it to set its case-sensitive mark: ", error))?;
    crate::directory_case::settle(&directory, marked)
        .map(|_| ())
        .map_err(|error| named("", error))
}
fn metadata_snapshot(file: &File, input: &Input<'_>) -> Snapshot {
    let observed = if input.extended_attributes.is_some() || input.reparse.is_some() {
        snapshot_with_ea(file)
    } else {
        snapshot(file)
    };
    with_directory_case(file, input, observed)
}
fn metadata_snapshot_with_limit(file: &File, input: &Input<'_>, maximum: Option<u64>) -> Snapshot {
    if let Some(maximum) = maximum {
        // The extended attributes are asked for only where the object has
        // some to compare, and the reparse point where it has one or has
        // extended attributes (as `metadata_snapshot` does): what was asked
        // for and then set aside is no longer asked for at all.
        let observed = crate::attestation_native::source_snapshot_paged_scoped(
            file,
            false,
            usize::try_from(maximum).unwrap_or(usize::MAX),
            input.extended_attributes.is_some(),
            input.extended_attributes.is_some() || input.reparse.is_some(),
        );
        with_directory_case(file, input, observed)
    } else {
        metadata_snapshot(file, input)
    }
}
/// An object's metadata as its security is checked. Every caller reads only
/// the two security views from it (`security_matches`, the protection
/// restore, the auto-inheritance reset), so with a row bound only those two
/// are asked for: not its identity, times, size or attributes, its extended
/// attributes or its reparse point. A check of the identity asks for it
/// itself.
fn security_snapshot_with_limit(file: &File, maximum: Option<u64>) -> Snapshot {
    if let Some(maximum) = maximum {
        crate::attestation_native::security_snapshot_paged(
            file,
            usize::try_from(maximum).unwrap_or(usize::MAX),
        )
    } else {
        snapshot(file)
    }
}
fn repeat_snapshot(file: &File, previous: &Snapshot) -> Snapshot {
    let layout_only = previous.kernel_security.is_none()
        && previous.security.is_empty()
        && previous.security_error.is_none();
    let maximum = previous.security.len().max(
        previous
            .kernel_security
            .as_ref()
            .map_or(0, |q| q.bytes.len()),
    );
    let mut observation = if layout_only {
        crate::attestation_native::source_snapshot_paged_layout_only(
            file,
            false,
            previous.extended_attributes.is_some() || previous.extended_attributes_error.is_some(),
            previous.reparse.is_some(),
        )
    } else if maximum > crate::attestation::MAX_SECURITY_BYTES {
        crate::attestation_native::source_snapshot_paged_scoped(
            file,
            false,
            maximum,
            previous.extended_attributes.is_some() || previous.extended_attributes_error.is_some(),
            previous.reparse.is_some(),
        )
    } else if previous.extended_attributes.is_some()
        || previous.extended_attributes_error.is_some()
        || previous.reparse.is_some()
    {
        snapshot_with_ea(file)
    } else {
        snapshot(file)
    };
    // Preserve the explicit feature scope of historical readback evidence.
    // Basic/tag/identity fields remain present; new schema-11 admission requires
    // actual reparse observations and cannot obtain them through this replay.
    if previous.reparse.is_none() {
        observation.reparse = None;
    }
    if previous.extended_attributes.is_none() && previous.extended_attributes_error.is_none() {
        observation.extended_attributes = None;
        observation.extended_attributes_error = None;
    }
    // A directory whose mark was observed is asked for it again.
    if previous.directory_case_sensitivity.is_some() {
        observation.directory_case_sensitivity =
            Some(crate::attestation_native::target_directory_case(file));
    }
    observation
}
fn query_bytes(s: &Snapshot, class: i32, length: usize) -> io::Result<&[u8]> {
    let q = s
        .queries
        .iter()
        .find(|q| q.class == class && q.native_error.is_none() && q.bytes.len() == length)
        .ok_or_else(|| invalid("missing native shadow metadata query"))?;
    Ok(&q.bytes)
}
fn basic_bytes(i: &Input<'_>) -> Vec<u8> {
    let mut b = Vec::with_capacity(40);
    for t in i.times {
        b.extend_from_slice(&t.to_le_bytes());
    }
    b.extend_from_slice(&i.attributes.to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    b
}
fn has_sparse(i: &Input<'_>) -> bool {
    i.sparse.is_some() || i.named_streams.iter().any(|s| s.sparse.is_some())
}
fn attributes_allowed(i: &Input<'_>) -> bool {
    i.attributes
        & !((if has_sparse(i) { 0x2237 } else { 0x2037 })
            | if i.reparse.is_some() { 0x400 } else { 0 })
        == 0
        && (i.attributes & 0x400 != 0) == i.reparse.is_some()
        && i.reparse.is_none_or(|point| {
            point.validate().is_ok()
                && !i.components.is_empty()
                && (point.tag() != 0xa0000003 || i.directory)
                && (i.directory
                    || (i.logical_length() == 0
                        && i.named_streams.is_empty()
                        && i.sparse.is_none()))
                // Extended attributes beside a reparse point: what the
                // Windows Subsystem for Linux keeps owner and mode in, and
                // nothing else's.
                && (crate::reparse_layout::is_wsl_tag(point.tag())
                    || i.extended_attributes.is_none_or(|ea| ea.is_empty()))
        })
}
/// Exact source-basic metadata predicate shared by constructor preflight and
/// native completion. This inspects supplied values only and grants no target
/// support, construction capability or write authority.
pub fn basic_input_allowed(item: &Input<'_>) -> bool {
    !item
        .times
        .iter()
        .any(|value| *value == 0 || *value >= i64::MAX as u64)
        && attributes_allowed(item)
        && (item.attributes & 16 != 0) == item.directory
}
/// Windows reports a file that has no attributes as FILE_ATTRIBUTE_NORMAL
/// (0x80); the stored NTFS value for the same state is zero.
fn basic_matches(i: &Input<'_>, actual: &[u8]) -> bool {
    let expected = basic_bytes(i);
    if actual.len() != expected.len() {
        return false;
    }
    let mut actual = actual.to_vec();
    if actual[32..36] == 0x80u32.to_le_bytes() {
        actual[32..36].fill(0);
    }
    actual == expected
}
// Only a pre-restoration diagnosis. Final comparisons never normalize control
// flags: BACKUP_SECURITY_DATA must restore the exact original descriptor.
fn creation_loss_only(
    expected: &[u8],
    actual: &[u8],
    same: &impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<bool> {
    if same(expected, actual)? {
        return Ok(true);
    }
    if expected.len() < 20 || actual.len() < 20 {
        return Ok(false);
    }
    let want = u16::from_le_bytes(expected[2..4].try_into().unwrap());
    let got = u16::from_le_bytes(actual[2..4].try_into().unwrap());
    if want ^ got != 0x400 || want & 0x400 == 0 {
        return Ok(false);
    }
    let mut restored = actual.to_vec();
    restored[2..4].copy_from_slice(&want.to_le_bytes());
    same(expected, &restored)
}

fn validate_existing_content_domain(
    report: &Report,
    input: &impl InputDomain,
    same: &impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    before_restore: bool,
    root_basic_after_mutation: Option<&[u8; 40]>,
    verify_contents: bool,
    allow_post_mount_svi: bool,
) -> io::Result<()> {
    validate_existing_content_domain_with_memory(
        report,
        input,
        same,
        before_restore,
        root_basic_after_mutation,
        verify_contents,
        allow_post_mount_svi,
        None,
    )
}
fn validate_existing_content_domain_with_memory(
    report: &Report,
    input: &impl InputDomain,
    same: &impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    before_restore: bool,
    root_basic_after_mutation: Option<&[u8; 40]>,
    verify_contents: bool,
    allow_post_mount_svi: bool,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<()> {
    validate_existing_content_domain_with_memory_and_windows_aliases(
        report,
        input,
        same,
        before_restore,
        root_basic_after_mutation,
        verify_contents,
        allow_post_mount_svi,
        memory,
        None,
        false,
    )
}

/// Validate source object rows and the separate constructor-owned Windows alias
/// overlay. Alias entries never become fabricated source objects or hard links.
/// The opaque owner must retain/revalidate its native reparse-point evidence;
/// namespace attribute bits alone are not proof of current reparse bytes.
pub fn validate_existing_windows_aliases_content_domain_with_memory(
    report: &Report,
    input: &impl InputDomain,
    aliases: &windows_aliases::VerifiedWindowsAliases,
    same: &impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    before_restore: bool,
    root_basic_after_mutation: Option<&[u8; 40]>,
    verify_contents: bool,
    allow_post_mount_svi: bool,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<()> {
    validate_existing_content_domain_with_memory_and_windows_aliases(
        report,
        input,
        same,
        before_restore,
        root_basic_after_mutation,
        verify_contents,
        allow_post_mount_svi,
        memory,
        Some(aliases),
        false,
    )
}

enum NamespaceChild {
    Source(usize),
    Alias(usize),
}

struct ExpectedNamespaceChild {
    tagged_index: usize,
    attributes: u32,
}

impl ExpectedNamespaceChild {
    const ALIAS: usize = 1;
    const OBSERVED: usize = 2;
    const TAG_COUNT: usize = 4;

    fn new(child: NamespaceChild, attributes: u32) -> io::Result<Self> {
        let (index, tag) = match child {
            NamespaceChild::Source(index) => (index, 0),
            NamespaceChild::Alias(index) => (index, Self::ALIAS),
        };
        // The origin and observation bits use the same word as the index.
        // Row and alias ordinals already refer to domains of larger entries.
        let tagged_index = index
            .checked_mul(Self::TAG_COUNT)
            .map(|index| index | tag)
            .ok_or_else(|| invalid("namespace child index exceeds address space"))?;
        Ok(Self {
            tagged_index,
            attributes,
        })
    }

    fn child(&self) -> NamespaceChild {
        let index = self.tagged_index / Self::TAG_COUNT;
        if self.tagged_index & Self::ALIAS != 0 {
            NamespaceChild::Alias(index)
        } else {
            NamespaceChild::Source(index)
        }
    }

    /// Holds a listed entry to the child it names. `child_components` is the
    /// child's first name (its row's path); `listed_components` the name
    /// that was listed, which for a file with other names (hard links) may
    /// be another of them: an error names both.
    fn observe(
        &mut self,
        actual_attributes: u32,
        identity_matches: bool,
        child_components: impl FnOnce() -> io::Result<Vec<String>>,
        listed_components: impl FnOnce() -> io::Result<Vec<String>>,
    ) -> io::Result<()> {
        let duplicate = self.tagged_index & Self::OBSERVED != 0;
        // Windows lists a file with no attributes as NORMAL (0x80).
        let attributes_match = actual_attributes == self.attributes
            || (self.attributes == 0 && actual_attributes == 0x80);
        if duplicate || !attributes_match || !identity_matches {
            let context = serde_json::json!({
                "path": child_components()?,
                "listed_path": listed_components()?,
                "duplicate": duplicate,
                "actual_attributes": actual_attributes,
                "expected_attributes": self.attributes,
                "identity_matches": identity_matches,
            });
            return Err(invalid(&format!(
                "existing shadow namespace identity differs: {context}"
            )));
        }
        self.tagged_index |= Self::OBSERVED;
        Ok(())
    }
}

/// The path of a listed entry: its directory's and its own name.
fn listed_path(directory: &[String], name_utf16: &[u16]) -> Vec<String> {
    let mut path = directory.to_vec();
    path.push(String::from_utf16_lossy(name_utf16));
    path
}

/// A separate identity pass keeps the checker's temporary array out of the
/// namespace index's lifetime. The rows already retain the native IDs.
fn validate_native_file_ids(
    objects: &Rows,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
    indexer_file_id: Option<&[u8; 16]>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<()> {
    let count = objects
        .len()
        .checked_add(aliases.map_or(0, |aliases| aliases.entries.len()))
        .ok_or_else(|| invalid("native identity count overflow"))?;
    let bytes = count
        .checked_mul(mem::size_of::<[u8; 16]>())
        .ok_or_else(|| invalid("native identity workspace overflow"))?;
    // The array where the ledger has room for it now; where it has not and
    // the payer offers working storage, the identities are put in order
    // there instead (`namespace_sorted::check_file_ids`), which holds a
    // batch and a page window a run whatever the number of objects. A payer
    // with no storage pays for the array as memory it cannot do without.
    let _memory = match memory {
        None => None,
        Some(payer) => {
            let bytes = (bytes as u64)
                .checked_add(payer.lease_heap_bytes())
                .ok_or_else(|| invalid("native identity adapter RAM overflow"))?;
            match payer.reserve_if_room(bytes) {
                Ok(lease) => Some(lease),
                Err(_) => match payer.spill_source() {
                    Some(source) => {
                        return namespace_sorted::check_file_ids(
                            spill_sort::SpillSort::new(payer, source)?,
                            objects,
                            aliases,
                            indexer_file_id,
                        );
                    }
                    None => Some(payer.reserve(bytes)?),
                },
            }
        }
    };
    let mut ids = Vec::new();
    ids.try_reserve_exact(count).map_err(io::Error::other)?;
    for index in 0..objects.len() {
        let identity = objects.identity(index)?;
        ids.push(identity[8..].try_into().expect("16-byte file ID"));
    }
    if let Some(aliases) = aliases {
        for alias in &aliases.entries {
            ids.push(
                alias.file_id_info[8..]
                    .try_into()
                    .expect("16-byte alias file ID"),
            );
        }
    }
    check_distinct_native_file_ids(&mut ids, indexer_file_id)
}

fn check_distinct_native_file_ids(
    ids: &mut [[u8; 16]],
    indexer_file_id: Option<&[u8; 16]>,
) -> io::Result<()> {
    ids.sort_unstable();
    if ids.first() == Some(&[0; 16]) || ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid("zero or duplicate existing shadow identity"));
    }
    if indexer_file_id.is_some_and(|id| ids.binary_search(id).is_ok()) {
        return Err(invalid(
            "post-mount indexer cache aliases an admitted source object",
        ));
    }
    Ok(())
}

fn validate_existing_content_domain_with_memory_and_windows_aliases(
    report: &Report,
    input: &impl InputDomain,
    same: &impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    before_restore: bool,
    root_basic_after_mutation: Option<&[u8; 40]>,
    verify_contents: bool,
    allow_post_mount_svi: bool,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
    allow_layout_only_security: bool,
) -> io::Result<()> {
    if report.objects.len() != input.len() {
        return Err(invalid("existing shadow object coverage differs"));
    }
    if let Some(aliases) = aliases {
        aliases.require_input(input)?;
        if !aliases.is_empty() && memory.is_none() {
            return Err(invalid(
                "derived alias validation requires its actual resource memory payer",
            ));
        }
    }
    validate_native_file_ids(
        &report.objects,
        aliases,
        report
            .post_mount_indexer_cache
            .as_ref()
            .map(|cache| &cache.file_id),
        memory,
    )?;
    let _alias_memory = if let Some(aliases) = aliases {
        aliases.reserve_validation_memory(memory)?
    } else {
        None
    };
    let (mut namespace_capacity, validation_bytes) = domain_memory::validation_plan(input)?;
    if let Some(aliases) = aliases {
        // The existing alias validation lease also covers their packed names
        // and entries. Source rows pay only for their share of the arrays.
        for alias in &aliases.entries {
            let name = alias
                .components
                .last()
                .ok_or_else(|| invalid("Windows alias path is empty"))?;
            namespace_capacity.include(name)?;
        }
    }
    // The packed namespace is held in memory where the ledger has room for
    // it now; where it has not and the payer offers working storage, the
    // same names are put in order there and checked as they come back
    // (`namespace_sorted::check_namespace`), which holds a batch and a page
    // window a run whatever the number of objects. (In memory, the index of
    // the walks of two million files took 695 MiB.) A payer with no storage
    // pays for the index as memory it cannot do without, as before.
    let mut sorted = None;
    let _index_memory = match memory {
        None => None,
        Some(payer) => {
            let bytes = validation_bytes
                .checked_add(payer.lease_heap_bytes())
                .ok_or_else(|| invalid("validation adapter RAM overflow"))?;
            match payer.reserve_if_room(bytes) {
                Ok(lease) => Some(lease),
                Err(_) => match payer.spill_source() {
                    Some(source) => {
                        sorted = Some(spill_sort::SpillSort::new(payer, source)?);
                        None
                    }
                    None => Some(payer.reserve(bytes)?),
                },
            }
        }
    };
    // The packed namespace rejects duplicate paths under their parent. The
    // root has no parent and is still counted separately.
    let mut roots = 0usize;
    let mut directories = Vec::new();
    let mut expected_children = if sorted.is_none() {
        Some(expected_namespace::ExpectedNamespace::new(
            namespace_capacity,
        )?)
    } else {
        None
    };
    // Set when only the root's later times differ; cleared by the entry that
    // explains them.
    let mut root_times_refusal = None;
    report.objects.for_each(|index, o| {
        let owner = input.object(index)?;
        let item = owner.input();
        let i = &item;
        for (single, pages, usage) in [
            (&o.cached_validity, o.cached_validity_pages.as_ref(), 1),
            (&o.storage_validity, o.storage_validity_pages.as_ref(), 2),
        ] {
            if pages.is_some() && (i.directory || i.sparse.is_some() || o.resident_data) {
                return Err(invalid(
                    "resident/directory/sparse object cannot carry ordinary initialized-region pages",
                ));
            }
            initialized_regions::validate_transport(
                single,
                pages,
                i.logical_length(),
                usage,
                true,
            )?;
        }
        let expected_content = if verify_contents && !i.directory {
            Some(i.logical_sha256().ok_or_else(|| {
                invalid("full existing-tree verification requires a content expectation")
            })?)
        } else {
            None
        };
        if !before_restore
            && (!extended_attributes_match(i, &o.before)?
                || !extended_attributes_match(i, &o.after)?
                || !reparse_matches(i, &o.before)?
                || !reparse_matches(i, &o.after)?)
        {
            return Err(invalid("existing shadow extended attributes differ"));
        }
        // The mark is set when the directory is made, so it is held to the
        // source's in every walk, before the other metadata is restored too.
        for observed in [&o.before, &o.after] {
            if !directory_case_matches(i, observed)? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the case-sensitive mark of the new volume's directory differs: {}",
                        directory_case_difference(i, observed)
                    ),
                ));
            }
        }
        let expected_owned = basic_bytes(i);
        if i.components.is_empty()
            && root_basic_after_mutation.is_some_and(|after| {
                after[..8] != expected_owned[..8] || after[32..] != expected_owned[32..]
            })
        {
            return Err(invalid(
                "mutation root policy cannot change source creation time or attributes",
            ));
        }
        let expected_basic: &[u8] = if i.components.is_empty() {
            root_basic_after_mutation.map_or(&expected_owned, |bytes| bytes.as_slice())
        } else {
            &expected_owned
        };
        let actual_basic = query_bytes(&o.before, 0, 40)?;
        let cache_directory_times = if i.components == ["System Volume Information"] {
            report
                .post_mount_indexer_cache
                .as_ref()
                .is_some_and(|cache| {
                    let Ok(cache_basic) = query_bytes(&cache.before, 0, 40) else {
                        return false;
                    };
                    let Ok(created) = layout::u64_at(cache_basic, 0) else {
                        return false;
                    };
                    actual_basic[..8] == expected_basic[..8]
                        && actual_basic[32..] == expected_basic[32..]
                        && created >= layout::u64_at(expected_basic, 24).unwrap_or(u64::MAX)
                        && created <= cache.observed_filetime
                        && [8, 16, 24].into_iter().all(|at| {
                            let old = layout::u64_at(expected_basic, at).unwrap_or(u64::MAX);
                            let now = layout::u64_at(actual_basic, at).unwrap_or(0);
                            now >= old && now <= cache.observed_filetime
                        })
                })
        } else {
            false
        };
        // Windows makes "System Volume Information" on a mounted volume that
        // has none. The new entry is allowed below, and making it moves the
        // root's last-access, last-write and change times; whether the entry
        // is there is known once the root's listing has been checked.
        let root_times_moved = i.components.is_empty()
            && allow_post_mount_svi
            && root_basic_after_mutation.is_none()
            && actual_basic != expected_basic
            && only_times_moved_forward(expected_basic, actual_basic, filetime_now()?);
        // A file with no attributes is stored by NTFS as zero and reported by
        // Windows as NORMAL. That equivalence holds for every object, not
        // only sparse files; the root keeps its own exact expectation.
        let basic_differs = actual_basic != expected_basic
            && !((has_sparse(i) || !i.components.is_empty()) && basic_matches(i, actual_basic))
            && !cache_directory_times;
        if i.components != o.components || basic_differs || o.before != o.after {
            // Creation, last access, last write and change time (8 bytes each),
            // then attributes.
            let refusal = invalid(&format!(
                "existing shadow path, basic metadata or stability differs: \\{}: path_same={}, stable={}, {} hard-link names, expected basic {}, actual basic {}",
                i.components.join("\\"),
                i.components == o.components,
                o.before == o.after,
                i.additional_names.len(),
                hex::encode(expected_basic),
                hex::encode(actual_basic),
            ));
            if !root_times_moved || i.components != o.components || o.before != o.after {
                return Err(refusal);
            }
            root_times_refusal = Some(refusal);
        }
        if i.components.is_empty() {
            roots += 1;
            if roots > 1 {
                return Err(invalid("duplicate existing shadow root"));
            }
        }
        if i.directory {
            match &mut sorted {
                Some(sort) => {
                    if i.reparse.is_none() {
                        namespace_sorted::push_directory(sort, report, index, i.components, o)?;
                    }
                }
                None => directories.push((index, i.components.to_vec(), i.reparse.is_some())),
            }
        }
        let attributes = i.attributes | if has_sparse(i) { 0x200 } else { 0 };
        for (link, path) in hard_links::paths(i).enumerate() {
            if let Some((name, parent)) = path.split_last() {
                match (&mut sorted, &mut expected_children) {
                    (Some(sort), _) => namespace_sorted::push_expected(
                        sort,
                        parent,
                        name,
                        namespace_sorted::Expected {
                            alias: false,
                            index,
                            link,
                            attributes,
                            // The child's identity as its row has it.
                            id: query_bytes(&o.before, 18, 24)?[8..24]
                                .try_into()
                                .map_err(|_| invalid("native file identity length differs"))?,
                        },
                    )?,
                    (None, Some(expected_children)) => expected_children.insert(
                        parent,
                        name,
                        ExpectedNamespaceChild::new(NamespaceChild::Source(index), attributes)?,
                    )?,
                    (None, None) => return Err(invalid("expected namespace absent")),
                }
            }
        }
        let standard = query_bytes(&o.before, 1, 24)?;
        if layout::u32_at(standard, 16)? != hard_links::count(i)?
            || standard[20] != 0
            || (standard[21] != 0) != i.directory
            || (!i.directory && layout::u64_at(standard, 8)? != i.logical_length())
            || (verify_contents && o.logical_sha256 != expected_content)
            || (!verify_contents && o.logical_sha256.is_some())
        {
            return Err(invalid(
                "existing shadow links, type, EOF or contents differ",
            ));
        }
        hard_links::verify(i, &o.before, &o.additional_names)?;
        if !i.directory || !i.named_streams.is_empty() {
            streams::verify(i, o, verify_contents)?;
        }
        let skip_security = allow_layout_only_security
            && o.before.security.is_empty()
            && o.before.security_error.is_none()
            && o.before.kernel_security.is_none();
        if !skip_security {
            let kernel = o
                .before
                .kernel_security
                .as_ref()
                .ok_or_else(|| invalid("existing shadow security missing"))?;
            if o.before.security_error.is_some() || kernel.native_error.is_some() {
                return Err(invalid("existing shadow security query failed"));
            }
            for (expected, actual) in [
                (
                    i.expected_api_security.unwrap_or(i.security),
                    o.before.security.as_slice(),
                ),
                (i.security, kernel.bytes.as_slice()),
            ] {
                let matched = if before_restore {
                    creation_loss_only(expected, actual, same)?
                } else {
                    same(expected, actual)?
                };
                if !matched {
                    return Err(invalid(
                        "existing shadow security differs beyond the recorded creation control-bit loss",
                    ));
                }
            }
        }
        Ok(())
    })?;
    if let Some(aliases) = aliases {
        if report.objects.is_empty() {
            return Err(invalid("Windows alias source root absent"));
        }
        // The identity of a row is 24 bytes. The rows keep them at hand:
        // the links name their parents and targets in no order of rows.
        let identity = |index: usize| report.objects.identity(index);
        let root_identity = identity(0)?;
        for (ordinal, alias) in aliases.entries.iter().enumerate() {
            let parent_owner = input.object(alias.parent_object_index)?;
            let parent = parent_owner.input();
            let canonical_owner = input.object(alias.canonical_object_index)?;
            let canonical = canonical_owner.input();
            if alias.parent_object_index >= report.objects.len() {
                return Err(invalid("Windows alias parent report row absent"));
            }
            if alias.canonical_object_index >= report.objects.len() {
                return Err(invalid("Windows alias canonical report row absent"));
            }
            if identity(alias.parent_object_index)? != alias.parent_file_id_info
                || identity(alias.canonical_object_index)? != alias.canonical_file_id_info
            {
                return Err(invalid(
                    "Windows alias parent or canonical native identity changed",
                ));
            }
            if alias.components.is_empty()
                || alias.canonical_components.is_empty()
                || alias.components == alias.canonical_components
                || !parent.directory
                || parent.reparse.is_some()
                || alias.components[..alias.components.len() - 1] != *parent.components
                || alias.canonical_components[..alias.canonical_components.len() - 1]
                    != *parent.components
                || canonical.directory != alias.directory
                || alias
                    .components
                    .iter()
                    .any(|c| !crate::shadow_names::valid_unicode_component(c))
                || (alias.attributes & 16 != 0) != alias.directory
                || alias.attributes & 0x400 == 0
                || alias.file_id_info[..8] != root_identity[..8]
            {
                return Err(invalid(
                    "Windows alias parent, identity, type or source mapping differs",
                ));
            }
            alias.point.validate()?;
            let canonical_sibling = hard_links::paths(&canonical)
                .any(|path| path == alias.canonical_components.as_slice())
                && crate::reparse_layout::Point::relative_component_alias(
                    &alias
                        .canonical_components
                        .last()
                        .expect("nonempty canonical path")
                        .encode_utf16()
                        .collect::<Vec<_>>(),
                )
                .is_ok_and(|point| point == alias.point);
            if !canonical_sibling {
                return Err(invalid(
                    "Windows alias point does not name a canonical sibling",
                ));
            }
            let name = alias.components.last().expect("nonempty alias path");
            match (&mut sorted, &mut expected_children) {
                (Some(sort), _) => namespace_sorted::push_expected(
                    sort,
                    parent.components,
                    name,
                    namespace_sorted::Expected {
                        alias: true,
                        index: ordinal,
                        link: 0,
                        attributes: alias.attributes,
                        id: alias.file_id_info[8..]
                            .try_into()
                            .map_err(|_| invalid("Windows alias identity length differs"))?,
                    },
                )?,
                (None, Some(expected_children)) => expected_children.insert(
                    parent.components,
                    name,
                    ExpectedNamespaceChild::new(NamespaceChild::Alias(ordinal), alias.attributes)?,
                )?,
                (None, None) => return Err(invalid("expected namespace absent")),
            }
        }
    }
    if let Some(sort) = sorted {
        namespace_sorted::check_namespace(
            sort,
            &namespace_sorted::Context {
                report,
                input,
                aliases,
                before_restore,
                verify_contents,
                allow_post_mount_svi,
                accounted: memory.is_some(),
            },
            &mut root_times_refusal,
        )?;
        // The root's times moved and no new "System Volume Information"
        // explains it.
        return root_times_refusal.map_or(Ok(()), Err);
    }
    let mut expected_children =
        expected_children.ok_or_else(|| invalid("expected namespace absent"))?;
    expected_children.finish()?;
    let svi_name: Vec<u16> = "System Volume Information".encode_utf16().collect();
    let indexer_name: Vec<u16> = "IndexerVolumeGuid".encode_utf16().collect();
    for (index, path, reparse) in directories {
        if reparse {
            continue;
        }
        let components = path.as_slice();
        let mut expected = expected_children.children(components);
        let mut matched = 0;
        let mut cache_seen = false;
        let is_svi = components == ["System Volume Information"];
        report.objects.visit_directory(index, |entry| {
            if entry.name_utf16 == [46] || entry.name_utf16 == [46, 46] {
                return Ok(());
            }
            if is_svi
                && entry.name_utf16 == indexer_name
                && report
                    .post_mount_indexer_cache
                    .as_ref()
                    .is_some_and(|cache| {
                        cache.file_id == entry.file_id && cache.attributes == entry.attributes
                    })
            {
                if cache_seen {
                    return Err(invalid(
                        "duplicate post-mount indexer cache directory entry",
                    ));
                }
                cache_seen = true;
                return Ok(());
            }
            if components.is_empty()
                && allow_post_mount_svi
                && entry.name_utf16 == svi_name
                && !expected.contains_key(entry.name_utf16.as_slice())
                && entry.attributes & 16 != 0
                && entry.attributes & 0x400 == 0
            {
                root_times_refusal = None;
                return Ok(());
            }
            let child = expected
                .get_mut(entry.name_utf16.as_slice())
                .ok_or_else(|| {
                    namespace_sorted::unexpected_entry(
                        &entry.name_utf16,
                        components,
                        entry.attributes,
                        aliases,
                        before_restore,
                        verify_contents,
                        allow_post_mount_svi,
                        memory.is_some(),
                    )
                })?;
            // The entry is held to the child it names. The child's path is
            // read only to say what differs: a directory's children lie
            // anywhere among the rows, and reading each one's row to look
            // its identity up by path read a block of rows back for every
            // entry once the rows were in working storage.
            match child.child() {
                NamespaceChild::Source(child_index) => {
                    if child_index >= report.objects.len() {
                        return Err(invalid("source namespace child index differs"));
                    }
                    // The child's identity as its row has it: what the map
                    // of identities holds under the child's path.
                    let identity = report.objects.identity(child_index)?;
                    child.observe(
                        entry.attributes,
                        identity[8..] == entry.file_id[..],
                        || {
                            report
                                .objects
                                .with(child_index, |child| Ok(child.components.clone()))
                        },
                        || Ok(listed_path(components, &entry.name_utf16)),
                    )?;
                }
                NamespaceChild::Alias(alias_index) => {
                    let alias = aliases
                        .and_then(|a| a.entries.get(alias_index))
                        .ok_or_else(|| invalid("derived namespace child index differs"))?;
                    child.observe(
                        entry.attributes,
                        alias.file_id_info[8..] == entry.file_id,
                        || Ok(alias.components.clone()),
                        || Ok(listed_path(components, &entry.name_utf16)),
                    )?;
                }
            }
            matched += 1;
            Ok(())
        })?;
        if matched != expected.len() {
            return Err(namespace_sorted::missing_entry(
                components,
                matched,
                expected.len(),
            ));
        }
        if is_svi && report.post_mount_indexer_cache.is_some() && !cache_seen {
            return Err(invalid("post-mount indexer cache missing from directory"));
        }
    }
    // The root's times moved and no new "System Volume Information" explains it.
    root_times_refusal.map_or(Ok(()), Err)
}

/// Whether `actual` differs from `expected` (two FILE_BASIC_INFORMATION
/// images) only in that its last-access, last-write and change times are
/// later, and none is later than `now`. Creation time and attributes are equal.
fn only_times_moved_forward(expected: &[u8], actual: &[u8], now: u64) -> bool {
    expected.len() == 40
        && actual.len() == 40
        && actual[..8] == expected[..8]
        && actual[32..] == expected[32..]
        && [8, 16, 24].into_iter().all(|at| {
            let time = |bytes: &[u8]| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            time(expected) <= time(actual) && time(actual) <= now
        })
}

/// The system clock as a Windows FILETIME.
fn filetime_now() -> io::Result<u64> {
    let since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid("system clock predates Unix epoch"))?;
    u64::try_from(since_epoch.as_nanos() / 100 + 116_444_736_000_000_000)
        .map_err(|_| invalid("system clock exceeds the FILETIME range"))
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn ctl(file: &File, code: u32, input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    if size > 2 * 1024 * 1024 || input.len() > 64 {
        return Err(invalid("shadow control bound"));
    }
    crate::perf::add_call(crate::perf::Point::Controls);
    crate::query_scratch::with(size, |response| {
        let mut used = 0;
        // SAFETY: borrowed handle, initialized separate buffers, synchronous call.
        check(unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                response.as_mut_ptr().cast(),
                size as u32,
                &mut used,
                ptr::null_mut(),
            )
        })?;
        if used as usize > size {
            return Err(invalid("oversized shadow control response"));
        }
        Ok(response[..used as usize].to_vec())
    })
}
fn info(file: &File, class: i32, size: usize) -> io::Result<Vec<u8>> {
    info_read(file, class, size, |response| Ok(response.to_vec()))
}
/// One query answered into this thread's query buffer and read there: for a
/// class whose answer is a list of unstated length in a worst-case buffer,
/// `read` copies out the entries and not the buffer.
fn info_read<T>(
    file: &File,
    class: i32,
    size: usize,
    read: impl FnOnce(&[u8]) -> io::Result<T>,
) -> io::Result<T> {
    crate::perf::add_call(crate::perf::Point::Queries);
    crate::query_scratch::with(size, |response| {
        // SAFETY: aligned initialized storage of the exact class-specific size.
        check(unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                response.as_mut_ptr().cast(),
                size as u32,
            )
        })?;
        read(response)
    })
}
/// A file's stream list (FileStreamInfo), read in this thread's query
/// buffer. Nearly every file answers within the first 64 KiB. One with
/// hundreds of named streams needs more: the query is repeated with a larger
/// buffer, up to what an NTFS file can have.
fn stream_info_read<T>(file: &File, read: impl FnOnce(&[u8]) -> io::Result<T>) -> io::Result<T> {
    let mut size = stream_layout::MAX_STREAM_BUFFER;
    let mut read = Some(read);
    loop {
        crate::perf::add_call(crate::perf::Point::Queries);
        let result = crate::query_scratch::with(size, |response| {
            // SAFETY: aligned initialized storage of the stated size.
            check(unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle(),
                    7,
                    response.as_mut_ptr().cast(),
                    size as u32,
                )
            })?;
            (read.take().expect("the list is read once"))(response)
        });
        match result {
            // ERROR_INSUFFICIENT_BUFFER or ERROR_MORE_DATA: the list is longer.
            Err(error)
                if read.is_some()
                    && matches!(error.raw_os_error(), Some(122 | 234))
                    && size < stream_layout::MAX_STREAM_LIST_BYTES =>
            {
                size = (size * 2).min(stream_layout::MAX_STREAM_LIST_BYTES);
            }
            other => return other,
        }
    }
}
fn stream_info(file: &File) -> io::Result<Vec<u8>> {
    stream_info_read(file, |response| Ok(response.to_vec()))
}
fn suppress_access(file: &File) -> io::Result<()> {
    let no_update = FILETIME {
        dwLowDateTime: u32::MAX,
        dwHighDateTime: u32::MAX,
    };
    crate::perf::add_call(crate::perf::Point::Sets);
    // SAFETY: documented per-handle suppression, no stored timestamp supplied.
    check(unsafe { SetFileTime(file.as_raw_handle(), ptr::null(), &no_update, ptr::null()) })
}
/// Access for a handle that restores an object's metadata: every specific
/// file right but FILE_DELETE_CHILD (0x40), with READ_CONTROL, WRITE_DAC,
/// WRITE_OWNER, SYNCHRONIZE and ACCESS_SYSTEM_SECURITY, and never DELETE.
///
/// The private objects of a shadow admit SYSTEM alone. An elevated
/// administrator reaches them only through the backup and restore
/// privileges, which grant exactly these rights. FILE_DELETE_CHILD is not
/// among them, no code here uses it, and asking for it (the mask used to be
/// 0x011e01ff) made every conversion fail for an administrator at the first
/// private directory, while SYSTEM, the only account the lab ran as, was
/// never refused.
pub(crate) const METADATA_WRITE_ACCESS: u32 = 0x011e_01bf;

/// [`METADATA_WRITE_ACCESS`] without FILE_READ_DATA, FILE_WRITE_DATA,
/// FILE_APPEND_DATA and FILE_EXECUTE (0x27): the rights of a file object's
/// metadata handle in a fresh metadata completion of a run that checks and
/// verifies once (`object_handles::narrows_file_handles`). Every call that
/// completion makes through such a handle takes these: queries of its
/// information, streams and mapping (any access), its security
/// (READ_CONTROL, WRITE_DAC, WRITE_OWNER, ACCESS_SYSTEM_SECURITY, which
/// BackupWrite of a security stream uses as well), its extended attributes
/// (FILE_READ_EA, FILE_WRITE_EA), its basic information and the timestamp
/// suppression (FILE_WRITE_ATTRIBUTES), a hard link made to it
/// (FileLinkInformation asks no right of the file). A reparse point is set
/// through a handle opened again with the data-write rights
/// (`WindowedHandles::held_writable`), and a file is flushed only in a run
/// that does not check once. Holding no data rights, such a handle is
/// outside Windows' sharing check, which considers only read, execute,
/// write, append and delete access.
pub(crate) const METADATA_FILE_ACCESS: u32 = METADATA_WRITE_ACCESS & !0x27;

/// FILE_FLAG_BACKUP_SEMANTICS on a file that is created in, or opened from, a
/// private directory. Without it Windows decides by the directory's own
/// descriptor whether a file may be added, and that descriptor admits SYSTEM
/// alone; with it the restore privilege decides, as it does for every
/// directory (`CreateDirectoryW` always asks with backup intent). It changes
/// nothing for SYSTEM.
pub(crate) const BACKUP_INTENT: u32 = 0x0200_0000;

/// Creates a private file, or a named stream on one, that must not exist yet.
///
/// A whole file is created with CREATE_NEW. A named stream is asked for with
/// OPEN_ALWAYS and refused if it was already there. Where the path is in the
/// extended-length form (every private object's is), the stream is made by
/// `NtCreateFile` ([`create_stream_held`]), whose status block says whether
/// it created the stream or opened one; the last error `CreateFileW` leaves
/// is not that answer everywhere: natively on ARM64 (Windows 11, build
/// 26200) it was ERROR_ALREADY_EXISTS for the first create of every named
/// stream of a conversion's private files, which were refused as existing,
/// while the x64 executable on the same machine was told 0. ReFS
/// does not let an administrator CREATE_NEW a stream on a file whose
/// descriptor admits SYSTEM alone, even with the restore privilege and backup
/// intent (error 5), while the same caller may create it with OPEN_ALWAYS;
/// probed on the lab's ReFS, 2026-11-12. SYSTEM gets the same new stream
/// either way, and an existing one is refused either way.
pub(crate) fn create_fresh(
    path: &[u16],
    named_stream: bool,
    access: u32,
    security: &SECURITY_ATTRIBUTES,
    flags: u32,
) -> io::Result<File> {
    const CREATE_NEW: u32 = 1;
    const OPEN_ALWAYS: u32 = 4;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    if path.last() != Some(&0) {
        return Err(invalid("private object path is not NUL-terminated"));
    }
    if named_stream && let Some(file) = create_stream_held(path, access, security, flags)? {
        return Ok(file);
    }
    crate::perf::add_call(crate::perf::Point::Opens);
    // SAFETY: NUL-terminated path, live descriptor, no sharing, no template.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            0,
            security,
            if named_stream {
                OPEN_ALWAYS
            } else {
                CREATE_NEW
            },
            flags,
            ptr::null_mut(),
        )
    };
    let reported = io::Error::last_os_error();
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(reported);
    }
    // SAFETY: unique ownership of the handle just returned.
    let file = unsafe { File::from_raw_handle(handle) };
    if named_stream && reported.raw_os_error() == Some(ERROR_ALREADY_EXISTS) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the private named stream already exists",
        ));
    }
    Ok(file)
}

/// A new named stream, made by `NtCreateFile` as `CreateFileW` would make it
/// with OPEN_ALWAYS (FILE_OPEN_IF), and refused unless the status block says
/// it was created (FILE_CREATED); one that was there (FILE_OPENED) is
/// refused as existing. `CreateFileW`'s flags are translated as it
/// translates them; one this does not know is refused, never guessed.
///
/// `None` where `path` (NUL-terminated) is not in the extended-length form
/// (`\\?\`), the only one whose NT name is the path itself: the caller then
/// makes the stream through `CreateFileW`.
fn create_stream_held(
    path: &[u16],
    access: u32,
    security: &SECURITY_ATTRIBUTES,
    flags: u32,
) -> io::Result<Option<File>> {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const FILE_OPEN_IF: u32 = 3;
    const FILE_OPENED: usize = 1;
    const FILE_CREATED: usize = 2;
    // What CreateFileW adds to every access it asks for.
    const SYNCHRONIZE_AND_READ_ATTRIBUTES: u32 = 0x0010_0000 | 0x80;
    // FILE_ATTRIBUTE_* (the low word) and the flags this translates.
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const KNOWN: u32 = 0xffff
        | FILE_FLAG_WRITE_THROUGH
        | FILE_FLAG_BACKUP_SEMANTICS
        | FILE_FLAG_OPEN_REPARSE_POINT;
    let text = path.strip_suffix(&[0]).unwrap_or(path);
    let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    let Some(rest) = text.strip_prefix(prefix.as_slice()) else {
        return Ok(None);
    };
    if flags & !KNOWN != 0 {
        return Err(invalid(&format!(
            "a private named stream's flags {flags:#x} include one this does not translate"
        )));
    }
    let mut options = 0x20; // FILE_SYNCHRONOUS_IO_NONALERT
    if flags & FILE_FLAG_WRITE_THROUGH != 0 {
        options |= 0x2; // FILE_WRITE_THROUGH
    }
    if flags & FILE_FLAG_BACKUP_SEMANTICS != 0 {
        options |= 0x4000; // FILE_OPEN_FOR_BACKUP_INTENT
    } else {
        options |= 0x40; // FILE_NON_DIRECTORY_FILE
    }
    if flags & FILE_FLAG_OPEN_REPARSE_POINT != 0 {
        options |= 0x0020_0000; // FILE_OPEN_REPARSE_POINT
    }
    let name: Vec<u16> = r"\??\".encode_utf16().chain(rest.iter().copied()).collect();
    let bytes = name
        .len()
        .checked_mul(2)
        .and_then(|bytes| u16::try_from(bytes).ok())
        .ok_or_else(|| invalid("a private named stream's path exceeds a native name"))?;
    let object_name = windows_sys::Win32::Foundation::UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = ObjectAttributes {
        length: mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: security.lpSecurityDescriptor,
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    let mut status_block = windows_sys::Win32::System::IO::IO_STATUS_BLOCK::default();
    crate::perf::add_call(crate::perf::Point::Opens);
    // SAFETY: the name, its counted string and the attributes are live for
    // the synchronous call; the descriptor is the caller's; no sharing; the
    // handle is written only on success.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE_AND_READ_ATTRIBUTES,
            &attributes,
            &mut status_block,
            ptr::null(),
            flags & 0xffff,
            0,
            FILE_OPEN_IF,
            options,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: a pure status translation.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(invalid(
            "a private named stream's create returned no handle",
        ));
    }
    // SAFETY: unique ownership of the handle just returned.
    let file = unsafe { File::from_raw_handle(handle) };
    match status_block.Information {
        FILE_CREATED => Ok(Some(file)),
        FILE_OPENED => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the private named stream already exists",
        )),
        other => Err(invalid(&format!(
            "a private named stream's create answered {other}, neither created nor opened"
        ))),
    }
}

/// OBJECT_ATTRIBUTES, for [`create_directory_held`] and [`create_stream_held`].
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: windows_sys::Win32::Foundation::HANDLE,
    object_name: *const windows_sys::Win32::Foundation::UNICODE_STRING,
    attributes: u32,
    security_descriptor: *mut core::ffi::c_void,
    security_quality_of_service: *mut core::ffi::c_void,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut windows_sys::Win32::Foundation::HANDLE,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut windows_sys::Win32::System::IO::IO_STATUS_BLOCK,
        allocation: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        extended_attributes: *const core::ffi::c_void,
        extended_attributes_length: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

/// A new directory made with `security` and opened with `access` by one
/// call, as `CreateDirectoryW` makes it and [`open`] then opens it again
/// (shared for reading and writing, for backup, never following a reparse
/// point, synchronous): one create where there were two and a close. A
/// name that exists is refused, as `CreateDirectoryW` refuses it.
///
/// `None` where `path` is not in the extended-length form (`\\?\`), which
/// is the only one whose NT name is the path itself: the caller then makes
/// the directory the old way.
fn create_directory_held(
    path: &str,
    security: *mut core::ffi::c_void,
    access: u32,
) -> io::Result<Option<File>> {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const FILE_CREATE: u32 = 2;
    const FILE_CREATED: usize = 2;
    // FILE_DIRECTORY_FILE, FILE_SYNCHRONOUS_IO_NONALERT,
    // FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT.
    const OPTIONS: u32 = 0x1 | 0x20 | 0x4000 | 0x0020_0000;
    let Some(rest) = path.strip_prefix(r"\\?\") else {
        return Ok(None);
    };
    let name: Vec<u16> = r"\??\".encode_utf16().chain(rest.encode_utf16()).collect();
    let bytes = name
        .len()
        .checked_mul(2)
        .and_then(|bytes| u16::try_from(bytes).ok())
        .ok_or_else(|| invalid("a new directory's path exceeds a native name"))?;
    let object_name = windows_sys::Win32::Foundation::UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = ObjectAttributes {
        length: mem::size_of::<ObjectAttributes>() as u32,
        root_directory: ptr::null_mut(),
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: security,
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    let mut status_block = windows_sys::Win32::System::IO::IO_STATUS_BLOCK::default();
    crate::perf::add_call(crate::perf::Point::Opens);
    // SAFETY: the name, its counted string and the attributes are live for
    // the synchronous call; the descriptor is the caller's validated one or
    // null; the handle is written only on success.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut status_block,
            ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            3,
            FILE_CREATE,
            OPTIONS,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: a pure status translation.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(invalid("a new directory's create returned no handle"));
    }
    // SAFETY: unique ownership of the handle just returned.
    let file = unsafe { File::from_raw_handle(handle) };
    if status_block.Information != FILE_CREATED {
        return Err(invalid("a new directory was opened, not created"));
    }
    Ok(Some(file))
}

/// An existing object named by one `component` of the directory `parent`
/// is open, opened relative to the parent's handle (`RootDirectory`), with
/// `access`, shared for reading and writing, and with the `CreateFile`
/// `flags` the walk uses (FILE_FLAG_BACKUP_SEMANTICS and
/// FILE_FLAG_OPEN_REPARSE_POINT are the ones honoured): what
/// [`open_protected_unchecked`] opens by the full path, without Windows
/// resolving every ancestor of the object again. As `CreateFileW` does, the
/// handle is synchronous and asks for SYNCHRONIZE and FILE_READ_ATTRIBUTES
/// besides `access`, and is opened case-insensitively.
///
/// A component that is empty or holds a separator or a stream's colon is
/// refused: it is opened by its full path instead.
pub(crate) fn open_child(
    parent: &File,
    component: &str,
    access: u32,
    flags: u32,
) -> io::Result<File> {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    const FILE_OPEN: u32 = 1;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // FILE_SYNCHRONOUS_IO_NONALERT; with backup semantics
    // FILE_OPEN_FOR_BACKUP_INTENT, otherwise FILE_NON_DIRECTORY_FILE, as
    // `CreateFileW` maps them; FILE_OPEN_REPARSE_POINT.
    let mut options = 0x20;
    if flags & FILE_FLAG_BACKUP_SEMANTICS != 0 {
        options |= 0x4000;
    } else {
        options |= 0x40;
    }
    if flags & FILE_FLAG_OPEN_REPARSE_POINT != 0 {
        options |= 0x0020_0000;
    }
    if component.is_empty() || component.contains(['\\', '/', ':']) {
        return Err(invalid("a relative open names one plain component"));
    }
    let mut stack_name = [0u16; 256];
    let mut heap_name = Vec::new();
    let name: &[u16] = {
        let mut len = 0usize;
        let mut overflowed = false;
        for unit in component.encode_utf16() {
            if len < stack_name.len() {
                stack_name[len] = unit;
                len += 1;
            } else {
                if !overflowed {
                    heap_name.extend_from_slice(&stack_name[..len]);
                    overflowed = true;
                }
                heap_name.push(unit);
            }
        }
        if overflowed {
            &heap_name
        } else {
            &stack_name[..len]
        }
    };
    let bytes = name
        .len()
        .checked_mul(2)
        .and_then(|bytes| u16::try_from(bytes).ok())
        .ok_or_else(|| invalid("a relative open's component exceeds a native name"))?;
    let object_name = windows_sys::Win32::Foundation::UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attributes = ObjectAttributes {
        length: mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
        object_name: &object_name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: ptr::null_mut(),
        security_quality_of_service: ptr::null_mut(),
    };
    let mut handle = ptr::null_mut();
    let mut status_block = windows_sys::Win32::System::IO::IO_STATUS_BLOCK::default();
    crate::perf::add_call(crate::perf::Point::Opens);
    // SAFETY: the name, its counted string and the attributes are live for
    // the synchronous call; the parent's handle is borrowed for it; the
    // handle is written only on success.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &attributes,
            &mut status_block,
            ptr::null(),
            0,
            3,
            FILE_OPEN,
            options,
            ptr::null(),
            0,
        )
    };
    if status < 0 {
        // SAFETY: a pure status translation.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(invalid("a relative open returned no handle"));
    }
    // SAFETY: unique ownership of the handle just returned.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn open(path: &str, directory: bool, write: bool) -> io::Result<File> {
    crate::perf::add_call(crate::perf::Point::Opens);
    let f = File::options()
        // Metadata handles need WRITE_DAC/WRITE_OWNER, never DELETE. Retaining
        // the root handle must not prevent its later finalization/observation.
        .access_mode(if write {
            METADATA_WRITE_ACCESS
        } else {
            0x01020189
        })
        .share_mode(3)
        .custom_flags(0x02200000)
        .open(path)?;
    suppress_access(&f)?;
    validate_open_type(&f, directory)?;
    Ok(f)
}

// The protected lease already prevents persisted access-time changes. These
// handles request no write access and issue no per-handle timestamp setter;
// exact native before/after metadata remains part of verification.
fn open_protected_readonly(path: &str, directory: bool) -> io::Result<File> {
    open_protected(path, directory, PROTECTED_READ_ACCESS)
}
fn open_protected(path: &str, directory: bool, access: u32) -> io::Result<File> {
    let f = open_protected_unchecked(path, access)?;
    validate_open_type(&f, directory)?;
    Ok(f)
}
/// [`open_protected`] without its type check, for a caller that makes that
/// check itself from the basic information it reads through the handle
/// ([`validate_open_type_from`]).
fn open_protected_unchecked(path: &str, access: u32) -> io::Result<File> {
    crate::perf::add_call(crate::perf::Point::Opens);
    File::options()
        .access_mode(access)
        .share_mode(3)
        .custom_flags(0x02200000)
        .open(path)
}

// ACCESS_SYSTEM_SECURITY | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_READ_EA | FILE_READ_DATA.
const PROTECTED_READ_ACCESS: u32 = 0x01020089;

/// [`PROTECTED_READ_ACCESS`] without the right to read the object's data (for
/// a directory, to list it): for a handle through which only metadata is
/// asked for. Its identity, attributes, security, extended attributes,
/// reparse point, streams and extents need none of it.
///
/// It is not asked for where it is not used because the first time a file is
/// opened for reading, the system's real-time protection examines it, and
/// that does not get faster with more threads: in the lab, opening files for
/// their attributes takes 0.004 ms each on eight threads, and opening the
/// same files for reading for the first time 0.013 ms, as long as on one. A
/// walk opens every object of the volume, and the check of the short-name
/// links opens every link and what it names.
const PROTECTED_METADATA_ACCESS: u32 = PROTECTED_READ_ACCESS & !0x1;

fn validate_open_type(f: &File, directory: bool) -> io::Result<()> {
    validate_open_type_basic(&info(f, 0, 40)?, directory)
}
/// [`validate_open_type`] from the object's FILE_BASIC_INFO as read through
/// its handle.
fn validate_open_type_basic(attrs: &[u8], directory: bool) -> io::Result<()> {
    let flags = layout::u32_at(attrs, 32)?;
    if flags & (0x400 | 0x800 | 0x4000) != 0 || (flags & 16 != 0) != directory {
        return Err(invalid("shadow path type or encoding differs"));
    }
    Ok(())
}
/// [`validate_open_type`] from the basic information a metadata snapshot of
/// the handle read, where it read it; otherwise it is asked again, so that a
/// failure reports Windows' own error.
fn validate_open_type_from(f: &File, snapshot: &Snapshot, directory: bool) -> io::Result<()> {
    match query_bytes(snapshot, 0, 40) {
        Ok(basic) => validate_open_type_basic(basic, directory),
        Err(_) => validate_open_type(f, directory),
    }
}
/// Whether this process observes each thing of a volume held read-only once:
/// a run that verifies once, or the recovery of one
/// ([`crate::verify_policy::repeats_once_as_verified`]), which walks the
/// same volume as the conversion does and leaves out what it leaves out.
fn observes_frozen_once() -> bool {
    crate::verify_policy::verifies_once() || crate::verify_policy::repeats_once_as_verified()
}
fn validate_bound_type(file: &File, item: &Input<'_>) -> io::Result<()> {
    let Some(expected) = item.reparse else {
        return validate_open_type(file, item.directory);
    };
    expected.validate()?;
    let tag = info(file, 9, 8)?;
    let flags = layout::u32_at(&tag, 0)?;
    if flags & (0x800 | 0x4000) != 0
        || (flags & 16 != 0) != item.directory
        || flags & 0x400 == 0
        || layout::u32_at(&tag, 4)? != expected.tag()
        || crate::reparse_native::capture(file)?.as_ref() != Some(expected)
    {
        return Err(invalid("bound reparse object type/tag/data differs"));
    }
    Ok(())
}
/// The digest of a stream's residual tail, `length` bytes at `offset`, with
/// its end proved: `length + 1` bytes are asked for into a thread-local
/// scratch buffer, and getting exactly `length` proves EOF without a second
/// `ReadFile` per tail or a heap allocation per file.
fn read_residual_sha(file: &mut File, offset: u64, length: usize) -> io::Result<String> {
    thread_local! {
        static RESIDUAL_SCRATCH: std::cell::RefCell<Vec<u8>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    RESIDUAL_SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        let want = length + 1;
        if scratch.len() < want {
            scratch.resize(want, 0);
        }
        let mut got = 0usize;
        // Positional reads: the offset travels with each call, and the read
        // that returns nothing at the end is kept.
        while got < want {
            let n = std::os::windows::fs::FileExt::seek_read(
                &*file,
                &mut scratch[got..want],
                offset + got as u64,
            )?;
            if n == 0 {
                break;
            }
            got += n;
        }
        if got < length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "paged residual truncated before expected length",
            ));
        }
        if got > length {
            return Err(invalid("paged residual expected EOF absent"));
        }
        Ok(hex::encode(Sha256::digest(&scratch[..length])))
    })
}
fn open_input(path: &str, item: &Input<'_>, protected: bool) -> io::Result<File> {
    open_input_with(path, item, protected, PROTECTED_READ_ACCESS)
}
/// [`open_input`] for a caller that asks the handle for metadata only: a
/// protected handle then carries [`PROTECTED_METADATA_ACCESS`]. A handle that
/// is not protected is opened as [`open_input`] opens it.
fn open_input_metadata(path: &str, item: &Input<'_>, protected: bool) -> io::Result<File> {
    open_input_with(path, item, protected, PROTECTED_METADATA_ACCESS)
}
fn open_input_with(
    path: &str,
    item: &Input<'_>,
    protected: bool,
    protected_access: u32,
) -> io::Result<File> {
    if item.reparse.is_none() {
        return if protected {
            open_protected(path, item.directory, protected_access)
        } else {
            open(path, item.directory, false)
        };
    }
    crate::perf::add_call(crate::perf::Point::Opens);
    let file = File::options()
        .access_mode(if protected {
            protected_access
        } else {
            0x01020189
        })
        .share_mode(3)
        .custom_flags(0x02200000)
        .open(path)?;
    if !protected {
        suppress_access(&file)?;
    }
    validate_bound_type(&file, item)?;
    Ok(file)
}
fn enumerate(file: &File) -> io::Result<Vec<namespace_layout::Entry>> {
    enumerate_with_resource_budget(file, None)
}
mod directory_pages;

fn directory_queries(
    file: &File,
    maximum_calls: usize,
) -> impl Iterator<Item = io::Result<crate::attestation::Query>> + '_ {
    let mut done = false;
    (0..maximum_calls).map_while(move |i| {
        if done {
            return None;
        }
        Some((|| {
            let class = if i == 0 {
                namespace_layout::RESTART
            } else {
                namespace_layout::CONTINUE
            };
            let result = info_read(file, class, namespace_layout::CAPACITY, |page| {
                let (_, used) = namespace_layout::parse(page)?;
                Ok(page[..used].to_vec())
            });
            let (bytes, native_error) = match result {
                Ok(bytes) => (bytes, None),
                Err(e) => (Vec::new(), Some(e.raw_os_error().ok_or(e)?)),
            };
            done = native_error.is_some()
                && !(i == 0 && native_error == Some(namespace_layout::FIRST_EMPTY));
            Ok(crate::attestation::Query {
                class,
                bytes,
                native_error,
            })
        })())
    })
}
fn enumerate_with_resource_budget(
    file: &File,
    budget: Option<usize>,
) -> io::Result<Vec<namespace_layout::Entry>> {
    let maximum_calls = budget.map_or(namespace_layout::MAX_CALLS, |n| {
        n / std::mem::size_of::<crate::attestation::Query>()
    });
    namespace_layout::decode_live_pass(directory_queries(file, maximum_calls), budget)
}

/// Keep the complete listing only if it fits the inline window. A cutoff
/// requests a fresh RESTART pass on the same handle, taken in row order.
fn enumerate_inline(file: &File) -> io::Result<Option<Vec<namespace_layout::Entry>>> {
    let mut entries = Vec::new();
    let mut remaining = directory_pages::INLINE_BYTES;
    let mut wide = false;
    let result =
        namespace_layout::visit_admitted_queries(directory_queries(file, usize::MAX), |entry| {
            let bytes =
                2 * mem::size_of::<namespace_layout::Entry>() + 2 * entry.name_utf16.capacity();
            let Some(bytes_left) = remaining.checked_sub(bytes) else {
                wide = true;
                return Err(io::ErrorKind::Interrupted.into());
            };
            remaining = bytes_left;
            entries.push(entry);
            Ok(())
        });
    if wide {
        return Ok(None);
    }
    result?;
    Ok(Some(entries))
}

fn formatter_cache_name(name: &str) -> bool {
    matches!(name, "WPSettings.dat" | "IndexerVolumeGuid")
}

fn observe_post_mount_indexer_cache(
    root: &str,
    input: &[Input<'_>],
    objects: &Rows,
) -> io::Result<Option<PostMountIndexerCache>> {
    observe_post_mount_indexer_cache_domain(root, &SliceInputs(input), objects)
}

fn observe_post_mount_indexer_cache_domain(
    root: &str,
    input: &impl InputDomain,
    objects: &Rows,
) -> io::Result<Option<PostMountIndexerCache>> {
    let system = "System Volume Information";
    let name = "IndexerVolumeGuid";
    if input.any(|i| {
        i.components.len() == 2
            && i.components[0].eq_ignore_ascii_case(system)
            && i.components[1].eq_ignore_ascii_case(name)
    })? {
        return Ok(None);
    }
    // The first row of that path, as before; the rows after it are passed by.
    let mut parent_index = None;
    objects.for_each(|index, o| {
        if parent_index.is_none() && o.components == [system] {
            parent_index = Some(index);
        }
        Ok(())
    })?;
    let Some(parent_index) = parent_index else {
        return Ok(None);
    };
    objects.with(parent_index, |parent_observation| {
        let candidate: Vec<_> = name.encode_utf16().collect();
        let mut found = None;
        objects.visit_directory_row(parent_index, parent_observation, |entry| {
            if entry.name_utf16 == candidate {
                if found.is_some() || entry.attributes & !0x2027 != 0 {
                    return Err(invalid(
                        "post-mount indexer cache namespace or attributes differ",
                    ));
                }
                found = Some(entry.clone());
            }
            Ok(())
        })?;
        let Some(entry) = found else {
            return Ok(None);
        };
        let parent = open(&format!("{root}{system}"), true, false)?;
        if repeat_snapshot(&parent, &parent_observation.after) != *parent_observation.after {
            return Err(invalid(
                "system directory changed before post-mount cache observation",
            ));
        }
        let mut file = File::options()
            .access_mode(0x01020181)
            .share_mode(1)
            .custom_flags(0x02200000)
            .open(format!("{root}{system}\\{name}"))?;
        suppress_access(&file)?;
        validate_open_type(&file, false)?;
        let before = snapshot(&file);
        let standard = query_bytes(&before, 1, 24)?;
        let basic = query_bytes(&before, 0, 40)?;
        if query_bytes(&before, 18, 24)?[8..24] != entry.file_id
            || entry.file_id == [0; 16]
            || layout::u64_at(standard, 8)? != 76
            || layout::u64_at(standard, 0)? > 65536
            || layout::u32_at(standard, 16)? != 1
            || standard[20] != 0
            || standard[21] != 0
            || layout::u32_at(basic, 32)? != entry.attributes
            || before.security_error.is_some()
            || before
                .kernel_security
                .as_ref()
                .is_none_or(|s| s.native_error.is_some())
        {
            return Err(invalid(
                "post-mount indexer cache identity, type, size or security query differs",
            ));
        }
        let mut streams = stream_info(&file)?;
        let (entries, used) = stream_layout::parse_streams(&streams)?;
        if entries.len() != 1 || !entries[0].name.is_empty() || entries[0].logical_size != 76 {
            return Err(invalid("post-mount indexer cache has unexpected streams"));
        }
        streams.truncate(used);
        let mut contents = vec![0; 76];
        file.read_exact(&mut contents)?;
        let guid: Vec<_> = contents
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect();
        if guid.iter().enumerate().any(|(at, &c)| match at {
            0 => c != u16::from(b'{'),
            37 => c != u16::from(b'}'),
            9 | 14 | 19 | 24 => c != u16::from(b'-'),
            _ => c > 127 || !(c as u8).is_ascii_hexdigit(),
        }) || file.read(&mut [0u8; 1])? != 0
        {
            return Err(invalid("post-mount indexer cache GUID contents differ"));
        }
        let after = snapshot(&file);
        if before != after
            || repeat_snapshot(&parent, &parent_observation.after) != *parent_observation.after
        {
            return Err(invalid(
                "post-mount indexer cache or parent changed during observation",
            ));
        }
        let observed_filetime = filetime_now()?;
        Ok(Some(PostMountIndexerCache {
            file_id: entry.file_id,
            attributes: entry.attributes,
            contents,
            streams,
            before,
            after,
            observed_filetime,
        }))
    })
}

fn source_formatter_cache_bounds(input: &[Input<'_>]) -> io::Result<()> {
    // Source objects already passed the complete ordinary-tree admission and
    // bounded Input checks. Only formatter-cache replacement has this extra
    // bound; another admitted SVI file is created normally, never ignored.
    for i in input.iter().filter(|i| {
        i.components.len() == 2
            && i.components[0] == "System Volume Information"
            && !i.directory
            && formatter_cache_name(&i.components[1])
    }) {
        if i.logical_length() > 1024 * 1024 {
            return Err(invalid("source formatter cache exceeds bounded profile"));
        }
    }
    Ok(())
}

fn formatter_target_reusable(name: &str, attributes: u32, source_expected: bool) -> bool {
    formatter_cache_name(name) && attributes & (16 | 0x400 | 0x800 | 0x4000) == 0 && source_expected
}

fn existing_system_entries(
    root: &str,
    initial: &[namespace_layout::Entry],
    input: &[Input<'_>],
    normalize_indexer_cache: bool,
    events: &mut Vec<NativeEvent>,
) -> io::Result<std::collections::BTreeMap<Vec<String>, Vec<u8>>> {
    existing_system_entries_domain(
        root,
        initial,
        &input_domain::SliceInputs(input),
        normalize_indexer_cache,
        events,
    )
}

fn existing_system_entries_domain(
    root: &str,
    initial: &[namespace_layout::Entry],
    input: &impl input_domain::InputDomain,
    normalize_indexer_cache: bool,
    events: &mut Vec<NativeEvent>,
) -> io::Result<std::collections::BTreeMap<Vec<String>, Vec<u8>>> {
    let system = "System Volume Information";
    let mut existing = std::collections::BTreeMap::new();
    if !input.any(|i| i.components == [system] && i.directory)? {
        return Ok(existing);
    }
    input.for_each(|_, i| {
        if i.components.len() == 2
            && i.components[0] == system
            && !i.directory
            && formatter_cache_name(&i.components[1])
            && i.logical_length() > 1024 * 1024
        {
            return Err(invalid("source formatter cache exceeds bounded profile"));
        }
        Ok(())
    })?;
    if !initial
        .iter()
        .any(|e| e.name_utf16 == system.encode_utf16().collect::<Vec<_>>())
    {
        return Ok(existing);
    }
    let parent = open(&format!("{root}{system}"), true, false)?;
    existing.insert(
        vec![system.into()],
        query_bytes(&snapshot(&parent), 18, 24)?[8..24].to_vec(),
    );
    let mut target_only = Vec::new();
    for entry in enumerate(&parent)? {
        if entry.name_utf16 == [46] || entry.name_utf16 == [46, 46] {
            continue;
        }
        let name = String::from_utf16(&entry.name_utf16)
            .map_err(|_| invalid("invalid target system filename"))?;
        let path = vec![system.into(), name.clone()];
        let source_expected = input.any(|i| i.components == path && !i.directory)?;
        if normalize_indexer_cache && name == "IndexerVolumeGuid" && !source_expected {
            // Only the separately enrolled streaming shadow may discard this
            // formatter-generated identity cache. Never infer that arbitrary
            // SVI data is disposable, and never modify the frozen source.
            if entry.attributes & !0x2027 != 0 {
                return Err(invalid("target-only indexer cache attributes differ"));
            }
            let mut file = File::options()
                // SetFileTime's per-handle access-time suppression requires
                // FILE_WRITE_ATTRIBUTES, even though it changes no stored time.
                .access_mode(PROTECTED_READ_ACCESS | 0x10100)
                .share_mode(1)
                .custom_flags(0x02200000)
                .open(format!("{root}{system}\\{name}"))
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("open target-only indexer cache: {e}"))
                })?;
            suppress_access(&file).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("suppress target-only indexer cache access time: {e}"),
                )
            })?;
            validate_open_type(&file, false)?;
            let state = snapshot(&file);
            let standard = query_bytes(&state, 1, 24)?;
            if query_bytes(&state, 18, 24)?[8..24] != entry.file_id
                || layout::u64_at(standard, 8)? != 76
                || u32::from_le_bytes(standard[16..20].try_into().unwrap()) != 1
                || standard[20] != 0
            {
                return Err(invalid(
                    "target-only indexer cache identity or size differs",
                ));
            }
            let stream_bytes = stream_info(&file)?;
            let (streams, _) = stream_layout::parse_streams(&stream_bytes)?;
            if streams.len() != 1 || !streams[0].name.is_empty() || streams[0].logical_size != 76 {
                return Err(invalid("target-only indexer cache streams differ"));
            }
            let mut bytes = [0u8; 76];
            file.read_exact(&mut bytes)?;
            let guid: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect();
            if guid.iter().enumerate().any(|(at, &c)| match at {
                0 => c != u16::from(b'{'),
                37 => c != u16::from(b'}'),
                9 | 14 | 19 | 24 => c != u16::from(b'-'),
                _ => c > 127 || !(c as u8).is_ascii_hexdigit(),
            }) || file.read(&mut [0u8; 1])? != 0
            {
                return Err(invalid("target-only indexer cache GUID contents differ"));
            }
            target_only.push((file, entry.file_id, bytes));
            continue;
        }
        if !formatter_target_reusable(&name, entry.attributes, source_expected) {
            return Err(invalid(
                "target system-volume namespace contains unknown or unexpected data",
            ));
        }
        let file = open(&format!("{root}{system}\\{name}"), false, false)?;
        let state = snapshot(&file);
        if layout::u64_at(query_bytes(&state, 1, 24)?, 8)? > 1024 * 1024 {
            return Err(invalid("target system cache exceeds bounded profile"));
        }
        existing.insert(path, query_bytes(&state, 18, 24)?[8..24].to_vec());
    }
    // Finish validating the entire directory before any deletion. These live
    // handles exclude other writers/deleters; Windows updates its own allocator.
    for (file, id, bytes) in target_only {
        let delete: u8 = 1; // FILE_DISPOSITION_INFO::DeleteFile
        crate::perf::add_call(crate::perf::Point::Sets);
        // SAFETY: a live DELETE-authorized file handle and a one-byte Windows
        // BOOLEAN, with FileDispositionInfo (4). No raw filesystem edits.
        check(unsafe {
            SetFileInformationByHandle(file.as_raw_handle(), 4, (&delete as *const u8).cast(), 1)
        })
        .map_err(|e| io::Error::new(e.kind(), format!("remove target-only indexer cache: {e}")))?;
        drop(file);
        events.push(NativeEvent {
            operation: "remove-target-only-formatter-indexer-cache".into(),
            control_code: 0,
            input: format!("{root}{system}\\IndexerVolumeGuid").into_bytes(),
            succeeded: true,
            native_error: None,
            output: [id.as_slice(), bytes.as_slice()].concat(),
        });
    }
    Ok(existing)
}
pub(crate) fn descriptor(bytes: &[u8]) -> io::Result<Vec<u64>> {
    descriptor_checked(bytes, None)
}
pub(crate) fn descriptor_with_limit(bytes: &[u8], maximum: u64) -> io::Result<Vec<u64>> {
    descriptor_checked(bytes, Some(maximum))
}
fn descriptor_checked(bytes: &[u8], maximum: Option<u64>) -> io::Result<Vec<u64>> {
    // Check self-relative components and known SID/ACE bounds before Windows
    // receives a pointer. ACL absence and NULL ACLs remain distinct states.
    if let Some(maximum) = maximum {
        crate::security_descriptor::validate_with_limit(bytes, maximum)?;
    } else {
        crate::security_descriptor::validate(bytes)?;
    }
    let mut aligned = vec![0u64; bytes.len().div_ceil(8)];
    // SAFETY: initialized aligned storage covers all bytes; the safe validator
    // checked component offsets and known SID/GUID bounds before native calls.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), aligned.as_mut_ptr().cast(), bytes.len());
    }
    let pointer = aligned.as_mut_ptr().cast();
    if unsafe { IsValidSecurityDescriptor(pointer) } == 0 {
        return Err(invalid("invalid shadow security descriptor"));
    }
    let length = unsafe { GetSecurityDescriptorLength(pointer) } as usize;
    if length < 20 || length > bytes.len() {
        return Err(invalid(
            "native shadow descriptor length exceeds validated storage",
        ));
    }
    Ok(aligned)
}
fn create_returning_file(
    path: &str,
    i: &Input<'_>,
    index: usize,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
) -> io::Result<Option<File>> {
    create_returning_file_inner(path, i, index, payload_writer, false, false)
}
/// A short-name link made empty, and its handle. In a run that verifies
/// once, a directory link is made and opened by one call
/// ([`create_directory_held`]) and comes back with the handle that
/// [`open`] would have opened on it, held to the same type; otherwise it
/// comes back without one, for the caller to open.
fn create_alias_returning_file(path: &str, i: &Input<'_>) -> io::Result<Option<File>> {
    let once = crate::verify_policy::verifies_once();
    create_returning_file_inner(path, i, 0, None, once, once)
}
fn create_returning_file_inner(
    path: &str,
    i: &Input<'_>,
    index: usize,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    skip_integrity: bool,
    hold_directory: bool,
) -> io::Result<Option<File>> {
    let mut sd = descriptor(i.security)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_mut_ptr().cast(),
        bInheritHandle: 0,
    };
    let name = wide(path);
    if i.directory
        && hold_directory
        && i.case_sensitive.is_none()
        && let Some(directory) =
            create_directory_held(path, sd.as_mut_ptr().cast(), METADATA_WRITE_ACCESS)?
    {
        // What `open(path, true, true)` makes of the handle it opens.
        suppress_access(&directory)?;
        validate_open_type(&directory, true)?;
        return Ok(Some(directory));
    }
    if i.directory {
        // SAFETY: NUL-terminated bounded path, live validated descriptor.
        check(unsafe { CreateDirectoryW(name.as_ptr(), &sa) })?;
        // Before anything is made inside it: a directory made in a marked
        // one takes the mark from it.
        settle_new_directory_case(path, i)?;
        return Ok(None);
    }
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            METADATA_WRITE_ACCESS | 0x10000,
            0,
            &sa,
            1,
            crate::verify_policy::shadow_file_flags(0x80200000 | BACKUP_INTENT),
            ptr::null_mut(),
        )
    };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: unique handle ownership is transferred to File.
    let mut f = unsafe { File::from_raw_handle(h) };
    suppress_access(&f)?;
    if !skip_integrity {
        ctl(&f, 0x9c280, &[0; 8], 0)?;
    }
    if let Some(writer) = payload_writer {
        writer(index, &mut f)?;
    } else {
        f.write_all(i.payload)?;
    }
    crate::verify_policy::flush_working_file(&f)?;
    Ok(Some(f))
}
/// A private directory made, and its metadata handle: what [`create`] and
/// then `open(path, true, true)` make. In a run that verifies once, a
/// directory without a case mark to settle is made and opened by one call
/// ([`create_directory_held`]), as a short-name link's directory is; a
/// thorough run, a marked directory and a path not in the extended-length
/// form are made and then opened again, as before.
fn create_directory_with_handle(path: &str, i: &Input<'_>, index: usize) -> io::Result<File> {
    let once = crate::verify_policy::verifies_once();
    match create_returning_file_inner(path, i, index, None, false, once)? {
        Some(directory) => Ok(directory),
        None => open(path, true, true),
    }
}
fn create(
    path: &str,
    i: &Input<'_>,
    index: usize,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
) -> io::Result<()> {
    let _ = create_returning_file(path, i, index, payload_writer)?;
    Ok(())
}
fn basic(file: &File, i: &Input<'_>) -> io::Result<()> {
    basic_with_reparse_check(file, i, true)
}
fn basic_without_reparse_check(file: &File, i: &Input<'_>) -> io::Result<()> {
    basic_with_reparse_check(file, i, false)
}
fn basic_with_reparse_check(file: &File, i: &Input<'_>, check_reparse: bool) -> io::Result<()> {
    let mut b = [0u64; 5];
    b[..4].copy_from_slice(&i.times);
    b[4] = i.attributes as u64;
    let sparse_before = if has_sparse(i) {
        Some(layout::u32_at(&info(file, 9, 8)?, 0)? & 0x200)
    } else {
        None
    };
    if sparse_before.is_some() {
        b[4] &= !0x200;
    }
    if let Some(point) = i.reparse {
        if check_reparse && crate::reparse_native::capture(file)?.as_ref() != Some(point) {
            return Err(invalid("reparse data differs before basic metadata"));
        }
        b[4] &= !0x400;
    }
    // Zero means "leave the attributes alone" to SetFileInformationByHandle, so
    // a source file with no attributes would keep the ARCHIVE bit it was created
    // with. FILE_ATTRIBUTE_NORMAL is how to ask for none.
    if b[4] == 0 {
        b[4] = 0x80;
    }
    crate::perf::add_call(crate::perf::Point::Sets);
    // SAFETY: FILE_BASIC_INFO layout, aligned initialized forty-byte buffer.
    check(unsafe { SetFileInformationByHandle(file.as_raw_handle(), 0, b.as_ptr().cast(), 40) })?;
    if let Some(expected) = sparse_before {
        if layout::u32_at(&info(file, 9, 8)?, 0)? & 0x200 != expected {
            return Err(invalid("basic metadata changed managed sparse state"));
        }
    }
    if check_reparse && let Some(point) = i.reparse {
        if crate::reparse_native::capture(file)?.as_ref() != Some(point) {
            return Err(invalid("basic metadata changed reparse data"));
        }
    }
    Ok(())
}
/// Restricted lab destination: measured disk3, not the source or Windows disk.
/// Probe/verify have no creation or stored-metadata setters; handle access-time
/// suppression is still required and is never substituted for expected times.
pub fn run(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<Report> {
    run_role(
        binding,
        source_disk,
        input,
        mode,
        same_security,
        false,
        false,
        None,
        None,
    )
}
/// Ordinary stream forms remain confined to the independent lab shadow.
pub fn run_ordinary(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<Report> {
    run_role(
        binding,
        source_disk,
        input,
        mode,
        same_security,
        false,
        true,
        None,
        None,
    )
}
/// Construct an independent native ReFS shadow with bytes supplied in bounded
/// chunks by the owning caller. The callback receives the input index and a
/// new file handle; native readback verifies the declared EOF and SHA-256.
pub fn run_ordinary_streaming(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    retain_eligible: bool,
    payload_writer: &mut impl FnMut(usize, &mut File) -> io::Result<()>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
) -> io::Result<Report> {
    run_role(
        binding,
        source_disk,
        input,
        if retain_eligible {
            Mode::ConstructRetaining
        } else {
            Mode::Construct
        },
        same_security,
        false,
        true,
        Some(payload_writer),
        None,
    )
}

pub(crate) fn observe_general_layout_readonly_domain(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralLayoutReport> {
    observe_general_layout_readonly_domain_accounted(
        pair,
        input,
        same_security,
        protected,
        resource_profile,
        None,
    )
}

pub(crate) fn observe_general_layout_readonly_domain_with_memory(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: &dyn report_memory::ReportMemoryAccountant,
) -> io::Result<GeneralLayoutReport> {
    observe_general_layout_readonly_domain_accounted(
        pair,
        input,
        same_security,
        protected,
        resource_profile,
        Some(memory),
    )
}

pub(crate) fn observe_general_layout_readonly_domain_accounted(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<GeneralLayoutReport> {
    observe_general_layout_readonly_domain_accounted_with_alias_overlay(
        pair,
        input,
        same_security,
        protected,
        resource_profile,
        memory,
        None,
        None,
    )
}

/// Explicit Windows alias observation within the real protected shadow lease.
/// Both the source-only native report and exact alias-point witness remain
/// separate owning results; neither result supplies conversion authority.
pub(crate) fn observe_general_layout_readonly_domain_with_windows_aliases(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: crate::attestation::ResourceProfile,
    memory: &dyn report_memory::ReportMemoryAccountant,
    aliases: &windows_aliases::VerifiedWindowsAliases,
) -> io::Result<(GeneralLayoutReport, windows_aliases::ObservedWindowsAliases)> {
    let admission = resource_profile
        .resource_admission()?
        .ok_or_else(|| invalid("Windows alias observation requires actual resource admission"))?;
    if pair.source.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
    {
        return Err(invalid(
            "Windows alias observation requires the explicit offline Windows source",
        ));
    }
    aliases.require_scope(
        &pair,
        admission.source_inspection_sha256,
        aliases.plan_digest(),
    )?;
    let report = observe_general_layout_readonly_domain_accounted_with_alias_overlay(
        pair,
        input,
        &same_security,
        protected,
        Some(resource_profile),
        Some(memory),
        Some(aliases),
        None,
    )?;
    let lookup = |index: usize| report.native.objects.identity(index);
    let known = crate::verify_policy::verifies_once()
        .then_some(&lookup as &dyn Fn(usize) -> io::Result<[u8; 24]>);
    let observed = aliases.observe_readonly_volume_with_known_canonicals(
        input,
        protected.volume(),
        memory,
        &same_security,
        known,
    )?;
    Ok((report, observed))
}

/// State for reading `< target_cluster` residual tails inline during the
/// closing shadow walk (`observe_object`) on the already-open file handle,
/// avoiding a second open/FileIdInfo/close pass over every file on the volume.
/// The optional cache can be evicted between any two batches. The paged
/// provider then supplies the same expectations at the next ordinal.
struct InlineResiduals<'a> {
    provider: &'a dyn crate::layout_residual_pages::LayoutResidualProvider,
    kept: Option<&'a crate::evict::Evictable<KeptResiduals>>,
    writer: &'a mut crate::layout_residual_pages::ResidualResultsWriter,
    taken: u64,
    bytes_read: u64,
    abandoned: bool,
}

fn observe_general_layout_readonly_domain_accounted_with_alias_overlay(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
    inline_residuals: Option<&mut InlineResiduals<'_>>,
) -> io::Result<GeneralLayoutReport> {
    pair.validate_with_resource_profile(resource_profile)?;
    if protected.binding() != &pair.shadow {
        return Err(invalid("protected ReFS layout lease binding differs"));
    }
    let binding = DiskBinding {
        disk_number: pair.shadow.disk_number,
        volume_guid: pair.shadow.volume_guid.clone(),
        identity: pair.shadow.identity.clone(),
    };
    let native = run_role_content_domain_accounted(
        binding,
        pair.source.disk_number,
        input,
        Mode::ObserveLayout,
        &same_security,
        false,
        true,
        None,
        Some(&pair.shadow),
        None,
        Some(protected),
        resource_profile,
        true,
        None,
        memory,
        inline_residuals,
    )?;
    validate_existing_content_domain_with_memory_and_windows_aliases(
        &native,
        input,
        &same_security,
        false,
        None,
        false,
        false,
        memory,
        aliases,
        crate::verify_policy::verifies_once(),
    )?;
    if native.payload_bytes_written != 0 || native.conversion_qualified {
        return Err(invalid(
            "protected layout observer granted mutation authority",
        ));
    }
    let expected_memory = memory
        .map(|payer| report_memory::LayoutRetained::new(payer, input.len(), &pair))
        .transpose()?;
    let mut expected_stream_sha256 = Vec::new();
    expected_stream_sha256
        .try_reserve_exact(input.len())
        .map_err(io::Error::other)?;
    let count = input.len();
    if expected_stream_sha256.capacity() != count {
        return Err(invalid(
            "layout digest capacity differs from the paid object count",
        ));
    }
    input.for_each(|index, item| {
        if index != expected_stream_sha256.len() || index >= count {
            return Err(invalid("layout digest object order differs"));
        }
        expected_stream_sha256.push(LayoutDigest::of(index, item)?);
        Ok(())
    })?;
    if expected_stream_sha256.len() != count {
        return Err(invalid("layout digest object coverage differs"));
    }
    Ok(GeneralLayoutReport {
        pair,
        native: Arc::new(native),
        expected_stream_sha256,
        metadata_and_namespace_verified: true,
        complete_stream_mappings_verified: true,
        storage_validity_verified: true,
        data_integrity_disabled: true,
        payload_bytes_read: 0,
        residuals: Vec::new(),
        paged_residuals: None,
        residual_contents_verified: false,
        logical_contents_verified: false,
        raw_image_equality_verified: false,
        complete_allocation_graph_verified: false,
        conversion_qualified: false,
        expected_memory,
        partition_source_state: None,
        partition_source: None,
    })
}

pub(crate) fn observe_general_layout_residuals_readonly_domain(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    residuals: &[LayoutResidualExpectation],
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralLayoutReport> {
    let mut report = observe_general_layout_readonly_domain(
        pair,
        input,
        &same_security,
        protected,
        resource_profile,
    )?;
    let mut required = Vec::new();
    let cluster = crate::target_cluster::bytes();
    for index in 0..input.len() {
        let owner = input.object(index)?;
        let view = owner.input();
        let item = &view;
        if !item.directory
            && item.logical_length() % cluster != 0
            && item.sparse.is_none_or(|s| {
                s.allocated.iter().any(|r| {
                    r.offset <= item.logical_length() / cluster * cluster
                        && r.offset + r.length > item.logical_length() / cluster * cluster
                })
            })
        {
            required.push((index, Vec::new(), item.logical_length()));
        }
        for stream in &item.named_streams {
            if stream.expected_length % cluster != 0
                && stream.sparse.is_none_or(|s| {
                    s.allocated.iter().any(|r| {
                        r.offset <= stream.expected_length / cluster * cluster
                            && r.offset + r.length > stream.expected_length / cluster * cluster
                    })
                })
            {
                required.push((index, stream.name_utf16.to_vec(), stream.expected_length));
            }
        }
    }
    if required.len() != residuals.len() {
        return Err(invalid("composite residual stream coverage differs"));
    }
    for ((index, name, length), expected) in required.iter().zip(residuals) {
        if expected.object_index != *index
            || expected.stream_name_utf16 != *name
            || expected.logical_offset != length / cluster * cluster
            || expected.length != length % cluster
            || expected.length == 0
            || expected.sha256.len() != 64
            || !expected
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(invalid(
                "composite residual expectation escapes initialized suffix",
            ));
        }
    }
    // This constructor has not exported its observation yet. Require unique
    // ownership before the existing residual reads and native audit updates.
    let native = Arc::get_mut(&mut report.native)
        .ok_or_else(|| invalid("composite residual observation already shared"))?;
    let binding = &native.binding;
    let before = protected.snapshot(binding, &mut native.events)?;
    if before.disk_attributes != 2
        || before.device != native.before.device
        || before.layout != native.before.layout
    {
        return Err(invalid("composite residual native binding changed"));
    }
    let mut privileges = Privileges::enable_for(&["SeBackupPrivilege", "SeSecurityPrivilege"])?;
    let root = format!("\\\\?\\Volume{{{}}}\\", binding.volume_guid);
    // A residual is shorter than one target cluster.
    let mut buffer = vec![0u8; crate::target_cluster::bytes_usize()];
    let mut bytes_read = 0u64;
    for expected in residuals {
        native.objects.with(expected.object_index, |object| {
            let path = streams::path(&root, &object.components, &expected.stream_name_utf16)?;
            let (before_stream, after_stream) = if expected.stream_name_utf16.is_empty() {
                (object.before.as_ref(), object.after.as_ref())
            } else {
                let stream = object
                    .named_streams
                    .iter()
                    .find(|s| s.name_utf16 == expected.stream_name_utf16)
                    .ok_or_else(|| invalid("named residual stream observation absent"))?;
                (&stream.before, &stream.after)
            };
            let mut file = open_protected_readonly(&path, false)?;
            if repeat_snapshot(&file, before_stream) != *before_stream {
                return Err(invalid(
                    "composite residual identity or metadata changed before read",
                ));
            }
            file.seek(SeekFrom::Start(expected.logical_offset))?;
            let count = expected.length as usize;
            file.read_exact(&mut buffer[..count])?;
            if file.read(&mut buffer[..1])? != 0
                || hex::encode(crate::content_digest::sha256(&buffer[..count])?) != expected.sha256
                || repeat_snapshot(&file, after_stream) != *after_stream
            {
                return Err(invalid(
                    "composite initialized suffix contents, EOF or metadata differ",
                ));
            }
            bytes_read = bytes_read
                .checked_add(expected.length)
                .ok_or_else(|| invalid("composite residual byte count overflow"))?;
            Ok(())
        })?;
    }
    privileges.restore()?;
    native
        .privilege_states
        .extend_from_slice(privileges.audit());
    let after = protected.snapshot(binding, &mut native.events)?;
    if serde_json::to_vec(&before)? != serde_json::to_vec(&after)? {
        return Err(invalid("composite residual protection changed"));
    }
    report.payload_bytes_read = bytes_read;
    report.residuals = residuals.to_vec();
    report.residual_contents_verified = true;
    Ok(report)
}

fn required_residuals(
    input: &impl InputDomain,
    mut visit: impl FnMut(u64, usize, &[u16], u64) -> io::Result<()>,
) -> io::Result<u64> {
    let mut count = 0u64;
    for index in 0..input.len() {
        let owned = input.object(index)?;
        let item = owned.input();
        required_object_residuals(&item, index, &mut count, &mut visit)
            .map_err(|error| at_walk_object(&item, error))?;
    }
    Ok(count)
}

/// The count, the cold inline reader and the separate verification pass
/// must agree on sparse holes, the default stream and named-stream order.
fn required_object_residuals(
    item: &Input<'_>,
    index: usize,
    count: &mut u64,
    visit: &mut impl FnMut(u64, usize, &[u16], u64) -> io::Result<()>,
) -> io::Result<()> {
    let cluster = crate::target_cluster::bytes();
    let needed = |length: u64, sparse: Option<&crate::sparse_layout::SparseLayout>| {
        let offset = length / cluster * cluster;
        length % cluster != 0
            && sparse.is_none_or(|s| {
                s.allocated.iter().any(|r| {
                    r.offset <= offset
                        && r.offset
                            .checked_add(r.length)
                            .is_some_and(|end| end > offset)
                })
            })
    };
    let mut emit = |name: &[u16], length: u64| {
        visit(*count, index, name, length)?;
        *count = count
            .checked_add(1)
            .ok_or_else(|| invalid("residual stream count overflow"))?;
        Ok::<_, io::Error>(())
    };
    // A directory has no unnamed stream; its named ones are as a file's.
    if !item.directory && needed(item.logical_length(), item.sparse) {
        emit(&[], item.logical_length())?;
    }
    let mut order: Vec<usize> = Vec::new();
    order
        .try_reserve_exact(item.named_streams.len())
        .map_err(io::Error::other)?;
    for (n, stream) in item.named_streams.iter().enumerate() {
        if needed(stream.expected_length, stream.sparse) {
            order.push(n);
        }
    }
    order.sort_unstable_by_key(|n| item.named_streams[*n].name_utf16);
    for n in order {
        let stream = &item.named_streams[n];
        emit(stream.name_utf16, stream.expected_length)?;
    }
    Ok(())
}

fn checked_residual(
    provider: &dyn crate::layout_residual_pages::LayoutResidualProvider,
    ordinal: u64,
    index: usize,
    name: &[u16],
    length: u64,
) -> io::Result<LayoutResidualExpectation> {
    let context = || format!("paged residual {ordinal}, object {index}, stream {name:?}");
    let expected = provider
        .expectation(ordinal)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", context())))?;
    if expected.object_index != index
        || expected.stream_name_utf16 != name
        || expected.logical_offset != crate::target_cluster::floor(length)
        || expected.length != length % crate::target_cluster::bytes()
        || expected.length == 0
        || expected.sha256.len() != 64
        || !expected
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid(&format!(
            "{}: coverage/offset/EOF/hash differs",
            context()
        )));
    }
    Ok(expected)
}
/// What something kept with a held input was computed for, as one value
/// that fits a slot of [`input_domain::InputDigestMemo`]: the parts, each
/// with its length.
fn memo_scope(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// Where a held input keeps the digest of its residual metadata, and what
/// that digest was computed for ([`residual_input_sha`]).
const RESIDUAL_INPUT_DIGEST: &str = "shadow_native::residual_input_sha/digest";
const RESIDUAL_INPUT_SCOPE: &str = "shadow_native::residual_input_sha/scope";

/// The SHA-256 of the input's metadata as the residual results name it.
///
/// Computing it serialises every object of the domain, and the residual
/// observation asks for it twice: when it starts, and again when it ends to
/// see that the input is still what it was. A domain that is held and
/// immutable keeps it between the two where it keeps its input digest
/// ([`InputDomain::input_digest_memo`]) and on the same terms: nothing is
/// kept unless the route checks once, and inside a gate it is computed
/// again, once. The serialisation is refused beyond `maximum` bytes, so
/// what is kept answers only for the `maximum` it was computed with.
fn residual_input_sha(input: &impl InputDomain, maximum: u64) -> io::Result<String> {
    let memo = input.input_digest_memo();
    let scope = memo_scope(&[b"residual-input-sha256", &maximum.to_le_bytes()]);
    if let Some(memo) = memo {
        // Both are asked for, whatever the first answers: inside a gate
        // each slot has its own turn, and the two are taken together.
        let digest = memo.get_keyed(RESIDUAL_INPUT_DIGEST);
        let made_for = memo.get_keyed(RESIDUAL_INPUT_SCOPE);
        if let (Some(digest), Some(made_for)) = (digest, made_for)
            && made_for == scope
        {
            return Ok(hex::encode(digest));
        }
    }
    struct Hash {
        hash: Sha256,
        bytes: u64,
        maximum: u64,
    }
    impl Write for Hash {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes = self
                .bytes
                .checked_add(bytes.len() as u64)
                .filter(|n| *n <= self.maximum)
                .ok_or_else(|| invalid("residual metadata input exceeds resource budget"))?;
            self.hash.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut hash = Hash {
        hash: Sha256::new(),
        bytes: 0,
        maximum,
    };
    serde_json::to_writer(&mut hash, &DomainMetadata(input)).map_err(io::Error::other)?;
    let digest: [u8; 32] = hash.hash.finalize().into();
    if let Some(memo) = memo {
        memo.set_keyed(RESIDUAL_INPUT_SCOPE, scope);
        memo.set_keyed(RESIDUAL_INPUT_DIGEST, digest);
    }
    Ok(hex::encode(digest))
}

/// The residual expectations that the pass which counts them held to the
/// input, kept for the pass that reads them.
///
/// The residual observation goes through the input twice: before the walk,
/// to hold every expectation of the provider to the stream it is for and to
/// count them, and after it, to read each residual. The second time it
/// decoded every object again and asked the provider for every expectation
/// again, to derive and validate the list it had derived and validated
/// before the walk. This is that list.
///
/// It is a cache. It is paid for as memory the run can do without
/// (`reserve_optional`) before it is allocated, and is held where the
/// ledger takes it back when what the run needs has no room
/// ([`crate::evict::Evictable`]), which the walk between the two passes may
/// well ask for. Refused, taken back or not kept at all, the reading pass
/// derives its list again, as it always did: nothing depends on this.
struct KeptResiduals {
    list: Vec<LayoutResidualExpectation>,
    /// How many the list was paid and allocated for.
    room: usize,
    leases: Vec<Box<dyn report_memory::ReportMemoryLease>>,
    /// What is paid for and not yet taken by an expectation's strings.
    unspent: u64,
}
impl KeptResiduals {
    /// The strings of the expectations are paid for this much at a time.
    const BLOCK_BYTES: u64 = 1024 * 1024;

    /// A lease's own allocation and its place in `leases`.
    fn lease_overhead(payer: &dyn report_memory::ReportMemoryAccountant) -> u64 {
        payer
            .lease_heap_bytes()
            .saturating_add(mem::size_of::<Box<dyn report_memory::ReportMemoryLease>>() as u64)
    }

    /// Room for `count` expectations, paid for before it is allocated; None
    /// where the ledger has none for a cache, or `count` is more than can
    /// be allocated (the caller refuses such a count by itself).
    fn with_room(payer: &dyn report_memory::ReportMemoryAccountant, count: u64) -> Option<Self> {
        let room = usize::try_from(count).ok()?;
        let slots = count.checked_mul(mem::size_of::<LayoutResidualExpectation>() as u64)?;
        let lease = payer
            .reserve_optional(slots.checked_add(Self::lease_overhead(payer))?)
            .ok()?;
        let mut list = Vec::new();
        list.try_reserve_exact(room).ok()?;
        Some(Self {
            list,
            room,
            leases: vec![lease],
            unspent: 0,
        })
    }

    /// Keeps one more expectation. False where the list has no place left
    /// for it or the ledger no room for its strings: the list is then of no
    /// use, and the caller gives it up.
    fn keep(
        &mut self,
        payer: &dyn report_memory::ReportMemoryAccountant,
        expected: LayoutResidualExpectation,
    ) -> bool {
        if self.list.len() >= self.room {
            return false;
        }
        let strings = (expected.sha256.capacity() as u64)
            .saturating_add(2 * expected.stream_name_utf16.capacity() as u64);
        if self.unspent < strings {
            let block = Self::BLOCK_BYTES.max(strings);
            if self.leases.try_reserve(1).is_err() {
                return false;
            }
            let Some(lease) = block
                .checked_add(Self::lease_overhead(payer))
                .and_then(|bytes| payer.reserve_optional(bytes).ok())
            else {
                return false;
            };
            self.leases.push(lease);
            self.unspent = self.unspent.saturating_add(block);
        }
        self.unspent -= strings;
        self.list.push(expected);
        true
    }
}

pub(crate) fn observe_general_layout_residuals_paged_readonly_domain_with_memory(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    provider: &impl crate::layout_residual_pages::LayoutResidualProvider,
    result_path: &std::path::Path,
    result_budget: crate::metadata_pages::PageBudget,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: &dyn report_memory::ReportMemoryAccountant,
) -> io::Result<GeneralLayoutReport> {
    observe_general_layout_residuals_paged_readonly_domain_accounted(
        pair,
        input,
        provider,
        result_path,
        result_budget,
        same_security,
        protected,
        resource_profile,
        Some(memory),
    )
}

pub(crate) fn observe_general_layout_residuals_paged_readonly_domain_accounted(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    provider: &impl crate::layout_residual_pages::LayoutResidualProvider,
    result_path: &std::path::Path,
    result_budget: crate::metadata_pages::PageBudget,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
) -> io::Result<GeneralLayoutReport> {
    observe_general_layout_residuals_paged_readonly_domain_accounted_with_alias_overlay(
        pair,
        input,
        provider,
        result_path,
        result_budget,
        same_security,
        protected,
        resource_profile,
        memory,
        None,
    )
}

/// Paged residual observation for the explicit Windows alias overlay. Source
/// streams and derived zero-payload aliases retain separate owning evidence.
pub(crate) fn observe_general_layout_residuals_paged_readonly_domain_with_memory_windows_aliases(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    provider: &impl crate::layout_residual_pages::LayoutResidualProvider,
    result_path: &std::path::Path,
    result_budget: crate::metadata_pages::PageBudget,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: &dyn report_memory::ReportMemoryAccountant,
    aliases: &windows_aliases::VerifiedWindowsAliases,
) -> io::Result<(GeneralLayoutReport, windows_aliases::ObservedWindowsAliases)> {
    let admission = resource_profile
        .ok_or_else(|| invalid("Windows alias residuals require actual resource admission"))?
        .resource_admission()?
        .ok_or_else(|| invalid("Windows alias residuals require V4"))?;
    if pair.source.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
    {
        return Err(invalid(
            "Windows alias residuals require the explicit offline Windows source",
        ));
    }
    aliases.require_scope(
        &pair,
        admission.source_inspection_sha256,
        aliases.plan_digest(),
    )?;
    let report =
        observe_general_layout_residuals_paged_readonly_domain_accounted_with_alias_overlay(
            pair,
            input,
            provider,
            result_path,
            result_budget,
            &same_security,
            protected,
            resource_profile,
            Some(memory),
            Some(aliases),
        )?;
    let lookup = |index: usize| report.native.objects.identity(index);
    let known = crate::verify_policy::verifies_once()
        .then_some(&lookup as &dyn Fn(usize) -> io::Result<[u8; 24]>);
    let observed = aliases.observe_readonly_volume_with_known_canonicals(
        input,
        protected.volume(),
        memory,
        &same_security,
        known,
    )?;
    Ok((report, observed))
}

fn observe_general_layout_residuals_paged_readonly_domain_accounted_with_alias_overlay(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    provider: &impl crate::layout_residual_pages::LayoutResidualProvider,
    result_path: &std::path::Path,
    result_budget: crate::metadata_pages::PageBudget,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
) -> io::Result<GeneralLayoutReport> {
    let admission = resource_profile
        .ok_or_else(|| invalid("paged residuals need actual resource admission"))?
        .resource_admission()?
        .ok_or_else(|| invalid("paged residuals require V4"))?;
    input.require_resource_metadata(admission)?;
    result_budget.validate()?;
    if result_budget.max_page_bytes > admission.budget.page_bytes
        || result_budget.max_file_bytes > admission.budget.scratch_bytes
    {
        return Err(invalid("paged residual result exceeds resource contract"));
    }
    let provider_sha = provider.file_sha256().to_owned();
    if provider_sha.len() != 64
        || !provider_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(invalid("paged residual expectation pin invalid"));
    }
    provider.revalidate()?;
    let input_sha = residual_input_sha(input, admission.semantic_byte_budget())?;
    // What this pass derives and validates is kept for the pass that reads
    // the residuals ([`KeptResiduals`]): where something computed over the
    // held input may be kept at all (the route checks once and no gate is
    // open) and the ledger has room for a cache.
    let mut kept = memory
        .filter(|_| !crate::verify_policy::full_unremembered())
        .and_then(|payer| KeptResiduals::with_room(payer, provider.len()))
        .map(crate::evict::Evictable::new);
    let count = required_residuals(input, |ordinal, index, name, length| {
        let expected = checked_residual(provider, ordinal, index, name, length)?;
        let held = match (&kept, memory) {
            (Some(list), Some(payer)) => list
                .get_mut()
                .is_some_and(|mut list| list.keep(payer, expected)),
            _ => true,
        };
        if !held {
            // Taken back by the ledger meanwhile, or no room for one more:
            // the reading pass derives its list again.
            kept = None;
        }
        Ok(())
    })?;
    if count != provider.len() || count > admission.data_streams {
        return Err(invalid("paged residual complete stream count differs"));
    }
    provider.revalidate()?;
    // Declare the writer lease before the report so it also outlives any
    // report fields appended during this pass on every error path.
    let mut residual_writer_memory = memory
        .map(|payer| {
            report_memory::residual_writer_peak(result_budget.max_page_bytes)
                .and_then(|bytes| payer.reserve(bytes))
        })
        .transpose()?;
    let mut writer = crate::layout_residual_pages::ResidualResultsWriter::new(
        result_path,
        result_budget,
        pair.clone(),
        input.len() as u64,
        &provider_sha,
        input_sha.clone(),
        count,
    )?;
    let (mut report, inline_taken, mut bytes_read) = {
        let mut inline = if memory.is_some()
            && crate::verify_policy::verifies_once()
            && !crate::verify_policy::full_unremembered()
        {
            Some(InlineResiduals {
                provider,
                kept: kept.as_ref(),
                writer: &mut writer,
                taken: 0,
                bytes_read: 0,
                abandoned: false,
            })
        } else {
            None
        };
        let report = observe_general_layout_readonly_domain_accounted_with_alias_overlay(
            pair,
            input,
            &same_security,
            protected,
            resource_profile,
            memory,
            aliases,
            inline.as_mut(),
        )?;
        let (taken, bytes_read) = match inline {
            Some(state) => (state.taken, state.bytes_read),
            None => (0, 0),
        };
        (report, taken, bytes_read)
    };
    let native = Arc::get_mut(&mut report.native)
        .ok_or_else(|| invalid("paged residual native observation already shared"))?;
    let report_heap_before = report_memory::report_bytes(native)?;
    let binding = &native.binding;
    let before = protected.snapshot(binding, &mut native.events)?;
    if before.disk_attributes != 2
        || before.device != native.before.device
        || before.layout != native.before.layout
    {
        return Err(invalid("paged residual native protection/binding differs"));
    }
    let mut privileges = Privileges::enable_for(&["SeBackupPrivilege", "SeSecurityPrivilege"])?;
    let root = format!(
        "\\\\?\\Volume{{{}}}\\",
        binding.volume_guid.trim_matches(['{', '}'])
    );
    // One residual: the tail of a stream beyond its last whole cluster. Each
    // is opened, compared with what the walk found, read to its end, hashed
    // and compared again: a few file-system calls for nearly every file of
    // the volume, which one thread made one after another (17 s of the full
    // Windows volume's walk). They are gathered a batch at a time and read
    // on the available cores; the results are written in their order, on
    // this thread, as before.
    struct Residual<'a> {
        expected: LayoutResidualExpectation,
        // The object's row, taken on this thread when the residual was
        // gathered: the helper threads read it and never ask for rows.
        row: rows::Pinned<'a>,
    }
    const RESIDUAL_BATCH: usize = PARALLEL_BATCH;
    let objects = &native.objects;
    let read_one = |residual: &Residual<'_>| -> io::Result<([u8; 16], String)> {
        let expected = &residual.expected;
        // The stream's name, which the expectation was held to.
        let name = expected.stream_name_utf16.as_slice();
        {
            let object = residual.row.row();
            let (before_stream, after_stream) = if name.is_empty() {
                (object.before.as_ref(), object.after.as_ref())
            } else {
                let stream = object
                    .named_streams
                    .iter()
                    .find(|s| s.name_utf16 == name)
                    .ok_or_else(|| invalid("paged residual named stream absent"))?;
                (&stream.before, &stream.after)
            };
            let path = streams::path(&root, &object.components, name)?;
            let file = open_protected_readonly(&path, false)?;
            let id: [u8; 16] = query_bytes(before_stream, 18, 24)?[8..24]
                .try_into()
                .map_err(|_| invalid("paged residual file identity length differs"))?;
            if crate::verify_policy::verifies_once() {
                if info(&file, 18, 24)? != query_bytes(before_stream, 18, 24)? {
                    return Err(invalid(
                        "paged residual identity/metadata changed before read",
                    ));
                }
            } else if repeat_snapshot(&file, before_stream) != *before_stream {
                return Err(invalid(
                    "paged residual identity/metadata changed before read",
                ));
            }
            // A residual is shorter than one target cluster. Positional
            // reads: the offset travels with each call; the end-of-file
            // read after the residual is kept.
            let mut buffer = vec![0u8; expected.length as usize];
            crate::metadata_pages::read_exact_at(&file, expected.logical_offset, &mut buffer)?;
            let mut eof_probe = [0u8; 1];
            if std::os::windows::fs::FileExt::seek_read(
                &file,
                &mut eof_probe,
                expected.logical_offset.saturating_add(expected.length),
            )? != 0
            {
                return Err(invalid("paged residual expected EOF absent"));
            }
            // Windows' SHA-256 (CNG): the same digest, several times as
            // fast on a processor without SHA instructions.
            let sha = hex::encode(crate::sha256_native::digest(&buffer)?);
            if sha != expected.sha256
                || (!crate::verify_policy::verifies_once()
                    && repeat_snapshot(&file, after_stream) != *after_stream)
            {
                return Err(invalid("paged residual content/metadata differs"));
            }
            Ok((id, sha))
        }
    };
    // Reads the gathered residuals and writes their results in order. The
    // query memory of each was paid for when it was gathered and is returned
    // here, after the last of them was read.
    let mut read_batch = |batch: &mut Vec<Residual<'_>>,
                          leases: &mut Vec<Option<Box<dyn report_memory::ReportMemoryLease>>>|
     -> io::Result<()> {
        let read = observe_read_back(batch.as_slice(), &read_one);
        leases.clear();
        for (residual, (id, sha)) in batch.drain(..).zip(read?) {
            let length = residual.expected.length;
            writer.push(&crate::layout_residual_pages::LayoutResidualResult {
                expectation: residual.expected,
                native_file_id: id,
                actual_sha256: sha,
                bytes_read: length,
                eof_observed: true,
            })?;
            crate::perf::add_call(crate::perf::Point::ReopenedTail);
            bytes_read = bytes_read
                .checked_add(length)
                .ok_or_else(|| invalid("paged residual byte count overflow"))?;
        }
        Ok(())
    };
    let mut batch: Vec<Residual<'_>> = Vec::with_capacity(RESIDUAL_BATCH);
    let mut leases = Vec::with_capacity(RESIDUAL_BATCH);
    // The first residual of a batch is paid for as one read by itself was;
    // the others from spare memory, which leaves the ledger room for what
    // going through the objects reserves meanwhile.
    let query_memory = |first: bool| {
        memory
            .map(|payer| {
                report_memory::residual_query_peak(admission.budget.max_row_bytes)?
                    .checked_add(payer.lease_heap_bytes())
                    .ok_or_else(|| invalid("residual query adapter RAM overflow"))
                    .and_then(|bytes| {
                        if first {
                            payer.reserve(bytes)
                        } else {
                            payer.reserve_spare(bytes)
                        }
                    })
            })
            .transpose()
    };
    /// Where the reading pass has a residual's expectation from.
    enum Expectation<'a> {
        /// As the counting pass validated and kept it ([`KeptResiduals`]).
        Kept(LayoutResidualExpectation),
        /// Derived from the input and held to the provider again: its
        /// ordinal, its object, its stream's name and the stream's length.
        Derived(u64, usize, &'a [u16], u64),
    }
    // One residual made ready to be read: its query memory, then the
    // expectation it is held to, then its object's row, in that order
    // whichever way the expectation comes.
    let mut gather = |expectation: Expectation<'_>| -> io::Result<()> {
        // Each residual's query memory is paid for before it is read. If
        // the ledger cannot pay for one more beside those gathered, they
        // are read first; a refusal for a residual by itself is a failure,
        // as before.
        let lease = match query_memory(batch.is_empty()) {
            Ok(lease) => lease,
            Err(_) if !batch.is_empty() => {
                read_batch(&mut batch, &mut leases)?;
                query_memory(true)?
            }
            Err(error) => return Err(error),
        };
        let expected = match expectation {
            Expectation::Kept(expected) => expected,
            Expectation::Derived(ordinal, index, name, length) => {
                checked_residual(provider, ordinal, index, name, length)?
            }
        };
        // The object the expectation names, which is the one it was held to.
        let index = expected.object_index;
        if index >= objects.len() {
            return Err(invalid("paged residual native object absent"));
        }
        // Rows kept in blocks stay at hand for a batch from no more than
        // two blocks, which is what they reserved for blocks read back: a
        // residual of a third block starts the next batch.
        let mut row = objects.pin(index)?;
        if let Some(block) = row.block() {
            let mut blocks = [None, None];
            let mut third = false;
            for held in batch.iter().filter_map(|residual| residual.row.block()) {
                if blocks.contains(&Some(held)) {
                    continue;
                }
                match blocks.iter_mut().find(|slot| slot.is_none()) {
                    Some(slot) => *slot = Some(held),
                    None => third = true,
                }
            }
            if third || (!blocks.contains(&Some(block)) && blocks.iter().all(Option::is_some)) {
                drop(row);
                read_batch(&mut batch, &mut leases)?;
                row = objects.pin(index)?;
            }
        }
        leases.push(lease);
        batch.push(Residual { expected, row });
        if batch.len() == RESIDUAL_BATCH {
            read_batch(&mut batch, &mut leases)?;
        }
        Ok(())
    };
    // The residuals the counting pass kept are taken from its list, which
    // is borrowed for one of them at a time: between two the ledger may
    // take the list back, and the rest is then derived again below. A gate
    // that is open by now derives all of them again.
    let mut taken = inline_taken;
    let mut all_kept = taken == count;
    if !all_kept
        && let Some(kept) = kept
            .as_ref()
            .filter(|_| !crate::verify_policy::full_unremembered())
    {
        // The borrow ends inside `map`, before the residual is gathered.
        while let Some(next) = kept.get().map(|list| {
            usize::try_from(taken)
                .ok()
                .and_then(|at| list.list.get(at).cloned())
        }) {
            let Some(expected) = next else {
                all_kept = taken == count;
                break;
            };
            gather(Expectation::Kept(expected))?;
            taken += 1;
        }
    }
    drop(kept);
    let observed = if all_kept {
        taken
    } else {
        required_residuals(input, |ordinal, index, name, length| {
            if ordinal < taken {
                // Gathered from the kept list already.
                return Ok(());
            }
            gather(Expectation::Derived(ordinal, index, name, length))
        })?
    };
    read_batch(&mut batch, &mut leases)?;
    if observed != count || provider.file_sha256() != provider_sha {
        return Err(invalid("paged residual expectation owner/count changed"));
    }
    provider.revalidate()?;
    if residual_input_sha(input, admission.semantic_byte_budget())? != input_sha {
        return Err(invalid("paged residual metadata input changed"));
    }
    privileges.restore()?;
    native
        .privilege_states
        .extend_from_slice(privileges.audit());
    let after = protected.snapshot(binding, &mut native.events)?;
    if serde_json::to_vec(&before).map_err(io::Error::other)?
        != serde_json::to_vec(&after).map_err(io::Error::other)?
    {
        return Err(invalid("paged residual protection changed"));
    }
    let results = writer.finish(result_path, result_budget)?;
    if results.len() != count || results.payload_bytes_read() != bytes_read {
        return Err(invalid("paged residual result closure differs"));
    }
    // No transient native state/privilege/path owners may outlive shrinking
    // the writer/control allowance to the returned reader and report extras.
    drop(before);
    drop(after);
    drop(privileges);
    drop(root);
    if residual_writer_memory.is_some() {
        let extra = report_memory::report_bytes(native)?
            .checked_sub(report_heap_before)
            .ok_or_else(|| invalid("native residual retained heap unexpectedly shrank"))?;
        let retained = report_memory::residual_retained_peak(result_budget.max_page_bytes, extra)?;
        native
            .memory
            .as_mut()
            .ok_or_else(|| invalid("accounted native report lost its lease owner"))?
            .retain_residual(&mut residual_writer_memory, retained)?;
    }
    report.payload_bytes_read = bytes_read;
    report.residual_contents_verified = true;
    report.paged_residuals = Some(results);
    Ok(report)
}

/// Observe the converted source's complete mounted metadata and stream maps
/// without reading admitted file contents. This does not prove payload equality
/// or authorize a handoff: the owning caller must bind the live maps to its
/// separate opaque fresh-conversion proof. No saved policy or report is that
/// proof. Full-content, recovery and mutation entry points retain their reads.
pub fn observe_general_converted_metadata_with_resource_profile(
    pair: GeneralSourceShadowBinding,
    input: &[Input<'_>],
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralConvertedReport> {
    observe_general_converted_metadata_domain(
        pair,
        &SliceInputs(input),
        expected_label,
        same_security,
        resource_profile,
    )
}

pub fn observe_general_converted_metadata_domain(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralConvertedReport> {
    observe_general_converted_metadata_domain_accounted(
        pair,
        input,
        expected_label,
        same_security,
        resource_profile,
        None,
        None,
    )
}

/// Native mounted-source metadata observation with the caller's live RAM
/// payer retained by every returned report allocation. It is not a mount or
/// journal-handoff capability.
pub fn observe_general_converted_metadata_domain_with_memory(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: crate::attestation::ResourceProfile,
    memory: &dyn report_memory::ReportMemoryAccountant,
) -> io::Result<GeneralConvertedReport> {
    observe_general_converted_metadata_domain_accounted(
        pair,
        input,
        expected_label,
        same_security,
        Some(resource_profile),
        Some(memory),
        None,
    )
}

pub(crate) fn observe_general_converted_metadata_domain_readonly_with_memory(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: crate::attestation::ResourceProfile,
    memory: &dyn report_memory::ReportMemoryAccountant,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
) -> io::Result<GeneralConvertedReport> {
    observe_general_converted_metadata_domain_accounted(
        pair,
        input,
        expected_label,
        same_security,
        Some(resource_profile),
        Some(memory),
        Some(protected),
    )
}

fn observe_general_converted_metadata_domain_accounted(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
) -> io::Result<GeneralConvertedReport> {
    observe_general_converted_metadata_domain_accounted_with_alias_overlay(
        pair,
        input,
        expected_label,
        same_security,
        resource_profile,
        memory,
        protected,
        None,
    )
}

/// Observe a converted Windows partition under the actual readonly lease when
/// `verifies_once()` or `repeats_once_as_verified()` is active: walks the
/// converted canonical metadata first so that recovered alias verification can
/// reuse the canonical objects' already-verified 24-byte `FileIdInfo` on this
/// same held READ_ONLY volume instead of reopening all 112k canonical targets.
pub(crate) fn observe_general_converted_metadata_and_recovered_aliases_readonly(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expectations: &impl windows_aliases::WindowsAliasInputDomain,
    admission: crate::tree_resources::SourceResourceAdmission,
    plan_digest: [u8; 32],
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: crate::attestation::ResourceProfile,
    memory: &dyn report_memory::ReportMemoryAccountant,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
) -> io::Result<(
    GeneralConvertedReport,
    windows_aliases::ObservedWindowsAliases,
    windows_aliases::VerifiedWindowsAliases,
)> {
    let admitted = resource_profile
        .resource_admission()?
        .ok_or_else(|| invalid("converted Windows aliases require actual resource admission"))?;
    if pair.source.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
        || protected.binding() != &pair.source
        || admitted != admission
    {
        return Err(invalid("converted Windows alias readonly binding differs"));
    }
    pair.validate_with_resource_profile(Some(resource_profile))?;
    if let Some(label) = expected_label {
        label.validate()?;
    }
    let binding = DiskBinding {
        disk_number: pair.source.disk_number,
        volume_guid: pair.source.volume_guid.clone(),
        identity: pair.source.identity.clone(),
    };
    crate::perf::step("walk converted metadata");
    let native = run_role_content_domain_accounted(
        binding,
        pair.source.disk_number,
        input,
        Mode::Verify,
        &same_security,
        true,
        true,
        None,
        Some(&pair.source),
        expected_label,
        Some(protected),
        Some(resource_profile),
        false,
        None,
        Some(memory),
        None,
    )?;
    crate::perf::step("check recovered alias links");
    let lookup = |index: usize| native.objects.identity(index);
    let aliases =
        windows_aliases::VerifiedWindowsAliases::from_recovered_expectations_readonly_with_known_canonicals(
            &pair,
            input,
            expectations,
            admission,
            protected,
            memory,
            &same_security,
            Some(&lookup),
        )?;
    aliases.require_scope(&pair, admission.source_inspection_sha256, plan_digest)?;
    validate_existing_content_domain_with_memory_and_windows_aliases(
        &native,
        input,
        &same_security,
        false,
        None,
        false,
        true,
        Some(memory),
        Some(&aliases),
        false,
    )?;
    native.objects.for_each(|_, object| {
        if object.logical_sha256.is_some()
            || object
                .named_streams
                .iter()
                .any(|stream| stream.logical_sha256.is_some())
        {
            return Err(invalid(
                "metadata observation unexpectedly reports an admitted content hash",
            ));
        }
        Ok(())
    })?;
    let mut default_streams_observed = 0usize;
    let mut named_streams_observed = 0usize;
    input.for_each(|_, item| {
        default_streams_observed += usize::from(!item.directory);
        named_streams_observed = named_streams_observed
            .checked_add(item.named_streams.len())
            .ok_or_else(|| invalid("metadata-observed stream count overflow"))?;
        Ok(())
    })?;
    let report = GeneralConvertedReport {
        pair,
        native,
        content_observation: Some(ConvertedContentObservation {
            scope: "converted-metadata-and-complete-stream-maps-v1",
            default_streams_observed,
            named_streams_observed,
            admitted_payload_bytes_read: 0,
            full_file_hashes: false,
            content_equality_verified: false,
            metadata_and_namespace_verified: true,
            complete_stream_mappings_observed: true,
            data_storage_validity_checked: true,
            known_content: None,
        }),
        conversion_qualified: false,
    };
    let observed = aliases.observe_converted_readonly_volume(
        input,
        protected.volume(),
        memory,
        &same_security,
    )?;
    Ok((report, observed, aliases))
}

/// Observe a converted Windows partition under the actual readonly lease,
/// preserving canonical source rows and refreshing derived alias points.
pub(crate) fn observe_general_converted_metadata_domain_readonly_with_windows_aliases(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: crate::attestation::ResourceProfile,
    memory: &dyn report_memory::ReportMemoryAccountant,
    protected: &native::GeneralReadonlyRefsVolume<'_>,
    aliases: &windows_aliases::VerifiedWindowsAliases,
) -> io::Result<(
    GeneralConvertedReport,
    windows_aliases::ObservedWindowsAliases,
)> {
    let admission = resource_profile
        .resource_admission()?
        .ok_or_else(|| invalid("converted Windows aliases require actual resource admission"))?;
    if pair.source.layout_profile != crate::general_layout::GeneralDiskLayoutProfile::OfflineWindows
        || protected.binding() != &pair.source
    {
        return Err(invalid("converted Windows alias readonly binding differs"));
    }
    aliases.require_scope(
        &pair,
        admission.source_inspection_sha256,
        aliases.plan_digest(),
    )?;
    let report = observe_general_converted_metadata_domain_accounted_with_alias_overlay(
        pair,
        input,
        expected_label,
        &same_security,
        Some(resource_profile),
        Some(memory),
        Some(protected),
        Some(aliases),
    )?;
    let observed = aliases.observe_walked_converted(
        input,
        protected.volume(),
        memory,
        &same_security,
        &report.native,
    )?;
    Ok((report, observed))
}

fn observe_general_converted_metadata_domain_accounted_with_alias_overlay(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    memory: Option<&dyn report_memory::ReportMemoryAccountant>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
    aliases: Option<&windows_aliases::VerifiedWindowsAliases>,
) -> io::Result<GeneralConvertedReport> {
    pair.validate_with_resource_profile(resource_profile)?;
    if let Some(label) = expected_label {
        label.validate()?;
    }
    let binding = DiskBinding {
        disk_number: pair.source.disk_number,
        volume_guid: pair.source.volume_guid.clone(),
        identity: pair.source.identity.clone(),
    };
    let native = run_role_content_domain_accounted(
        binding,
        pair.source.disk_number,
        input,
        Mode::Verify,
        &same_security,
        true,
        true,
        None,
        Some(&pair.source),
        expected_label,
        protected,
        resource_profile,
        false,
        None,
        memory,
        None,
    )?;
    // Keep the converted observer's existing namespace policy independently
    // of whether admitted payload bytes were read. Protected shadow layout
    // observation keeps its stricter original namespace policy.
    validate_existing_content_domain_with_memory_and_windows_aliases(
        &native,
        input,
        &same_security,
        false,
        None,
        false,
        true,
        memory,
        aliases,
        false,
    )?;
    native.objects.for_each(|_, object| {
        if object.logical_sha256.is_some()
            || object
                .named_streams
                .iter()
                .any(|stream| stream.logical_sha256.is_some())
        {
            return Err(invalid(
                "metadata observation unexpectedly reports an admitted content hash",
            ));
        }
        Ok(())
    })?;
    let mut default_streams_observed = 0usize;
    let mut named_streams_observed = 0usize;
    input.for_each(|_, item| {
        default_streams_observed += usize::from(!item.directory);
        named_streams_observed = named_streams_observed
            .checked_add(item.named_streams.len())
            .ok_or_else(|| invalid("metadata-observed stream count overflow"))?;
        Ok(())
    })?;
    Ok(GeneralConvertedReport {
        pair,
        native,
        content_observation: Some(ConvertedContentObservation {
            scope: "converted-metadata-and-complete-stream-maps-v1",
            default_streams_observed,
            named_streams_observed,
            admitted_payload_bytes_read: 0,
            full_file_hashes: false,
            content_equality_verified: false,
            metadata_and_namespace_verified: true,
            complete_stream_mappings_observed: true,
            data_storage_validity_checked: true,
            known_content: None,
        }),
        conversion_qualified: false,
    })
}

mod partition_converted;
pub use partition_converted::PartitionReadonlyFidelity;
pub(crate) use partition_converted::observe_partition_converted_readonly_with_memory;

/// Recovery keeps full logical reads for every stream with a real original
/// digest. Streams without such a digest remain explicitly un-hashed and must
/// be verified against the recovery bundle's independently pinned map facts.
pub fn verify_general_converted_known_contents_with_resource_profile(
    pair: GeneralSourceShadowBinding,
    input: &[Input<'_>],
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralConvertedReport> {
    verify_general_converted_known_contents_domain(
        pair,
        &SliceInputs(input),
        expected_label,
        same_security,
        resource_profile,
    )
}

pub fn verify_general_converted_known_contents_domain(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralConvertedReport> {
    let mut report = observe_general_converted_metadata_domain(
        pair,
        input,
        expected_label,
        &same_security,
        resource_profile,
    )?;
    let root = report.pair.source.volume_path()?;
    let mut privileges = Privileges::enable_for(&[
        "SeBackupPrivilege",
        "SeSecurityPrivilege",
        "SeRestorePrivilege",
    ])?;
    let mut count = 0usize;
    let mut skipped = 0usize;
    let mut bytes = 0u64;
    // A row is read while its stream is hashed and the digest is recorded in
    // it afterwards, stream by stream in the order the row lists them.
    let rows = &mut report.native.objects;
    for index in 0..rows.len() {
        let owner = input.object(index)?;
        let expected = owner.input();
        let item = &expected;
        if item.directory {
            // No unnamed stream: its named ones, below, as a file's.
        } else if let Some(expected) = item.logical_sha256() {
            let path = streams::path(&root, item.components, &[])?;
            let mut file = open_input(&path, item, false)?;
            let actual = rows.with(index, |object| {
                if metadata_snapshot(&file, item) != *object.before {
                    return Err(invalid(
                        "recovery known-content file identity or metadata changed",
                    ));
                }
                let actual = hash_exact_stream(&mut file, item.logical_length())?;
                if actual != expected || metadata_snapshot(&file, item) != *object.after {
                    return Err(invalid("recovery known-content bytes or metadata differ"));
                }
                Ok(actual)
            })?;
            rows.set_logical_sha256(index, Some(actual))?;
            count += 1;
            bytes = bytes
                .checked_add(item.logical_length())
                .ok_or_else(|| invalid("recovery read count overflow"))?;
        } else {
            skipped += 1;
        }
        let named_streams = rows.with(index, |object| Ok(object.named_streams.len()))?;
        for ordinal in 0..named_streams {
            // The digest and the length of a stream that has an original
            // digest; nothing for one that has none.
            let hashed = rows.with(index, |object| {
                let named = &object.named_streams[ordinal];
                let stream = item
                    .named_streams
                    .iter()
                    .find(|s| s.name_utf16 == named.name_utf16)
                    .ok_or_else(|| invalid("recovery named stream absent"))?;
                let Some(expected) = stream.expected_sha256 else {
                    return Ok(None);
                };
                let path = streams::path(&root, item.components, stream.name_utf16)?;
                let mut file = open(&path, false, false)?;
                if snapshot(&file) != named.before {
                    return Err(invalid("recovery named stream metadata changed"));
                }
                let actual = hash_exact_stream(&mut file, stream.expected_length)?;
                if actual != expected || snapshot(&file) != named.after {
                    return Err(invalid(
                        "recovery known named-stream bytes or metadata differ",
                    ));
                }
                Ok(Some((actual, stream.expected_length)))
            })?;
            let Some((actual, length)) = hashed else {
                skipped += 1;
                continue;
            };
            rows.set_named_stream_logical_sha256(index, ordinal, Some(actual))?;
            count += 1;
            bytes = bytes
                .checked_add(length)
                .ok_or_else(|| invalid("recovery read count overflow"))?;
        }
    }
    privileges.restore()?;
    let observation = report
        .content_observation
        .as_mut()
        .ok_or_else(|| invalid("known-content scope absent"))?;
    observation.scope = "converted-metadata-and-known-content-hashes-v1";
    observation.admitted_payload_bytes_read = bytes;
    observation.known_content = Some(KnownContentVerification {
        streams_hashed: count,
        streams_without_content_baseline: skipped,
        payload_bytes_read: bytes,
        privilege_states: privileges.audit().to_vec(),
        memory: None,
    });
    Ok(report)
}

/// Full converted-volume verification over one authenticated expected object
/// at a time. The complete native report and original namespace checks remain.
pub fn verify_general_converted_ordinary_domain(
    pair: GeneralSourceShadowBinding,
    input: &impl InputDomain,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<GeneralConvertedReport> {
    pair.validate_with_resource_profile(resource_profile)?;
    if let Some(label) = expected_label {
        label.validate()?;
    }
    let binding = DiskBinding {
        disk_number: pair.source.disk_number,
        volume_guid: pair.source.volume_guid.clone(),
        identity: pair.source.identity.clone(),
    };
    let native = run_role_content_domain(
        binding,
        pair.source.disk_number,
        input,
        Mode::Verify,
        &same_security,
        true,
        true,
        None,
        Some(&pair.source),
        expected_label,
        None,
        resource_profile,
        true,
        None,
    )?;
    validate_existing_content_domain(&native, input, &same_security, false, None, true, true)?;
    Ok(GeneralConvertedReport {
        pair,
        native,
        content_observation: None,
        conversion_qualified: false,
    })
}

/// Capture exact FileBasicInfo for the mounted volume root using the same
/// access-time-suppressed handle policy as native tree verification.
pub fn observe_general_root_basic(binding: &GeneralDiskBinding) -> io::Result<[u8; 40]> {
    binding.validate()?;
    let mut privileges = Privileges::enable_for(&[
        "SeBackupPrivilege",
        "SeSecurityPrivilege",
        "SeRestorePrivilege",
    ])?;
    let root = format!("{}\\", binding.volume_path()?);
    let file = open(&root, true, false)?;
    let basic = info(&file, 0, 40)?;
    drop(file);
    privileges.restore()?;
    Ok(basic
        .try_into()
        .map_err(|_| invalid("root basic-info size"))?)
}

fn run_role(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    converted: bool,
    ordinary: bool,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    general_shadow: Option<&GeneralDiskBinding>,
) -> io::Result<Report> {
    run_role_with_label(
        binding,
        source_disk,
        input,
        mode,
        same_security,
        converted,
        ordinary,
        payload_writer,
        general_shadow,
        None,
    )
}

fn run_role_with_label(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    converted: bool,
    ordinary: bool,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    general_shadow: Option<&GeneralDiskBinding>,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
) -> io::Result<Report> {
    run_role_profile(
        binding,
        source_disk,
        input,
        mode,
        same_security,
        converted,
        ordinary,
        payload_writer,
        general_shadow,
        expected_label,
        None,
        None,
    )
}

fn validate_protected_profile(
    mode: Mode,
    converted: bool,
    ordinary: bool,
    payload_writer: bool,
    general_shadow: bool,
    expected_label: bool,
) -> io::Result<()> {
    if !matches!(mode, Mode::Verify | Mode::ObserveLayout)
        || converted
        || !ordinary
        || payload_writer
        || !general_shadow
        || expected_label
    {
        return Err(invalid(
            "protected ReFS lease is restricted to exact shadow verification",
        ));
    }
    Ok(())
}

fn validate_observation_access(attributes: u64, flags: u32, protected: bool) -> io::Result<()> {
    let expected_attributes = if protected { 2 } else { 0 };
    let expected_readonly_flag = if protected { 0x80000 } else { 0 };
    if attributes != expected_attributes || flags & 0x80000 != expected_readonly_flag {
        return Err(invalid(
            "native observation storage/volume protection differs",
        ));
    }
    Ok(())
}

fn validate_scoped_observation_access(
    attributes: u64,
    flags: u32,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
) -> io::Result<()> {
    match protected.map(|access| access.scope()) {
        Some(native::ReadonlyRefsScope::SelectedPartition) => {
            if attributes != 0 || flags & 0x80000 == 0 {
                return Err(invalid(
                    "selected partition lost native read-only protection",
                ));
            }
            Ok(())
        }
        _ => validate_observation_access(attributes, flags, protected.is_some()),
    }
}

fn run_role_profile(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    converted: bool,
    ordinary: bool,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    general_shadow: Option<&GeneralDiskBinding>,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
) -> io::Result<Report> {
    run_role_content_profile(
        binding,
        source_disk,
        input,
        mode,
        same_security,
        converted,
        ordinary,
        payload_writer,
        general_shadow,
        expected_label,
        protected,
        resource_profile,
        true,
    )
}

fn run_role_content_profile(
    binding: DiskBinding,
    source_disk: u32,
    input: &[Input<'_>],
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    converted: bool,
    ordinary: bool,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    general_shadow: Option<&GeneralDiskBinding>,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    hash_file_contents: bool,
) -> io::Result<Report> {
    run_role_content_domain(
        binding,
        source_disk,
        &SliceInputs(input),
        mode,
        same_security,
        converted,
        ordinary,
        payload_writer,
        general_shadow,
        expected_label,
        protected,
        resource_profile,
        hash_file_contents,
        Some(input),
    )
}

fn run_role_content_domain(
    binding: DiskBinding,
    source_disk: u32,
    input: &impl InputDomain,
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    converted: bool,
    ordinary: bool,
    payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    general_shadow: Option<&GeneralDiskBinding>,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    hash_file_contents: bool,
    legacy_input: Option<&[Input<'_>]>,
) -> io::Result<Report> {
    run_role_content_domain_accounted(
        binding,
        source_disk,
        input,
        mode,
        same_security,
        converted,
        ordinary,
        payload_writer,
        general_shadow,
        expected_label,
        protected,
        resource_profile,
        hash_file_contents,
        legacy_input,
        None,
        None,
    )
}

fn run_role_content_domain_accounted(
    binding: DiskBinding,
    source_disk: u32,
    input: &impl InputDomain,
    mode: Mode,
    same_security: impl Fn(&[u8], &[u8]) -> io::Result<bool>,
    converted: bool,
    ordinary: bool,
    mut payload_writer: Option<&mut dyn FnMut(usize, &mut File) -> io::Result<()>>,
    general_shadow: Option<&GeneralDiskBinding>,
    expected_label: Option<&crate::volume_label::VolumeLabel>,
    protected: Option<&dyn native::ProtectedReadonlyRefsAccess>,
    resource_profile: Option<crate::attestation::ResourceProfile>,
    hash_file_contents: bool,
    legacy_input: Option<&[Input<'_>]>,
    memory_accountant: Option<&dyn report_memory::ReportMemoryAccountant>,
    mut inline_residuals: Option<&mut InlineResiduals<'_>>,
) -> io::Result<Report> {
    let protected_converted_metadata = converted
        && ordinary
        && mode == Mode::Verify
        && !hash_file_contents
        && payload_writer.is_none()
        && general_shadow.is_some()
        && protected.is_some()
        && memory_accountant.is_some();
    let partition_readonly = protected
        .is_some_and(|access| access.scope() == native::ReadonlyRefsScope::SelectedPartition);
    if partition_readonly && !protected_converted_metadata {
        return Err(invalid(
            "partition read-only access is restricted to converted metadata",
        ));
    }
    if !hash_file_contents
        && (!converted
            || !ordinary
            || mode != Mode::Verify
            || payload_writer.is_some()
            || general_shadow.is_none()
            || (protected.is_some() && !protected_converted_metadata))
    {
        return Err(invalid(
            "content-free observation requires the converted general metadata route",
        ));
    }
    let verify_file_contents = hash_file_contents && mode != Mode::ObserveLayout;
    if mode == Mode::ObserveLayout && protected.is_none() {
        return Err(invalid(
            "ReFS layout observation requires a protected native lease",
        ));
    }
    let resource_admission = resource_profile
        .map(crate::attestation::ResourceProfile::resource_admission)
        .transpose()?
        .flatten();
    let sd_limit = resource_admission.map(|a| a.budget.max_row_bytes);
    let accounted_protected_layout = mode == Mode::ObserveLayout && protected.is_some();
    let accounted_converted_metadata = mode == Mode::Verify
        && converted
        && ordinary
        && general_shadow.is_some()
        && !hash_file_contents
        && payload_writer.is_none();
    if memory_accountant.is_some()
        && (resource_admission.is_none()
            || !(accounted_protected_layout || accounted_converted_metadata)
            || legacy_input.is_some())
    {
        return Err(invalid(
            "accounted report collection requires protected or converted-metadata V4 domain route",
        ));
    }
    // Where the payer has working storage to offer, the rows are kept in
    // blocks that can go to a file, and nothing is prepaid for each of them.
    let mut rows_spill = match (memory_accountant, legacy_input) {
        (Some(payer), None) => payer.spill_source(),
        _ => None,
    };
    let mut directory_capture = rows_spill
        .is_some()
        .then(|| memory_accountant.and_then(|payer| payer.spill_source()))
        .flatten()
        .map(directory_pages::Capture::new);
    let can_page_directories = directory_capture.is_some();
    let mut retained_memory = memory_accountant
        .map(|payer| {
            report_memory::Retained::new(
                payer,
                if rows_spill.is_some() { 0 } else { input.len() },
                sd_limit.unwrap_or(0),
            )
        })
        .transpose()?;
    let capture_snapshot = |file: &File| {
        if let Some(maximum) = sd_limit {
            crate::attestation_native::source_snapshot_paged(
                file,
                false,
                usize::try_from(maximum).unwrap_or(usize::MAX),
            )
        } else {
            snapshot(file)
        }
    };
    let skip_layout_security =
        mode == Mode::ObserveLayout && !converted && crate::verify_policy::verifies_once();
    let capture_metadata = |file: &File, input: &Input<'_>| {
        if skip_layout_security && sd_limit.is_some() {
            let observed = crate::attestation_native::source_snapshot_paged_layout_only(
                file,
                false,
                input.extended_attributes.is_some(),
                input.extended_attributes.is_some() || input.reparse.is_some(),
            );
            with_directory_case(file, input, observed)
        } else {
            metadata_snapshot_with_limit(file, input, sd_limit)
        }
    };
    let capture_backup = |file: &File, sd: &[u8]| backup_security_with_limit(file, sd, sd_limit);
    let (maximum_objects, maximum_logical_bytes) = match resource_profile {
        None => (160usize, 256u64 * 1024 * 1024),
        Some(
            profile @ (crate::attestation::ResourceProfile::ExperimentalLargeTreeV1
            | crate::attestation::ResourceProfile::ExperimentalStreamingTreeV2
            | crate::attestation::ResourceProfile::ExperimentalObjectEnvelopeV3(_)
            | crate::attestation::ResourceProfile::ResourceBoundedV4(_)),
        ) => {
            if !ordinary || general_shadow.is_none() {
                return Err(invalid(
                    "large-tree shadow profile requires an ordinary general volume",
                ));
            }
            let mut directories = 0usize;
            let mut stream_count = 0usize;
            input.for_each(|_, item| {
                directories += usize::from(item.directory);
                stream_count = stream_count
                    .checked_add(usize::from(!item.directory))
                    .and_then(|n| n.checked_add(item.named_streams.len()))
                    .ok_or_else(|| invalid("native stream count overflow"))?;
                Ok(())
            })?;
            let admission = profile.count_admission()?;
            if let Some(admission) = admission {
                if admission.requires_paged_metadata() {
                    input.require_paged_metadata(
                        admission.expected_page_budget()?,
                        u64::from(admission.maximum_expected_tree_bytes),
                    )?;
                }
                admission.validate_new_tree(
                    input.len() - directories,
                    directories,
                    stream_count,
                )?;
                admission.validate_constructor_metadata(&DomainMetadata(input))?;
            } else if let Some(admission) = resource_admission {
                input.require_resource_metadata(admission)?;
                admission.validate_new_tree(
                    (input.len() - directories) as u64,
                    directories as u64,
                    stream_count as u64,
                )?;
                admission.validate_constructor_metadata(&DomainMetadata(input))?;
            } else if directories > 256 || input.len() - directories > 1024 {
                return Err(invalid("large-tree shadow object budget exceeded"));
            }
            (
                if let Some(value) = resource_admission {
                    usize::try_from(value.objects()?).map_err(io::Error::other)?
                } else {
                    admission.map_or(1280usize, |value| value.object_slots as usize)
                },
                profile.limits().maximum_stream_bytes,
            )
        }
    };
    if protected.is_some() && !protected_converted_metadata {
        validate_protected_profile(
            mode,
            converted,
            ordinary,
            payload_writer.is_some(),
            general_shadow.is_some(),
            expected_label.is_some(),
        )?;
    }
    if let Some(label) = expected_label {
        label.validate()?;
        if !converted || mode != Mode::Verify {
            return Err(invalid(
                "restored labels apply only to converted-source verification",
            ));
        }
    }
    if let Some(general) = general_shadow {
        general.validate()?;
        let route_mode_ok = if converted {
            source_disk == binding.disk_number && mode == Mode::Verify
        } else {
            source_disk != binding.disk_number
                && matches!(
                    mode,
                    Mode::ProbeRoot
                        | Mode::Construct
                        | Mode::ConstructRetaining
                        | Mode::Verify
                        | Mode::ObserveLayout
                )
        };
        if !route_mode_ok
            || !ordinary
            || binding.disk_number != general.disk_number
            || binding.volume_guid != general.volume_guid
            || binding.identity != general.identity
            || input.is_empty()
            || input.len() > maximum_objects
        {
            return Err(invalid("general independent shadow profile differs"));
        }
    } else {
        binding.validate()?;
        if binding.disk_number != if converted { 1 } else { 3 }
            || (converted && mode != Mode::Verify)
            || source_disk != 1
            || input.is_empty()
            || input.len() > maximum_objects
            || std::env::var("COMPUTERNAME").ok().as_deref() != Some("N2R-WIN11")
        {
            return Err(invalid("restricted tree shadow lab profile differs"));
        }
    }
    if payload_writer.is_some()
        && (!ordinary || converted || !matches!(mode, Mode::Construct | Mode::ConstructRetaining))
    {
        return Err(invalid(
            "streaming payload callback is restricted to ordinary shadow construction",
        ));
    }
    let resource_root = format!(
        "\\\\?\\Volume{{{}}}\\",
        binding.volume_guid.trim_matches(['{', '}'])
    );
    let preflight_plan = memory_accountant
        .map(|_| domain_memory::input_plan(input))
        .transpose()?;
    let mut preflight_memory = match (memory_accountant, &preflight_plan) {
        (Some(payer), Some(plan)) => Some(plan.reserve(payer, false)?),
        _ => None,
    };
    let valid_component = |part: &str| {
        if resource_profile.is_some_and(|p| p.is_streaming()) {
            crate::shadow_names::valid_unicode_component(part)
        } else {
            valid_shadow_component(part)
        }
    };
    if let Some(admission) = resource_admission {
        // The names `valid_component` holds a path to, by name: a pass that
        // the held input keeps is kept for these names.
        let names = if resource_profile.is_some_and(|p| p.is_streaming()) {
            hard_links::Names::Unicode
        } else {
            hard_links::Names::Shadow
        };
        hard_links::validate_resource_domain_once(
            input,
            admission.maximum_namespace_names()?,
            &resource_root,
            names,
            match preflight_memory
                .as_mut()
                .and_then(|paid| paid.sorted.take())
            {
                Some(sort) => hard_links::NamespaceCheck::Sorted {
                    sort,
                    parents_first: false,
                },
                None => hard_links::NamespaceCheck::Prepaid,
            },
        )?;
    } else {
        hard_links::validate_domain(input, hard_links::MAX_NAMES, valid_component)?;
    }
    let mut all_streams = 0usize;
    let maximum_streams = resource_admission
        .map(|value| usize::try_from(value.data_streams).map_err(io::Error::other))
        .transpose()?
        .unwrap_or(streams::MAX_STREAMS);
    input.for_each(|_, item| {
        all_streams = all_streams
            .checked_add(usize::from(!item.directory))
            .and_then(|n| n.checked_add(item.named_streams.len()))
            .filter(|n| *n <= maximum_streams)
            .ok_or_else(|| invalid("native complete stream count exceeds bound"))?;
        if resource_admission.is_some() {
            streams::validate_resource(
                std::slice::from_ref(item),
                binding.identity.partition_bytes,
                maximum_streams,
            )
        } else {
            streams::validate(std::slice::from_ref(item), binding.identity.partition_bytes)
        }
    })?;
    if verify_file_contents
        && input.any(|item| {
            item.named_streams
                .iter()
                .any(|stream| stream.expected_sha256.is_none())
        })?
    {
        return Err(invalid(
            "full named-stream verification requires content expectations",
        ));
    }
    if input.any(|i| !i.named_streams.is_empty())?
        && matches!(mode, Mode::Construct | Mode::ConstructRetaining)
    {
        return Err(invalid(
            "named-stream construction requires the private owning tree path",
        ));
    }
    if input.any(has_sparse)? && matches!(mode, Mode::Construct | Mode::ConstructRetaining) {
        return Err(invalid("sparse construction requires private carrier path"));
    }
    let mut total = 0u64;
    let mut source_allocations = Vec::new();
    if let Some(plan) = &preflight_plan {
        source_allocations
            .try_reserve_exact(plan.source_ranges)
            .map_err(io::Error::other)?;
        if source_allocations.capacity() > plan.source_ranges.saturating_mul(2) {
            return Err(invalid("source scalar index exceeds its prepaid capacity"));
        }
    }
    let cluster = crate::target_cluster::bytes();
    for index in 0..input.len() {
        let owner = input.object(index)?;
        let item = owner.input();
        let i = &item;
        if i.source_offset.is_some() && !i.source_runs.is_empty() {
            return Err(invalid("mixed single and fragmented source placement"));
        }
        if let Some(offset) = i.source_offset {
            let route_length = if !verify_file_contents && i.expected_sha256.is_none() {
                i.logical_length() / cluster * cluster
            } else {
                i.logical_length()
            };
            if i.directory
                || route_length == 0
                || !route_length.is_multiple_of(cluster)
                || !offset.is_multiple_of(cluster)
                || !offset
                    .checked_add(route_length)
                    .is_some_and(|end| end <= binding.identity.partition_bytes)
            {
                return Err(invalid("single source placement differs"));
            }
            source_allocations.push((offset, route_length));
        }
        if !i.source_runs.is_empty() {
            let mut covered = 0u64;
            for run in &i.source_runs {
                let offset = run
                    .physical_offset
                    .ok_or_else(|| invalid("fragmented source hole"))?;
                let logical_end = run
                    .logical_offset
                    .checked_add(run.length)
                    .ok_or_else(|| invalid("source logical placement overflow"))?;
                // Sparse source runs are initialized allocated islands, not a
                // dense prefix. Admit gaps only against the already validated
                // sparse layout; holes and bytes beyond VDL cannot be retained.
                let logical_placement_ok = if let Some(sparse) = i.sparse {
                    run.logical_offset >= covered
                        && logical_end <= sparse.initialized_length / cluster * cluster
                        && sparse.allocated.iter().any(|range| {
                            range.offset <= run.logical_offset
                                && range.offset + range.length >= logical_end
                        })
                } else {
                    run.logical_offset == covered
                };
                if !logical_placement_ok
                    || run.length == 0
                    || !run.logical_offset.is_multiple_of(cluster)
                    || !run.length.is_multiple_of(cluster)
                    || !offset.is_multiple_of(cluster)
                    || !offset
                        .checked_add(run.length)
                        .is_some_and(|end| end <= binding.identity.partition_bytes)
                {
                    return Err(invalid("fragmented source placement differs"));
                }
                covered = logical_end;
                source_allocations.push((offset, run.length));
            }
            if i.directory
                || covered == 0
                || covered > i.logical_length() / cluster * cluster
                || (memory_accountant.is_none() && i.source_runs.len() > 1024)
            {
                return Err(invalid("fragmented source placement coverage differs"));
            }
        }
        let digest_only = i.expected_length.is_some() || i.expected_sha256.is_some();
        let digest_allowed = ordinary
            && !i.directory
            && ((matches!(mode, Mode::Verify | Mode::ProbeRoot | Mode::ObserveLayout)
                && payload_writer.is_none())
                || (!converted
                    && matches!(mode, Mode::Construct | Mode::ConstructRetaining)
                    && payload_writer.is_some()));
        if digest_only
            && (!digest_allowed
                || i.expected_length.is_none()
                || !i.payload.is_empty()
                || i.expected_sha256
                    .is_some_and(|digest| !crate::content_digest::is_hex(digest))
                || (verify_file_contents && i.logical_sha256().is_none()))
        {
            return Err(invalid("invalid hash-only verification input"));
        }
        if payload_writer.is_some() && !i.directory && !digest_only {
            return Err(invalid("streaming source lacks a hash-only expectation"));
        }
        if resource_admission.map_or(i.components.len() > 16, |_| {
            !hard_links::resource_path_valid(&resource_root, i.components)
        }) || i.components.iter().any(|s| {
            if resource_profile.is_some_and(|p| p.is_streaming()) {
                !crate::shadow_names::valid_unicode_component(s)
            } else {
                !valid_shadow_component(s)
            }
        }) || !basic_input_allowed(i)
            || (i.directory && !i.payload.is_empty())
            || (!ordinary
                && !i.directory
                && (i.payload.is_empty() || !i.payload.len().is_multiple_of(65536)))
        {
            return Err(invalid("invalid bounded shadow input"));
        }
        total = total
            .checked_add(i.logical_length())
            .ok_or_else(|| invalid("payload overflow"))?;
        if total > maximum_logical_bytes {
            return Err(invalid("shadow payload budget"));
        }
        if let Some(admission) = resource_admission {
            descriptor_with_limit(i.security, admission.budget.max_row_bytes)?;
        } else {
            descriptor(i.security)?;
        }
        if !ordinary
            && !i.components.is_empty()
            && u16::from_le_bytes(i.security[2..4].try_into().unwrap()) & 0x1000 == 0
        {
            return Err(invalid(
                "initial tree shadow requires protected child DACLs",
            ));
        }
    }
    source_allocations.sort_unstable();
    if source_allocations
        .windows(2)
        .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    {
        return Err(invalid("source placement allocations overlap"));
    }
    drop(source_allocations);
    drop(preflight_memory);
    let mut roots = 0usize;
    input.for_each(|_, i| {
        roots += usize::from(i.components.is_empty());
        Ok(())
    })?;
    let root_owner = input.object(0)?;
    let root_input = root_owner.input();
    if roots != 1 || !root_input.components.is_empty() || !root_input.directory {
        return Err(invalid("one first directory root required"));
    }
    let mut events = vec![];
    if native::current_windows_disk(&mut events)? == binding.disk_number && !partition_readonly {
        return Err(invalid("shadow routes to Windows disk"));
    }
    let disk = File::options()
        .read(true)
        .share_mode(3)
        .open(format!("\\\\.\\PhysicalDrive{}", binding.disk_number))?;
    let expected_attributes = if protected.is_some() && !partition_readonly {
        2
    } else {
        0
    };
    let before = observed_shadow_profile(&disk, &binding, general_shadow, protected, &mut events)?;
    if before.disk_attributes != expected_attributes {
        return Err(invalid(
            "shadow protection state differs from its native access route",
        ));
    }
    let root = if resource_admission.is_some() {
        resource_root.clone()
    } else {
        format!("\\\\?\\Volume{{{}}}\\", binding.volume_guid)
    };
    let opened_volume;
    let volume = if let Some(lease) = protected {
        lease.volume()
    } else {
        opened_volume = File::options()
            .read(true)
            .write(!matches!(mode, Mode::Verify | Mode::ObserveLayout))
            .share_mode(3)
            .open(root.trim_end_matches('\\'))?;
        &opened_volume
    };
    let ext = ctl(&volume, 0x560000, &[], 32)?;
    if ext.len() != 32
        || layout::u32_at(&ext, 0)? != 1
        || layout::u32_at(&ext, 8)? != binding.disk_number
        || layout::u64_at(&ext, 16)? != binding.identity.partition_offset
        || layout::u64_at(&ext, 24)? != binding.identity.partition_bytes
    {
        return Err(invalid("shadow volume physical binding differs"));
    }
    let mut fs = [0u16; 32];
    let mut label = [0u16; 128];
    let (mut serial, mut component, mut flags) = (0, 0, 0);
    let root_w = wide(&root);
    let (mut spc, mut bps, mut free, mut legacy_clusters) = (0, 0, 0, 0);
    // GetDiskFreeSpaceW exposes only a DWORD total-cluster count. Expanded
    // profiles need the same checked 64-bit ReFS data used by protected access.
    let use_volume_data = protected.is_some() || resource_profile.is_some();
    // SAFETY: initialized fixed output buffers and NUL-terminated volume path.
    unsafe {
        if protected.is_some() {
            check(GetVolumeInformationByHandleW(
                volume.as_raw_handle(),
                label.as_mut_ptr(),
                128,
                &mut serial,
                &mut component,
                &mut flags,
                fs.as_mut_ptr(),
                32,
            ))?;
        } else {
            check(GetVolumeInformationW(
                root_w.as_ptr(),
                label.as_mut_ptr(),
                128,
                &mut serial,
                &mut component,
                &mut flags,
                fs.as_mut_ptr(),
                32,
            ))?;
            if !use_volume_data {
                check(GetDiskFreeSpaceW(
                    root_w.as_ptr(),
                    &mut spc,
                    &mut bps,
                    &mut free,
                    &mut legacy_clusters,
                ))?;
            }
        }
    }
    let clusters = if use_volume_data {
        let clusters = query_refs_314_volume_data(volume, binding.identity.partition_bytes)?;
        let observed = query_refs_volume_data(volume, binding.identity.partition_bytes)?;
        bps = observed.sector_bytes;
        spc = observed.cluster_bytes / observed.sector_bytes;
        clusters
    } else {
        u64::from(legacy_clusters)
    };
    let text = |b: &[u16]| {
        String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0).unwrap_or(b.len())])
    };
    let label_end = label
        .iter()
        .position(|unit| *unit == 0)
        .ok_or_else(|| invalid("unterminated converted volume label"))?;
    let label_matches = volume_label_matches(&label[..label_end], expected_label)?;
    validate_scoped_observation_access(before.disk_attributes, flags, protected)?;
    // One target cluster, in 512-byte sectors or those of a 4Kn disk.
    if text(&fs) != "ReFS"
        || !label_matches
        || !matches!(bps, 512 | 4096)
        || u64::from(spc) * u64::from(bps) != crate::target_cluster::bytes()
    {
        return Err(invalid(
            "shadow filesystem, label, geometry or read-only flag differs",
        ));
    }
    let base = ctl(&volume, stream_layout::GET_BASE, &[], 8)?;
    if base.len() != 8 || layout::u64_at(&base, 0)? != 0 {
        return Err(invalid("initial tree shadow requires zero retrieval base"));
    }
    let mut names = vec!["SeBackupPrivilege", "SeSecurityPrivilege"];
    if protected.is_none() {
        names.push("SeRestorePrivilege");
    }
    if mode == Mode::ConstructRetaining {
        names.push("SeManageVolumePrivilege");
    }
    let mut privileges = Privileges::enable_for(&names)?;
    let root_handle = if protected.is_some() {
        open_protected_readonly(&root, true)?
    } else {
        open(&root, true, true)?
    };
    let root_query_memory = memory_accountant
        .map(|payer| payer.reserve(report_memory::root_peak(sd_limit.unwrap_or(0))?))
        .transpose()?;
    let root_state = capture_snapshot(&root_handle);
    let matched_before = security_matches(&root_input, &root_state, &same_security)?;
    let mut root_security = RootSecurity {
        before: root_state.clone(),
        after: root_state,
        matched_before,
        matched_after: matched_before,
        backup: None,
    };
    if let (Some(memory), Some(lease)) = (&mut retained_memory, root_query_memory) {
        memory.retain_root(lease, &root_security)?;
    }
    let mut security_restorations = vec![];
    let mut retention_attempts = vec![];
    let mut shadow_user_evacuation = Vec::new();
    let constructing = matches!(mode, Mode::Construct | Mode::ConstructRetaining);
    if matches!(mode, Mode::Verify | Mode::ObserveLayout) && !matched_before {
        return Err(invalid("root security changed before verification"));
    }
    if mode == Mode::ProbeRoot {
        let after =
            observed_shadow_profile(&disk, &binding, general_shadow, protected, &mut events)?;
        privileges.restore()?;
        return Ok(Report {
            memory: None,
            resource_profile,
            binding,
            before,
            after,
            objects: Rows::new(),
            metadata_allocation: None,
            metadata_allocation_page_proof: None,
            base_sectors: 0,
            privilege_states: privileges.audit().to_vec(),
            events,
            payload_bytes_written: 0,
            conversion_qualified: false,
            root_security,
            security_restorations,
            security_repair_preflight_sha256: None,
            security_repair_privileges: vec![],
            retention_attempts,
            post_mount_indexer_cache: None,
            shadow_user_evacuation: Vec::new(),
        });
    }
    if constructing || mode == Mode::RestoreRootOnly {
        let input = legacy_input
            .ok_or_else(|| invalid("paged domain is restricted to native observation"))?;
        let initial = enumerate(&root_handle)?;
        if initial.iter().any(|e| {
            let n = String::from_utf16_lossy(&e.name_utf16);
            n != "."
                && n != ".."
                && !(n == "System Volume Information"
                    && e.attributes & 16 != 0
                    && e.attributes & 0x400 == 0)
        }) {
            return Err(invalid("independent shadow is not empty"));
        }
        let existing_system = if constructing {
            existing_system_entries(
                &root,
                &initial,
                input,
                resource_profile.is_some_and(|p| p.is_streaming()),
                &mut events,
            )?
        } else {
            std::collections::BTreeMap::new()
        };
        if !matched_before {
            root_security.backup = Some(capture_backup(&root_handle, input[0].security)?);
            root_security.after = capture_snapshot(&root_handle);
            root_security.matched_after =
                security_matches(&input[0], &root_security.after, &same_security)?;
            if !root_security.matched_after {
                return Err(invalid(
                    "backup security restoration did not exactly preserve both descriptor views",
                ));
            }
        }
        if mode == Mode::RestoreRootOnly {
            volume.sync_all()?;
            let after = observed_shadow(&disk, &binding, general_shadow, &mut events)?;
            privileges.restore()?;
            return Ok(Report {
                memory: None,
                resource_profile,
                binding,
                before,
                after,
                objects: Rows::new(),
                metadata_allocation: None,
                metadata_allocation_page_proof: None,
                base_sectors: 0,
                privilege_states: privileges.audit().to_vec(),
                events,
                payload_bytes_written: 0,
                conversion_qualified: false,
                root_security,
                security_restorations,
                security_repair_preflight_sha256: None,
                security_repair_privileges: vec![],
                retention_attempts,
                post_mount_indexer_cache: None,
                shadow_user_evacuation: Vec::new(),
            });
        }
        for (index, i) in input.iter().enumerate().skip(1) {
            let path = format!("{}{}", root, i.components.join("\\"));
            if let Some(expected_id) = existing_system.get(i.components) {
                let mut file = open(&path, i.directory, true)?;
                if &query_bytes(&capture_snapshot(&file), 18, 24)?[8..24] != expected_id {
                    return Err(invalid(
                        "target system cache identity changed after preflight",
                    ));
                }
                if !i.directory {
                    file.set_len(0)?;
                    file.seek(SeekFrom::Start(0))?;
                    if let Some(writer) = payload_writer.as_mut() {
                        writer(index, &mut file)?;
                    } else {
                        file.write_all(i.payload)?;
                    }
                    file.sync_all()?;
                }
                events.push(NativeEvent {
                    operation: "reconstruct-known-formatter-system-cache".into(),
                    control_code: 0,
                    input: path.as_bytes().to_vec(),
                    succeeded: true,
                    native_error: None,
                    output: expected_id.clone(),
                });
            } else if let Some(writer) = payload_writer.as_mut() {
                create(&path, i, index, Some(&mut **writer))?;
            } else {
                create(&path, i, index, None)?;
            }
        }
        if mode == Mode::ConstructRetaining {
            let mut evacuation_budget = crate::shadow_evacuation::LEGACY_MAX_MOVES;
            const EVACUATION_EVIDENCE_LIMIT: usize = 4 * 1024 * 1024;
            loop {
                let first_retention_attempt = retention_attempts.len();
                let mut more_evacuation = false;
                let mut evacuated_bytes = 0;
                if resource_profile.is_some_and(|p| p.is_streaming()) {
                    let used = shadow_user_evacuation.iter().fold(
                        0usize,
                        |bytes, report: &evacuation::Report| {
                            bytes.saturating_add(report.evidence_bytes())
                        },
                    );
                    let remaining_evidence = EVACUATION_EVIDENCE_LIMIT.saturating_sub(used);
                    if remaining_evidence >= 4096 {
                        let report = evacuation::run(
                            &volume,
                            &root,
                            input,
                            binding.identity.partition_bytes,
                            evacuation_budget,
                            remaining_evidence,
                        )?;
                        shadow_user_evacuation
                            .try_reserve_exact(1)
                            .map_err(|_| invalid("evacuation batch report storage unavailable"))?;
                        let total_evidence =
                            used.saturating_add(report.evidence_bytes()).saturating_add(
                                shadow_user_evacuation
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<evacuation::Report>()),
                            );
                        if total_evidence > EVACUATION_EVIDENCE_LIMIT {
                            return Err(invalid(
                                "global evacuation evidence budget exceeded; preserve shadow without retry",
                            ));
                        }
                        evacuation_budget -= report.attempts.len();
                        more_evacuation = report
                            .plan
                            .as_ref()
                            .is_some_and(|plan| plan.remaining_blocked_bytes != 0);
                        evacuated_bytes = report.completed_bytes;
                        shadow_user_evacuation.push(report);
                    }
                }
                let mut planning_cache = None;
                for i in input.iter().filter(|i| !i.directory) {
                    if let Some(offset) = i.source_offset
                        && i.logical_length() > 0
                        && crate::target_cluster::aligned(i.logical_length())
                    {
                        retain_source_run_on_shadow(
                            &volume,
                            &root,
                            i,
                            binding.identity.partition_bytes,
                            &SourceRun {
                                logical_offset: 0,
                                physical_offset: Some(offset),
                                length: i.logical_length(),
                            },
                            &mut retention_attempts,
                            resource_profile.is_some(),
                            resource_profile.is_some_and(|p| p.is_streaming()),
                            &mut planning_cache,
                            !more_evacuation,
                        )?;
                    }
                    for run in &i.source_runs {
                        retain_source_run_on_shadow(
                            &volume,
                            &root,
                            i,
                            binding.identity.partition_bytes,
                            run,
                            &mut retention_attempts,
                            resource_profile.is_some(),
                            resource_profile.is_some_and(|p| p.is_streaming()),
                            &mut planning_cache,
                            !more_evacuation,
                        )?;
                    }
                }
                let retained_progress = retention_attempts[first_retention_attempt..]
                    .iter()
                    .all(|attempt| attempt.native_error.is_none())
                    && retention_attempts[first_retention_attempt..]
                        .iter()
                        .any(|attempt| attempt.submitted && attempt.all_clusters_at_source);
                if !more_evacuation
                    || evacuated_bytes == 0
                    || !retained_progress
                    || evacuation_budget == 0
                    || retention_attempts.len() == MAX_RETENTION_ATTEMPTS
                {
                    break;
                }
            }
        }
        if input.iter().any(|i| !i.additional_names.is_empty()) {
            let mut handles = std::collections::BTreeMap::new();
            for (index, item) in input.iter().enumerate() {
                handles.insert(
                    index,
                    open(
                        &format!("{root}{}", item.components.join("\\")),
                        item.directory,
                        true,
                    )?,
                );
            }
            let links = hard_links::create_owned(input, &handles)?;
            events.push(NativeEvent {
                operation: "create-owned-hard-links".into(),
                control_code: 11,
                input: Vec::new(),
                succeeded: true,
                native_error: None,
                output: serde_json::to_vec(&links).map_err(io::Error::other)?,
            });
        }
        // Directory ACLs can propagate through any hard-link name. Finish all
        // parent-first directory security before restoring each logical file
        // once, even when its canonical name is shallower than an alias.
        let mut security_order: Vec<_> = input.iter().collect();
        security_order.sort_by_key(|i| (!i.directory, i.components.len()));
        for i in security_order {
            let h = open(
                &format!("{}{}", root, i.components.join("\\")),
                i.directory,
                true,
            )?;
            let before = capture_snapshot(&h);
            if !security_matches(i, &before, &same_security)? {
                let backup = capture_backup(&h, i.security)?;
                let after = capture_snapshot(&h);
                if !security_matches(i, &after, &same_security)? {
                    return Err(invalid(
                        "object backup-security restoration differs from the source",
                    ));
                }
                security_restorations.push(ObjectSecurityRestore {
                    components: i.components.to_vec(),
                    before,
                    after,
                    backup,
                });
            }
        }
        // Basic metadata is independent of ACL inheritance. Restore it only
        // after all security propagation, with children before their parents.
        for i in input.iter().rev() {
            let h = open(
                &format!("{}{}", root, i.components.join("\\")),
                i.directory,
                true,
            )?;
            basic(&h, i)?;
            if !i.directory {
                h.sync_all()?;
            }
        }
        volume.sync_all()?;
    }
    // Full semantic verification retains both bitmap observations. Layout-only
    // collection queries the metadata-inclusive view through the actual
    // protected post-freeze volume; this is still not an allocation graph proof.
    let bitmaps = if mode == Mode::ObserveLayout {
        None
    } else {
        let legacy = crate::bitmap_observation::Observation::capture(
            volume,
            &[0; 8],
            binding.identity.partition_bytes,
            resource_profile.is_some(),
        )?;
        let mut ex_input = [0; 16];
        ex_input[8] = 1;
        let metadata = crate::bitmap_observation::Observation::capture(
            volume,
            &ex_input,
            binding.identity.partition_bytes,
            resource_profile.is_some(),
        )?;
        Some((legacy, metadata))
    };
    let mut layout_metadata = if mode == Mode::ObserveLayout {
        if protected.is_none() {
            return Err(invalid(
                "layout allocation requires the protected read-only lease",
            ));
        }
        // What the capture compares with the source, zeros included: with
        // the zone rule on (`zone_policy`), what the new file system has
        // allocated (the ordinary view); without it, the whole zone too
        // (the view that also marks the reserve).
        let mut input = [0u8; 16];
        let input_bytes = if crate::zone_policy::data_in_zone() {
            8
        } else {
            input[8] = 1; // The metadata-inclusive bitmap request.
            16
        };
        let input = &input[..input_bytes];
        Some(
            if let (Some(admission), Some(payer), Some(memory)) =
                (resource_admission, memory_accountant, &mut retained_memory)
            {
                let limits = crate::bitmap_streaming::resource_source_limits(
                    binding.identity.partition_bytes / crate::target_cluster::bytes(),
                    admission.budget.max_row_bytes,
                )?;
                memory.retain_bitmap_workspace(
                    payer.reserve(report_memory::bitmap_peak(admission.budget.max_row_bytes)?)?,
                )?;
                crate::bitmap_observation::Observation::capture_with_bounded_ranges(
                    volume,
                    input,
                    binding.identity.partition_bytes,
                    limits,
                )?
            } else {
                crate::bitmap_observation::Observation::capture(
                    volume,
                    input,
                    binding.identity.partition_bytes,
                    resource_profile.is_some(),
                )?
            },
        )
    } else {
        None
    };
    let metadata_view = layout_metadata
        .as_ref()
        .or_else(|| bitmaps.as_ref().map(|(_, metadata)| metadata));
    let metadata_allocation = metadata_view
        .map(|metadata| metadata.allocation_map(binding.identity.partition_bytes))
        .transpose()?;
    let metadata_allocation_page_proof = metadata_view.map(|metadata| metadata.proof());
    if mode == Mode::ObserveLayout && resource_admission.is_some() && memory_accountant.is_some() {
        // Layout-only collection never creates legacy candidate views below.
        // The native summary/query owners are no longer needed after the real
        // map and proof are captured, so release their working space before
        // collecting object rows. Both returned values remain independently
        // owned and charged until the report drops.
        drop(layout_metadata.take());
        retained_memory
            .as_mut()
            .ok_or_else(|| invalid("bitmap report memory owner absent"))?
            .bitmap_captured(
                metadata_allocation.as_ref(),
                metadata_allocation_page_proof.as_ref(),
            )?;
    }
    // These maps are immutable for the complete verification pass. Hash each
    // only once even if many files report a source-placement candidate. Move
    // attempts above still collect and recheck fresh native bitmaps separately.
    let source_offsets = input.any(|i| i.source_offset.is_some())?;
    let candidate_views = if let Some((legacy_bitmap, metadata_bitmap)) =
        bitmaps.as_ref().filter(|_| source_offsets)
    {
        Some((
            legacy_bitmap.view(binding.identity.partition_bytes)?,
            metadata_bitmap.view(binding.identity.partition_bytes)?,
        ))
    } else {
        None
    };
    // Objects are independent: each is opened, snapshotted, queried and, when
    // verifying, hashed under its own handle. Observe them on the available
    // cores in input order; the first failure in input order is returned.
    let readonly_object_access = protected.is_some();
    // Multi-page region retention is available only on the actual paid V4
    // domain route. Legacy/unaccounted observations keep their old limits.
    let initialized_region_bytes = if memory_accountant.is_some() {
        resource_admission
            .map(|a| usize::try_from(a.budget.max_row_bytes).map_err(io::Error::other))
            .transpose()?
    } else {
        None
    };
    // The parent directories this thread opens objects relative to are
    // closed when the walk ends (a helper's when its batch ends).
    let relative_parents = relative_open::Scope::new();
    let observe_object = |i: &Input<'_>,
                          residuals: &[LayoutResidualExpectation]|
     -> io::Result<WalkedRow> {
        let path = format!("{}{}", root, i.components.join("\\"));
        let has_unnamed_residual = residuals.iter().any(|r| r.stream_name_utf16.is_empty());
        // The handle reads data in four cases: a directory is listed, a
        // file's contents are compared when this walk verifies contents,
        // a sparse file is asked for its allocated ranges, or this closing
        // walk reads the file's `< target_cluster` residual tail inline.
        let reads_data =
            i.directory || verify_file_contents || i.sparse.is_some() || has_unnamed_residual;
        // On a volume held read-only, in a run that verifies once (or the
        // recovery of one), an object
        // without a reparse point is held to its type (its attributes) from
        // the basic information its metadata snapshot reads just after, not
        // from a query of its own as it is opened: the same attributes of the
        // same handle, asked for once.
        let type_from_snapshot =
            readonly_object_access && i.reparse.is_none() && observes_frozen_once();
        let mut h = if type_from_snapshot {
            relative_open::open_protected_at(
                &root,
                i.components,
                &path,
                if reads_data {
                    PROTECTED_READ_ACCESS
                } else {
                    PROTECTED_METADATA_ACCESS
                },
            )?
        } else if reads_data {
            open_input(&path, i, readonly_object_access)?
        } else {
            open_input_metadata(&path, i, readonly_object_access)?
        };
        let mut before = capture_metadata(&h, i);
        if type_from_snapshot {
            validate_open_type_from(&h, &before, i.directory)?;
        }
        let expected_allocation = layout::u64_at(query_bytes(&before, 1, 24)?, 0)?;
        let mut resident_data = false;
        let mut retrieval_page_proof = None;
        let mut cached_validity_pages = None;
        let mut storage_validity_pages = None;
        let mut wide_directory = false;
        let (logical_sha256, retrieval, cached_validity, storage_validity, integrity, namespace) =
            if i.directory {
                (
                    None,
                    vec![],
                    vec![],
                    vec![],
                    vec![],
                    if i.reparse.is_some() {
                        Vec::new()
                    } else {
                        // On the resource route a directory is bounded by the
                        // admitted row size, not by the fixed 4,096 entries of
                        // the unaccounted path: WinSxS alone has several times
                        // that, before its short-name links are counted.
                        let listing = if can_page_directories {
                            enumerate_inline(&h)
                        } else {
                            enumerate_with_resource_budget(&h, initialized_region_bytes).map(Some)
                        };
                        let listing = listing.map_err(|error| {
                            io::Error::new(
                                error.kind(),
                                format!("listing directory \\{}: {error}", i.components.join("\\")),
                            )
                        })?;
                        wide_directory = listing.is_none();
                        listing.unwrap_or_default()
                    },
                )
            } else {
                let (first, continuation) = crate::stream_native::retrieval_queries(&h);
                let retrieval = if first.native_error.is_none()
                    && continuation.is_empty()
                    && ordinary
                    && i.logical_length() == 0
                    && expected_allocation == 0
                    && first.bytes.len() == 16
                    && layout::u32_at(&first.bytes, 0)? == 0
                    && layout::u64_at(&first.bytes, 8)? == 0
                {
                    vec![]
                } else if i.sparse.is_some()
                    && expected_allocation == 0
                    && first.native_error == Some(38)
                    && first.bytes.is_empty()
                    && continuation.is_empty()
                {
                    vec![]
                } else if ordinary
                    && resident_allocation(i.logical_length(), expected_allocation)
                    && first.native_error == Some(38)
                    && first.bytes.is_empty()
                    && continuation.is_empty()
                {
                    resident_data = true;
                    vec![]
                } else {
                    let capture=crate::retrieval_paging::assemble_queries(&first,&continuation).map_err(|e|io::Error::other(format!(
                            "retrieval pointers for {:?}, allocation={expected_allocation}, logical={}: {e}",
                            i.components,
                            i.logical_length()
                        )))?;
                    retrieval_page_proof = Some(capture.proof);
                    capture.canonical
                };
                let runs = if retrieval.is_empty() {
                    vec![]
                } else {
                    stream_layout::parse_complete_retrieval(&retrieval)?
                };
                let mut end = 0u64;
                for r in runs {
                    if r.vcn != end
                        || match r.lcn {
                            Some(l) => l.checked_add(r.clusters).is_none_or(|e| e > clusters),
                            None => i.sparse.is_none(),
                        }
                    {
                        return Err(invalid("shadow physical mapping is invalid"));
                    }
                    end = end
                        .checked_add(r.clusters)
                        .ok_or_else(|| invalid("shadow physical mapping length overflows"))?;
                }
                let cluster = crate::target_cluster::bytes();
                let mapped_bytes = end
                    .checked_mul(cluster)
                    .ok_or_else(|| invalid("shadow physical mapping length overflows"))?;
                if i.sparse.is_none()
                    && ((!ordinary && mapped_bytes != i.logical_length())
                        || (ordinary
                            && !resident_data
                            && (mapped_bytes != expected_allocation
                                || (expected_allocation == 0 && i.logical_length() > cluster)
                                || (expected_allocation != 0
                                    && expected_allocation
                                        < i.logical_length().next_multiple_of(cluster))
                                || expected_allocation
                                    > i.logical_length().next_multiple_of(65536))))
                {
                    return Err(invalid(
                        "shadow allocation differs from initialized payload",
                    ));
                }
                let mut regions = vec![];
                let mut region_pages = Vec::new();
                for usage in [1u32, 2] {
                    if i.sparse.is_some()
                        || (ordinary && (expected_allocation == 0 || resident_data))
                    {
                        regions.push(vec![]);
                        region_pages.push(None);
                        continue;
                    }
                    if let Some(maximum) = initialized_region_bytes {
                        let proof=if ordinary {
                            initialized_regions::capture_initialized_logical(&h,i.logical_length(),usage,maximum)
                        }else{initialized_regions::capture_initialized(&h,i.logical_length(),usage,maximum)}
                            .map_err(|e|io::Error::new(e.kind(),format!("file initialized regions {:?}, usage={usage}, allocation={expected_allocation}: {e}",i.components)))?;
                        let (single, pages) = proof.into_transport();
                        regions.push(single);
                        region_pages.push(pages);
                        continue;
                    }
                    let mut q = [0; 24];
                    q[8..16].copy_from_slice(&i.logical_length().to_le_bytes());
                    q[16..20].copy_from_slice(&usage.to_le_bytes());
                    let b = ctl(&h, 0x90284, &q, 16 + 24 * 1024).map_err(|e|io::Error::other(format!("file regions for {:?}, usage={usage}, allocation={expected_allocation}: {e}",i.components)))?;
                    if ordinary {
                        crate::region_layout::validate_logical(&b, i.logical_length(), usage)?;
                    } else {
                        crate::region_layout::validate(&b, i.logical_length(), usage)?;
                    }
                    regions.push(b);
                    region_pages.push(None);
                }
                cached_validity_pages = region_pages.remove(0);
                storage_validity_pages = region_pages.remove(0);
                let integrity = ctl(&h, 0x9027c, &[], 16).map_err(|e| {
                    io::Error::other(format!("integrity for {:?}: {e}", i.components))
                })?;
                if integrity.len() != 16
                    || integrity[..8] != [0; 8]
                    || layout::u32_at(&integrity, 12)? != crate::target_cluster::bytes_u32()
                {
                    return Err(invalid("shadow data integrity profile differs"));
                }
                let logical_hash = if !verify_file_contents {
                    None
                } else if let Some(expected) = i.expected_sha256 {
                    let actual = hash_exact_stream(&mut h, i.logical_length())?;
                    if actual != expected {
                        return Err(invalid("converted logical stream hash differs"));
                    }
                    Some(actual)
                } else {
                    let mut bytes = vec![];
                    (&mut h)
                        .take(i.logical_length() + 1)
                        .read_to_end(&mut bytes)?;
                    if bytes != i.payload {
                        return Err(invalid("shadow logical bytes or EOF differ"));
                    }
                    Some(crate::content_digest::of(&bytes))
                };
                (
                    logical_hash,
                    retrieval,
                    regions.remove(0),
                    regions.remove(0),
                    integrity,
                    vec![],
                )
            };
        if !(readonly_object_access && observes_frozen_once()) {
            let after = capture_metadata(&h, i);
            if before != after {
                return Err(invalid("shadow metadata changed during observation"));
            }
        }
        let streams = if i.directory && i.named_streams.is_empty() {
            vec![]
        } else if i.directory {
            // A directory's named streams, and nothing else.
            let (_, b) = stream_info_read(&h, |list| {
                let (_, used) = stream_layout::parse_streams(list)?;
                streams::exact_list(list, i)?;
                Ok(((), list[..used].to_vec()))
            })?;
            b
        } else {
            let (entries, b) = stream_info_read(&h, |list| {
                let (entries, used) = stream_layout::parse_streams(list)?;
                streams::exact_list(list, i)?;
                Ok((entries, list[..used].to_vec()))
            })?;
            let unnamed = entries
                .iter()
                .find(|e| e.name.is_empty())
                .ok_or_else(|| invalid("unnamed stream missing"))?;
            if unnamed.allocated_size
                != if ordinary {
                    expected_allocation
                } else {
                    i.logical_length()
                }
            {
                return Err(invalid("unexpected target data stream or allocation"));
            }
            b
        };
        // Each named stream's residual tail is read through the handle the
        // stream is observed through, between its snapshots.
        let (named_streams, mut named_tails) = streams::observe_with_tails(
            &root,
            i,
            &before,
            readonly_object_access,
            verify_file_contents,
            clusters,
            initialized_region_bytes,
            residuals,
        )?;
        let mut residual_results = Vec::with_capacity(residuals.len());
        for expected in residuals {
            if expected.stream_name_utf16.is_empty() {
                let id: [u8; 16] = query_bytes(&before, 18, 24)?[8..24]
                    .try_into()
                    .map_err(|_| invalid("paged residual file identity length differs"))?;
                let sha =
                    read_residual_sha(&mut h, expected.logical_offset, expected.length as usize)?;
                if sha != expected.sha256 {
                    return Err(invalid("paged residual content/metadata differs"));
                }
                residual_results.push((id, sha));
            } else {
                let stream = named_streams
                    .iter()
                    .find(|s| s.name_utf16 == expected.stream_name_utf16)
                    .ok_or_else(|| invalid("paged residual named stream absent"))?;
                let id: [u8; 16] = query_bytes(&stream.before, 18, 24)?[8..24]
                    .try_into()
                    .map_err(|_| invalid("paged residual file identity length differs"))?;
                // The tails come in the expectations' order for each stream.
                let at = named_tails
                    .iter()
                    .position(|(name, _)| *name == expected.stream_name_utf16)
                    .ok_or_else(|| invalid("paged residual named stream absent"))?;
                let (_, sha) = named_tails.remove(at);
                if sha != expected.sha256 {
                    return Err(invalid("paged residual content/metadata differs"));
                }
                residual_results.push((id, sha));
            }
        }
        let sparse = i
            .sparse
            .map(|s| sparse_stream::observe(&h, s, i.logical_length()))
            .transpose()?;
        let additional_names = hard_links::observe(&root, i, &before, readonly_object_access)?;
        if memory_accountant.is_some() {
            report_memory::compact_snapshot(&mut before);
        }
        // Both report fields carry the same verified bytes. Keep one copy
        // in memory after the stability check and serialize both fields.
        let before = Arc::new(before);
        Ok((
            ObjectReport {
                components: i.components.to_vec(),
                named_streams,
                sparse,
                additional_names,
                before: Arc::clone(&before),
                after: before,
                logical_sha256,
                retrieval,
                retrieval_page_proof,
                resident_data,
                cached_validity,
                storage_validity,
                cached_validity_pages,
                storage_validity_pages,
                integrity,
                namespace,
                namespace_span: None,
                streams,
                source_candidate: i
                    .source_offset
                    .filter(|_| mode != Mode::ObserveLayout)
                    .map(|offset| -> io::Result<_> {
                        let candidate_bytes = if i.expected_sha256.is_none() {
                            crate::target_cluster::floor(i.logical_length())
                        } else {
                            i.logical_length()
                                .next_multiple_of(crate::target_cluster::bytes())
                        };
                        let (legacy_view, metadata_view) = candidate_views
                            .as_ref()
                            .ok_or_else(|| invalid("candidate bitmap views missing"))?;
                        Ok(Box::new(CandidateReport {
                            legacy: legacy_view.candidate(offset, candidate_bytes)?,
                            metadata_inclusive: metadata_view.candidate(offset, candidate_bytes)?,
                            legacy_page_proof: bitmaps
                                .as_ref()
                                .ok_or_else(|| invalid("candidate legacy bitmap missing"))?
                                .0
                                .proof(),
                            metadata_page_proof: bitmaps
                                .as_ref()
                                .ok_or_else(|| invalid("candidate metadata bitmap missing"))?
                                .1
                                .proof(),
                        }))
                    })
                    .transpose()?,
            },
            residual_results,
            wide_directory.then_some(h),
        ))
    };
    let shown_walk = crate::progress::activity(
        "Walking the new ReFS volume",
        crate::progress::Unit::Objects,
        Some(input.len() as u64),
    );
    // Many of the checks above return a bare reason. Whatever fails for one
    // object is reported with that object's path.
    let observe = |i: &Input<'_>| -> io::Result<ObjectReport> {
        shown_walk.advance(1);
        observe_object(i, &[])
            .map(|(row, _, _)| row)
            .map_err(|error| at_walk_object(i, error))
    };
    let observe_with_residuals =
        |(i, residuals): &(Input<'_>, &[LayoutResidualExpectation])| -> io::Result<WalkedRow> {
            shown_walk.advance(1);
            observe_object(i, residuals).map_err(|error| at_walk_object(i, error))
        };
    let objects = if let Some(legacy) = legacy_input {
        Rows::from_observed(observe_in_parallel(legacy, observe)?)
    } else {
        let mut result = match (memory_accountant, rows_spill.take()) {
            (Some(payer), Some(spill)) => Rows::paged(payer, spill)?,
            _ => Rows::with_exact_capacity(input.len())?,
        };
        let in_blocks = result.in_blocks();
        if let (Some(admission), Some(payer)) = (resource_admission, memory_accountant) {
            result.prepare_walk(input.len(), admission.budget.ram_bytes, payer)?;
        }
        if let Some(memory) = &mut retained_memory {
            memory.observe_object_capacity(result.capacity())?;
        }
        // The paged domain hands out one decoded object at a time, which made
        // this walk one object at a time as well: a few system calls each,
        // for every object on the volume, on one thread. Objects are taken a
        // batch at a time instead and observed on the available cores, with
        // each row's query workspace paid for before its batch starts. If the
        // ledger cannot pay for a whole batch, the batch is cut short; only a
        // refusal for the first object of a batch is a failure, as before.
        //
        // While the helpers observe one batch, this thread takes the batch
        // before it (writes its residual results and keeps its rows, in
        // order) and gathers the batch after it, which it did in between
        // batches with the helpers idle. A batch gathered ahead takes only
        // memory the run can do without: each object is decoded from spare
        // memory (`InputDomain::object_spare`, which a domain that cannot
        // decode so does not offer) and its row workspace is spare too.
        // Where spare memory is refused, or an object fails there, the batch
        // ends: those objects are gathered in their turn once the batches
        // before them are taken, the first as the first of its batch, from
        // the memory the run needs, as before. The rows, their order and the
        // failure reported (a batch's own, after the batches before it are
        // taken) are as before.
        const BATCH: usize = PARALLEL_BATCH;
        // One batching pass for the whole walk. The largest row workspace
        // is not known without decoding every object, so the walk declares
        // the floor and raises the figure with every row it pays for: the
        // largest item workspace it has met, kept for all its batches.
        let walk_pass = memory_accountant.map_or_else(report_memory::BatchingPass::none, |payer| {
            payer.begin_batching_pass(0)
        });
        let pay = |start: usize, item: &Input<'_>, first: bool| {
            let peak = if memory_accountant.is_some() {
                report_memory::row_peak(item, sd_limit.unwrap_or(0), can_page_directories)?
            } else {
                0
            };
            walk_pass.raise(peak);
            memory_accountant
                .map(|payer| {
                    if first {
                        payer.reserve(peak)
                    } else {
                        payer.reserve_spare(peak)
                    }
                })
                .transpose()
                .map(|lease| (lease, peak))
                .map_err(|error| {
                    if !first {
                        return error;
                    }
                    at_walk_object(item, io::Error::new(error.kind(), format!(
                        "native object row {}/{} query workspace {peak} bytes refused: {error}",
                        start, input.len()
                    )))
                })
        };
        // Residual expectations given to batches gathered but not yet taken.
        let mut pending_residuals = 0u64;
        let several_cores =
            std::thread::available_parallelism().map_or(1, |cores| cores.get()) >= 2;
        let mut next = 0;
        let mut batches = WalkBatches::default();
        while next < input.len() {
            let (owners, leases) = batches
                .gather(
                    next,
                    input.len(),
                    |index| {
                        if in_blocks && index != next {
                            // A speculative row must not make a required RAM
                            // request or wait for Windows commit. Every refusal
                            // is retried as the next batch's required first row.
                            input
                                .object_spare(index)
                                .ok_or_else(|| io::ErrorKind::WouldBlock.into())
                        } else {
                            input.object(index)
                        }
                    },
                    |owner, first| pay(next, &owner.input(), first),
                )
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "walking ReFS for {mode:?}, object {next}/{}: {error}",
                            input.len()
                        ),
                    )
                })?;
            let residuals = assign_residuals(
                inline_residuals.as_deref_mut(),
                &mut pending_residuals,
                next,
                &owners,
            )?;
            let mut current = (next, owners, leases, residuals);
            let mut waiting: Option<ObservedBatch> = None;
            loop {
                let (start, owners, leases, residuals) = current;
                let after = start + owners.len();
                let items: Vec<(Input<'_>, &[LayoutResidualExpectation])> = owners
                    .iter()
                    .zip(&residuals)
                    .map(|(owner, residuals)| (owner.input(), residuals.as_slice()))
                    .collect();
                // Only a batch observed on helpers overlaps the next, and only
                // while the run has memory to spare: the objects decoded
                // ahead hold their spare leases a batch longer.
                let ahead_wanted = several_cores
                    && items.len() >= 2 * crate::ordered_observation::RUN
                    && memory_accountant.is_none_or(|payer| payer.has_memory_to_spare());
                let started = std::time::Instant::now();
                let (rows, (taken, ahead, meanwhile)) = observe_read_back_grouped_while(
                    &items,
                    |(item, _)| &item.components[..item.components.len().saturating_sub(1)],
                    &observe_with_residuals,
                    || {
                        let at = std::time::Instant::now();
                        let taken = waiting.take().map_or(Ok(()), |batch| {
                            take_walked_batch(
                                batch,
                                &mut result,
                                &mut retained_memory,
                                inline_residuals.as_deref_mut(),
                                &mut pending_residuals,
                                memory_accountant,
                                in_blocks,
                                &mut directory_capture,
                            )
                        });
                        let ahead = (taken.is_ok() && ahead_wanted && after < input.len())
                            .then(|| {
                                let (owners, leases) = gather_ahead(
                                    after..(after + BATCH).min(input.len()),
                                    |index| input.object_spare(index),
                                    |owner, first| pay(after, &owner.input(), first),
                                );
                                let residuals = assign_residuals(
                                    inline_residuals.as_deref_mut(),
                                    &mut pending_residuals,
                                    after,
                                    &owners,
                                );
                                (after, owners, leases, residuals)
                            })
                            .filter(|(_, owners, _, _)| !owners.is_empty());
                        (taken, ahead, at.elapsed())
                    },
                );
                // The calling thread's time in the observation, beside what
                // it did meanwhile, as one call a batch.
                crate::perf::add_call(crate::perf::Point::ShadowObject);
                crate::perf::add_time(
                    crate::perf::Point::ShadowObject,
                    started.elapsed().saturating_sub(meanwhile),
                );
                drop(items);
                drop(owners);
                taken?;
                let observed = ObservedBatch {
                    rows: rows?,
                    residuals,
                    leases,
                };
                match ahead {
                    Some((after, owners, leases, Ok(tails))) => {
                        waiting = Some(observed);
                        current = (after, owners, leases, tails);
                    }
                    end => {
                        // A later provider error cannot preempt the batch
                        // just observed, including its writer checks.
                        take_walked_batch(
                            observed,
                            &mut result,
                            &mut retained_memory,
                            inline_residuals.as_deref_mut(),
                            &mut pending_residuals,
                            memory_accountant,
                            in_blocks,
                            &mut directory_capture,
                        )?;
                        if let Some((_, _, _, Err(error))) = end {
                            return Err(error);
                        }
                        next = after;
                        break;
                    }
                }
            }
        }
        if pending_residuals != 0 {
            return Err(invalid("closing walk left residual results pending"));
        }
        result.finish(memory_accountant)?;
        if let Some(capture) = directory_capture {
            result.set_directory_pages(capture.finish()?);
        }
        result
    };
    drop(relative_parents);
    let post_mount_indexer_cache =
        if converted && resource_profile.is_some_and(|p| p.is_streaming()) {
            observe_post_mount_indexer_cache_domain(&root, input, &objects)?
        } else {
            None
        };
    let after = observed_shadow_profile(&disk, &binding, general_shadow, protected, &mut events)?;
    validate_scoped_observation_access(after.disk_attributes, flags, protected)?;
    privileges.restore()?;
    let mut report = Report {
        memory: None,
        resource_profile,
        binding,
        before,
        after,
        objects,
        metadata_allocation,
        metadata_allocation_page_proof,
        base_sectors: 0,
        privilege_states: privileges.audit().to_vec(),
        events,
        payload_bytes_written: if constructing { total as u64 } else { 0 },
        conversion_qualified: false,
        root_security,
        security_restorations,
        security_repair_preflight_sha256: None,
        security_repair_privileges: vec![],
        retention_attempts,
        post_mount_indexer_cache,
        shadow_user_evacuation,
    };
    // Retain the query allowance until all simultaneous bitmap-query and
    // decode owners have actually been dropped. Only the Report remains when
    // the prelude reservation shrinks to its retained capacities.
    drop(candidate_views);
    drop(layout_metadata);
    drop(bitmaps);
    drop(privileges);
    if let Some(mut memory) = retained_memory {
        memory.finish(&report)?;
        report.memory = Some(memory);
    }
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;

    struct TestTails {
        entries: Vec<LayoutResidualExpectation>,
        reads: std::cell::RefCell<Vec<u64>>,
    }
    impl crate::layout_residual_pages::LayoutResidualProvider for TestTails {
        fn len(&self) -> u64 {
            self.entries.len() as u64
        }
        fn expectation(&self, ordinal: u64) -> io::Result<LayoutResidualExpectation> {
            self.reads.borrow_mut().push(ordinal);
            self.entries
                .get(ordinal as usize)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "missing test tail"))
        }
        fn file_sha256(&self) -> &str {
            "test provider"
        }
        fn revalidate(&self) -> io::Result<()> {
            Ok(())
        }
    }
    fn tail_input(path: &[String], length: u64) -> Input<'_> {
        Input {
            components: path,
            additional_names: &[],
            directory: false,
            times: [0; 4],
            attributes: 32,
            security: &[],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: Some(length),
            expected_sha256: None,
            source_offset: None,
            source_runs: Vec::new(),
            named_streams: Vec::new(),
            sparse: None,
        }
    }
    fn tail(index: usize, name: &[u16], length: u64) -> LayoutResidualExpectation {
        LayoutResidualExpectation {
            object_index: index,
            stream_name_utf16: name.to_vec(),
            logical_offset: crate::target_cluster::floor(length),
            length: length % crate::target_cluster::bytes(),
            sha256: "ab".repeat(32),
        }
    }

    #[test]
    fn a_cold_residual_batch_resumes_at_the_pending_ordinal_and_orders_named_streams() {
        let cluster = crate::target_cluster::bytes();
        let path = [String::from("tails")];
        let hole = crate::sparse_layout::SparseLayout {
            initialized_length: cluster + 1,
            allocated: vec![crate::sparse_layout::LogicalRange {
                offset: 0,
                length: cluster,
            }],
            holes: vec![crate::sparse_layout::LogicalRange {
                offset: cluster,
                length: 1,
            }],
        };
        let first = tail_input(&path, 7);
        let aligned = tail_input(&path, cluster);
        let mut sparse = tail_input(&path, cluster + 1);
        sparse.sparse = Some(&hole);
        let mut file = tail_input(&path, cluster + 10);
        file.named_streams = [
            (&[122u16][..], 3),
            (&[97][..], cluster + 2),
            (&[100][..], cluster),
        ]
        .into_iter()
        .map(|(name_utf16, expected_length)| NamedStreamInput {
            name_utf16,
            expected_length,
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            sparse: None,
        })
        .collect();
        let mut directory = file.clone();
        directory.directory = true;
        let entries = vec![
            tail(0, &[], 7),
            tail(3, &[], cluster + 10),
            tail(3, &[97], cluster + 2),
            tail(3, &[122], 3),
            tail(4, &[97], cluster + 2),
            tail(4, &[122], 3),
        ];
        let provider = TestTails {
            entries,
            reads: Default::default(),
        };
        let owners = [&first, &aligned, &sparse, &file, &directory];
        let (warm, count) =
            residual_batch(&provider, Some(&provider.entries), 0, 0, &owners).unwrap();
        assert!(provider.reads.borrow().is_empty());
        assert_eq!(count, 6);
        assert_eq!(
            warm.iter().map(Vec::len).collect::<Vec<_>>(),
            [1, 0, 0, 3, 2]
        );
        for split in 0..=owners.len() {
            provider.reads.borrow_mut().clear();
            let (mut got, pending) =
                residual_batch(&provider, Some(&provider.entries), 0, 0, &owners[..split]).unwrap();
            let (rest, end) =
                residual_batch(&provider, None, pending, split, &owners[split..]).unwrap();
            got.extend(rest);
            assert_eq!(got, warm);
            assert_eq!(end, count);
            assert_eq!(
                *provider.reads.borrow(),
                (pending..count).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn a_bad_paged_tail_cannot_hide_behind_the_earlier_count() {
        let path = [String::from("changed-file")];
        let obj = tail_input(&path, 123);
        for change in 0..6 {
            let mut provider = TestTails {
                entries: vec![tail(2, &[], 123)],
                reads: Default::default(),
            };
            checked_residual(&provider, 0, 2, &[], 123).unwrap();
            match change {
                0 => provider.entries[0].object_index += 1,
                1 => provider.entries[0].stream_name_utf16.push(10),
                2 => provider.entries[0].logical_offset += 1,
                3 => provider.entries[0].length += 1,
                4 => provider.entries[0].sha256.replace_range(..1, "x"),
                _ => provider.entries.clear(),
            }
            let error = residual_batch(&provider, None, 0, 2, &[&obj]).unwrap_err();
            assert!(error.to_string().contains("changed-file"));
            assert!(error.to_string().contains("residual 0, object 2"));
            if change == 5 {
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            }
        }
    }

    #[test]
    fn expected_namespace_borrows_exact_parent_and_child_names() {
        use expected_namespace::{ExpectedNamespace, NamespaceCapacity};
        let first_parent = [String::from("parent"), String::from("first")];
        let second_parent = [String::from("parent"), String::from("second")];
        let name = "Ä名🙂";
        let mut capacity = NamespaceCapacity::default();
        capacity.include(name).unwrap();
        capacity.include(name).unwrap();
        let mut namespace = ExpectedNamespace::new(capacity).unwrap();
        let canonical = ExpectedNamespaceChild::new(NamespaceChild::Source(2), 0x20).unwrap();
        let alias = ExpectedNamespaceChild::new(NamespaceChild::Alias(3), 0x400).unwrap();
        namespace.insert(&second_parent, name, alias).unwrap();
        namespace.insert(&first_parent, name, canonical).unwrap();
        namespace.finish().unwrap();
        let units: Vec<_> = name.encode_utf16().collect();
        let other_units: Vec<_> = "ä名🙂".encode_utf16().collect();
        let mut children = namespace.children(&first_parent);
        assert!(matches!(
            children.get_mut(&units).unwrap().child(),
            NamespaceChild::Source(2)
        ));
        assert!(!children.contains_key(&other_units));
        let mut children = namespace.children(&second_parent);
        assert!(matches!(
            children.get_mut(&units).unwrap().child(),
            NamespaceChild::Alias(3)
        ));
        assert_eq!(namespace.children(&["absent".to_owned()]).len(), 0);
    }

    #[test]
    fn packed_namespace_rejects_duplicate_paths_and_enforces_its_reservation() {
        use expected_namespace::{ExpectedNamespace, NamespaceCapacity};
        let parent = ["parent".to_owned()];
        let mut capacity = NamespaceCapacity::default();
        for name in ["file", "another", "file"] {
            capacity.include(name).unwrap();
        }
        for (duplicate, error) in [
            (
                NamespaceChild::Source(4),
                "duplicate expected namespace name",
            ),
            (NamespaceChild::Alias(4), "Windows alias collides"),
        ] {
            let mut namespace = ExpectedNamespace::new(capacity).unwrap();
            for (name, child) in [
                ("file", NamespaceChild::Source(2)),
                ("another", NamespaceChild::Source(3)),
                ("file", duplicate),
            ] {
                namespace
                    .insert(
                        &parent,
                        name,
                        ExpectedNamespaceChild::new(child, 0x20).unwrap(),
                    )
                    .unwrap();
            }
            assert!(namespace.finish().unwrap_err().to_string().contains(error));
            assert!(
                namespace
                    .insert(
                        &parent,
                        "extra",
                        ExpectedNamespaceChild::new(NamespaceChild::Source(5), 0x20).unwrap()
                    )
                    .is_err()
            );
        }
        let mut namespace = ExpectedNamespace::new(capacity).unwrap();
        assert!(namespace.finish().is_err());
    }

    #[test]
    fn native_file_ids_reject_zero_duplicates_and_indexer_overlap() {
        let canonical = [1; 16];
        let alias = [2; 16];
        let indexer = [3; 16];
        check_distinct_native_file_ids(&mut [alias, canonical], Some(&indexer)).unwrap();
        assert!(check_distinct_native_file_ids(&mut [canonical, [0; 16]], None).is_err());
        assert!(check_distinct_native_file_ids(&mut [canonical, alias, canonical], None).is_err());
        for id in [canonical, alias] {
            assert!(check_distinct_native_file_ids(&mut [alias, canonical], Some(&id)).is_err());
        }
    }

    #[test]
    fn expected_namespace_children_mark_only_successful_observations() {
        let path = || Ok(vec!["wide".to_owned(), "child".to_owned()]);
        let listed = || Ok(vec!["other".to_owned(), "link".to_owned()]);
        let mut source = ExpectedNamespaceChild::new(NamespaceChild::Source(23), 0).unwrap();
        let error = source.observe(0x80, false, path, listed).unwrap_err();
        assert!(error.to_string().contains("\"identity_matches\":false"));
        let error = source.observe(0x20, true, path, listed).unwrap_err();
        assert!(error.to_string().contains("\"actual_attributes\":32"));
        // The name that was listed is named beside the child's first name.
        assert!(
            error
                .to_string()
                .contains("\"listed_path\":[\"other\",\"link\"]")
        );
        assert!(error.to_string().contains("\"path\":[\"wide\",\"child\"]"));
        source.observe(0x80, true, path, listed).unwrap();
        assert!(matches!(source.child(), NamespaceChild::Source(23)));
        let error = source.observe(0, true, path, listed).unwrap_err();
        assert!(error.to_string().contains("\"duplicate\":true"));

        let mut alias = ExpectedNamespaceChild::new(NamespaceChild::Alias(23), 0x410).unwrap();
        alias.observe(0x410, true, path, listed).unwrap();
        assert!(matches!(alias.child(), NamespaceChild::Alias(23)));
        assert!(alias.observe(0x410, true, path, listed).is_err());
        assert!(ExpectedNamespaceChild::new(NamespaceChild::Source(usize::MAX), 0).is_err());
    }

    /// A payer that grants what it is asked for and counts what is held.
    struct Granting(std::sync::Arc<std::sync::atomic::AtomicU64>);
    struct Held(std::sync::Arc<std::sync::atomic::AtomicU64>, u64);
    impl report_memory::ReportMemoryLease for Held {
        fn shrink_to(&mut self, bytes: u64) -> io::Result<()> {
            self.0
                .fetch_sub(self.1 - bytes, std::sync::atomic::Ordering::SeqCst);
            self.1 = bytes;
            Ok(())
        }
    }
    impl Drop for Held {
        fn drop(&mut self) {
            self.0
                .fetch_sub(self.1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    impl report_memory::ReportMemoryAccountant for Granting {
        fn reserve(&self, bytes: u64) -> io::Result<Box<dyn report_memory::ReportMemoryLease>> {
            self.0.fetch_add(bytes, std::sync::atomic::Ordering::SeqCst);
            Ok(Box::new(Held(std::sync::Arc::clone(&self.0), bytes)))
        }
        fn lease_heap_bytes(&self) -> u64 {
            16
        }
    }

    /// The held handles of the metadata step are closed by helpers: every
    /// one is closed when `close_at_once` returns (each file, held without
    /// sharing, can be opened again), whatever the iterator does as it
    /// yields is done in its order, and the helpers' stacks are given back.
    /// Without a payer the calling thread closes them, as before.
    #[test]
    fn close_at_once_closes_every_handle_in_order_before_it_returns() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempfile::tempdir().unwrap();
        let open_alone = |index: usize| {
            File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(directory.path().join(format!("{index}.bin")))
        };
        let held = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let payer = Granting(std::sync::Arc::clone(&held));
        for payer in [
            Some(&payer as &dyn report_memory::ReportMemoryAccountant),
            None,
        ] {
            let count = 3 * CLOSING_RUN + 7;
            let handles: Vec<(usize, File)> = (0..count)
                .map(|index| (index, open_alone(index).unwrap()))
                .collect();
            assert!(open_alone(0).is_err(), "a held file cannot be opened again");
            let mut yielded = Vec::with_capacity(count);
            close_at_once(
                payer,
                handles.into_iter().map(|(index, file)| {
                    yielded.push(index);
                    file
                }),
            );
            assert_eq!(yielded, (0..count).collect::<Vec<_>>());
            for index in 0..count {
                drop(open_alone(index).unwrap());
            }
            assert_eq!(held.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
    }

    /// A ledger of ten units for the three tests below: decoding an object
    /// needs four of them free while it runs, and a workspace holds two.
    fn gather_from_a_ledger_of_ten(
        indexes: std::ops::Range<usize>,
        held: &std::cell::Cell<u32>,
        decodings: &std::cell::Cell<u32>,
    ) -> io::Result<(Vec<usize>, Vec<u32>)> {
        gather_batch(
            indexes,
            |index| {
                if held.get() + 4 > 10 {
                    return Err(invalid("no room to decode"));
                }
                decodings.set(decodings.get() + 1);
                Ok(index)
            },
            |_, _| {
                if held.get() + 2 > 10 {
                    return Err(invalid("no room for a workspace"));
                }
                held.set(held.get() + 2);
                Ok(2)
            },
        )
    }

    /// What the walk of a lived-in volume met on a machine with little
    /// memory: the workspaces of a batch leave no room to decode its next
    /// object. That ends the batch; it does not fail the walk, and nothing is
    /// decoded twice.
    #[test]
    fn a_batch_ends_where_its_own_workspaces_leave_no_room_to_decode() {
        let held = std::cell::Cell::new(0);
        let decodings = std::cell::Cell::new(0);
        let (objects, leases) = gather_from_a_ledger_of_ten(0..8, &held, &decodings).unwrap();
        // Four workspaces hold eight units; the fifth decoding finds two.
        assert_eq!(objects, [0, 1, 2, 3]);
        assert_eq!(leases.len(), 4);
        // The caller observes the batch, returns its workspaces and goes on
        // from the object that did not fit.
        held.set(0);
        let (objects, _) = gather_from_a_ledger_of_ten(4..8, &held, &decodings).unwrap();
        assert_eq!(objects, [4, 5, 6, 7]);
        assert_eq!(
            decodings.get(),
            8,
            "every object is decoded once: a refused decoding does no work"
        );
    }

    #[test]
    fn serial_walk_retries_once_per_run_and_resumes_parallel_batches() {
        let mut walk = WalkBatches::default();
        let run = crate::ordered_observation::RUN;
        let count = 2 * run + 8;
        let mut decoded = Vec::new();
        let mut seen = Vec::new();
        while seen.len() < count {
            let start = seen.len();
            let (batch, _) = walk
                .gather(
                    start,
                    count,
                    |i| {
                        decoded.push(i);
                        Ok(i)
                    },
                    |_, first| {
                        if first || start >= 2 * run {
                            Ok(())
                        } else {
                            Err(invalid("no spare workspace"))
                        }
                    },
                )
                .unwrap();
            if start < 2 * run {
                assert_eq!(batch.len(), 1);
            } else {
                assert_eq!(batch.len(), 8);
            }
            seen.extend(batch);
        }
        assert_eq!(seen, (0..count).collect::<Vec<_>>());
        assert_eq!(decoded.len(), count + 2);
        for bad in [1, run - 1, run, run + 1] {
            let mut walk = WalkBatches::default();
            let mut next = 0;
            loop {
                let result = walk.gather(
                    next,
                    count,
                    |i| {
                        if i == bad {
                            Err(invalid("bad object"))
                        } else {
                            Ok(i)
                        }
                    },
                    |_, first| {
                        if first || next != 0 {
                            Ok(())
                        } else {
                            Err(invalid("short batch"))
                        }
                    },
                );
                match result {
                    Ok((rows, _)) => next += rows.len(),
                    Err(error) => {
                        assert_eq!(next, bad);
                        assert_eq!(error.to_string(), "bad object");
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn a_batch_is_whole_where_memory_allows() {
        let held = std::cell::Cell::new(0);
        let decodings = std::cell::Cell::new(0);
        let (objects, leases) = gather_from_a_ledger_of_ten(5..8, &held, &decodings).unwrap();
        assert_eq!(objects, [5, 6, 7]);
        assert_eq!(leases, [2, 2, 2]);
    }

    /// The first object of a batch has no workspace of the batch before it:
    /// what it fails with is the pass's error, as it was when objects were
    /// taken one at a time.
    #[test]
    fn what_fails_for_the_first_object_of_a_batch_fails_the_pass() {
        let decodings = std::cell::Cell::new(0);
        // Seven units are held by something else: no room to decode at all.
        let held = std::cell::Cell::new(7);
        let error = gather_from_a_ledger_of_ten(0..8, &held, &decodings).unwrap_err();
        assert!(error.to_string().contains("no room to decode"), "{error}");
        // The first object decodes and its workspace is refused.
        let refused_workspace = gather_batch(
            0..8,
            |index| Ok(index),
            |_: &usize, _| Err::<u32, _>(invalid("no room for a workspace")),
        )
        .unwrap_err();
        assert!(
            refused_workspace
                .to_string()
                .contains("no room for a workspace"),
            "{refused_workspace}"
        );
        assert!(gather_batch(3..3, |index| Ok(index), |_: &usize, _| Ok(0u32)).is_err());
        // The first object of a batch is told that it is.
        let (_, firsts) =
            gather_batch(0..3, |index| Ok(index), |_: &usize, first| Ok(first)).unwrap();
        assert_eq!(firsts, [true, false, false]);
    }

    #[test]
    fn a_directory_is_made_and_held_by_one_call_and_an_existing_name_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let path = format!(r"\\?\{}\made", temp.path().display());
        // SYNCHRONIZE, READ_CONTROL, FILE_READ_ATTRIBUTES,
        // FILE_WRITE_ATTRIBUTES and FILE_LIST_DIRECTORY: what an unprivileged
        // test may ask of a directory it makes.
        let access = 0x0012_0181;
        let made = create_directory_held(&path, ptr::null_mut(), access)
            .unwrap()
            .expect("an extended-length path is made by one call");
        suppress_access(&made).unwrap();
        validate_open_type(&made, true).unwrap();
        let again = create_directory_held(&path, ptr::null_mut(), access).unwrap_err();
        assert_eq!(again.raw_os_error(), Some(183), "{again}");
        let plain = temp.path().join("plain").display().to_string();
        assert!(
            create_directory_held(&plain, ptr::null_mut(), access)
                .unwrap()
                .is_none()
        );
        assert!(!std::path::Path::new(&plain).exists());
        drop(made);
        assert!(temp.path().join("made").is_dir());
    }

    #[test]
    fn the_type_check_from_basic_information_is_the_one_made_at_opening() {
        let basic = |attributes: u32| {
            let mut bytes = [0u8; 40];
            bytes[32..36].copy_from_slice(&attributes.to_le_bytes());
            bytes
        };
        assert!(validate_open_type_basic(&basic(0x10), true).is_ok());
        assert!(validate_open_type_basic(&basic(0x20), false).is_ok());
        assert!(validate_open_type_basic(&basic(0x80), false).is_ok());
        assert!(validate_open_type_basic(&basic(0x10), false).is_err());
        assert!(validate_open_type_basic(&basic(0x20), true).is_err());
        for refused in [0x400, 0x800, 0x4000] {
            assert!(validate_open_type_basic(&basic(0x20 | refused), false).is_err());
            assert!(validate_open_type_basic(&basic(0x10 | refused), true).is_err());
        }
        assert!(validate_open_type_basic(&[0u8; 20], false).is_err());
    }

    #[test]
    fn a_batch_gathered_ahead_is_paid_from_spare_memory_and_ends_where_it_fails() {
        // No object is told it is the first of its batch.
        let (objects, firsts) = gather_ahead(4..8, Some, |_: &usize, first| Ok(first));
        assert_eq!(objects, [4, 5, 6, 7]);
        assert_eq!(firsts, [false; 4]);
        // A workspace refused, or an object not decoded from spare memory,
        // ends the batch, the first object's too, and is not an error.
        let (objects, _) = gather_ahead(0..8, Some, |object: &usize, _| {
            if *object == 3 {
                Err(invalid("no spare memory"))
            } else {
                Ok(())
            }
        });
        assert_eq!(objects, [0, 1, 2]);
        let (objects, _) = gather_ahead(
            0..8,
            |index| (index != 5).then_some(index),
            |_: &usize, _| Ok(()),
        );
        assert_eq!(objects, [0, 1, 2, 3, 4]);
        let (objects, _) = gather_ahead(0..8, |_| None::<usize>, |_: &usize, _| Ok(()));
        assert!(objects.is_empty());
        // A domain that does not say it can decode from spare memory offers
        // nothing ahead; one whose decoding reserves nothing does.
        struct Unspared;
        impl input_domain::InputDomain for Unspared {
            type Object = &'static Input<'static>;
            fn len(&self) -> usize {
                1
            }
            fn object(&self, _: usize) -> io::Result<Self::Object> {
                Err(invalid("not asked"))
            }
        }
        assert!(input_domain::InputDomain::object_spare(&Unspared, 0).is_none());
        let components = vec!["held".to_owned()];
        let inputs = [Input {
            components: &components,
            additional_names: &[],
            directory: true,
            times: [0; 4],
            attributes: 16,
            security: &[],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: None,
            expected_sha256: None,
            source_offset: None,
            source_runs: Vec::new(),
            named_streams: Vec::new(),
            sparse: None,
        }];
        let slice = input_domain::SliceInputs(&inputs);
        let held =
            input_domain::InputDomain::object_spare(&slice, 0).expect("a slice hands it out");
        assert_eq!(held.components, ["held"]);
        assert!(input_domain::InputDomain::object_spare(&slice, 1).is_none());
    }

    #[test]
    fn a_batch_observed_while_this_thread_works_gives_what_it_gave_alone() {
        let observe = |item: &usize| -> io::Result<usize> {
            if *item % 37 == 36 {
                Err(invalid(if *item == 36 { "first" } else { "later" }))
            } else {
                Ok(item * 3)
            }
        };
        for count in [0usize, 5, 31, 32, 33, 100, 256] {
            let items: Vec<usize> = (0..count).collect();
            let caller = std::thread::current().id();
            let (observed, meanwhile) = observe_read_back_while(&items, &observe, || {
                assert_eq!(std::thread::current().id(), caller);
                count + 1
            });
            assert_eq!(meanwhile, count + 1);
            let alone = observe_read_back(&items, observe);
            match (observed, alone) {
                (Ok(observed), Ok(alone)) => assert_eq!(observed, alone),
                (Err(observed), Err(alone)) => {
                    assert_eq!(observed.to_string(), alone.to_string());
                    assert_eq!(observed.to_string(), "first");
                }
                (observed, alone) => panic!("{count}: {observed:?} against {alone:?}"),
            }
        }
    }

    #[test]
    fn directory_work_units_separates_parent_directories_and_splits_flat_ones() {
        // Multi-directory batch: each parent directory stays intact and is
        // scheduled largest-first.
        let dirs: Vec<&str> = vec!["a", "a", "b", "b", "b", "b", "c", "c", "c"];
        let units = directory_work_units(&dirs, 4, 4, |dir| *dir);
        assert_eq!(units, vec![2..6, 6..9, 0..2]);

        // Single flat directory of 100 items on 4 threads splits into 25-item
        // slices so all threads stay busy.
        let flat = vec!["same"; 100];
        let split = directory_work_units(&flat, 4, 16, |dir| *dir);
        assert_eq!(split, vec![0..25, 25..50, 50..75, 75..100]);

        // Grouped observation matches serial order and first-error semantics.
        let items: Vec<(&str, usize)> = (0..96)
            .map(|i| {
                let dir = match i / 12 {
                    0 => "d0",
                    1 => "d1",
                    2 => "d2",
                    3 => "d3",
                    4 => "d4",
                    5 => "d5",
                    6 => "d6",
                    _ => "d7",
                };
                (dir, i)
            })
            .collect();
        let (ok, done) = observe_read_back_grouped_while(
            &items,
            |(dir, _)| *dir,
            &|(_, i)| Ok(i * 7),
            || 42usize,
        );
        assert_eq!(done, 42);
        assert_eq!(ok.unwrap(), (0..96).map(|i| i * 7).collect::<Vec<_>>());

        let (err, _) = observe_read_back_grouped_while(
            &items,
            |(dir, _)| *dir,
            &|(_, i)| {
                if *i == 19 {
                    Err(io::Error::other("first"))
                } else if *i == 77 {
                    Err(io::Error::other("second"))
                } else {
                    Ok(*i)
                }
            },
            || (),
        );
        assert_eq!(err.unwrap_err().to_string(), "first");
    }

    /// The root of a volume on which Windows made "System Volume Information"
    /// after it mounted: its later times moved, and nothing else may have.
    #[test]
    fn a_root_changed_by_a_new_directory_differs_only_in_later_times() {
        fn basic(
            created: u64,
            accessed: u64,
            written: u64,
            changed: u64,
            attributes: u32,
        ) -> Vec<u8> {
            let mut bytes = Vec::new();
            for time in [created, accessed, written, changed] {
                bytes.extend_from_slice(&time.to_le_bytes());
            }
            bytes.extend_from_slice(&attributes.to_le_bytes());
            bytes.extend_from_slice(&[0; 4]);
            bytes
        }
        let source = basic(100, 200, 200, 200, 0x16);
        let now = 1_000;
        // As seen in the lab: the three later times all become the moment
        // the directory was made.
        assert!(only_times_moved_forward(
            &source,
            &basic(100, 900, 900, 900, 0x16),
            now
        ));
        assert!(only_times_moved_forward(
            &source,
            &basic(100, 200, 900, 900, 0x16),
            now
        ));
        assert!(only_times_moved_forward(&source, &source, now));
        // A time that went back, or lies in the future, is not this.
        assert!(!only_times_moved_forward(
            &source,
            &basic(100, 900, 199, 900, 0x16),
            now
        ));
        assert!(!only_times_moved_forward(
            &source,
            &basic(100, 900, 900, 1_001, 0x16),
            now
        ));
        // Creation time and attributes never move.
        assert!(!only_times_moved_forward(
            &source,
            &basic(101, 900, 900, 900, 0x16),
            now
        ));
        assert!(!only_times_moved_forward(
            &source,
            &basic(100, 900, 900, 900, 0x10),
            now
        ));
        assert!(!only_times_moved_forward(&source, &source[..36], now));
        assert!(filetime_now().unwrap() > 116_444_736_000_000_000);
    }

    fn retention_budget_fixture() -> RetentionAttempt {
        let mut bitmap = vec![0; 17];
        bitmap[8..16].copy_from_slice(&1_u64.to_le_bytes());
        let bitmap_capture = crate::bitmap_paging::assemble_queries(
            &crate::attestation::IoctlQuery {
                code: stream_layout::GET_BITMAP,
                input: vec![0; 8],
                bytes: bitmap.clone(),
                native_error: None,
            },
            &[],
            &[0; 8],
        )
        .unwrap();
        let mut retrieval = vec![0; 32];
        retrieval[..4].copy_from_slice(&1_u32.to_le_bytes());
        retrieval[16..24].copy_from_slice(&1_u64.to_le_bytes());
        let mapping = crate::retrieval_paging::assemble_queries(
            &crate::attestation::IoctlQuery {
                code: stream_layout::GET_RETRIEVAL,
                input: vec![0; 8],
                bytes: retrieval,
                native_error: None,
            },
            &[],
        )
        .unwrap();
        RetentionAttempt {
            components: vec!["fixture.bin".into()],
            starting_vcn: 0,
            destination_lcn: 0,
            clusters: 1,
            candidate: CandidateReport {
                legacy: crate::bitmap_layout::candidate(&bitmap, 0, 4096, 4096).unwrap(),
                metadata_inclusive: crate::bitmap_layout::candidate(&bitmap, 0, 4096, 4096)
                    .unwrap(),
                legacy_page_proof: bitmap_capture.proof.clone(),
                metadata_page_proof: bitmap_capture.proof,
            },
            submitted: false,
            native_error: None,
            mapping_before: mapping.canonical.clone(),
            mapping_after: mapping.canonical,
            mapping_before_page_proof: mapping.proof.clone(),
            mapping_after_page_proof: mapping.proof,
            all_clusters_at_source: true,
        }
    }
    #[test]
    fn retention_evidence_budget_counts_capacity_and_refuses_without_appending() {
        let mut attempts = vec![];
        let mut attempt = retention_budget_fixture();
        attempt
            .mapping_before
            .reserve_exact(MAX_RETENTION_EVIDENCE_BYTES);
        assert!(retention_attempt_heap(&attempt) > MAX_RETENTION_EVIDENCE_BYTES);
        assert!(append_retention_attempt(&mut attempts, attempt).is_err());
        assert!(attempts.is_empty());
    }
    #[test]
    fn retention_evidence_budget_is_cumulative_across_complete_maps_and_proofs() {
        let mut attempts = vec![];
        for index in 0..2 {
            let mut attempt = retention_budget_fixture();
            attempt
                .mapping_before
                .reserve_exact(MAX_RETENTION_EVIDENCE_BYTES / 4);
            attempt
                .mapping_after
                .reserve_exact(MAX_RETENTION_EVIDENCE_BYTES / 4);
            let result = append_retention_attempt(&mut attempts, attempt);
            if index == 0 {
                assert!(result.is_ok());
            } else {
                assert!(result.is_err());
            }
        }
        assert_eq!(attempts.len(), 1);
        assert!(
            remaining_retention_evidence(&mut attempts).unwrap() < MAX_RETENTION_EVIDENCE_BYTES / 2
        );
        let mut attempt = retention_budget_fixture();
        let before = retention_attempt_heap(&attempt);
        attempt.mapping_after_page_proof.pages[0]
            .response_sha256
            .reserve_exact(4096);
        assert!(retention_attempt_heap(&attempt) >= before + 4096);
    }
    #[test]
    fn admitted_tracking_log_is_not_a_formatter_cache_replacement() {
        let path = vec!["System Volume Information".into(), "tracking.log".into()];
        let digest = "1fb89041274dbd08edef3d324be87aebfc4e303c7e87d01c7a29d8b547b124b1";
        let source = Input {
            components: &path,
            additional_names: &[],
            directory: false,
            times: [134374560922807180; 4],
            attributes: 0x26,
            security: &[],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: Some(20480),
            expected_sha256: Some(digest),
            source_offset: Some(25853952),
            source_runs: vec![],
            named_streams: Vec::new(),
            sparse: None,
        };
        source_formatter_cache_bounds(&[source]).unwrap();
        assert!(valid_shadow_component(&path[1]));
        // Even an admitted source with this name cannot authorize reuse of a
        // preexisting target entry. If absent, it follows normal CREATE_NEW.
        assert!(!formatter_target_reusable("tracking.log", 0x26, true));
        assert!(!formatter_target_reusable("unknown.bin", 0x20, true));
    }

    #[test]
    fn formatter_target_reuse_stays_explicit_bounded_and_source_matched() {
        for name in ["WPSettings.dat", "IndexerVolumeGuid"] {
            assert!(formatter_target_reusable(name, 0x20, true));
            assert!(!formatter_target_reusable(name, 0x20, false));
            for flag in [16, 0x400, 0x800, 0x4000] {
                assert!(!formatter_target_reusable(name, 0x20 | flag, true));
            }
            let path = vec!["System Volume Information".into(), name.into()];
            let make_source = |length| Input {
                components: &path,
                additional_names: &[],
                directory: false,
                times: [1; 4],
                attributes: 0x20,
                security: &[],
                expected_api_security: None,
                extended_attributes: None,
                reparse: None,
                case_sensitive: None,
                payload: &[],
                expected_length: Some(length),
                expected_sha256: None,
                source_offset: None,
                source_runs: vec![],
                named_streams: Vec::new(),
                sparse: None,
            };
            source_formatter_cache_bounds(&[make_source(1024 * 1024)]).unwrap();
            assert!(source_formatter_cache_bounds(&[make_source(1024 * 1024 + 1)]).is_err());
        }
    }
    #[test]
    fn protected_verification_rejects_writable_flags_and_mutation_modes() {
        validate_observation_access(0, 0, false).unwrap();
        validate_observation_access(2, 0x80000, true).unwrap();
        for (attributes, flags, protected) in [
            (2, 0x80000, false),
            (0, 0, true),
            (2, 0, true),
            (0, 0x80000, false),
            (3, 0x80000, true),
            (1, 0, false),
        ] {
            assert!(validate_observation_access(attributes, flags, protected).is_err());
        }
        validate_protected_profile(Mode::Verify, false, true, false, true, false).unwrap();
        for mode in [
            Mode::ProbeRoot,
            Mode::RestoreRootOnly,
            Mode::Construct,
            Mode::ConstructRetaining,
        ] {
            assert!(validate_protected_profile(mode, false, true, false, true, false).is_err());
        }
        for (converted, ordinary, writer, general, label) in [
            (true, true, false, true, false),
            (false, false, false, true, false),
            (false, true, true, true, false),
            (false, true, false, false, false),
            (false, true, false, true, true),
        ] {
            assert!(
                validate_protected_profile(
                    Mode::Verify,
                    converted,
                    ordinary,
                    writer,
                    general,
                    label
                )
                .is_err()
            );
        }
    }

    #[test]
    fn a_fresh_file_or_stream_is_created_once_and_an_existing_one_is_refused() {
        fresh_and_existing(false);
    }

    /// The same through the extended-length form, every private object's:
    /// a named stream is then made by `NtCreateFile` (`create_stream_held`),
    /// with the flags the shadow's placeholders use.
    #[test]
    fn a_fresh_stream_by_its_extended_length_path_is_created_once_and_an_existing_one_is_refused() {
        fresh_and_existing(true);
    }

    fn fresh_and_existing(extended: bool) {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("placeholder.bin");
        let file = if extended {
            std::path::PathBuf::from(format!(r"\\?\{}", file.display()))
        } else {
            file
        };
        let flags = if extended {
            0x80200080 | BACKUP_INTENT
        } else {
            0x80
        };
        let stream = format!("{}:tag", file.display());
        let path = |text: &str| wide(text);
        let security = SECURITY_ATTRIBUTES {
            nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 0,
        };
        let create = |text: &str, named_stream: bool| {
            create_fresh(&path(text), named_stream, 0xc002_0000, &security, flags)
        };
        // A whole file: created, then refused as existing (ERROR_FILE_EXISTS),
        // also while it is held.
        let base = create(file.to_str().unwrap(), false).unwrap();
        assert_eq!(
            create(file.to_str().unwrap(), false)
                .unwrap_err()
                .raw_os_error(),
            Some(80)
        );
        // A named stream on it, with the base still held as the converter
        // holds it: created once, with nothing in it.
        let mut created = create(&stream, true).unwrap();
        created.write_all(b"first").unwrap();
        drop(created);
        // The same stream again is refused, and what it holds is untouched.
        let refused = create(&stream, true).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists, "{refused}");
        drop(base);
        assert_eq!(std::fs::read(&stream).unwrap(), b"first");
        // Once the base is closed, the existing file is refused as existing.
        assert_eq!(
            create(file.to_str().unwrap(), false)
                .unwrap_err()
                .raw_os_error(),
            Some(80)
        );
        // A path without its terminator is never handed to Windows.
        let unterminated: Vec<u16> = "x".encode_utf16().collect();
        assert!(create_fresh(&unterminated, false, 0xc002_0000, &security, 0x80).is_err());
    }

    #[test]
    fn handles_ask_only_for_rights_the_backup_and_restore_privileges_grant() {
        // SeBackupPrivilege grants READ_CONTROL, ACCESS_SYSTEM_SECURITY,
        // FILE_GENERIC_READ and FILE_TRAVERSE; SeRestorePrivilege grants
        // WRITE_DAC, WRITE_OWNER, ACCESS_SYSTEM_SECURITY, FILE_GENERIC_WRITE,
        // FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY and DELETE. Anything else is
        // decided by the object's own descriptor, which for a private object
        // admits SYSTEM alone.
        const FILE_GENERIC_READ: u32 = 0x0012_0089;
        const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
        const FILE_TRAVERSE: u32 = 0x20;
        const DELETE: u32 = 0x0001_0000;
        let granted = 0x0002_0000
            | 0x0100_0000
            | FILE_GENERIC_READ
            | FILE_TRAVERSE
            | 0x0004_0000
            | 0x0008_0000
            | FILE_GENERIC_WRITE
            | 0x2
            | 0x4
            | DELETE;
        for mask in [
            METADATA_WRITE_ACCESS,
            METADATA_WRITE_ACCESS | DELETE,
            METADATA_WRITE_ACCESS & !0x6,
            METADATA_FILE_ACCESS,
            PROTECTED_READ_ACCESS,
            PROTECTED_READ_ACCESS | 0x10100,
            0x0102_0189,
            0x0102_0181,
        ] {
            assert_eq!(mask & !granted, 0, "{mask:#x} asks for more");
        }
        // FILE_DELETE_CHILD is the one right the old mask asked for beyond
        // them, and metadata handles never ask for DELETE.
        assert_eq!(METADATA_WRITE_ACCESS | 0x40, 0x011e_01ff);
        assert_eq!(METADATA_WRITE_ACCESS & DELETE, 0);
        // A file object's metadata handle in a fast completion holds no
        // data right (read, write, append, execute) and so takes no part
        // in Windows' sharing check.
        assert_eq!(METADATA_FILE_ACCESS, 0x011e_0198);
        assert_eq!(METADATA_FILE_ACCESS & (0x1 | 0x2 | 0x4 | 0x20 | DELETE), 0);
    }

    #[test]
    fn protected_file_handles_request_no_write_or_delete_rights() {
        let write_or_delete = 0x40000000
            | 0x10000000
            | 0x00010000
            | 0x00040000
            | 0x00080000
            | 0x00000002
            | 0x00000004
            | 0x00000010
            | 0x00000100;
        assert_eq!(PROTECTED_READ_ACCESS & write_or_delete, 0);
        assert_eq!(PROTECTED_READ_ACCESS & 0x01020081, 0x01020081);
        // The metadata handle is the same without the right to read data.
        assert_eq!(PROTECTED_METADATA_ACCESS, 0x01020088);
        assert_eq!(PROTECTED_METADATA_ACCESS | 0x1, PROTECTED_READ_ACCESS);
    }

    #[test]
    fn converted_labels_are_explicit_and_shadow_enrollment_remains_exact() {
        let source = crate::volume_label::VolumeLabel::from_text("工程 😀").unwrap();
        assert!(volume_label_matches(source.utf16(), Some(&source)).unwrap());
        assert!(!volume_label_matches(source.utf16(), None).unwrap());
        assert!(
            volume_label_matches(
                &"n2r-retained-shadow".encode_utf16().collect::<Vec<_>>(),
                None
            )
            .unwrap()
        );
        assert!(
            !volume_label_matches(
                &"N2R-RETAINED-SHADOW".encode_utf16().collect::<Vec<_>>(),
                None
            )
            .unwrap()
        );
        let empty = crate::volume_label::VolumeLabel::from_text("").unwrap();
        assert!(volume_label_matches(&[], Some(&empty)).unwrap());
        assert!(!volume_label_matches(&[], None).unwrap());
    }
    #[test]
    fn resident_metadata_allocation_cannot_be_a_physical_data_cluster() {
        assert!(resident_allocation(76, 80));
        assert!(resident_allocation(12, 16));
        assert!(resident_allocation(0, 0));
        for (logical, allocated) in [(76, 0), (76, 64), (4096, 4096), (1, 4096), (4097, 8192)] {
            assert!(!resident_allocation(logical, allocated));
        }
    }
    #[test]
    fn a_64_kib_target_counts_resident_data_and_prefixes_in_its_own_clusters() {
        let partition = 1 << 30;
        assert!(!resident_allocation(40_000, 40_000));
        assert!(streams::validate_extent_only(40_000, Some(4096), &[], false, partition).is_ok());
        crate::target_cluster::with(65536, || {
            // Less than one cluster of data, stored without a cluster.
            assert!(resident_allocation(40_000, 40_000));
            assert!(!resident_allocation(40_000, 65_536));
            assert!(!resident_allocation(70_000, 131_072));
            // Extent evidence needs a whole cluster, on cluster boundaries.
            let extent_only = |length, offset| {
                streams::validate_extent_only(length, Some(offset), &[], false, partition)
            };
            assert!(extent_only(40_000, 131_072).is_err());
            assert!(extent_only(200_000, 4096).is_err());
            assert!(extent_only(200_000, 131_072).is_ok());
        });
    }
    #[test]
    fn api_projection_never_substitutes_for_the_stored_kernel_descriptor() {
        let input = Input {
            components: &[],
            additional_names: &[],
            directory: false,
            times: [1; 4],
            attributes: 32,
            security: &[1],
            expected_api_security: Some(&[2]),
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: None,
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            named_streams: Vec::new(),
            sparse: None,
        };
        let mut actual = Snapshot {
            extended_attributes: None,
            reparse: None,
            extended_attributes_error: None,
            directory_case_sensitivity: None,
            queries: vec![],
            security: vec![2],
            security_error: None,
            kernel_security: Some(crate::attestation::SecurityQuery {
                bytes: vec![1],
                native_error: None,
            }),
        };
        let same = |a: &[u8], b: &[u8]| Ok(a == b);
        assert!(security_matches(&input, &actual, &same).unwrap());
        actual.kernel_security.as_mut().unwrap().bytes = vec![2];
        assert!(!security_matches(&input, &actual, &same).unwrap());
        actual.kernel_security.as_mut().unwrap().bytes = vec![1];
        actual.security = vec![1];
        assert!(!security_matches(&input, &actual, &same).unwrap());
    }
    /// A directory of the new volume that states `case_sensitive`, and a
    /// snapshot of it in which Windows answered the mark's query with
    /// `flags`, or failed it with `error`, or was not asked.
    fn case_input(directory: bool, case_sensitive: Option<bool>) -> Input<'static> {
        Input {
            components: &[],
            additional_names: &[],
            directory,
            times: [1; 4],
            attributes: if directory { 16 } else { 32 },
            security: &[1],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive,
            payload: &[],
            expected_length: None,
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            named_streams: Vec::new(),
            sparse: None,
        }
    }
    #[test]
    fn layout_digests_retain_presence_and_the_original_wire_values() {
        let mut file = case_input(false, None);
        let directory = case_input(true, None);
        let mut actual = Vec::new();
        let mut expected = Vec::new();
        let mut add = |item: &Input<'_>| {
            let digest = LayoutDigest::of(actual.len(), item).unwrap();
            let text = (!item.directory).then(|| item.logical_sha256()).flatten();
            assert_eq!(digest.text(), text);
            actual.push(digest);
            expected.push(text);
        };
        add(&directory);
        add(&file); // known empty contents
        file.payload = b"sample";
        add(&file);
        file.payload = &[];
        file.expected_length = Some(4096);
        add(&file); // absent source-backed digest
        file.expected_sha256 = Some("00000000000000000000000000000000");
        add(&file);
        file.expected_sha256 = Some("0123456789abcdef0123456789abcdef");
        add(&file);
        assert_eq!(
            serde_json::to_vec(&actual).unwrap(),
            serde_json::to_vec(&expected).unwrap()
        );
        assert_ne!(actual[3], actual[4]);
        assert_eq!(std::mem::size_of::<LayoutDigest>(), 17);
        for malformed in [
            "",
            "1234",
            "0123456789abcdef0123456789abcdeF",
            "0123456789abcdef0123456789abcdez",
        ] {
            file.expected_sha256 = Some(malformed);
            assert!(LayoutDigest::of(8, &file).is_err());
        }
    }

    fn case_snapshot(answer: Option<Result<u32, i32>>) -> Snapshot {
        Snapshot {
            extended_attributes: None,
            reparse: None,
            extended_attributes_error: None,
            directory_case_sensitivity: answer.map(|answer| crate::attestation::Query {
                class: 23,
                bytes: answer.map_or(Vec::new(), |flags| flags.to_le_bytes().to_vec()),
                native_error: answer.err(),
            }),
            queries: vec![],
            security: vec![1],
            security_error: None,
            kernel_security: None,
        }
    }
    #[test]
    fn a_carried_case_mark_is_held_to_the_source_in_every_observation() {
        // What the source's directory is, and what the new one reports.
        for (marked, flags, same) in [
            (true, 1, true),
            (false, 0, true),
            // The mark is missing on the new volume: the run fails.
            (true, 0, false),
            // A directory took the mark from its parent and kept it.
            (false, 1, false),
            // Flags the converter does not know are never a match.
            (true, 3, false),
            (false, 2, false),
        ] {
            let input = case_input(true, Some(marked));
            let actual = case_snapshot(Some(Ok(flags)));
            assert_eq!(
                directory_case_matches(&input, &actual).unwrap(),
                same,
                "{marked} {flags}"
            );
        }
        let missing =
            directory_case_difference(&case_input(true, Some(true)), &case_snapshot(Some(Ok(0))));
        assert_eq!(
            missing,
            "the source's directory is marked case-sensitive and the new one has flags 0x0"
        );
        let kept =
            directory_case_difference(&case_input(true, Some(false)), &case_snapshot(Some(Ok(1))));
        assert_eq!(
            kept,
            "the source's directory is not marked case-sensitive and the new one has flags 0x1"
        );
    }
    #[test]
    fn an_unanswered_case_mark_is_an_error_and_never_an_unmarked_directory() {
        // Windows failed the query: its code is given, for either claim.
        for marked in [true, false] {
            let failed = directory_case_matches(
                &case_input(true, Some(marked)),
                &case_snapshot(Some(Err(50))),
            )
            .unwrap_err();
            assert!(
                failed.to_string().contains("failed with error 50"),
                "{failed}"
            );
        }
        // The directory carries the mark over and was not asked for it.
        assert!(
            directory_case_matches(&case_input(true, Some(false)), &case_snapshot(None)).is_err()
        );
        // An answer of the wrong shape.
        let mut short = case_snapshot(Some(Ok(1)));
        short
            .directory_case_sensitivity
            .as_mut()
            .unwrap()
            .bytes
            .pop();
        assert!(directory_case_matches(&case_input(true, Some(true)), &short).is_err());
        let mut other = case_snapshot(Some(Ok(1)));
        other.directory_case_sensitivity.as_mut().unwrap().class = 22;
        assert!(directory_case_matches(&case_input(true, Some(true)), &other).is_err());
    }
    #[test]
    fn where_no_mark_is_carried_over_nothing_is_asked_or_claimed() {
        // A run that does not carry the mark, and a file in any run.
        for input in [
            case_input(true, None),
            case_input(false, None),
            case_input(false, Some(true)),
        ] {
            assert!(directory_case_matches(&input, &case_snapshot(None)).unwrap());
            // An answer for such an object is an observation of something
            // else, not a match.
            assert!(directory_case_matches(&input, &case_snapshot(Some(Ok(0)))).is_err());
        }
        // Its input is written as it was before the field existed, so the
        // digests over the inputs of such a run are what they were.
        let silent = serde_json::to_string(&case_input(true, None)).unwrap();
        assert!(!silent.contains("case_sensitive"), "{silent}");
        let stated = serde_json::to_string(&case_input(true, Some(false))).unwrap();
        assert!(stated.contains("\"case_sensitive\":false"), "{stated}");
    }
    #[test]
    fn a_file_with_no_attributes_matches_the_normal_attribute_windows_reports() {
        let input = Input {
            components: &[],
            additional_names: &[],
            directory: false,
            times: [1, 2, 3, 4],
            attributes: 0,
            security: &[],
            expected_api_security: None,
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: None,
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            named_streams: Vec::new(),
            sparse: None,
        };
        let mut actual = basic_bytes(&input);
        assert!(basic_matches(&input, &actual));
        actual[32..36].copy_from_slice(&0x80u32.to_le_bytes());
        assert!(basic_matches(&input, &actual));
        // ARCHIVE left over from creation is a real difference.
        actual[32..36].copy_from_slice(&0x20u32.to_le_bytes());
        assert!(!basic_matches(&input, &actual));
        assert!(!basic_matches(&input, &actual[..32]));
    }
    #[test]
    fn auto_inherited_acls_names_exactly_the_flagged_acls() {
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION};
        // System Volume Information as the ReFS formatter leaves it: SACL
        // present, null and auto-inherited (control 0x9814).
        let formatter = hex::decode("01001498140000002400000000000000300000000102000000000005200000002002000001010000000000051200000002001c000100000000031400ff011f00010100000000000512000000").unwrap();
        assert_eq!(
            cache_refresh::auto_inherited_acls(&formatter),
            SACL_SECURITY_INFORMATION
        );
        let mut both = formatter.clone();
        both[3] |= 0x04;
        assert_eq!(
            cache_refresh::auto_inherited_acls(&both),
            SACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        );
        // Its NTFS source (control 0x9004) needs nothing.
        let mut clean = formatter.clone();
        clean[2..4].copy_from_slice(&0x9004u16.to_le_bytes());
        assert_eq!(cache_refresh::auto_inherited_acls(&clean), 0);
        // DACL auto-inherited without a DACL present is left alone.
        let mut no_dacl = clean.clone();
        no_dacl[2..4].copy_from_slice(&0x9400u16.to_le_bytes());
        assert_eq!(cache_refresh::auto_inherited_acls(&no_dacl), 0);
        assert_eq!(cache_refresh::auto_inherited_acls(&formatter[..8]), 0);
    }
    #[test]
    fn a_metadata_failure_names_its_object_and_both_descriptors() {
        let path = [
            "Windows".to_owned(),
            "System32".to_owned(),
            "lsass.exe".to_owned(),
        ];
        let input = Input {
            components: &path,
            additional_names: &[],
            directory: false,
            times: [1; 4],
            attributes: 32,
            security: &[0xaa, 0x01],
            expected_api_security: Some(&[0xbb, 0x02]),
            extended_attributes: None,
            reparse: None,
            case_sensitive: None,
            payload: &[],
            expected_length: None,
            expected_sha256: None,
            source_offset: None,
            source_runs: vec![],
            named_streams: Vec::new(),
            sparse: None,
        };
        let actual = Snapshot {
            extended_attributes: None,
            reparse: None,
            extended_attributes_error: None,
            directory_case_sensitivity: None,
            queries: vec![],
            security: vec![0xcc, 0x03],
            security_error: None,
            kernel_security: Some(crate::attestation::SecurityQuery {
                bytes: vec![0xdd, 0x04],
                native_error: None,
            }),
        };
        let difference = cache_refresh::security_difference(&input, &actual);
        assert_eq!(
            difference,
            "expected_stored=aa01 expected_api=bb02 actual_api=cc03 actual_kernel=dd04"
        );
        let inputs = [input];
        let error = cache_refresh::at_object(
            &input_domain::SliceInputs(&inputs),
            "security restoration",
            0,
            io::Error::new(io::ErrorKind::InvalidData, difference),
        );
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let text = error.to_string();
        assert!(text.starts_with(r"security restoration: object 0 \Windows\System32\lsass.exe: "));
        assert!(text.contains("actual_kernel=dd04"));
        let absent = cache_refresh::at_object(
            &input_domain::SliceInputs(&inputs),
            "security restoration",
            9,
            io::Error::other("x"),
        );
        assert!(absent.to_string().contains("object 9 \\<path unavailable>"));
    }
    #[test]
    fn ordinary_shadow_names_allow_internal_spaces_but_refuse_devices() {
        assert!(valid_shadow_component("Quarterly Report 1.txt"));
        assert!(valid_shadow_component("a  b.txt"));
        assert!(valid_shadow_component("Q4 (final) #1 & notes.txt"));
        for name in [
            "a ",
            "CON.txt",
            "CON .txt",
            "COM1 .dat",
            "a:b",
            "a\\b",
            "a?b",
            "a*b",
            "é",
        ] {
            assert!(!valid_shadow_component(name), "{name}");
        }
    }
    #[test]
    fn fragmented_retention_checks_only_the_requested_vcn_window() {
        let runs = vec![
            stream_layout::Run {
                vcn: 0,
                lcn: Some(40),
                clusters: 2,
            },
            stream_layout::Run {
                vcn: 2,
                lcn: Some(100),
                clusters: 3,
            },
            stream_layout::Run {
                vcn: 5,
                lcn: Some(70),
                clusters: 2,
            },
        ];
        assert!(mapping_matches_run(&runs, 2, 100, 3).unwrap());
        assert!(mapping_matches_run(&runs, 3, 101, 2).unwrap());
        assert!(!mapping_matches_run(&runs, 2, 101, 3).unwrap());
        assert!(!mapping_matches_run(&runs, 1, 41, 4).unwrap());
        assert!(!mapping_matches_run(&runs, 2, 100, 4).unwrap());
    }
    #[test]
    fn backup_security_stream_uses_sdk_name_offset_and_keeps_descriptor_bytes() {
        use windows_sys::Win32::Storage::FileSystem::WIN32_STREAM_ID;
        assert_eq!(mem::offset_of!(WIN32_STREAM_ID, cStreamName), 20);
        let sd = vec![42; 228];
        let b = security_stream(&sd).unwrap();
        assert_eq!(b.len(), 248);
        assert_eq!(&b[20..], sd);
        assert_eq!(u64::from_le_bytes(b[8..16].try_into().unwrap()), 228);
        assert_eq!(&b[16..20], [0; 4]);
    }
    #[test]
    fn repair_preflight_allows_only_the_measured_creation_control_bit_loss() {
        let mut expected = vec![0; 24];
        expected[0] = 1;
        expected[2..4].copy_from_slice(&0x9404u16.to_le_bytes());
        let same = |a: &[u8], b: &[u8]| Ok(a == b);
        let mut actual = expected.clone();
        actual[2..4].copy_from_slice(&0x9004u16.to_le_bytes());
        assert!(creation_loss_only(&expected, &actual, &same).unwrap());
        actual[20] = 1;
        assert!(!creation_loss_only(&expected, &actual, &same).unwrap());
        actual[20] = 0;
        actual[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
        assert!(!creation_loss_only(&expected, &actual, &same).unwrap());
        assert!(!creation_loss_only(&actual, &expected, &same).unwrap());
    }
    #[test]
    fn hash_only_verification_enforces_exact_eof() {
        let bytes = vec![0x5a; 65537];
        let expected = crate::content_digest::of(&bytes);
        assert_eq!(
            hash_exact_stream(&mut bytes.as_slice(), bytes.len() as u64).unwrap(),
            expected
        );
        assert!(hash_exact_stream(&mut bytes.as_slice(), bytes.len() as u64 + 1).is_err());
        assert!(hash_exact_stream(&mut bytes.as_slice(), bytes.len() as u64 - 1).is_err());
        assert_eq!(
            hash_exact_stream(&mut &[][..], 0).unwrap(),
            crate::content_digest::of(&[])
        );
    }
}

mod offline_terminal;
pub use offline_terminal::OfflineReadonlyFidelity;
pub(crate) use offline_terminal::observe_offline_converted_readonly;
